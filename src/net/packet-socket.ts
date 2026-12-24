/** Packet sockets: frames as they pass a device, see packet(7). */
import type { TaskContext } from '../kernel/context.ts';
import {
  EADDRNOTAVAIL, EINVAL, EMSGSIZE, ENETDOWN, ENODEV, ENOPROTOOPT, ENXIO, EOPNOTSUPP, fail,
} from '../kernel/errno.ts';
import type { Maybe } from '../kernel/wait.ts';
import { POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRBAND, POLLWRNORM } from '../kernel/wait.ts';
import { fromBytes } from '../lib/bytes.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { get16 } from './checksum.ts';
import { addTimestamp, control } from './cmsg.ts';
import * as C from './constants.ts';
import { ETH_HEADER } from './device.ts';
import type { NetDevice } from './device.ts';
import { Inbox } from './inbox.ts';
import type { NetNamespace } from './namespace.ts';
import { finishAnySum } from './offload.ts';
import { Packet } from './packet.ts';
import { linkAddress } from './sockaddr.ts';
import type { OptionInput, OptionValue } from './sockopt.ts';
import { chargeFor, Socket } from './socket.ts';
import type { Message } from './socket.ts';

const ADD_MEMBERSHIP = 1;
const DROP_MEMBERSHIP = 2;
const STATISTICS = 6;
const COPY_THRESH = 7;
const AUXDATA = 8;
const ORIGDEV = 9;
const ROLLOVER_STATS = 21;
const VNET_HDR_SIZE = 24;
const VERSION = 10;
const HDRLEN = 11;
const RESERVE = 12;
const LOSS = 14;
const VNET_HDR = 15;
const TIMESTAMP = 17;
const FANOUT = 18;
const TX_HAS_OFF = 19;
const QDISC_BYPASS = 20;
const IGNORE_OUTGOING = 23;

const MR_MULTICAST = 0;
const MR_PROMISC = 1;
const MR_ALLMULTI = 2;
const MR_UNICAST = 3;

const STATUS_USER = 1;
const STATUS_VLAN = 0x10 | 0x40;
const SIOCINQ = 0x541b;
const SIOCOUTQ = 0x5411;

interface Seen {
  from: Uint8Array;
  length: number;
  net: number;
  mac: number;
  vlan: number;
  stamp: bigint;
}

interface Wish {
  dev: NetDevice;
  type: number;
  mac: Uint8Array;
  count: number;
}

export class PacketSocket extends Socket {
  /** Ethernet protocol to receive, 0 for nothing. */
  wanted: number;
  dev: NetDevice | null = null;
  readonly inbox: Inbox<Seen>;
  private readonly wishes: Wish[] = [];
  private auxdata = false;
  private originalDevice = false;
  ignoreOutgoing = false;
  private version = 0;
  private reserve = 0;
  private received = 0;
  private lost = 0;
  private readonly settings = new Map<number, number>();

  constructor(task: TaskContext | null, ns: NetNamespace, type: number, protocol: number) {
    super(task, ns, C.AF_PACKET, type, protocol);
    this.wanted = protocol;
    this.inbox = new Inbox(this, (p, m) => {
      m.name = p.from;
      if (!m.wantsControl) return;
      if (this.reportOverflow && this.drops > 0) m.controls.push(control(C.SOL_SOCKET, C.SO_RXQ_OVFL, new StructWriter(4).u32(this.drops).bytes));
      addTimestamp(this, m, p.stamp);
      if (this.auxdata) {
        const w = new StructWriter(20);
        w.u32(STATUS_USER | (p.vlan >= 0 ? STATUS_VLAN : 0)).u32(p.length).u32(this.inbox.peek()!.data.length);
        w.u16(p.mac).u16(p.net).u16(Math.max(p.vlan, 0)).u16(p.vlan >= 0 ? C.ETH_P_8021Q : 0);
        m.controls.push(control(C.SOL_PACKET, AUXDATA, w.bytes));
      }
    });
    if (protocol !== 0) ns.taps.add(this);
  }

  /** For `ss -0`. */
  settingsForDiag(): { version: number; reserve: number; flags: number; memberships: readonly Wish[] } {
    const flags = (this.wanted !== 0 ? 1 : 0) | (this.auxdata ? 2 : 0) | (this.originalDevice ? 4 : 0);
    return { version: this.version, reserve: this.reserve, flags, memberships: this.wishes };
  }

  override bind(_task: TaskContext, address: Uint8Array): void {
    if (address.length < 12) fail(EINVAL);
    const r = new StructReader(address);
    if (r.u16() !== C.AF_PACKET) fail(EINVAL);
    const protocol = get16(address, 2);
    const ifindex = r.at(4).i32();
    const dev = ifindex === 0 ? null : (this.ns.devices.get(ifindex) ?? fail(ENODEV));
    this.dev = dev;
    this.boundDevice = ifindex;
    if (protocol !== 0) this.wanted = protocol;
    this.ns.taps.remove(this);
    if (this.wanted !== 0) this.ns.taps.add(this);
    if (dev && !dev.up) this.setError(ENETDOWN);
  }
  override address(peer: boolean): Uint8Array {
    if (peer) return fail(EOPNOTSUPP);
    const mac = this.dev?.address ?? new Uint8Array(0);
    const b = linkAddress(this.wanted, this.dev?.index ?? 0, this.dev?.type ?? 0, 0, mac);
    return b.subarray(0, 12 + mac.length);
  }
  override shutdown(): void {
    fail(EOPNOTSUPP);
  }

  override send(_task: TaskContext, m: Message): Maybe<number> {
    let { dev } = this;
    let protocol = this.wanted;
    let to: Uint8Array | null = null;
    if (m.name) {
      // The whole structure is wanted, and the length inside of it is not believed.
      if (m.name.length < 20) return -EINVAL;
      const r = new StructReader(m.name);
      if (r.u16() !== C.AF_PACKET) return -EINVAL;
      protocol = get16(m.name, 2);
      const ifindex = r.at(4).i32();
      const halen = r.at(11).u8();
      if (m.name.length < 12 + halen) return -EINVAL;
      dev = this.ns.devices.get(ifindex) ?? null;
      to = m.name.slice(12, 18);
    }
    if (!dev) return -ENXIO;
    if (!dev.up) return -ENETDOWN;
    const size = m.data.left;
    const raw = this.type === C.SOCK_RAW;
    const header = dev.framed ? ETH_HEADER : 0;
    if (raw && size < header) return -EINVAL;
    const p = Packet.make(size);
    p.buf.set(m.data.takeAll(), p.off);
    p.priority = this.priority;
    p.mark = this.mark;
    p.sock = this;
    if (raw) {
      p.mac = p.off;
      p.net = p.off + header;
      // What the program says counts, even when the frame says something else.
      p.protocol = header && (protocol === 0 || protocol === C.ETH_P_ALL) ? get16(p.buf, p.off + 12) : protocol;
      if (size > dev.mtu + header + (p.protocol === C.ETH_P_8021Q ? 4 : 0)) return -EMSGSIZE;
    } else {
      if (size > dev.mtu) return -EMSGSIZE;
      dev.frame(p, protocol, to ?? new Uint8Array(6));
    }
    dev.send(p);
    return size;
  }

  override receive(task: TaskContext, m: Message): Maybe<number> {
    if (m.flags & C.MSG_ERRQUEUE) return this.takeErrorReport(m, () => undefined);
    return this.inbox.receive(task, m);
  }

  /** A frame passed by. */
  offer(p: Packet, dev: NetDevice, kind: number): void {
    if (this.dev !== null && this.dev !== dev) return;
    if (kind === C.PACKET_OUTGOING && (this.ignoreOutgoing || p.sock === this)) return;
    p.flatten();
    const start = this.type === C.SOCK_RAW && p.mac >= 0 ? p.mac : p.net;
    const all = p.buf.subarray(start, p.end);
    let keep = all.length;
    if (this.filter) {
      keep = this.filter.run({
        data: all, length: all.length, net: p.net - start, protocol: p.protocol, kind, ifindex: dev.index, hatype: dev.type, mark: p.mark, vlan: p.vlan,
      });
      if (keep === 0) return;
      keep = Math.min(keep, all.length);
    }
    this.received++;
    const from = linkAddress(p.protocol, dev.index, dev.type, kind, dev.framed && p.mac >= 0 ? p.buf.slice(p.mac + 6, p.mac + 12) : new Uint8Array(0));
    if (p.stamp === 0n) p.stamp = this.ns.kernel.realtime();
    const seen: Seen = { from, length: all.length, net: p.net - start, mac: 0, vlan: p.vlan, stamp: p.stamp };
    // A copy, because the packet goes on and its headers will change.
    if (!this.inbox.push(seen, all.slice(0, keep), chargeFor(keep))) this.lost++;
  }

  override poll(): number {
    let events = POLLOUT | POLLWRNORM | POLLWRBAND;
    if (this.inbox.length > 0) events |= POLLIN | POLLRDNORM;
    if (this.pendingError !== 0) events |= POLLERR;
    return events;
  }
  protected override socketIoctl(task: TaskContext, request: number, arg: number): number {
    if (request === SIOCINQ) task.mem.writeU32(arg, this.inbox.peek()?.data.length ?? 0);
    else if (request === SIOCOUTQ) task.mem.writeU32(arg, 0);
    else return super.socketIoctl(task, request, arg);
    return 0;
  }
  override get queued(): [number, number] {
    return [this.inbox.charge, 0];
  }

  // ---- memberships

  private want(w: Wish, by: number): void {
    if (w.dev.dead) return;
    if (w.type === MR_PROMISC) w.dev.promiscuous(by);
    else if (w.type === MR_ALLMULTI) w.dev.allMulti = Math.max(0, w.dev.allMulti + by);
    else if (by > 0) w.dev.joinMac(w.mac);
    else w.dev.leaveMac(w.mac);
  }
  private membership(value: OptionInput, add: boolean): void {
    const r = value.struct(16);
    const ifindex = r.i32();
    const type = r.u16();
    const n = r.u16();
    const mac = r.raw(8).slice(0, Math.min(n, 8));
    const i = this.wishes.findIndex((w) => w.dev.index === ifindex && w.type === type && fromBytes(w.mac) === fromBytes(mac));
    if (add) {
      const dev = this.ns.devices.get(ifindex) ?? fail(ENODEV);
      if (![MR_MULTICAST, MR_PROMISC, MR_ALLMULTI, MR_UNICAST].includes(type)) fail(EINVAL);
      if (type === MR_MULTICAST && n !== dev.address.length) fail(EINVAL);
      if (i >= 0) this.wishes[i]!.count++;
      else {
        const w: Wish = { dev, type, mac, count: 1 };
        this.wishes.push(w);
        this.want(w, 1);
        this.ns.announcer?.link(dev, false, 0);
      }
      return;
    }
    if (i < 0) fail(EADDRNOTAVAIL);
    const w = this.wishes[i]!;
    if (--w.count > 0) return;
    this.wishes.splice(i, 1);
    this.want(w, -1);
    this.ns.announcer?.link(w.dev, false, 0);
  }

  // ---- options

  protected override setLevelOption(_task: TaskContext, level: number, name: number, value: OptionInput): void {
    if (level !== C.SOL_PACKET) fail(ENOPROTOOPT);
    if (name === ADD_MEMBERSHIP || name === DROP_MEMBERSHIP) return this.membership(value, name === ADD_MEMBERSHIP);
    const v = value.int();
    switch (name) {
      case AUXDATA:
        this.auxdata = v !== 0;
        break;
      case ORIGDEV:
        this.originalDevice = v !== 0;
        break;
      case VERSION:
        if (v < 0 || v > 2) fail(EINVAL);
        this.version = v;
        break;
      case RESERVE:
        this.reserve = v;
        break;
      case IGNORE_OUTGOING:
        if (v < 0 || v > 1) fail(EINVAL);
        this.ignoreOutgoing = v !== 0;
        break;
      case COPY_THRESH:
      case LOSS:
      case TIMESTAMP:
      case TX_HAS_OFF:
      case QDISC_BYPASS:
        this.settings.set(name, v);
        break;
      default:
        fail(ENOPROTOOPT);
    }
  }
  protected override getLevelOption(_task: TaskContext, level: number, name: number, length: number, input: OptionInput): OptionValue {
    if (level !== C.SOL_PACKET) fail(ENOPROTOOPT);
    switch (name) {
      case STATISTICS: {
        const w = new StructWriter(this.version === 2 ? 12 : 8).u32(this.received).u32(this.lost);
        this.received = this.lost = 0;
        return w.bytes;
      }
      case AUXDATA: return this.auxdata ? 1 : 0;
      case ORIGDEV: return this.originalDevice ? 1 : 0;
      case VERSION: return this.version;
      case HDRLEN: {
        if (length < 4) return fail(EINVAL);
        const v = input.int();
        return v === 0 ? 32 : v === 1 ? 32 : v === 2 ? 48 : fail(EINVAL);
      }
      case RESERVE: return this.reserve;
      case ROLLOVER_STATS: return fail(EINVAL);
      case VNET_HDR_SIZE:
      case VNET_HDR:
      case FANOUT: return 0;
      case IGNORE_OUTGOING: return this.ignoreOutgoing ? 1 : 0;
      case COPY_THRESH:
      case LOSS:
      case TIMESTAMP:
      case TX_HAS_OFF:
      case QDISC_BYPASS: return this.settings.get(name) ?? 0;
      default: return fail(ENOPROTOOPT);
    }
  }

  protected override shut(): void {
    this.ns.taps.remove(this);
    for (const w of this.wishes) this.want(w, -1);
    this.inbox.clear();
  }
  deviceGone(dev: NetDevice): void {
    for (let i = this.wishes.length - 1; i >= 0; i--) if (this.wishes[i]!.dev === dev) this.wishes.splice(i, 1);
    if (this.dev !== dev) return;
    this.dev = null;
    this.boundDevice = -1;
    this.ns.taps.remove(this);
    this.setError(ENETDOWN);
  }
}

/** The packet sockets of a namespace that want to see traffic. */
export class PacketTaps {
  /** Checked for every packet. */
  active = false;
  private readonly sockets = new Set<PacketSocket>();
  *all(): Generator<PacketSocket> {
    yield* this.sockets;
  }
  add(s: PacketSocket): void {
    this.sockets.add(s);
    this.active = true;
  }
  remove(s: PacketSocket): void {
    this.sockets.delete(s);
    this.active = this.sockets.size > 0;
  }

  private show(s: PacketSocket, p: Packet, dev: NetDevice, kind: number): void {
    if (p.unsummed) finishAnySum(p);
    s.offer(p, dev, kind);
  }
  /** A frame leaves. Only sockets for all protocols see those. */
  sent(p: Packet, dev: NetDevice): void {
    for (const s of [...this.sockets]) if (s.wanted === C.ETH_P_ALL) this.show(s, p, dev, C.PACKET_OUTGOING);
  }
  /** A frame came in. Sockets for all protocols see it before bridges and VLANs, the others after them. */
  received(p: Packet, dev: NetDevice, everything: boolean): void {
    for (const s of [...this.sockets]) {
      if (everything ? s.wanted === C.ETH_P_ALL : s.wanted === p.protocol) this.show(s, p, dev, p.kind);
    }
  }

  deviceGone(dev: NetDevice): void {
    for (const s of [...this.sockets]) s.deviceGone(dev);
  }
  deviceState(dev: NetDevice, up: boolean): void {
    if (up) return;
    for (const s of [...this.sockets]) if (s.dev === dev) s.setError(ENETDOWN);
  }
}
