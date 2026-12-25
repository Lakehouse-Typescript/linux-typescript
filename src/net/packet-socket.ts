/** Packet sockets: frames as they pass a device, see packet(7). */
import type { Mappable } from '../fs/vfs.ts';
import { SocketProgram } from '../kernel/bpf/socket-filter.ts';
import type { TaskContext } from '../kernel/context.ts';
import {
  EBUSY, EINVAL, EMSGSIZE, ENETDOWN, ENODEV, ENOPROTOOPT, ENXIO, EOPNOTSUPP, fail,
} from '../kernel/errno.ts';
import type { Task } from '../kernel/task.ts';
import type { Maybe } from '../kernel/wait.ts';
import { POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRBAND, POLLWRNORM } from '../kernel/wait.ts';
import { fromBytes } from '../lib/bytes.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { get16 } from './checksum.ts';
import { addTimestamp, control } from './cmsg.ts';
import * as C from './constants.ts';
import { ETH_HEADER } from './device.ts';
import type { NetDevice } from './device.ts';
import { Fanout, FANOUT_BPF, FANOUT_CLASSIC, flowHash } from './fanout.ts';
import { contextOf } from './filter.ts';
import { Inbox } from './inbox.ts';
import type { NetNamespace } from './namespace.ts';
import { finishAnySum } from './offload.ts';
import { BlockRing, readShape, RingMemory, SendRing, SlotRing, TPACKET_V3 } from './packet-ring.ts';
import type { ReceiveRing } from './packet-ring.ts';
import { behindTags, ethertype, isTagType, Packet } from './packet.ts';
import { linkAddress } from './sockaddr.ts';
import { classicProgram } from './sockopt.ts';
import type { OptionInput, OptionValue } from './sockopt.ts';
import { chargeFor, Socket } from './socket.ts';
import type { Message } from './socket.ts';

const ADD_MEMBERSHIP = 1;
const DROP_MEMBERSHIP = 2;
const RX_RING = 5;
const STATISTICS = 6;
const COPY_THRESH = 7;
const AUXDATA = 8;
const ORIGDEV = 9;
const ROLLOVER_STATS = 21;
const VNET_HDR_SIZE = 24;
const VERSION = 10;
const HDRLEN = 11;
const RESERVE = 12;
const TX_RING = 13;
const LOSS = 14;
const VNET_HDR = 15;
const TIMESTAMP = 17;
const FANOUT = 18;
const TX_HAS_OFF = 19;
const QDISC_BYPASS = 20;
const FANOUT_DATA = 22;
const IGNORE_OUTGOING = 23;

/** Options that take nothing but an int. */
const EXACT = new Set([COPY_THRESH, VERSION, RESERVE, LOSS, TIMESTAMP, TX_HAS_OFF, QDISC_BYPASS, IGNORE_OUTGOING]);

const MR_MULTICAST = 0;
const MR_PROMISC = 1;
const MR_ALLMULTI = 2;
const MR_UNICAST = 3;

const STATUS_USER = 1;
const STATUS_VLAN = 0x10 | 0x40;
/** struct virtio_net_hdr, which PACKET_VNET_HDR puts in front of every frame. */
const VNET_HEADER = 10;
const SIOCINQ = 0x541b;
const SIOCOUTQ = 0x5411;

interface Seen {
  from: Uint8Array;
  length: number;
  net: number;
  mac: number;
  vlan: number;
  vlanType: number;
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
  private vnetHeader = 0;
  private rings: RingMemory | null = null;
  receiveRing: ReceiveRing | null = null;
  private sendRing: SendRing | null = null;
  fanout: Fanout | null = null;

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
        w.u16(p.mac).u16(p.net).u16(Math.max(p.vlan, 0)).u16(p.vlan >= 0 ? p.vlanType : 0);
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
    if (r.u16() !== C.AF_PACKET || this.fanout) fail(EINVAL);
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
      // Nobody looks at the family.
      const r = new StructReader(m.name);
      protocol = get16(m.name, 2);
      const ifindex = r.at(4).i32();
      const halen = r.at(11).u8();
      if (m.name.length < 12 + halen) return -EINVAL;
      dev = this.ns.devices.get(ifindex) ?? null;
      to = m.name.slice(12, 18);
    }
    if (!dev) return -ENXIO;
    if (!dev.up) return -ENETDOWN;
    if (this.sendRing) {
      const out = dev;
      return this.sendRing.flush((data) => this.emit(out, protocol, to, data), this.settings.get(LOSS) === 1, this.settings.get(TX_HAS_OFF) === 1);
    }
    const size = m.data.left;
    if (size < this.vnetHeader) return -EINVAL;
    const data = m.data.takeAll();
    const error = this.emit(dev, protocol, to, this.vnetHeader ? data.subarray(this.vnetHeader) : data);
    return error < 0 ? error : size;
  }
  /** Send one frame. Returns 0 or a negative error number. */
  private emit(dev: NetDevice, protocol: number, to: Uint8Array | null, data: Uint8Array): number {
    const size = data.length;
    const raw = this.type === C.SOCK_RAW;
    const header = dev.framed ? ETH_HEADER : 0;
    if (raw && size < header) return -EINVAL;
    const p = Packet.make(size);
    p.buf.set(data, p.off);
    p.priority = this.priority;
    p.mark = this.mark;
    p.sock = this;
    if (raw) {
      p.mac = p.off;
      p.net = p.off + header;
      // What the program says counts, even when the frame says something else.
      p.protocol = header && (protocol === 0 || protocol === C.ETH_P_ALL) ? ethertype(p.buf, p.off) : protocol;
      if (size > dev.mtu + header + (isTagType(p.protocol) ? 4 : 0)) return -EMSGSIZE;
      if (header) p.net = behindTags(p.buf, p.net, p.end, p.protocol).at;
    } else {
      if (size > dev.mtu) return -EMSGSIZE;
      dev.frame(p, protocol, to ?? new Uint8Array(6));
    }
    dev.send(p);
    return 0;
  }

  override receive(task: TaskContext, m: Message): Maybe<number> {
    if (m.flags & C.MSG_ERRQUEUE) return this.takeErrorReport(m, () => undefined);
    return this.inbox.receive(task, m);
  }

  /** A frame passed by. */
  offer(p: Packet, dev: NetDevice, kind: number): void {
    if (kind === C.PACKET_OUTGOING && (this.ignoreOutgoing || p.sock === this)) return;
    p.flatten();
    const start = this.type === C.SOCK_RAW && p.mac >= 0 ? p.mac : p.net;
    const all = p.buf.subarray(start, p.end);
    let keep = all.length;
    if (this.filter) {
      keep = this.filter.program.run({ ...contextOf(p, 0, start), kind, ifindex: dev.index, hatype: dev.type });
      keep = Math.min(keep, all.length);
    }
    if (keep === 0) return;
    this.received++;
    let { protocol, vlan, vlanType } = p;
    if (this.type !== C.SOCK_RAW && isTagType(protocol) && dev.framed && p.mac >= 0) {
      // Without the link header the program could not tell what this is.
      if (vlan < 0) [vlan, vlanType] = [get16(p.buf, p.mac + 14), protocol];
      protocol = behindTags(p.buf, p.mac + 14, p.end, protocol).type;
    }
    const from = linkAddress(protocol, dev.index, dev.type, kind, dev.framed && p.mac >= 0 ? p.buf.slice(p.mac + 6, p.mac + 12) : new Uint8Array(0));
    if (p.stamp === 0n) p.stamp = this.ns.kernel.realtime();
    const seen: Seen = { from, length: all.length, net: p.net - start, mac: 0, vlan, vlanType, stamp: p.stamp };
    if (this.receiveRing) {
      // The program may ask for a full copy of what does not fit.
      const { receiveRing: ring } = this;
      const header = p.net - start;
      const copied = keep > ring.room(header, this.reserve) && (this.settings.get(COPY_THRESH) ?? 0) > 0
        && this.inbox.push(seen, all.slice(0, keep), chargeFor(keep));
      const hash = ring.shape.features & 1 ? flowHash(p) : 0;
      if (ring.take({ data: all.subarray(0, keep), length: all.length, header, from, vlan, vlanType, stamp: p.stamp, hash }, this.reserve, this.lost > 0, copied)) {
        if (ring.shape.version !== TPACKET_V3) this.incoming.wake(POLLIN | POLLRDNORM);
      } else this.lost++;
      return;
    }
    if (this.vnetHeader) {
      const framed = new Uint8Array(this.vnetHeader + keep);
      framed.set(all.subarray(0, keep), this.vnetHeader);
      seen.length += this.vnetHeader;
      if (!this.inbox.push(seen, framed, chargeFor(framed.length))) this.lost++;
      return;
    }
    // A copy, because the packet goes on and its headers will change.
    if (!this.inbox.push(seen, all.slice(0, keep), chargeFor(keep))) this.lost++;
  }

  /** Too full to take over the traffic of others. */
  get crowded(): boolean {
    return this.receiveRing ? this.receiveRing.ready : this.inbox.charge > this.receiveBuffer / 2;
  }
  override poll(): number {
    let events = this.sendRing && !this.sendRing.writable ? 0 : POLLOUT | POLLWRNORM | POLLWRBAND;
    if (this.inbox.length > 0 || this.receiveRing?.ready) events |= POLLIN | POLLRDNORM;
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

  // ---- rings

  private setRing(value: OptionInput, receive: boolean): void {
    const { version, ns: { kernel } } = this;
    const shape = readShape(value.struct(version === TPACKET_V3 ? 28 : 16), version, receive, this.reserve, kernel.phys.total * 4096);
    const { rings } = this;
    if (rings?.mapped) fail(EBUSY);
    if (!shape) {
      if (receive) this.dropReceiveRing();
      else this.sendRing = null;
      if (this.sendRing) this.sendRing = new SendRing(rings!, 0, this.sendRing.shape);
      if (!this.receiveRing && !this.sendRing) this.dropMemory();
      return;
    }
    if (receive ? this.receiveRing : this.sendRing) fail(EBUSY);
    const pages = rings ?? new RingMemory(kernel, this.ns.stack.sockfs.make(0, 0, 0n));
    const size = shape.blockSize * shape.blocks;
    pages.reserve(size + (this.receiveRing?.size ?? 0) + (this.sendRing?.size ?? 0));
    this.rings = pages;
    // The receive ring comes first when both are mapped.
    if (receive && this.sendRing) this.sendRing = new SendRing(pages, size, this.sendRing.shape);
    if (!receive) this.sendRing = new SendRing(pages, this.receiveRing?.size ?? 0, shape);
    else if (version === TPACKET_V3) this.receiveRing = new BlockRing(pages, 0, shape, kernel, () => this.incoming.wake(POLLIN | POLLRDNORM));
    else this.receiveRing = new SlotRing(pages, 0, shape);
  }
  private dropReceiveRing(): void {
    this.receiveRing?.stop();
    this.receiveRing = null;
  }
  private dropMemory(): void {
    this.rings?.release();
    this.rings = null;
  }
  override mappable(_task: TaskContext, _shared: boolean, _writable: boolean, offset = 0, length = 0): Mappable {
    // Only all of it at once.
    if (!this.rings || offset !== 0 || length !== (this.receiveRing?.size ?? 0) + (this.sendRing?.size ?? 0)) fail(EINVAL);
    return { pages: this.rings!.pages };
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
        if (type === MR_PROMISC) this.ns.announcer?.link(dev, false, C.IFF_PROMISC, 'device');
      }
      return;
    }
    if (i < 0) return;
    const w = this.wishes[i]!;
    if (--w.count > 0) return;
    this.wishes.splice(i, 1);
    this.want(w, -1);
    if (type === MR_PROMISC) this.ns.announcer?.link(w.dev, false, C.IFF_PROMISC, 'device');
  }

  // ---- options

  protected override setLevelOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    if (level !== C.SOL_PACKET) fail(ENOPROTOOPT);
    if (name === ADD_MEMBERSHIP || name === DROP_MEMBERSHIP) return this.membership(value, name === ADD_MEMBERSHIP);
    if (name === RX_RING || name === TX_RING) return this.setRing(value, name === RX_RING);
    if (name === FANOUT_DATA) return this.setFanoutProgram(task, value);
    if (name === STATISTICS || name === HDRLEN || name === ROLLOVER_STATS) fail(ENOPROTOOPT);
    if (EXACT.has(name) && value.length !== 4) fail(EINVAL);
    if (name === FANOUT) {
      if (value.length !== 4 && value.length !== 8) fail(EINVAL);
      const r = new StructReader(value.bytes(value.length));
      this.fanout = Fanout.join(this.ns.taps.groups, this, r.u32(), value.length === 8 ? r.u32() : 0);
      return;
    }
    const v = value.int();
    const ringless = (): void => void ((this.receiveRing || this.sendRing) && fail(EBUSY));
    switch (name) {
      case VNET_HDR:
        if (this.type !== C.SOCK_RAW) fail(EINVAL);
        ringless();
        this.vnetHeader = v ? VNET_HEADER : 0;
        break;
      case VNET_HDR_SIZE:
        if (this.type !== C.SOCK_RAW || (v !== 0 && v !== VNET_HEADER && v !== VNET_HEADER + 2)) fail(EINVAL);
        ringless();
        this.vnetHeader = v;
        break;
      case AUXDATA:
        this.auxdata = v !== 0;
        break;
      case ORIGDEV:
        this.originalDevice = v !== 0;
        break;
      case VERSION:
        if (v < 0 || v > 2) fail(EINVAL);
        ringless();
        this.version = v;
        break;
      case RESERVE:
        if (v < 0) fail(EINVAL);
        ringless();
        this.reserve = v;
        break;
      case IGNORE_OUTGOING:
        if (v < 0 || v > 1) fail(EINVAL);
        this.ignoreOutgoing = v !== 0;
        break;
      case LOSS:
      case TX_HAS_OFF:
      case QDISC_BYPASS:
        if (name !== QDISC_BYPASS) ringless();
        this.settings.set(name, v ? 1 : 0);
        break;
      case COPY_THRESH:
      case TIMESTAMP:
        this.settings.set(name, v);
        break;
      default:
        fail(ENOPROTOOPT);
    }
  }
  private setFanoutProgram(task: TaskContext, value: OptionInput): void {
    const { fanout } = this;
    if (fanout?.mode === FANOUT_CLASSIC) fanout.use(classicProgram(value)());
    else if (fanout?.mode === FANOUT_BPF && value.length === 4) fanout.use(SocketProgram.of(task as Task, value.int()));
    else fail(EINVAL);
  }
  protected override getLevelOption(_task: TaskContext, level: number, name: number, length: number, input: OptionInput): OptionValue {
    if (level !== C.SOL_PACKET) fail(ENOPROTOOPT);
    switch (name) {
      case STATISTICS: {
        const w = new StructWriter(this.version === TPACKET_V3 ? 12 : 8).u32(this.received).u32(this.lost);
        if (this.version === TPACKET_V3) w.u32(this.receiveRing?.freezes ?? 0);
        if (this.receiveRing) this.receiveRing.freezes = 0;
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
      case VNET_HDR_SIZE: return this.vnetHeader;
      case VNET_HDR: return this.vnetHeader ? 1 : 0;
      case FANOUT: return (this.fanout?.value ?? 0) | 0;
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
    this.fanout?.leave(this.ns.taps.groups, this);
    for (const w of this.wishes) this.want(w, -1);
    this.inbox.clear();
    this.dropReceiveRing();
    this.sendRing = null;
    this.dropMemory();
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
  /** Fanout groups by number. */
  readonly groups = new Map<number, Fanout>();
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
  /** Returns whether anybody was there. */
  private showAll(p: Packet, dev: NetDevice, kind: number, wants: (s: PacketSocket) => boolean): boolean {
    let served: Set<Fanout> | null = null;
    let shown = false;
    for (const s of [...this.sockets]) {
      if (!wants(s)) continue;
      const { fanout } = s;
      if (!fanout) {
        if (s.dev !== null && s.dev !== dev) continue;
        this.show(s, p, dev, kind);
        shown = true;
        continue;
      }
      if (served?.has(fanout) || (fanout.dev !== null && fanout.dev !== dev)) continue;
      (served ??= new Set()).add(fanout);
      this.show(fanout.choose(p), p, dev, kind);
      shown = true;
    }
    return shown;
  }
  /** A frame leaves. Only sockets for all protocols see those. */
  sent(p: Packet, dev: NetDevice): void {
    this.showAll(p, dev, C.PACKET_OUTGOING, (s) => s.wanted === C.ETH_P_ALL);
  }
  /** A frame came in. Sockets for all protocols see it before bridges and VLANs, the others after them. */
  received(p: Packet, dev: NetDevice, everything: boolean): boolean {
    return this.showAll(p, dev, p.kind, (s) => (everything ? s.wanted === C.ETH_P_ALL : s.wanted === p.protocol));
  }

  deviceGone(dev: NetDevice): void {
    for (const s of [...this.sockets]) s.deviceGone(dev);
  }
  deviceState(dev: NetDevice, up: boolean): void {
    if (up) return;
    for (const s of [...this.sockets]) if (s.dev === dev) s.setError(ENETDOWN);
  }
}
