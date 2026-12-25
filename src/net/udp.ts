/** UDP and UDP-Lite: RFC 768, RFC 3828, RFC 8200 8.1 and the behaviour described in udp(7) and udplite(7). */
import type { TaskContext } from '../kernel/context.ts';
import {
  EADDRINUSE, EAGAIN, EDESTADDRREQ, EINVAL, EMSGSIZE, ENETUNREACH, ENOBUFS, ENOPROTOOPT, ENOTCONN, EOPNOTSUPP, EPERM, fail,
} from '../kernel/errno.ts';
import type { Maybe } from '../kernel/wait.ts';
import { concat } from '../lib/bytes.ts';
import { ANY6, isAny, isMulticast } from './addr.ts';
import type { Ip } from './addr.ts';
import { get16, put16 } from './checksum.ts';
import { control32 } from './cmsg.ts';
import * as C from './constants.ts';
import type { NetDevice } from './device.ts';
import { contextOf, Team } from './filter.ts';
import { isWatched, mayArrive } from './group-programs.ts';
import { ICMP_DEST_UNREACH } from './icmp.ts';
import type { IcmpNotice } from './icmp.ts';
import { Inbox } from './inbox.ts';
import { InetSocket } from './inet.ts';
import type { SendChoice } from './inet.ts';
import type { UdpCounters } from './mib.ts';
import type { NetNamespace } from './namespace.ts';
import { splitSegments } from './offload.ts';
import { checkSum, Packet } from './packet.ts';
import { reservedPorts } from './ports.ts';
import type { Path } from './routing.ts';
import { addressFamily, readInet } from './sockaddr.ts';
import type { Endpoint } from './sockaddr.ts';
import type { OptionInput, OptionValue } from './sockopt.ts';
import { chargeFor } from './socket.ts';
import type { Message } from './socket.ts';

const HEADER = 8;
const MAX_PAYLOAD = 65535 - HEADER - 20;
/** Datagrams that one call can send. */
const MOST_IN_RUN = 128;
const SIOCINQ = 0x541b;
const SIOCOUTQ = 0x5411;

/** Data that waits under MSG_MORE or UDP_CORK. */
interface Corked {
  parts: Uint8Array[];
  size: number;
  path: Path;
  port: number;
  choice: SendChoice;
}

export class UdpSocket extends InetSocket {
  readonly inbox: Inbox<Packet>;
  private corked: Corked | null = null;
  private cork = false;
  private segment = 0;
  private gro = false;
  private noSum6 = false;
  /** Whether datagrams over IPv6 may come without a checksum, RFC 6935. */
  private zeroSum6 = false;
  /** UDP-Lite: how much of a datagram the checksum covers, 0 for all of it. */
  private coverage = 0;
  /** UDP-Lite: how much must be covered to be let in. Null when the program did not say. */
  private wanted: number | null = null;
  writeShut = false;
  private portByUser = false;
  private ipByUser = false;

  constructor(task: TaskContext | null, ns: NetNamespace, family: number, protocol: number) {
    super(task, ns, family, C.SOCK_DGRAM, protocol);
    this.inbox = new Inbox(this, (p, m) => {
      const port = get16(p.buf, p.transport);
      m.name = this.endpoint(p.src, port, p.dev?.index ?? 0);
      if (m.wantsControl) {
        this.describePacket(p, m);
        if (this.gro && p.run) m.controls.push(control32(C.SOL_UDP, C.UDP_GRO, p.segmentSize));
      }
    });
    this.inbox.onTaken = ({ what }, lost) => {
      const mib = this.mib(typeof what.dst === 'number');
      if (lost) mib.InErrors++;
      else mib.InDatagrams++;
    };
  }

  private get table(): UdpTable {
    return this.protocol === C.IPPROTO_UDPLITE ? this.ns.udplite : this.ns.udp;
  }
  private mib(v4: boolean): UdpCounters {
    return this.table.mib(v4);
  }

  // ---- names

  override bind(task: TaskContext, address: Uint8Array): void {
    const e = this.readBind(task, address);
    if (this.localPort !== 0) fail(EINVAL);
    // Also what an earlier bind left is gone if this one fails.
    this.localIp = this.anyIp;
    if (e.port !== 0 || !this.bindWithoutPort) this.table.claim(this, e.ip, e.port);
    this.localIp = e.ip;
    this.bound = true;
    this.portByUser = e.port !== 0;
    this.ipByUser = !isAny(e.ip) || typeof e.ip !== typeof this.anyIp;
    this.settleFamily(e.ip);
    this.table.rehash();
  }
  override get convertible(): boolean {
    return true;
  }
  private autobind(): void {
    if (this.localPort === 0) this.table.claim(this, this.localIp, 0);
  }

  override connect(_task: TaskContext, address: Uint8Array): number {
    if (address.length < 2) fail(EINVAL);
    if (addressFamily(address) === C.AF_UNSPEC) {
      this.disconnect();
      return 0;
    }
    // Even one that fails gives the socket a port.
    this.autobind();
    const e = this.readPeer(address);
    const label = this.labelFor(e);
    const before = [this.localIp, this.remoteIp, this.remotePort, this.scope] as const;
    if (!this.ipByUser && this.family === C.AF_INET) this.localIp = 0;
    this.setPath(null);
    let path: Path;
    try {
      path = this.routeToPeer(e);
    } catch (error) {
      [this.localIp, this.remoteIp, this.remotePort, this.scope] = before;
      throw error;
    }
    if (isAny(this.localIp)) this.localIp = path.src;
    this.remoteIp = path.dst;
    this.remotePort = e.port;
    this.scope = e.scope;
    this.flowLabel = label;
    this.table.rehash();
    this.setPath(path);
    // Pieces that wait for more go to the new address too.
    if (this.corked) Object.assign(this.corked, { path, port: e.port });
    return 0;
  }
  override get canTeamUp(): boolean {
    return this.localPort !== 0 ? this.team !== null : this.reusePort;
  }
  private disconnect(): void {
    this.remoteIp = null;
    this.remotePort = this.flowLabel = 0;
    this.setPath(null);
    this.boundDevice = 0;
    if (!this.ipByUser) this.localIp = this.anyIp;
    if (!this.portByUser) this.table.release(this);
    this.table.rehash();
  }
  override deviceBindingChanged(): void {
    super.deviceBindingChanged();
    this.table.rehash();
  }

  // ---- sending

  override send(task: TaskContext, m: Message): Maybe<number> {
    // Even a send that fails gives the socket a port.
    this.autobind();
    const size = m.data.left;
    if (size > 65535 && this.family === C.AF_INET) return -EMSGSIZE;
    // UDP over IPv6 takes no notice of it.
    const urgent = (m.flags & C.MSG_OOB) !== 0;
    if (urgent && this.family === C.AF_INET) return -EOPNOTSUPP;
    if (this.corked) {
      // The destination was chosen by the first piece.
      if (m.name && addressFamily(m.name) !== C.AF_UNSPEC && addressFamily(m.name) !== C.AF_INET && addressFamily(m.name) !== C.AF_INET6) return -EINVAL;
      return this.addPiece(m, size);
    }
    let dst: Ip;
    let port: number;
    let scope = 0;
    let path: Path | null = null;
    const named = m.name ? this.readName(m.name) : null;
    if (named) {
      ({ ip: dst, port, scope } = named);
      if (size > 65535 && typeof dst === 'number') return -EMSGSIZE;
      if (port === 0 && !(urgent && typeof dst === 'number')) return -EINVAL;
    } else {
      if (this.remoteIp === null) return -EDESTADDRREQ;
      dst = this.remoteIp;
      port = this.remotePort;
      scope = this.scope;
      if (size > 65535 && typeof dst === 'number') return -EMSGSIZE;
      if (port === 0 && typeof dst === 'number' && this.family === C.AF_INET6) return -EINVAL;
    }
    if (urgent && typeof dst === 'number') return -EOPNOTSUPP;
    const choice = this.choice(dst, scope);
    this.chooseFlow(choice, named ? (this.sendsFlow ? named.flow : 0) : this.flowLabel);
    choice.segment = this.segment;
    if (m.flags & C.MSG_DONTROUTE) choice.direct = true;
    if (m.control && m.control.length > 0) this.readControl(task, m.control, choice, dst);
    if (!m.name && !m.control && dst === this.remoteIp && choice.direct === this.dontRoute) path = this.connectedPath();
    else path = this.route(dst, port, choice);
    if (size > (typeof dst === 'number' ? MAX_PAYLOAD : 65535 - HEADER)) return -EMSGSIZE;
    if (this.pendingError) return -this.takeError();
    if (this.writeShut) return this.brokenPipe(task, m);
    if (m.flags & C.MSG_MORE || this.cork) {
      this.corked = { parts: [], size: 0, path, port, choice };
      return this.addPiece(m, size);
    }
    const data = m.data.takeAll();
    if (m.flags & C.MSG_CONFIRM) this.ns.neighbours(this.ns.familyOf(path.hop)).find(path.dev, path.hop)?.confirm();
    const e = this.transmit(data, path, port, choice);
    return e < 0 ? e : size;
  }

  /** Where to send to. Null for the peer. */
  private readName(b: Uint8Array): Endpoint | null {
    if (this.family === C.AF_INET) return b.length < 16 ? fail(EINVAL) : readInet(b, C.AF_INET);
    const given = addressFamily(b);
    if (given === C.AF_UNSPEC) return typeof this.remoteIp === 'number' ? fail(ENETUNREACH) : null;
    if (given === C.AF_INET && this.v6only) fail(ENETUNREACH);
    if (given !== C.AF_INET && (given !== C.AF_INET6 || b.length < 24)) fail(EINVAL);
    const e = readInet(b, C.AF_INET6);
    e.ip = this.towards(e.ip);
    return e;
  }

  private addPiece(m: Message, size: number): number {
    const c = this.corked!;
    if (c.size + size > MAX_PAYLOAD) {
      this.corked = null;
      return -EMSGSIZE;
    }
    c.parts.push(m.data.takeAll());
    c.size += size;
    if (!(m.flags & C.MSG_MORE) && !this.cork) {
      const e = this.uncork();
      if (e < 0) return e;
    }
    return size;
  }
  private uncork(): number {
    const c = this.corked;
    this.corked = null;
    return c ? this.transmit(concat(c.parts), c.path, c.port, c.choice) : 0;
  }

  private transmit(data: Uint8Array, path: Path, port: number, choice: SendChoice): number {
    const { segment } = choice;
    const v4 = typeof path.dst === 'number';
    const header = HEADER + (v4 ? 20 + ((choice.options ?? this.ipOptions)?.length ?? 0) : 40 + (choice.headers ?? this.headers6).length);
    let e = 0;
    if (segment > 0 && Math.min(segment, data.length) + header > path.mtu) e = -EMSGSIZE;
    else if (segment > 0 && data.length > segment) {
      // One call, many datagrams.
      if (data.length > segment * MOST_IN_RUN || (v4 ? this.noCheck : this.noSum6) || this.protocol !== C.IPPROTO_UDP) e = -EINVAL;
    }
    if (e < 0) {
      if (!v4) this.ns.mib.ip6.OutRequests++;
      return e;
    }
    return this.datagram(data, path, port, choice, data.length + header);
  }

  private datagram(data: Uint8Array, path: Path, port: number, choice: SendChoice, total: number): number {
    const v4 = typeof path.dst === 'number';
    const run = choice.segment > 0 && data.length > choice.segment;
    let dontFragment = this.dontFragment(path);
    if (total > path.mtu && !run) {
      const mode = v4 ? this.pmtuMode : this.pmtuMode6;
      if (mode === C.PMTUDISC_DO || mode === C.PMTUDISC_PROBE || mode === C.PMTUDISC_INTERFACE || (!v4 && this.dontFragment6)) {
        this.localError(EMSGSIZE, path, port, path.mtu, data);
        return -EMSGSIZE;
      }
      dontFragment = false;
    }
    const p = Packet.make(HEADER);
    p.tail = data.length > 0 ? data : null;
    if (run) {
      p.run = true;
      p.segmentSize = choice.segment;
    }
    put16(p.buf, p.off, this.localPort);
    put16(p.buf, p.off + 2, port);
    if (this.protocol === C.IPPROTO_UDPLITE) {
      // In the place of the length, which the IP header tells already.
      put16(p.buf, p.off + 4, Math.min(this.coverage, data.length + HEADER));
      p.unsummed = true;
    } else {
      put16(p.buf, p.off + 4, data.length + HEADER);
      p.unsummed = !(v4 ? this.noCheck : this.noSum6);
    }
    p.mark = choice.mark;
    p.priority = choice.priority;
    p.sock = this;
    const ttl = choice.ttl >= 0 ? choice.ttl : this.hopLimit(path);
    if (v4) {
      return this.outcome(v4, this.ns.ip4.send(p, path, {
        protocol: this.protocol, ttl, tos: choice.tos, dontFragment, options: choice.options ?? this.ipOptions, noLoop: !this.multicastLoop,
      }));
    }
    return this.outcome(v4, this.ns.ip6.send(p, path, {
      protocol: this.protocol, ttl, tos: choice.tos, dontFragment, headers: choice.headers ?? this.headers6, noLoop: !this.multicastLoop6,
      flow: this.flowOf(path, choice, port),
    }));
  }
  /** Lost packets are not an error of the call, unless the program wants to hear about them. */
  private outcome(v4: boolean, e: number): number {
    const mib = this.mib(v4);
    if (e === -ENOBUFS) mib.SndbufErrors++;
    else if (e >= 0) mib.OutDatagrams++;
    return e === -EMSGSIZE || e === -EPERM || (e === -ENOBUFS && this.wantsErrors) ? e : 0;
  }

  // ---- receiving

  override receive(task: TaskContext, m: Message): Maybe<number> {
    if (m.flags & C.MSG_ERRQUEUE) return this.takeErrorReport(m, this.describeError);
    return this.inbox.receive(task, m);
  }

  /** A datagram for this socket. `p.off` is the UDP header. */
  deliver(p: Packet): void {
    if (!p.run || this.gro) this.keep(p);
    else for (const s of single(p)) this.keep(s);
  }
  private keep(p: Packet): boolean {
    if (this.protocol === C.IPPROTO_UDPLITE && !this.enoughCovered(p)) return this.rejected(p);
    if (isWatched(this) && !mayArrive(this, null, p)) return this.rejected(p);
    const data = p.payload(HEADER);
    if (this.filter) {
      const keep = this.filter.program.run(contextOf(p, HEADER));
      if (keep === 0) return this.rejected(p);
      if (keep < data.length + HEADER) p = shorten(p, Math.max(keep, HEADER));
    }
    if ((this.timestamps | this.timestamping) !== 0 && p.stamp === 0n) p.stamp = this.ns.kernel.realtime();
    const mib = this.mib(typeof p.dst === 'number');
    if (this.remoteIp !== null) this.incomingCpu = 0;
    if (!this.inbox.push(p, p.payload(HEADER), chargeFor(data.length))) {
      mib.RcvbufErrors++;
      mib.InErrors++;
      return false;
    }
    return true;
  }

  private rejected(p: Packet): boolean {
    this.mib(typeof p.dst === 'number').InErrors++;
    this.drops++;
    return false;
  }

  /** A program that asked for some coverage gets no datagram with less. Asking for 0 means all of it. */
  private enoughCovered(p: Packet): boolean {
    const covered = get16(p.buf, p.transport + 4);
    if (this.wanted === null || covered === 0 || covered === p.length) return true;
    return this.wanted > 0 && covered >= this.wanted;
  }
  /** Whether a datagram over IPv6 without a checksum is for this socket. */
  takesZeroSum(): boolean {
    return this.zeroSum6;
  }

  override shutdown(how: number): void {
    if (how !== C.SHUT_WR) this.inbox.ended = true;
    if (how !== C.SHUT_RD) this.writeShut = true;
    this.wakeAll();
    // It says no, but does it.
    if (this.remoteIp === null) fail(ENOTCONN);
  }

  override poll(): number {
    return this.datagramEvents(this.inbox, this.writeShut);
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

  protected override shut(): void {
    // Pieces that still wait are lost.
    this.corked = null;
    this.inbox.clear();
    this.leaveAll();
    this.table.release(this);
  }

  // ---- options

  protected override setProtocolOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    if (level !== C.SOL_UDP && level !== C.IPPROTO_UDPLITE) fail(ENOPROTOOPT);
    const v = value.int();
    switch (name) {
      case C.UDP_CORK:
        this.cork = v !== 0;
        if (!this.cork) this.uncork();
        break;
      case C.UDP_SEGMENT:
        if (v < 0 || v > 65535) fail(EINVAL);
        this.segment = v;
        break;
      case C.UDP_GRO:
        this.gro = v !== 0;
        break;
      case C.UDP_NO_CHECK6_TX:
        this.noSum6 = v !== 0;
        break;
      case C.UDP_NO_CHECK6_RX:
        this.zeroSum6 = v !== 0;
        break;
      case C.UDP_ENCAP:
        // Nothing here unpacks IPsec.
        if (v !== 0) fail(ENOPROTOOPT);
        break;
      case C.UDPLITE_SEND_CSCOV:
        if (this.protocol !== C.IPPROTO_UDPLITE) fail(ENOPROTOOPT);
        this.coverage = coverage(v);
        break;
      case C.UDPLITE_RECV_CSCOV:
        if (this.protocol !== C.IPPROTO_UDPLITE) fail(ENOPROTOOPT);
        this.wanted = coverage(v);
        break;
      default:
        fail(ENOPROTOOPT);
    }
  }
  protected override getProtocolOption(_task: TaskContext, level: number, name: number): OptionValue {
    if (level !== C.SOL_UDP && level !== C.IPPROTO_UDPLITE) fail(this.family === C.AF_INET ? EOPNOTSUPP : ENOPROTOOPT);
    switch (name) {
      case C.UDP_CORK: return this.cork ? 1 : 0;
      case C.UDP_SEGMENT: return this.segment;
      case C.UDP_GRO: return this.gro ? 1 : 0;
      case C.UDP_NO_CHECK6_TX: return this.noSum6 ? 1 : 0;
      case C.UDP_NO_CHECK6_RX: return this.zeroSum6 ? 1 : 0;
      case C.UDP_ENCAP: return 0;
      case C.UDPLITE_SEND_CSCOV: return this.coverage;
      case C.UDPLITE_RECV_CSCOV: return this.wanted ?? 0;
      default: return fail(ENOPROTOOPT);
    }
  }
}

/** The header is always covered. */
const coverage = (v: number): number => (v === 0 ? 0 : Math.min(Math.max(v, HEADER), 65535));

/** The datagrams of a run. */
function single(p: Packet): Packet[] {
  const at = p.off;
  p.off = p.net;
  const list = splitSegments(p, false);
  p.off = at;
  for (const s of list) s.off = s.transport;
  return list;
}

function shorten(p: Packet, keep: number): Packet {
  const c = p.copy();
  c.trim(keep);
  return c;
}

/** All bound UDP sockets of a namespace. UDP-Lite has a table and ports of its own. */
export class UdpTable {
  private readonly ns: NetNamespace;
  private readonly lite: boolean;
  private readonly ports = new Map<number, UdpSocket[]>();
  /** Last answer of `find`, because datagrams come in runs. */
  private last: { src: Ip; dst: Ip; ports: number; dev: number; found: UdpSocket | null } | null = null;

  constructor(ns: NetNamespace, lite = false) {
    this.ns = ns;
    this.lite = lite;
  }
  mib(v4: boolean): UdpCounters {
    const { mib } = this.ns;
    if (this.lite) return v4 ? mib.udplite : mib.udplite6;
    return v4 ? mib.udp : mib.udp6;
  }
  /** Gets every datagram first. For gateways. Returns whether it took this one. */
  takeAll: ((p: Packet, sport: number, dport: number) => boolean) | null = null;
  rehash(): void {
    this.last = null;
  }
  *all(): Generator<UdpSocket> {
    for (const list of this.ports.values()) yield* list;
  }

  claim(s: UdpSocket, ip: Ip, port: number): void {
    if (port === 0) port = this.pickPort(s, ip);
    else if (this.taken(s, ip, port)) fail(EADDRINUSE);
    s.localPort = port;
    let list = this.ports.get(port);
    if (!list) this.ports.set(port, (list = []));
    if (s.reusePort && s.team === null) {
      const mate = list.find((o) => sharesAddress(s, o, ip));
      if (mate) Team.of(mate).join(s);
      else Team.of(s);
    }
    list.push(s);
    this.last = null;
  }
  release(s: UdpSocket): void {
    const list = this.ports.get(s.localPort);
    if (!list) return;
    const i = list.indexOf(s);
    if (i >= 0) list.splice(i, 1);
    if (list.length === 0) this.ports.delete(s.localPort);
    s.localPort = 0;
    s.team?.leave(s);
    this.last = null;
  }

  private taken(s: UdpSocket, ip: Ip, port: number): boolean {
    for (const o of this.ports.get(port) ?? []) {
      if (o === s || (o.boundDevice && s.boundDevice && o.boundDevice !== s.boundDevice)) continue;
      if (o.reuseAddress && s.reuseAddress) continue;
      // Who brings a program of its own has to be the first.
      if (o.reusePort && s.reusePort && o.creator.uid === s.creator.uid && s.team === null) continue;
      if (overlap(s, ip, o, o.localIp)) return true;
    }
    return false;
  }
  private pickPort(s: UdpSocket, ip: Ip): number {
    const [low, high] = s.portRange ?? this.ns.sysctl.ip_local_port_range;
    const reserved = reservedPorts(this.ns.sysctl.ip_local_reserved_ports);
    const n = high - low + 1;
    const r = this.ns.kernel.random(4);
    const start = (((r[0]! << 24) | (r[1]! << 16) | (r[2]! << 8) | r[3]!) >>> 0) % n;
    for (let i = 0; i < n; i++) {
      const port = low + ((start + i) % n);
      if (!reserved(port) && !this.ports.has(port)) return port;
    }
    // Every port has a user. Maybe one of them does not mind.
    for (let i = 0; i < n; i++) {
      const port = low + ((start + i) % n);
      if (!reserved(port) && !this.taken(s, ip, port)) return port;
    }
    return fail(EAGAIN);
  }

  /** The socket that fits best: the more of the address it names, the better. */
  find(src: Ip, sport: number, dst: Ip, dport: number, dev: NetDevice, p: Packet | null = null): UdpSocket | null {
    const ports = sport * 65536 + dport;
    const { last } = this;
    if (last !== null && last.ports === ports && last.src === src && last.dst === dst && last.dev === dev.index && !last.found?.team?.program) return last.found;
    let best = -1;
    let found: UdpSocket[] = [];
    for (const s of this.ports.get(dport) ?? []) {
      const score = this.score(s, src, sport, dst, dev);
      if (score < 0 || score < best) continue;
      if (score > best) {
        best = score;
        found = [];
      }
      found.push(s);
    }
    let one: UdpSocket | null = found.at(-1) ?? null;
    if (p !== null && one?.team?.program) {
      const chosen = one.team.choose(found, contextOf(p, 0, p.off + HEADER));
      if (chosen !== null) return chosen;
    }
    if (found.length > 1 && one!.reusePort) {
      const group = found.filter((s) => s.reusePort);
      one = group[spread(src, sport, dport) % group.length]!;
    }
    this.last = { src, dst, ports, dev: dev.index, found: one };
    return one;
  }
  private score(s: UdpSocket, src: Ip, sport: number, dst: Ip, dev: NetDevice): number {
    if (!s.accepts(dst)) return -1;
    let score = s.family === C.AF_INET ? 2 : 1;
    if (!isAny(s.localIp)) {
      if (s.localIp !== dst) return -1;
      score += 4;
    }
    if (s.remoteIp !== null) {
      if (s.remoteIp !== src || (s.remotePort !== 0 && s.remotePort !== sport)) return -1;
      score += s.remotePort === 0 ? 4 : 8;
    }
    if (s.boundDevice !== 0) {
      if (s.boundDevice !== dev.index) return -1;
      score += 4;
    }
    return score;
  }

  receive(p: Packet, dev: NetDevice, toMany: boolean): void {
    const v4 = typeof p.dst === 'number';
    const mib = this.mib(v4);
    if (p.end - p.off < HEADER) p.flatten();
    const at = p.transport;
    if (p.length < HEADER) {
      mib.InErrors++;
      return;
    }
    const length = get16(p.buf, at + 4);
    const sport = get16(p.buf, at);
    const dport = get16(p.buf, at + 2);
    let sound = true;
    if (this.lite) {
      if (length > p.length) {
        mib.InErrors++;
        return;
      }
      // Every datagram has a checksum, and the header is always covered.
      sound = (length === 0 || length >= HEADER) && (p.unsummed || (get16(p.buf, at + 6) !== 0 && checkSum(p, p.proto)));
    } else {
      if (length > p.length || length < HEADER) {
        if (!(length === 0 && !v4)) {
          mib.InErrors++;
          return;
        }
      } else if (length < p.length) p.trim(length);
      // IPv4 allows to leave the checksum out, IPv6 only where the program agrees.
      if (!p.unsummed) {
        if (get16(p.buf, at + 6) !== 0) sound = checkSum(p, p.proto);
        else if (!v4) sound = !toMany && this.find(p.src, sport, p.dst, dport, dev)?.takesZeroSum() === true;
      }
    }
    if (!sound) {
      mib.InCsumErrors++;
      mib.InErrors++;
      return;
    }
    if (this.takeAll !== null) {
      if (!p.run) {
        if (this.takeAll(p, sport, dport)) return;
      } else if (single(p).filter((s) => !this.takeAll!(s, sport, dport)).length === 0) return;
    }
    if (toMany) {
      this.deliverToMany(p, dev, sport, dport);
      return;
    }
    const s = (p.steered as UdpSocket | null) ?? this.find(p.src, sport, p.dst, dport, dev, p);
    if (s) {
      s.deliver(p);
      return;
    }
    mib.NoPorts++;
    p.off = p.net;
    if (v4) this.ns.ip4.icmp.error(p, ICMP_DEST_UNREACH, 3, 0);
    else this.ns.ip6.icmp.error(p, 1, 4, 0);
  }

  private deliverToMany(p: Packet, dev: NetDevice, sport: number, dport: number): void {
    let any = false;
    for (const s of (this.ports.get(dport) ?? []).slice()) {
      if (!s.accepts(p.dst)) continue;
      if (s.remoteIp !== null && (s.remoteIp !== p.src || (s.remotePort !== 0 && s.remotePort !== sport))) continue;
      if (!isAny(s.localIp) && s.localIp !== p.dst) continue;
      if (s.boundDevice !== 0 && s.boundDevice !== dev.index) continue;
      if (isMulticast(p.dst) && !s.listensTo(p.dst, p.src, dev)) continue;
      s.deliver(p);
      any = true;
    }
    if (!any) this.mib(typeof p.dst === 'number').IgnoredMulti++;
  }

  /** An ICMP error came back for a datagram of ours. False when no socket has to do with it. */
  error(n: IcmpNotice): boolean {
    const q = n.quoted;
    if (q.end - q.transport < HEADER) return false;
    const sport = get16(q.buf, q.transport);
    const dport = get16(q.buf, q.transport + 2);
    const s = this.find(q.dst, dport, q.src, sport, n.dev);
    if (!s) return false;
    s.icmpError(n, q.transport + HEADER, dport, s.remoteIp !== null);
    return true;
  }

  deviceGone(dev: NetDevice): void {
    for (const s of this.ns.sockets) {
      if (!(s instanceof InetSocket)) continue;
      for (let i = s.memberships.length - 1; i >= 0; i--) if (s.memberships[i]!.dev === dev) s.memberships.splice(i, 1);
    }
  }
}

/** Whether two sockets with SO_REUSEPORT are a team, once `s` has the address `ip`. */
export function sharesAddress(s: InetSocket, o: InetSocket, ip = s.localIp): boolean {
  return o.reusePort && o.localIp === ip && o.boundDevice === s.boundDevice && o.family === s.family && o.v6only === s.v6only && o.creator.uid === s.creator.uid;
}
type Reach = Pick<InetSocket, 'family' | 'v6only'>;
/** Whether two bound addresses can both match the same packet. */
export function overlap(a: Reach, aIp: Ip, b: Reach, bIp: Ip): boolean {
  const any6 = (s: Reach, ip: Ip): boolean => ip === ANY6 && !s.v6only && s.family === C.AF_INET6;
  if (typeof aIp === typeof bIp) return aIp === bIp || isAny(aIp) || isAny(bIp);
  return any6(a, aIp) || any6(b, bIp);
}

/** Picks a member of a SO_REUSEPORT group. The same peer always gets the same one. */
export function spread(src: Ip, sport: number, dport: number): number {
  let h = Math.imul(sport ^ (dport << 16), 0x9e3779b1);
  if (typeof src === 'number') h ^= Math.imul(src, 0x85ebca6b);
  else for (let i = 0; i < 16; i++) h = Math.imul(h ^ src.charCodeAt(i), 16777619);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  return (h ^ (h >>> 16)) >>> 0;
}
