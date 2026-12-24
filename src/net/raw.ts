/** Raw sockets, raw(7), and the ping sockets of icmp(7). */
import type { TaskContext } from '../kernel/context.ts';
import {
  EACCES, EADDRINUSE, EAGAIN, EDESTADDRREQ, EFAULT, EINVAL, EMSGSIZE, ENETUNREACH, ENOBUFS, ENOPROTOOPT, ENOTCONN, EOPNOTSUPP, EPROTONOSUPPORT, fail,
} from '../kernel/errno.ts';
import type { Maybe } from '../kernel/wait.ts';
import { POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRBAND, POLLWRNORM } from '../kernel/wait.ts';
import { StructWriter } from '../lib/struct.ts';
import { ANY6, isAny, isMulticast, readIp4, readIp6, writeIp } from './addr.ts';
import { checksum, get16, get32, put16 } from './checksum.ts';
import * as C from './constants.ts';
import type { NetDevice } from './device.ts';
import { contextOf } from './filter.ts';
import { isWatched, mayArrive } from './group-programs.ts';
import type { IcmpNotice } from './icmp.ts';
import { Inbox } from './inbox.ts';
import { InetSocket } from './inet.ts';
import type { SendChoice } from './inet.ts';
import type { NetNamespace } from './namespace.ts';
import { count } from './mib.ts';
import { finishAnySum } from './offload.ts';
import { Packet } from './packet.ts';
import type { Path } from './routing.ts';
import { addressFamily, readInet } from './sockaddr.ts';
import type { Endpoint } from './sockaddr.ts';
import type { OptionInput, OptionValue } from './sockopt.ts';
import { chargeFor } from './socket.ts';
import type { Message } from './socket.ts';

const FILTER_OPTION = 1;
const SIOCINQ = 0x541b;
const SIOCOUTQ = 0x5411;

/** What raw and ping sockets share: whole messages to one address at a time. */
abstract class MessageSocket extends InetSocket {
  readonly inbox: Inbox<Packet>;

  constructor(task: TaskContext | null, ns: NetNamespace, family: number, type: number, protocol: number) {
    super(task, ns, family, type, protocol);
    this.inbox = new Inbox(this, (p, m) => {
      m.name = this.endpoint(p.src, 0, p.dev?.index ?? 0);
      if (m.wantsControl) this.describePacket(p, m);
    });
  }

  override connect(_task: TaskContext, address: Uint8Array): number {
    if (addressFamily(address) === C.AF_UNSPEC) {
      this.remoteIp = null;
      this.remotePort = 0;
      if (!this.bound) this.localIp = this.family === C.AF_INET6 ? ANY6 : 0;
      this.setPath(null);
      return 0;
    }
    const e = this.checkFamily(readInet(address, this.family));
    if (!this.bound) this.localIp = this.family === C.AF_INET6 ? ANY6 : 0;
    const path = this.routeToPeer(e);
    if (isAny(this.localIp)) this.localIp = path.src;
    this.remoteIp = path.dst;
    this.remotePort = e.port;
    this.scope = e.scope;
    this.setPath(path);
    return 0;
  }
  private checkFamily(e: Endpoint): Endpoint {
    if (this.family === C.AF_INET6 && typeof e.ip === 'number') fail(ENETUNREACH);
    return e;
  }

  override send(task: TaskContext, m: Message): Maybe<number> {
    if (m.flags & C.MSG_OOB) return -EOPNOTSUPP;
    const size = m.data.left;
    if (size > 65535) return -EMSGSIZE;
    let e: Endpoint;
    if (m.name) {
      if (m.name.length < 16) return -EINVAL;
      e = this.checkFamily(readInet(m.name, this.family));
    } else if (this.remoteIp !== null) e = { ip: this.remoteIp, port: this.remotePort, scope: this.scope };
    else return -EDESTADDRREQ;
    if (this.pendingError) return -this.takeError();
    const choice = this.choice(e.ip, e.scope);
    if (m.flags & C.MSG_DONTROUTE) choice.direct = true;
    if (m.control && m.control.length > 0) this.readControl(task, m.control, choice, e.ip);
    const data = m.data.takeAll();
    const r = this.transmit(data, e, choice);
    return r < 0 ? r : size;
  }
  protected abstract transmit(data: Uint8Array, to: Endpoint, choice: SendChoice): number;

  /** Messages of programs count like those of the kernel, whether they get anywhere or not. */
  protected countIcmp(protocol: number, type: number): void {
    const { mib } = this.ns;
    if (protocol === C.IPPROTO_ICMP) {
      mib.icmp.OutMsgs++;
      count(mib.icmpOut, type);
    } else if (protocol === C.IPPROTO_ICMPV6) {
      mib.icmp6.OutMsgs++;
      count(mib.icmp6Out, type);
    }
  }
  protected sendVia(p: Packet, path: Path, choice: SendChoice, protocol: number): number {
    const v4 = typeof path.dst === 'number';
    const ttl = choice.ttl >= 0 ? choice.ttl : this.hopLimit(path);
    let dontFragment = this.dontFragment(path);
    const options = v4 ? (choice.options ?? this.ipOptions) : null;
    const headers = choice.headers ?? this.headers6;
    if (p.length + (v4 ? 20 + (options?.length ?? 0) : 40 + headers.length) > path.mtu) {
      const mode = v4 ? this.pmtuMode : this.pmtuMode6;
      if (mode === C.PMTUDISC_DO || mode === C.PMTUDISC_PROBE) {
        this.localError(EMSGSIZE, path, 0, path.mtu, new Uint8Array(0));
        return -EMSGSIZE;
      }
      dontFragment = false;
    }
    this.countIcmp(protocol, p.buf[p.off]!);
    p.sock = this;
    p.mark = choice.mark;
    p.priority = this.priority;
    const o = { protocol, ttl, tos: choice.tos, dontFragment };
    if (v4) return this.outcome(this.ns.ip4.send(p, path, { ...o, options, noLoop: !this.multicastLoop }));
    return this.outcome(this.ns.ip6.send(p, path, { ...o, headers, noLoop: !this.multicastLoop6 }));
  }
  /** Programs that did not ask for errors are not told about packets that got lost. */
  protected outcome(e: number): number {
    return e === -ENOBUFS && !this.wantsErrors ? 0 : e;
  }

  override receive(task: TaskContext, m: Message): Maybe<number> {
    if (m.flags & C.MSG_ERRQUEUE) return this.takeErrorReport(m, this.describeError);
    if (m.flags & C.MSG_OOB) return -EOPNOTSUPP;
    return this.inbox.receive(task, m);
  }
  /** Receive what starts at `at`. */
  keep(p: Packet, at: number): void {
    if (isWatched(this) && !mayArrive(this, null, p)) return;
    let data = p.buf.subarray(at, p.end);
    if (this.filter) {
      const keep = this.filter.program.run(contextOf(p, p.transport - at, at));
      if (keep === 0) return;
      if (keep < data.length) data = data.subarray(0, keep);
    }
    if ((this.timestamps | this.timestamping) !== 0 && p.stamp === 0n) p.stamp = this.ns.kernel.realtime();
    this.inbox.push(p, data, chargeFor(data.length));
  }

  override shutdown(how: number): void {
    if (how !== C.SHUT_WR) this.inbox.ended = true;
    this.wakeAll();
    if (this.remoteIp === null) fail(ENOTCONN);
  }
  override poll(): number {
    let events = POLLOUT | POLLWRNORM | POLLWRBAND;
    if (this.inbox.length > 0 || this.inbox.ended) events |= POLLIN | POLLRDNORM;
    if (this.pendingError !== 0 || this.errors.length > 0) events |= POLLERR;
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
}

export class RawSocket extends MessageSocket {
  /** ICMP types to leave out, one bit each. */
  private icmpFilter = 0;
  private icmp6Filter = new Uint32Array(8);
  /** Where in the payload the kernel puts a checksum, or -1. */
  private sumAt: number;

  constructor(task: TaskContext | null, ns: NetNamespace, family: number, protocol: number) {
    super(task, ns, family, C.SOCK_RAW, protocol);
    this.headerIncluded = protocol === C.IPPROTO_RAW;
    this.sumAt = family === C.AF_INET6 && protocol === C.IPPROTO_ICMPV6 ? 2 : -1;
    ns.raw.add(this);
  }

  override bind(task: TaskContext, address: Uint8Array): void {
    // The port has no meaning here.
    const b = address.slice();
    if (b.length >= 4) b[2] = b[3] = 0;
    const e = this.readBind(task, b);
    this.localIp = e.ip;
    this.bound = !isAny(e.ip);
    if (e.scope && this.boundDevice === 0) this.boundDevice = e.scope;
  }
  override address(peer: boolean): Uint8Array {
    const b = super.address(peer);
    if (!peer) put16(b, 2, this.protocol);
    return b;
  }

  protected override transmit(data: Uint8Array, to: Endpoint, choice: SendChoice): number {
    // Without type and code there is nothing that routing rules could look at.
    if (!this.headerIncluded && (this.protocol === C.IPPROTO_ICMP || this.protocol === C.IPPROTO_ICMPV6) && data.length < 2) return -EFAULT;
    const path = this.route(to.ip, to.port, choice);
    if (this.headerIncluded) return this.sendWhole(data, path, choice);
    const p = Packet.make(data.length);
    p.buf.set(data, p.off);
    if (this.sumAt >= 0 && typeof path.dst === 'string') {
      if (this.sumAt + 2 > data.length) return -EINVAL;
      const pseudo = new Uint8Array(40);
      writeIp(pseudo, 0, path.src);
      writeIp(pseudo, 16, path.dst);
      put16(pseudo, 34, data.length);
      pseudo[39] = this.protocol;
      put16(p.buf, p.off + this.sumAt, 0);
      let s = 0;
      for (let i = 0; i < 40; i += 2) s += get16(pseudo, i);
      put16(p.buf, p.off + this.sumAt, checksum(p.buf, p.off, p.end, s) || 0xffff);
    }
    return this.sendVia(p, path, choice, this.protocol);
  }

  /** The program wrote the IP header, and we complete it as raw(7) says. */
  private sendWhole(data: Uint8Array, path: Path, choice: SendChoice): number {
    if (data.length > path.mtu) return -EMSGSIZE;
    const p = Packet.make(data.length);
    const b = p.buf;
    const at = p.off;
    b.set(data, at);
    p.net = at;
    p.mark = choice.mark;
    p.priority = this.priority;
    p.sock = this;
    if (typeof path.dst === 'string') {
      if (data.length < 40) return -EINVAL;
      p.transport = at + 40;
      p.src = readIp6(b, at + 8);
      p.dst = path.dst;
      p.proto = b[at + 6]!;
      p.ttl = b[at + 7]!;
      this.countIcmp(p.proto, b[p.transport] ?? 0);
      return this.outcome(this.ns.ip6.outputWhole(p, path));
    }
    const header = (data[0]! & 15) * 4;
    if (data.length < 20 || header < 20 || header > data.length) return -EINVAL;
    put16(b, at + 2, data.length);
    if (get32(b, at + 12) === 0) writeIp(b, at + 12, path.src);
    if (get16(b, at + 4) === 0) put16(b, at + 4, this.ns.ip4.nextId());
    put16(b, at + 10, 0);
    put16(b, at + 10, checksum(b, at, at + header));
    p.transport = at + header;
    p.src = readIp4(b, at + 12);
    p.dst = path.dst;
    p.proto = b[at + 9]!;
    p.ttl = b[at + 8]!;
    p.tos = b[at + 1]!;
    this.countIcmp(p.proto, b[p.transport] ?? 0);
    return this.outcome(this.ns.ip4.outputWhole(p, path));
  }

  /** A packet of the right protocol came in. `p.off` is the transport header. */
  offer(p: Packet, dev: NetDevice): boolean {
    if (typeof p.dst === 'number' ? this.family !== C.AF_INET : this.family !== C.AF_INET6) return false;
    if (!isAny(this.localIp) && this.localIp !== p.dst) return false;
    if (this.remoteIp !== null && this.remoteIp !== p.src) return false;
    if (this.boundDevice !== 0 && this.boundDevice !== dev.index) return false;
    if (isMulticast(p.dst) && this.memberships.length > 0 && !this.listensTo(p.dst, p.src, dev)) return false;
    if (p.unsummed) finishAnySum(p);
    p.flatten();
    const type = p.buf[p.transport] ?? 0;
    if (this.family === C.AF_INET) {
      if (this.protocol === C.IPPROTO_ICMP && p.end - p.transport < 8) return true;
      if (this.protocol === C.IPPROTO_ICMP && type < 32 && this.icmpFilter & (1 << type)) return true;
      this.keep(p, p.net);
    } else {
      if (this.protocol === C.IPPROTO_ICMPV6 && this.icmp6Filter[type >> 5]! & (1 << (type & 31))) return true;
      this.keep(p, p.transport);
    }
    return true;
  }

  protected override setProtocolOption(_task: TaskContext, level: number, name: number, value: OptionInput): void {
    if (level === C.SOL_RAW && name === FILTER_OPTION && this.family === C.AF_INET) {
      if (this.protocol !== C.IPPROTO_ICMP) fail(EOPNOTSUPP);
      const b = value.bytes(4);
      let v = 0;
      b.forEach((x, i) => (v |= x << (i * 8)));
      this.icmpFilter = v;
    } else if (level === C.SOL_ICMPV6 && name === FILTER_OPTION && this.family === C.AF_INET6) {
      const b = value.bytes(32);
      const next = new Uint8Array(32);
      next.set(b);
      this.icmp6Filter = new Uint32Array(next.buffer);
    } else if ((level === C.SOL_RAW || level === C.SOL_IPV6) && name === C.IPV6_CHECKSUM && this.family === C.AF_INET6) {
      const v = value.int();
      // RFC 3542: ICMPv6 has its sum anyway. ping(8) asks at the other level, and that works.
      if (this.protocol === C.IPPROTO_ICMPV6 && level === C.SOL_IPV6) fail(EINVAL);
      if (v > 0 && v & 1) fail(EINVAL);
      this.sumAt = v < 0 ? -1 : v;
    } else fail(ENOPROTOOPT);
  }
  protected override setLevelOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    if (level === C.SOL_IPV6 && name === C.IPV6_CHECKSUM) this.setProtocolOption(task, level, name, value);
    else super.setLevelOption(task, level, name, value);
  }
  protected override getProtocolOption(_task: TaskContext, level: number, name: number): OptionValue {
    if (level === C.SOL_RAW && name === FILTER_OPTION && this.family === C.AF_INET) {
      if (this.protocol !== C.IPPROTO_ICMP) fail(EOPNOTSUPP);
      return new StructWriter(4).u32(this.icmpFilter >>> 0).bytes;
    }
    if (level === C.SOL_ICMPV6 && name === FILTER_OPTION && this.family === C.AF_INET6) return new Uint8Array(this.icmp6Filter.slice().buffer);
    if (level === C.SOL_RAW && name === C.IPV6_CHECKSUM && this.family === C.AF_INET6) return this.sumAt;
    return fail(ENOPROTOOPT);
  }

  protected override shut(): void {
    this.inbox.clear();
    this.leaveAll();
    this.ns.raw.remove(this);
  }
}

/** Echo requests for everybody. The local port is the identifier of the requests. */
export class PingSocket extends MessageSocket {
  constructor(task: TaskContext | null, ns: NetNamespace, family: number, protocol: number) {
    super(task, ns, family, C.SOCK_DGRAM, protocol);
  }

  override bind(task: TaskContext, address: Uint8Array): void {
    const b = address.slice();
    const port = b.length >= 4 ? get16(b, 2) : 0;
    if (b.length >= 4) b[2] = b[3] = 0;
    const e = this.readBind(task, b);
    if (this.localPort !== 0) fail(EINVAL);
    this.ns.raw.claimId(this, port);
    this.localIp = e.ip;
    this.bound = !isAny(e.ip);
  }
  override connect(task: TaskContext, address: Uint8Array): number {
    const r = super.connect(task, address);
    if (this.localPort === 0) this.ns.raw.claimId(this, 0);
    return r;
  }

  protected override transmit(data: Uint8Array, to: Endpoint, choice: SendChoice): number {
    const v4 = this.family === C.AF_INET;
    if (data.length < 8) return -EINVAL;
    if (data[0] !== (v4 ? 8 : 128) || data[1] !== 0) return -EINVAL;
    const path = this.route(to.ip, to.port, choice);
    if (this.localPort === 0) this.ns.raw.claimId(this, 0);
    const p = Packet.make(data.length);
    p.buf.set(data, p.off);
    put16(p.buf, p.off + 4, this.localPort);
    put16(p.buf, p.off + 2, 0);
    if (v4) put16(p.buf, p.off + 2, checksum(p.buf, p.off, p.end));
    else p.unsummed = true;
    return this.sendVia(p, path, choice, this.protocol);
  }

  protected override outcome(e: number): number {
    return e;
  }

  offer(p: Packet, dev: NetDevice): void {
    if (!isAny(this.localIp) && this.localIp !== p.dst) return;
    if (this.remoteIp !== null && this.remoteIp !== p.src) return;
    if (this.boundDevice !== 0 && this.boundDevice !== dev.index) return;
    if (p.unsummed) finishAnySum(p);
    p.flatten();
    this.keep(p, p.transport);
  }

  protected override shut(): void {
    this.inbox.clear();
    this.leaveAll();
    this.ns.raw.releaseId(this);
  }
}

export class RawSockets {
  private readonly ns: NetNamespace;
  private readonly sockets = new Set<RawSocket>();
  /** Ping sockets by family and identifier. */
  private readonly ids = new Map<number, PingSocket[]>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }
  get active(): boolean {
    return this.sockets.size > 0;
  }
  *all(): Generator<RawSocket> {
    yield* this.sockets;
  }
  *pings(): Generator<PingSocket> {
    for (const list of this.ids.values()) yield* list;
  }
  add(s: RawSocket): void {
    this.sockets.add(s);
  }
  remove(s: RawSocket): void {
    this.sockets.delete(s);
  }

  /** Returns true when somebody took the packet. */
  receive(p: Packet, dev: NetDevice): boolean {
    let taken = false;
    for (const s of [...this.sockets].reverse()) {
      if (s.protocol !== p.proto || s.protocol === C.IPPROTO_RAW) continue;
      // Everybody gets their own view of the packet, because protocols change the current layer.
      if (s.offer(p, dev)) taken = true;
    }
    return taken;
  }

  /** A packet for somebody else asks every router to look at it. Returns true when a program does. */
  alert(p: Packet, dev: NetDevice): boolean {
    let taken = false;
    for (const s of [...this.sockets]) {
      if (!s.routerAlert || s.protocol !== p.proto || (s.boundDevice !== 0 && s.boundDevice !== dev.index)) continue;
      p.flatten();
      s.keep(p, p.net);
      taken = true;
    }
    return taken;
  }

  /** An error about a packet of a raw socket. They only hear of it when connected or when they asked. */
  error(n: IcmpNotice): void {
    if (!this.active) return;
    const q = n.quoted;
    for (const s of [...this.sockets]) {
      if (s.protocol !== q.proto || typeof q.dst !== (s.family === C.AF_INET ? 'number' : 'string')) continue;
      if (isAny(s.localIp) ? !this.ns.routes.isLocal(q.src) : s.localIp !== q.src) continue;
      if (s.remoteIp !== null && s.remoteIp !== q.dst) continue;
      s.icmpError(n, s.headerIncluded ? q.net : q.transport, 0, s.remoteIp !== null);
    }
  }

  // ---- ping

  private key(s: PingSocket, id: number): number {
    return id + (s.family === C.AF_INET6 ? 65536 : 0);
  }
  claimId(s: PingSocket, id: number): void {
    if (id === 0) {
      const start = get16(this.ns.kernel.random(2), 0);
      for (let i = 0; i < 65535 && id === 0; i++) {
        const candidate = ((start + i) % 65535) + 1;
        if (!this.ids.has(this.key(s, candidate))) id = candidate;
      }
      if (id === 0) fail(EAGAIN);
    } else {
      const others = this.ids.get(this.key(s, id)) ?? [];
      if (others.some((o) => !(o.reuseAddress && s.reuseAddress))) fail(EADDRINUSE);
    }
    s.localPort = id;
    const list = this.ids.get(this.key(s, id));
    if (list) list.push(s);
    else this.ids.set(this.key(s, id), [s]);
  }
  releaseId(s: PingSocket): void {
    const key = this.key(s, s.localPort);
    const list = this.ids.get(key);
    if (!list) return;
    const i = list.indexOf(s);
    if (i >= 0) list.splice(i, 1);
    if (list.length === 0) this.ids.delete(key);
  }
  /** An echo reply. */
  pingReply(p: Packet, dev: NetDevice): void {
    if (this.ids.size === 0 || p.end - p.transport < 8) return;
    const id = get16(p.buf, p.transport + 4) + (typeof p.dst === 'number' ? 0 : 65536);
    for (const s of (this.ids.get(id) ?? []).slice()) s.offer(p, dev);
  }
  pingError(n: IcmpNotice): void {
    const q = n.quoted;
    if (q.end - q.transport < 8) return;
    // The kernel itself answers, so there is no socket that could vouch for an answer.
    if ([0, 129].includes(q.buf[q.transport]!)) {
      if (this.ns.routes.isLocal(q.src)) n.news?.();
      return;
    }
    const id = get16(q.buf, q.transport + 4) + (typeof q.dst === 'number' ? 0 : 65536);
    for (const s of (this.ids.get(id) ?? []).slice()) s.icmpError(n, q.transport, 0, s.remoteIp !== null);
  }

  /** May this task open a ping socket? See ping_group_range. */
  mayPing(task: TaskContext): boolean {
    const [low, high] = this.ns.sysctl.ping_group_range;
    const inRange = (host: number): boolean => {
      const gid = this.ns.owner.gidFromHost(host);
      return gid >= low && gid <= high;
    };
    return inRange(task.cred.egid) || task.cred.groups.some(inRange);
  }
}

export function openPing(task: TaskContext, ns: NetNamespace, family: number, protocol: number): PingSocket {
  if (protocol !== (family === C.AF_INET ? C.IPPROTO_ICMP : C.IPPROTO_ICMPV6)) fail(EPROTONOSUPPORT);
  if (!ns.raw.mayPing(task)) fail(EACCES);
  return new PingSocket(task, ns, family, protocol);
}
