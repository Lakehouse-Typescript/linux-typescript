/** All TCP connections, listeners and ports of a namespace. */
import { EADDRINUSE, EADDRNOTAVAIL, EMSGSIZE, fail } from '../../kernel/errno.ts';
import { ANY6, isAny, isMapped } from '../addr.ts';
import type { Ip } from '../addr.ts';
import { get16, get32, put16, put32 } from '../checksum.ts';
import * as C from '../constants.ts';
import { RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST } from '../fib.ts';
import type { FilterContext } from '../bpf.ts';
import type { NetDevice } from '../device.ts';
import { contextOf, Team } from '../filter.ts';
import { LABEL, REFLECT_RESET } from '../flowlabel.ts';
import { isWatched, mayArrive } from '../group-programs.ts';
import type { IcmpNotice } from '../icmp.ts';
import type { NetNamespace } from '../namespace.ts';
import { CT_RELATED } from '../nf/flow.ts';
import { checkSum, Packet } from '../packet.ts';
import { reservedPorts } from '../ports.ts';
import { answerOptions, pathWith } from '../options4.ts';
import { query } from '../routing.ts';
import { overlap, sharesAddress, spread } from '../udp.ts';
import type { Conn } from './conn.ts';
import { ACK, FIN, Header, RST, SYN } from './header.ts';
import { SequenceSource } from './isn.ts';
import { near } from './queues.ts';
import { lateSegment, segmentArrived } from './receive.ts';
import type { TcpSocket } from './socket.ts';
import { CLOSE, FIN_WAIT2, SYN_SENT, TIME_WAIT } from './states.ts';

/** What keeps a port busy: a socket, or a connection in TIME_WAIT, which does not need its socket any more. */
type PortHolder = Pick<TcpSocket, 'localIp' | 'boundDevice' | 'reuseAddress' | 'reusePort' | 'listening' | 'portByUser' | 'creator' | 'family' | 'v6only'>;

const portsKey = (local: number, remote: number): number => (local << 16) | remote;

export class TcpTable {
  private readonly ns: NetNamespace;
  readonly isn: SequenceSource;
  private readonly conns = new Map<number, Conn[]>();
  private readonly listeners = new Map<number, TcpSocket[]>();
  /** Sockets by local port, for bind(2). */
  private readonly ports = new Map<number, Set<PortHolder>>();
  private readonly header = new Header();
  private readonly timeWaits = new Map<Conn, PortHolder>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
    this.isn = new SequenceSource(ns.kernel);
  }
  *all(): Generator<Conn> {
    for (const list of this.conns.values()) yield* list;
  }
  *allListeners(): Generator<TcpSocket> {
    for (const list of this.listeners.values()) yield* list;
  }
  get waiting(): number {
    return this.timeWaits.size;
  }

  // ---- connections

  add(c: Conn): void {
    const key = portsKey(c.localPort, c.remotePort);
    const list = this.conns.get(key);
    if (list) list.push(c);
    else this.conns.set(key, [c]);
  }
  remove(c: Conn): void {
    const holder = this.timeWaits.get(c);
    if (holder) {
      this.timeWaits.delete(c);
      this.free(c.localPort, holder);
    }
    const key = portsKey(c.localPort, c.remotePort);
    const list = this.conns.get(key);
    if (!list) return;
    const i = list.indexOf(c);
    if (i >= 0) list.splice(i, 1);
    if (list.length === 0) this.conns.delete(key);
  }
  find(localIp: Ip, localPort: number, remoteIp: Ip, remotePort: number, dev = 0): Conn | null {
    const list = this.conns.get(portsKey(localPort, remotePort));
    if (list === undefined) return null;
    for (const c of list) {
      if (c.remoteIp === remoteIp && c.localIp === localIp && (dev === 0 || c.sock.boundDevice === 0 || c.sock.boundDevice === dev)) return c;
    }
    return null;
  }
  keepTimeWait(c: Conn): void {
    const { boundDevice, reuseAddress, reusePort, portByUser, creator, family, v6only } = c.sock;
    const holder = { localIp: c.localIp, listening: false, boundDevice, reuseAddress, reusePort, portByUser, creator, family, v6only };
    this.timeWaits.set(c, holder);
    this.keep(c.localPort, holder);
    if (this.timeWaits.size <= this.ns.sysctl.tcp_max_tw_buckets) return;
    this.ns.mib.tcpExt.TCPTimeWaitOverflow++;
    c.finish();
  }

  // ---- ports

  private keep(port: number, s: PortHolder): void {
    const set = this.ports.get(port);
    if (set) set.add(s);
    else this.ports.set(port, new Set([s]));
  }
  private free(port: number, s: PortHolder): void {
    const set = this.ports.get(port);
    if (!set) return;
    set.delete(s);
    if (set.size === 0) this.ports.delete(port);
  }
  private hold(port: number, s: TcpSocket): void {
    s.localPort = port;
    this.keep(port, s);
  }
  release(s: TcpSocket): void {
    this.free(s.localPort, s);
  }
  /** An accepted connection keeps the port of its listener busy. */
  join(s: TcpSocket): void {
    this.hold(s.localPort, s);
  }

  /** Whether bind(2) has to refuse, see SO_REUSEADDR and SO_REUSEPORT in socket(7). */
  private conflict(s: TcpSocket, ip: Ip, port: number, reuse = s.reuseAddress): boolean {
    for (const o of this.ports.get(port) ?? []) {
      if (o === s || (o.boundDevice && s.boundDevice && o.boundDevice !== s.boundDevice)) continue;
      if (reuse && o.reuseAddress && !o.listening) continue;
      // Who brings a program of its own has to be the first.
      if (s.reusePort && o.reusePort && o.creator.uid === s.creator.uid && s.team === null) continue;
      if (overlap(s, ip, o, o.localIp)) return true;
    }
    return false;
  }
  claim(s: TcpSocket, ip: Ip, port: number): void {
    if (port === 0) port = this.pick(s, (p) => !this.ports.has(p)) || this.pick(s, (p) => !this.conflict(s, ip, p)) || fail(EADDRINUSE);
    else if (this.conflict(s, ip, port)) fail(EADDRINUSE);
    this.hold(port, s);
  }
  /** A port for an outgoing connection only has to make the connection unique. */
  claimForConnect(s: TcpSocket, localIp: Ip, remoteIp: Ip, remotePort: number): void {
    if (s.localPort !== 0) {
      if (!this.unique(localIp, s.localPort, remoteIp, remotePort, true)) fail(EADDRNOTAVAIL);
      this.hold(s.localPort, s);
      return;
    }
    const alone = (p: number): boolean => !this.ports.has(p);
    const shared = (p: number): boolean => {
      for (const o of this.ports.get(p) ?? []) if (o.portByUser || o.listening) return false;
      return this.unique(localIp, p, remoteIp, remotePort);
    };
    this.hold(this.pick(s, alone) || this.pick(s, shared) || fail(EADDRNOTAVAIL), s);
  }
  private unique(localIp: Ip, localPort: number, remoteIp: Ip, remotePort: number, wanted = false): boolean {
    const c = this.find(localIp, localPort, remoteIp, remotePort);
    if (!c) return true;
    if (c.state !== TIME_WAIT) return false;
    // Timestamps tell packets of the old connection from those of the new one, RFC 6191.
    const { tcp_tw_reuse, tcp_tw_reuse_delay, tcp_timestamps } = this.ns.sysctl;
    if (!c.timeOn || !tcp_timestamps) return false;
    if (!wanted) {
      // Nobody insists on this port, there may be better ones.
      const loop = this.ns.routes.localDevice(remoteIp) !== null;
      if (!(tcp_tw_reuse === 1 || (tcp_tw_reuse === 2 && loop)) || this.ns.kernel.now() - c.recentAt < tcp_tw_reuse_delay * 1e6) return false;
    }
    this.ns.mib.tcpExt.TWRecycled++;
    c.finish();
    return true;
  }
  private pick(s: TcpSocket, free: (port: number) => boolean): number {
    const { sysctl, kernel } = this.ns;
    const [low, high] = s.portRange ?? sysctl.ip_local_port_range;
    const reserved = reservedPorts(sysctl.ip_local_reserved_ports);
    const n = high - low + 1;
    const r = kernel.random(4);
    const start = get32(r, 0) % n;
    for (let i = 0; i < n; i++) {
      const port = low + ((start + i) % n);
      if (!reserved(port) && free(port)) return port;
    }
    return 0;
  }

  // ---- listeners

  /** The bind was allowed, but something else may have come to the port since, or it was SO_REUSEADDR and only one may listen. */
  demandListen(s: TcpSocket): void {
    if (s.localPort !== 0 && this.conflict(s, s.localIp, s.localPort)) fail(EADDRINUSE);
  }
  listen(s: TcpSocket): void {
    if (s.localPort === 0) this.claim(s, s.localIp, 0);
    const list = this.listeners.get(s.localPort);
    if (list) list.push(s);
    else this.listeners.set(s.localPort, [s]);
    if (!s.reusePort || s.team !== null) return;
    const mate = list?.find((o) => o !== s && sharesAddress(s, o));
    if (mate) Team.of(mate).join(s);
  }
  /** Take every connection that nobody else listens for, whatever its address. For gateways. */
  listenToAll(s: TcpSocket): void {
    this.listeners.set(0, [s]);
  }
  unlisten(s: TcpSocket): void {
    const port = s.gatekeeper ? 0 : s.localPort;
    const list = this.listeners.get(port);
    if (!list) return;
    const i = list.indexOf(s);
    if (i >= 0) list.splice(i, 1);
    if (list.length === 0) this.listeners.delete(port);
    s.team?.leave(s);
  }
  private listenerFor(p: Packet, h: Header, dev: NetDevice): TcpSocket | null {
    return this.listenerAt(p.dst, h.dport, dev, spread(p.src, h.sport, h.dport), () => contextOf(p, 0, p.off + h.size));
  }
  /** Who listens at an address. Several can share it, and `choice` picks one. */
  listenerAt(ip: Ip, port: number, dev: NetDevice, choice = 0, packet: (() => FilterContext) | null = null): TcpSocket | null {
    let best = -1;
    let found: TcpSocket[] = [];
    for (const s of this.listeners.get(port) ?? this.listeners.get(0) ?? []) {
      if (!s.accepts(ip) && s.gatekeeper === null) continue;
      let score = s.family === C.AF_INET ? 1 : 0;
      if (!isAny(s.localIp)) {
        if (s.localIp !== ip) continue;
        score += 4;
      }
      if (s.boundDevice !== 0) {
        if (s.boundDevice !== dev.index) continue;
        score += 4;
      }
      if (score < best) continue;
      if (score > best) {
        best = score;
        found = [];
      }
      found.push(s);
    }
    const team = found[0]?.team;
    const chosen = packet !== null && team?.program ? team.choose(found, packet()) : null;
    return chosen ?? found[choice % found.length] ?? null;
  }

  // ---- segments

  /** `shared`: sent to an address that other machines have as well, where nobody can connect to. */
  receive(p: Packet, dev: NetDevice, shared = false): void {
    const { mib } = this.ns;
    if (p.end - p.off < 20) p.flatten();
    const h = this.header;
    if (p.length < 20) {
      mib.tcp.InSegs++;
      return;
    }
    if (p.tail !== null && p.end - p.off < (p.buf[p.off + 12]! >> 4) * 4) p.flatten();
    if (!h.read(p.buf, p.off, p.end)) {
      mib.tcp.InSegs++;
      // Too small to be one, and not only cut.
      if (h.size < 20) mib.tcp.InErrs++;
      return;
    }
    const size = p.length - h.size;
    mib.tcp.InSegs += p.segmentSize > 0 ? Math.ceil(size / p.segmentSize) : 1;
    if (!p.unsummed && !checkSum(p, C.IPPROTO_TCP)) {
      mib.tcp.InErrs++;
      mib.tcp.InCsumErrors++;
      return;
    }
    let c = this.find(p.dst, h.dport, p.src, h.sport, dev.index);
    if (c !== null && (c.state === TIME_WAIT || (c.state === FIN_WAIT2 && c.orphan))) c.unowned = true;
    if (c !== null && c.state === TIME_WAIT) {
      if (!this.replaces(c, h)) {
        lateSegment(c, h, size);
        return;
      }
      c.finish();
      c = null;
    }
    const s = c?.sock ?? (p.steered as TcpSocket | null) ?? this.listenerFor(p, h, dev);
    if (shared && (s === null || (h.flags & (SYN | ACK | RST | FIN)) === SYN)) {
      if (s !== null) mib.tcpExt.ListenDrops++;
      return;
    }
    if (s === null) {
      if (!(h.flags & RST)) this.resetFor(p, h);
      return;
    }
    if ((typeof p.src === 'number' ? s.minTtl : s.minHops6) > p.ttl) {
      mib.tcpExt.TCPMinTTLDrop++;
      return;
    }
    if (isWatched(s) && c?.unowned !== true && !mayArrive(s, c, p)) return;
    if (s.filter !== null) {
      const keep = s.filter.program.run(contextOf(p, h.size));
      if (keep === 0) return;
      if (keep < p.length) {
        // The rest comes again, and the end of the data with it.
        p.trim(Math.max(keep, h.size));
        h.flags &= ~FIN;
      }
    }
    if (c !== null) segmentArrived(c, p, h);
    else s.segment(p, h);
  }
  /** A SYN that is certainly newer than the connection it would replace, RFC 9293 3.10.7.4 and RFC 6191. */
  private replaces(c: Conn, h: Header): boolean {
    if ((h.flags & (SYN | ACK | RST)) !== SYN) return false;
    if (c.timeOn && h.hasTime) return ((h.time - c.recent) | 0) > 0 || (h.time === c.recent && near(c.in.next, h.seq) > c.in.next);
    return near(c.in.next, h.seq) > c.in.next;
  }

  /** Who would get this segment, for the packet filter. */
  receiver(p: Packet, dev: NetDevice): { sock: TcpSocket | null; whole: boolean } {
    const h = new Header();
    if (p.end - p.transport < 20) p.flatten();
    if (!h.read(p.buf, p.transport, p.end)) return { sock: null, whole: false };
    const c = this.find(p.dst, h.dport, p.src, h.sport, dev.index);
    if (c) return { sock: c.sock, whole: c.state !== TIME_WAIT && c.listener === null };
    return { sock: this.listenerFor(p, h, dev), whole: true };
  }
  /** The packet filter refuses a segment in the name of its receiver. */
  refuse(p: Packet): void {
    const h = new Header();
    if (p.end - p.transport < 20) p.flatten();
    p.off = p.transport;
    if (h.read(p.buf, p.transport, p.end)) this.resetFor(p, h, true);
    p.off = p.net;
  }

  /** Mapped addresses only mean something within this machine, and nobody is the unspecified one. */
  unanswerable(p: Packet): boolean {
    if (typeof p.src === 'number' || (p.src !== ANY6 && !isMapped(p.src))) return false;
    this.ns.mib.ip6.OutNoRoutes++;
    return true;
  }

  /** Nobody expects this segment. Tell its sender, RFC 9293 3.10.7.1. `by` is the socket that found out. */
  resetFor(p: Packet, h: Header, always = false, by: { sock: TcpSocket; conn: Conn | null } | null = null): void {
    const { ns } = this;
    if (h.flags & RST || !(always || by !== null || ns.routes.isLocal(p.dst) || this.listeners.has(0))) return;
    if (this.unanswerable(p)) return;
    const options = answerOptions(p);
    if (options === undefined) return;
    const oif = typeof p.src === 'string' && p.src.startsWith('\xfe') ? p.dev!.index : 0;
    const path = pathWith(ns.routes, query(p.src, { src: p.dst, protocol: C.IPPROTO_TCP, sport: h.dport, dport: h.sport, oif }), options);
    const from = typeof p.dst === 'number' ? ns.routes.addressType(p.dst) : RTN_LOCAL;
    if (typeof path === 'number' || from === RTN_MULTICAST || from === RTN_BROADCAST) {
      if (typeof p.src === 'string') ns.mib.ip6.OutNoRoutes++;
      else {
        // Counted, but it never leaves.
        ns.mib.tcp.OutSegs++;
        ns.mib.tcp.OutRsts++;
      }
      return;
    }
    const r = Packet.make(20);
    const b = r.buf;
    const at = r.off;
    put16(b, at, h.dport);
    put16(b, at + 2, h.sport);
    b[at + 12] = 0x50;
    if (h.flags & ACK) {
      put32(b, at + 4, h.ack);
      b[at + 13] = RST;
    } else {
      const length = p.length - h.size + (h.flags & SYN ? 1 : 0) + (h.flags & FIN ? 1 : 0);
      put32(b, at + 8, (h.seq + length) >>> 0);
      b[at + 13] = RST | ACK;
    }
    r.unsummed = true;
    if (by !== null && by.conn?.unowned !== true) {
      r.sock = by.sock;
      r.conn = by.conn;
    }
    const v6 = typeof p.src === 'string';
    if (v6 ? ns.sysctl.fwmark_reflect6 : ns.sysctl.fwmark_reflect) r.mark = p.mark;
    if (always && p.flow !== null) {
      r.flow = p.flow;
      r.flowReply = !p.flowReply;
      r.flowState = CT_RELATED;
    }
    ns.mib.tcp.OutRsts++;
    ns.mib.tcp.OutSegs++;
    const o = { protocol: C.IPPROTO_TCP, ttl: ns.routes.hopLimit(path), tos: p.tos & ~3, dontFragment: true };
    // Without a listener nobody else could have a say about the label.
    if (v6) {
      let flow = ns.sysctl.flowlabel_reflect & REFLECT_RESET && by === null ? get32(p.buf, p.net) & LABEL : 0;
      if (flow === 0 && ns.labels.wantsAutomatic(null)) flow = ns.labels.automatic(p.dst, p.src, C.IPPROTO_TCP, h.dport, h.sport);
      ns.ip6.send(r, path, { ...o, flow });
    }
    else ns.ip4.send(r, path, { ...o, id: 0, options });
  }

  /** A router or the other host could not deliver a segment of ours. */
  /** False when no connection has to do with it. */
  error(n: IcmpNotice): boolean {
    const q = n.quoted;
    if (q.end - q.transport < 8) return false;
    const c = this.find(q.src, get16(q.buf, q.transport), q.dst, get16(q.buf, q.transport + 2));
    if (!c) return false;
    if (c.state !== CLOSE && c.state !== TIME_WAIT) this.trouble(c, n);
    return true;
  }
  private trouble(c: Conn, n: IcmpNotice): void {
    const q = n.quoted;
    const { mib } = this.ns;
    // Whoever wants to disturb us has to guess the sequence number, RFC 5927.
    const seq = near(c.out.una, get32(q.buf, q.transport + 4));
    if (seq < c.out.una || seq > c.next) {
      mib.tcpExt.OutOfWindowIcmps++;
      return;
    }
    c.sock.believe(n);
    if (n.errno === 0) return;
    if (n.errno === EMSGSIZE) {
      c.ack.packetTooBig();
      return;
    }
    if (c.handshaking) {
      if (c.state === SYN_SENT) {
        // This one is reported in detail, even without IP_RECVERR.
        c.sock.reportNotice(n, q.transport, c.remotePort);
        c.fail(n.errno);
      } else c.softError = n.errno;
      return;
    }
    if (c.sock.wantsErrors && c.listener === null) c.sock.setError(n.errno);
    else c.softError = n.errno;
  }

  destroy(): void {
    for (const c of [...this.all()]) c.finish();
  }
}
