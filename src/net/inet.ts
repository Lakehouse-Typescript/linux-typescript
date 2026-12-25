/** The common part of TCP, UDP, raw and ping sockets: addresses, IP options and what recvmsg tells about a packet. */
import type { TaskContext } from '../kernel/context.ts';
import { CAP_NET_BIND_SERVICE } from '../kernel/cred.ts';
import {
  EACCES, EADDRNOTAVAIL, EAFNOSUPPORT, EINVAL, ENETUNREACH, ENODEV, ENOPROTOOPT, ENOTCONN, EOPNOTSUPP, EPERM, fail,
} from '../kernel/errno.ts';
import { POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, POLLRDHUP, POLLRDNORM, POLLWRBAND, POLLWRNORM } from '../kernel/wait.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { ANY6, isAny, isLinkLocal6, isMapped, isMulticast, LOOPBACK6, needsScope, readIp4, readIp6, writeIp } from './addr.ts';
import type { Ip, Ip6 } from './addr.ts';
import { get16, put32 } from './checksum.ts';
import { addTimestamp, control, control32, parseControl } from './cmsg.ts';
import * as C from './constants.ts';
import type { NetDevice } from './device.ts';
import { RT_SCOPE_HOST, RT_SCOPE_UNIVERSE, RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST } from './fib.ts';
import { LABEL } from './flowlabel.ts';
import type { Lease } from './flowlabel.ts';
import type { IcmpNotice } from './icmp.ts';
import type { Inbox } from './inbox.ts';
import { getIp6Option, getIpOption, NO_PREFERENCE, setIp6Option, setIpOption } from './ipopt.ts';
import type { NetNamespace } from './namespace.ts';
import type { Packet } from './packet.ts';
import { describe6, SentHeaders, setsHeader } from './headers6.ts';
import { answerOptions, pathWith, programOptions } from './options4.ts';
import { nearest, query } from './routing.ts';
import type { Path } from './routing.ts';
import { addressFamily, inetAddress, readInet } from './sockaddr.ts';
import type { Endpoint } from './sockaddr.ts';
import { netAdmin, netRaw } from './sockopt.ts';
import type { OptionInput, OptionValue } from './sockopt.ts';
import { Socket } from './socket.ts';
import type { Message, SocketErrorReport } from './socket.ts';

export interface Membership {
  group: Ip;
  dev: NetDevice;
  /** True: everyone except `sources`. False: only `sources`. */
  exclude: boolean;
  sources: Set<Ip>;
}

/** Per message choices, from control data and the address. */
export interface SendChoice {
  oif: number;
  src: Ip | null;
  ttl: number;
  tos: number;
  mark: number;
  priority: number;
  options: Uint8Array | null;
  /** Null for those of the socket. */
  headers: SentHeaders | null;
  dontFragment: number;
  segment: number;
  /** Flow label, 0 when the program chose none. */
  flow: number;
  /** Only to hosts that are on the link, SO_DONTROUTE. */
  direct: boolean;
  /** The port that rules see, when it is not the one of the socket. */
  sport?: number;
}

export abstract class InetSocket extends Socket {
  localIp: Ip;
  localPort = 0;
  /** What was asked for in bind. */
  bound = false;
  remoteIp: Ip | null = null;
  remotePort = 0;
  /** Interface of a link-local peer. */
  scope = 0;

  // ip(7)
  ttl = -1;
  tos = 0;
  multicastTtl = 1;
  multicastLoop = true;
  multicastAll: boolean;
  multicastDevice = 0;
  multicastSource: Ip | null = null;
  unicastDevice = 0;
  unicastDevice6 = 0;
  readonly memberships: Membership[] = [];
  headerIncluded = false;
  /** Wants the packets with the router alert option that pass through. */
  routerAlert = false;
  pmtuMode = C.PMTUDISC_WANT;
  recvErr = false;
  recvPktinfo = false;
  recvTtl = false;
  recvTos = false;
  recvOptions = false;
  /** Programs that want the options for an answer. */
  returnOptions = false;
  recvOriginal = false;
  recvFragmentSize = false;
  freeBind = false;
  transparent = false;
  minTtl = 0;
  bindWithoutPort = false;
  ipOptions: Uint8Array | null = null;
  portRange: [number, number] | null = null;

  // ipv6(7)
  v6only: boolean;
  hops6 = -1;
  tclass = 0;
  multicastHops6 = 1;
  multicastLoop6 = true;
  multicastAll6 = true;
  multicastDevice6 = 0;
  pmtuMode6 = C.PMTUDISC_WANT;
  recvErr6 = false;
  /** Which control messages it wants, see newsBit in headers6.ts. */
  news6 = 0;
  headers6 = SentHeaders.none;
  /** Device of every datagram that is sent, set with IPV6_PKTINFO. The address next to it has no effect. */
  sendDevice6 = 0;
  dontFragment6 = false;
  minHops6 = 0;
  /** Null for what the system does by itself. */
  autoFlowLabel: boolean | null = null;
  /** Wants the packets with this router alert that pass through. */
  routerAlert6: number | null = null;
  /** The program puts flow labels next to addresses. */
  sendsFlow = false;
  /** What packets to the peer carry. */
  flowLabel = 0;
  /** Answers with the label of the other end. */
  reflectsLabel = false;
  readonly labels: Lease[] = [];
  readonly anycast: [dev: NetDevice, ip: Ip6][] = [];
  /** RFC 5014. */
  addressPreferences = NO_PREFERENCE;

  private way: Path | null = null;

  constructor(task: TaskContext | null, ns: NetNamespace, family: number, type: number, protocol: number) {
    super(task, ns, family, type, protocol);
    this.localIp = family === C.AF_INET6 ? ANY6 : 0;
    this.multicastAll = family === C.AF_INET;
    this.v6only = family === C.AF_INET6 && ns.sysctl.bindv6only !== 0;
    if (ns.sysctl.ip_no_pmtu_disc) this.pmtuMode = C.PMTUDISC_DONT;
  }

  /** Whether packets of this family can belong to the socket. */
  accepts(ip: Ip): boolean {
    if (typeof ip === 'number') return this.family === C.AF_INET || (!this.v6only && typeof this.localIp === 'number') || (!this.v6only && this.localIp === ANY6);
    return this.family === C.AF_INET6 && typeof this.localIp !== 'number';
  }

  endpoint(ip: Ip, port: number, scope: number): Uint8Array {
    return inetAddress(this.family, { ip, port, scope: needsScope(ip) ? scope : 0 });
  }
  override address(peer: boolean): Uint8Array {
    if (!peer) return this.endpoint(this.localIp, this.localPort, this.boundDevice || this.scope);
    if (this.remoteIp === null || this.remotePort === 0) return fail(ENOTCONN);
    const b = this.endpoint(this.remoteIp, this.remotePort, this.scope);
    if (this.sendsFlow && this.family === C.AF_INET6) put32(b, 4, this.flowLabel);
    return b;
  }

  /** No address, in the form of the family. */
  get anyIp(): Ip {
    return this.family === C.AF_INET6 ? ANY6 : 0;
  }
  /** Whether it is too late to choose an address. */
  get settled(): boolean {
    return this.localPort !== 0;
  }
  /** Whether IPV6_ADDRFORM can turn it into an IPv4 socket. */
  get convertible(): boolean {
    return false;
  }
  get established(): boolean {
    return this.remoteIp !== null;
  }
  /** An IPv6 socket that is bound to an address of its own kind has nothing to do with IPv4 from then on. */
  protected settleFamily(ip: Ip): void {
    if (typeof ip === 'string' && ip !== ANY6) this.v6only = true;
  }

  /** The address to send to. An IPv6 socket whose own address is one of IPv4 stays there, see route(). */
  protected towards(ip: Ip): Ip {
    if (this.family === C.AF_INET) return ip;
    if (ip === ANY6) return typeof this.localIp === 'number' ? 0 : LOOPBACK6;
    return typeof ip === 'number' && this.v6only ? fail(ENETUNREACH) : ip;
  }
  /** The address in connect(2). A link-local one ties the socket to its interface. */
  protected readPeer(b: Uint8Array): Endpoint {
    if (this.family === C.AF_INET) return readInet(b, this.family);
    const given = addressFamily(b);
    if (given === C.AF_INET && this.type !== C.SOCK_STREAM) return this.v6only || !this.convertible ? fail(EAFNOSUPPORT) : readInet(b, this.family);
    if (b.length < 24) fail(EINVAL);
    if (given !== C.AF_INET6) fail(EAFNOSUPPORT);
    const e = readInet(b, this.family);
    e.ip = this.towards(e.ip);
    if (this.type === C.SOCK_STREAM && typeof e.ip === 'string' && isMulticast(e.ip)) fail(ENETUNREACH);
    if (!needsScope(e.ip)) return { ...e, scope: 0 };
    if (e.scope) {
      if (this.boundDevice && this.boundDevice !== e.scope) fail(EINVAL);
      this.boundDevice = e.scope;
    }
    if (isMulticast(e.ip)) this.boundDevice ||= this.multicastDevice6;
    return { ...e, scope: this.boundDevice || fail(EINVAL) };
  }

  /** What poll(2) tells about a socket with whole messages. */
  protected datagramEvents(inbox: Inbox<Packet>, writeShut: boolean): number {
    let events = POLLOUT | POLLWRNORM | POLLWRBAND;
    if (inbox.length > 0) events |= POLLIN | POLLRDNORM;
    if (this.pendingError !== 0 || this.errors.length > 0) events |= POLLERR | (this.selectErrorQueue ? POLLPRI : 0);
    if (inbox.ended) {
      events |= POLLRDHUP | POLLIN | POLLRDNORM;
      if (writeShut) events |= POLLHUP;
    }
    return events;
  }

  /** The checks of bind(2) that all protocols share. */
  protected readBind(task: TaskContext, b: Uint8Array): Endpoint {
    const v6 = this.family === C.AF_INET6;
    if (b.length < (v6 ? 24 : 16)) fail(EINVAL);
    const given = addressFamily(b);
    if (v6 && given !== C.AF_INET6) fail(this.type === C.SOCK_RAW ? EINVAL : EAFNOSUPPORT);
    const e = readInet(b, this.family);
    if (given === C.AF_UNSPEC && e.ip !== 0) fail(EAFNOSUPPORT);
    if (!v6) this.needLocal(e);
    else if (this.type === C.SOCK_STREAM && typeof e.ip === 'string' && isMulticast(e.ip)) fail(EINVAL);
    if (e.port !== 0 && e.port < this.ns.sysctl.ip_unprivileged_port_start && !task.capable(CAP_NET_BIND_SERVICE, this.ns.owner)) fail(EACCES);
    if (!v6) return e;
    if (typeof e.ip === 'number' && this.type === C.SOCK_RAW) fail(EADDRNOTAVAIL);
    if (this.settled || (typeof e.ip === 'number' && this.v6only)) fail(EINVAL);
    if (needsScope(e.ip)) {
      // The interface stays, even if the address turns out to be wrong.
      if (e.scope) this.boundDevice = e.scope;
      if (this.boundDevice === 0) fail(EINVAL);
      if (!this.ns.devices.has(this.boundDevice)) fail(ENODEV);
      e.scope = this.boundDevice;
    } else e.scope = 0;
    this.needLocal(e);
    return e;
  }
  protected needLocal(e: Endpoint): void {
    const { routes, sysctl } = this.ns;
    if (isAny(e.ip) || isMulticast(e.ip) || this.freeBind || this.transparent) return;
    if (typeof e.ip === 'number' ? sysctl.ip_nonlocal_bind : sysctl.ip6_nonlocal_bind) return;
    if (typeof e.ip === 'number') {
      const type = routes.addressType(e.ip);
      if (type !== RTN_LOCAL && !(type === 3 && this.type !== C.SOCK_STREAM)) fail(EADDRNOTAVAIL);
      return;
    }
    const dev = isLinkLocal6(e.ip) ? this.ns.devices.get(e.scope)! : routes.localDevice(e.ip);
    if (!dev?.address6(e.ip)) fail(EADDRNOTAVAIL);
    const a = dev.address6(e.ip);
    // An address that is still being checked for duplicates cannot be used yet.
    if (a && a.flags & 0x40 && !(a.flags & 0x04)) fail(EADDRNOTAVAIL);
  }

  // ---- routes

  deviceFor(dst: Ip): number {
    if (this.boundDevice) return this.boundDevice;
    // Connections do not care about IP_UNICAST_IF.
    const known = this.type !== C.SOCK_STREAM;
    if (typeof dst === 'string') {
      if (isMulticast(dst)) return this.multicastDevice6;
      return known && !isLinkLocal6(dst) ? this.unicastDevice6 : 0;
    }
    return isMulticast(dst) ? this.multicastDevice : known ? this.unicastDevice : 0;
  }

  /** The way for connect(2), which does not care about source routes. They only matter for what is sent later. */
  routeToPeer(e: Endpoint): Path {
    // For the rules a raw socket that connects has the port that getsockname(2) shows.
    const sport = this.type === C.SOCK_RAW ? this.protocol : this.localPort;
    const choice = { ...this.choice(e.ip, e.scope, true), options: NO_OPTIONS, sport };
    let path = this.route(e.ip, e.port, choice);
    // Rules can look at the source, which is only known now.
    if (choice.src === null && isAny(this.localIp)) path = this.route(path.dst, e.port, { ...choice, src: path.src });
    return this.ipOptions === null ? path : { ...path, generation: 0 };
  }
  /** Find the way to `dst` and check that we may use it. Fails with the error of the call. */
  route(dst: Ip, port: number, choice: SendChoice): Path {
    let { src } = choice;
    // Between the families the own address does not count.
    if (src === null && typeof this.localIp === typeof dst && !isAny(this.localIp) && !isMulticast(this.localIp)) src = this.localIp;
    if (src === null && typeof dst === 'number' && isMulticast(dst)) src = this.multicastSource;
    if (src !== null && typeof src !== typeof dst) fail(typeof dst === 'number' ? ENETUNREACH : EINVAL);
    const path = pathWith(
      this.ns.routes,
      query(dst, {
        src, oif: choice.oif, tos: choice.tos, mark: choice.mark, uid: this.creator.uid, protocol: this.protocol,
        sport: choice.sport ?? this.localPort, dport: port, minScope: nearest(dst, choice.direct),
        preferences: this.addressPreferences,
      }),
      typeof dst === 'number' ? (choice.options ?? this.ipOptions) : null,
    );
    if (typeof path === 'number') {
      if (path === -ENETUNREACH) {
        if (typeof dst === 'number') this.ns.mib.ip.OutNoRoutes++;
        else this.ns.mib.ip6.OutNoRoutes++;
      }
      fail(-path);
    }
    if (typeof dst === 'string' && typeof this.localIp === 'number') fail(EAFNOSUPPORT);
    if (path.type === 3 && !this.broadcast) fail(EACCES);
    return this.ownView(path);
  }
  /** What IP_MTU tells. */
  pathMtu(): number {
    const path = this.connectedPath();
    return Math.min(path.mtu, this.ns.routes.lessons.about(path.dst, path.route)?.mtu || Infinity);
  }
  /** Sockets with some modes do not care what routers say about the size of packets. */
  ownView(path: Path): Path {
    const mode = typeof path.dst === 'number' ? this.pmtuMode : this.pmtuMode6;
    if (mode !== C.PMTUDISC_PROBE && mode !== C.PMTUDISC_INTERFACE && mode !== C.PMTUDISC_OMIT) return path;
    return { ...path, mtu: typeof path.dst === 'number' ? Math.min(path.dev.mtu, 65535) : path.dev.conf6.mtu, mayFragment: false };
  }

  /** The route of a connected socket. Looked up again when something changed. */
  connectedPath(port = this.remotePort): Path {
    const { way } = this;
    if (way && way.generation === this.ns.routes.generation) return way;
    return (this.way = this.route(this.remoteIp!, port, this.choice(this.remoteIp!, this.scope, true)));
  }
  setPath(p: Path | null): void {
    this.way = p;
  }
  override deviceBindingChanged(): void {
    this.way = null;
  }

  /** Defaults for a message to `dst`, or for a connection to it. */
  choice(dst: Ip, scope: number, connecting = false): SendChoice {
    const usual = typeof dst === 'string' && (this.type === C.SOCK_DGRAM || (connecting && this.type === C.SOCK_RAW)) ? this.sendDevice6 : 0;
    // The interface of a link-local address counts more than that of the socket.
    const own = needsScope(dst) ? scope : 0;
    return {
      oif: own || this.boundDevice || usual || this.deviceFor(dst), src: null, ttl: -1, tos: typeof dst === 'number' ? this.tos : this.tclass,
      mark: this.mark, priority: this.priority, options: null, headers: null, dontFragment: -1, segment: 0, flow: 0, direct: this.dontRoute,
    };
  }
  /** Take over the label that a program put next to an address, if it said that it would. */
  protected chooseFlow(c: SendChoice, label = 0): void {
    if (label === 0) return;
    c.flow = label;
    const lease = this.ns.labels.use(this, label);
    if (lease?.headers) c.headers ??= lease.headers;
  }
  /** The same for a new peer, whose label counts once the connection stands. */
  protected labelFor(e: Endpoint): number {
    const label = this.sendsFlow ? (e.flow ?? 0) : 0;
    if (label !== 0) this.ns.labels.use(this, label);
    return label;
  }
  /** What packets of the peer carried, as far as anybody remembers. */
  get peerLabel(): number {
    return 0;
  }
  /** The label of a packet. */
  protected flowOf(path: Path, c: SendChoice, port: number): number {
    if (c.flow !== 0 || !this.ns.labels.wantsAutomatic(this)) return c.flow;
    return this.ns.labels.automatic(path.src, path.dst, this.protocol, this.localPort, port);
  }
  /** The extension headers in control messages that are not for one packet. */
  headersFrom(task: TaskContext, controls: Uint8Array): SentHeaders {
    const c = this.choice(ANY6, 0);
    c.headers = SentHeaders.none;
    this.readControl(task, controls, c, ANY6);
    return c.headers;
  }

  /** Hop limit for a packet to `path`. */
  hopLimit(path: Path): number {
    if (typeof path.dst === 'number') {
      if (isMulticast(path.via ?? path.dst)) return this.multicastTtl;
      return this.ttl >= 0 ? this.ttl : this.ns.routes.hopLimit(path);
    }
    if (isMulticast(path.dst)) return this.multicastHops6;
    return this.hops6 >= 0 ? this.hops6 : this.ns.routes.hopLimit(path);
  }
  /** Whether the packets carry the "do not fragment" bit. */
  dontFragment(path: Path): boolean {
    if (typeof path.dst === 'string') return this.dontFragment6 || this.pmtuMode6 === C.PMTUDISC_DO || this.pmtuMode6 === C.PMTUDISC_PROBE;
    if (path.type !== 1 && path.type !== RTN_LOCAL) return this.pmtuMode === C.PMTUDISC_DO || this.pmtuMode === C.PMTUDISC_PROBE;
    return this.pmtuMode === C.PMTUDISC_DO || this.pmtuMode === C.PMTUDISC_PROBE || (this.pmtuMode === C.PMTUDISC_WANT && !path.mayFragment);
  }

  /** Apply the control messages of sendmsg. */
  readControl(task: TaskContext, raw: Uint8Array, c: SendChoice, dst: Ip): void {
    for (const { level, type, data } of parseControl(raw)) {
      const r = new StructReader(data);
      if (level === C.SOL_SOCKET) {
        if (type === C.SO_MARK) {
          if (!netAdmin(task, this) && !netRaw(task, this)) fail(EPERM);
          if (data.length !== 4) fail(EINVAL);
          c.mark = r.u32();
        } else if (type === C.SO_PRIORITY) {
          if (data.length !== 4) fail(EINVAL);
          c.priority = r.i32();
          if ((c.priority < 0 || c.priority > 6) && !netRaw(task, this) && !netAdmin(task, this)) fail(EPERM);
        } else if (type === C.SO_TXTIME) {
          if (!this.departs || data.length !== 8) fail(EINVAL);
        } else if (type === C.SO_TIMESTAMPING || type === C.SO_TIMESTAMPING_NEW) continue;
        else if (type !== C.SCM_RIGHTS && type !== C.SCM_CREDENTIALS) fail(EINVAL);
      } else if (level === C.SOL_IP && typeof dst === 'number') this.readControl4(task, type, r, c);
      else if (level === C.SOL_IPV6) this.readControl6(task, type, r, c, dst);
      else if (level === C.SOL_UDP && type === C.UDP_SEGMENT && this.protocol === C.IPPROTO_UDP) {
        if (data.length !== 2) fail(EINVAL);
        c.segment = r.u16();
      } else if (level === C.SOL_IP) fail(EINVAL);
    }
  }
  private readControl4(task: TaskContext, type: number, r: StructReader, c: SendChoice): void {
    const { length } = r.bytes;
    if (type === C.IP_PKTINFO) {
      if (length !== 12) fail(EINVAL);
      const ifindex = r.i32();
      if (ifindex) c.oif = ifindex;
      const src = readIp4(r.bytes, 4);
      if (src !== 0) {
        if (!this.ns.routes.isLocal(src) && !this.freeBind && !this.transparent && !this.ns.sysctl.ip_nonlocal_bind) fail(EINVAL);
        c.src = src;
      }
    } else if (type === C.IP_TTL) {
      if (length !== 4) fail(EINVAL);
      const ttl = r.i32();
      if (ttl < 1 || ttl > 255) fail(EINVAL);
      c.ttl = ttl;
    } else if (type === C.IP_TOS) {
      const tos = length === 4 ? r.i32() : length === 1 ? r.u8() : fail(EINVAL);
      if (tos < 0 || tos > 255) fail(EINVAL);
      c.tos = tos;
    } else if (type === C.IP_RETOPTS) c.options = programOptions(r.bytes.subarray(0, 40), netRaw(task, this));
    else if (type !== C.IP_PROTOCOL) fail(EINVAL);
  }
  /** The struct in6_pktinfo of a program: where to send from, and by which device. */
  readSender6(b: Uint8Array): { src: Ip6; oif: number } {
    if (b.length < 20) fail(EINVAL);
    const oif = new StructReader(b).at(16).i32();
    if (oif !== 0) {
      if (this.boundDevice && this.boundDevice !== oif) fail(EINVAL);
      if (!this.ns.devices.has(oif)) fail(ENODEV);
    }
    const src = readIp6(b, 0);
    if (src !== ANY6 && !isMapped(src) && !this.ns.routes.isLocal(src) && !this.freeBind && !this.transparent && !this.ns.sysctl.ip6_nonlocal_bind) fail(EINVAL);
    return { src, oif };
  }
  private readControl6(task: TaskContext, type: number, r: StructReader, c: SendChoice, dst: Ip): void {
    const { length } = r.bytes;
    if (type === C.IPV6_PKTINFO || type === C.IPV6_2292PKTINFO) {
      const { src, oif } = this.readSender6(r.bytes);
      if (oif !== 0) c.oif = oif;
      if (typeof dst === 'number') {
        const v4 = readIp4(r.bytes, 12);
        if (v4 !== 0) c.src = v4;
      } else if (src !== ANY6) c.src = src;
    } else if (type === C.IPV6_HOPLIMIT || type === C.IPV6_2292HOPLIMIT) {
      if (length !== 4) fail(EINVAL);
      const hops = r.i32();
      if (hops < -1 || hops > 255) fail(EINVAL);
      c.ttl = hops;
    } else if (type === C.IPV6_TCLASS) {
      if (length !== 4) fail(EINVAL);
      const tc = r.i32();
      if (tc < -1 || tc > 255) fail(EINVAL);
      if (tc >= 0) c.tos = tc;
    } else if (type === C.IPV6_DONTFRAG) {
      if (length !== 4) fail(EINVAL);
      c.dontFragment = r.i32();
    } else if (type === C.IPV6_FLOWINFO) {
      if (length < 4) fail(EINVAL);
      c.flow = 0;
      this.chooseFlow(c, r.be32() & LABEL);
    } else if (setsHeader(type)) {
      if (!netRaw(task, this)) fail(EPERM);
      c.headers = (c.headers ?? this.headers6).with(type, r.bytes);
    } else if ((type !== C.IPV6_RTHDR && type !== C.IPV6_2292RTHDR) || length > 0) fail(EINVAL);
  }

  // ---- what recvmsg tells

  /** Control messages about a received packet. `p.net` is its IP header. */
  describePacket(p: Packet, m: Message): void {
    if (this.reportOverflow && this.drops > 0) m.controls.push(control32(C.SOL_SOCKET, C.SO_RXQ_OVFL, this.drops));
    addTimestamp(this, m, p.stamp);
    if (this.reportMark) m.controls.push(control32(C.SOL_SOCKET, C.SO_MARK, p.mark));
    if (this.reportPriority) m.controls.push(control32(C.SOL_SOCKET, C.SO_PRIORITY, p.priority));
    const ifindex = p.dev?.index ?? 0;
    const v4 = typeof p.dst === 'number';
    if (v4 && this.recvPktinfo) {
      const w = new StructWriter(12).u32(ifindex);
      // The address we would answer from, which differs from the destination for broadcasts.
      const type = this.ns.routes.addressType(p.dst);
      const own = type !== RTN_BROADCAST && type !== RTN_MULTICAST ? p.dst : (p.dev && this.ns.routes.sourceFor(p.dev, p.src as number, p.dev === this.ns.lo ? RT_SCOPE_HOST : RT_SCOPE_UNIVERSE)) || 0;
      writeIp(w.bytes, 4, own);
      writeIp(w.bytes, 8, p.dst);
      m.controls.push(control(C.SOL_IP, C.IP_PKTINFO, w.bytes));
    }
    if (v4) {
      if (this.recvTtl) m.controls.push(control32(C.SOL_IP, C.IP_TTL, p.ttl));
      if (this.recvTos) m.controls.push(control(C.SOL_IP, C.IP_TOS, new Uint8Array([p.tos])));
      const optioned = p.transport - p.net > 20;
      if (optioned && this.recvOptions) m.controls.push(control(C.SOL_IP, C.IP_RECVOPTS, p.buf.slice(p.net + 20, p.transport)));
      if (optioned && this.returnOptions) {
        const options = answerOptions(p);
        if (options !== undefined) m.controls.push(control(C.SOL_IP, C.IP_RETOPTS, options ?? new Uint8Array(0)));
      }
      if (this.recvOriginal) m.controls.push(control(C.SOL_IP, C.IP_RECVORIGDSTADDR, inetAddress(C.AF_INET, { ip: p.dst, port: this.destinationPort(p), scope: 0 })));
      if (this.recvFragmentSize && p.fragmentSize) m.controls.push(control32(C.SOL_IP, C.IP_RECVFRAGSIZE, p.fragmentSize));
    }
    if (this.family !== C.AF_INET6) return;
    if (this.news6 !== 0) m.controls.push(...describe6(p, this.news6, ifindex));
    if (this.recvOriginal && !v4) m.controls.push(control(C.SOL_IPV6, C.IPV6_RECVORIGDSTADDR, inetAddress(C.AF_INET6, { ip: p.dst, port: this.destinationPort(p), scope: 0 })));
  }
  protected destinationPort(p: Packet): number {
    return this.protocol === C.IPPROTO_UDP || this.protocol === C.IPPROTO_UDPLITE || this.protocol === C.IPPROTO_TCP ? get16(p.buf, p.transport + 2) : 0;
  }

  /** The extended error of recvmsg(MSG_ERRQUEUE). */
  describeError = (e: SocketErrorReport, m: Message): void => {
    if (e.extra) m.controls.push(...e.extra);
    const v6 = this.family === C.AF_INET6;
    const w = new StructWriter(16 + (v6 ? 28 : 16));
    w.u32(e.errno).u8(e.origin).u8(e.type).u8(e.code).u8(0).u32(e.info).u32(e.data);
    if (e.offender) w.raw(e.offender);
    else if (e.origin === C.SO_EE_ORIGIN_ICMP || e.origin === C.SO_EE_ORIGIN_ICMP6) w.u16(this.family);
    m.controls.push(control(v6 ? C.SOL_IPV6 : C.SOL_IP, v6 ? C.IPV6_RECVERR : C.IP_RECVERR, w.bytes));
  };

  get wantsErrors(): boolean {
    return this.family === C.AF_INET6 && typeof this.remoteIp !== 'number' ? this.recvErr6 : this.recvErr || this.recvErr6;
  }

  /** An ICMP error about a packet of this socket. `connected`: it has only one peer, so a plain error number says enough. */
  /** The error is about a packet of ours, so whatever routing can learn from it is true. */
  believe(n: IcmpNotice): void {
    const mode = typeof n.quoted.dst === 'number' ? this.pmtuMode : this.pmtuMode6;
    if (n.errno !== 90 || (mode !== C.PMTUDISC_INTERFACE && mode !== C.PMTUDISC_OMIT)) n.news?.();
  }
  icmpError(n: IcmpNotice, payloadAt: number, port: number, connected: boolean): void {
    this.believe(n);
    if (n.errno === 0) return;
    let { fatal } = n;
    if (n.errno === 90) {
      const mode = typeof n.quoted.dst === 'number' ? this.pmtuMode : this.pmtuMode6;
      this.way = null;
      if (mode === C.PMTUDISC_DONT) return;
      fatal = true;
    }
    if (this.wantsErrors) return this.reportNotice(n, payloadAt, port);
    if (!fatal || !connected) return;
    this.setError(n.errno);
  }
  reportNotice(n: IcmpNotice, payloadAt: number, port: number): void {
    this.queueError({
      errno: n.errno, origin: n.origin, type: n.type, code: n.code, info: n.info, data: 0, stamp: n.quoted.stamp,
      name: this.endpoint(n.quoted.dst, port, n.dev.index), offender: this.endpoint(n.from, 0, n.dev.index),
      payload: n.quoted.buf.slice(Math.min(payloadAt, n.quoted.end), n.quoted.end),
    });
  }
  /** We noticed ourselves that a packet cannot be sent. */
  localError(errno: number, path: Path, port: number, info: number, payload: Uint8Array): void {
    if (!this.wantsErrors) return;
    this.queueError({
      errno, origin: C.SO_EE_ORIGIN_LOCAL, type: 0, code: 0, info, data: 0, stamp: 0n, name: this.endpoint(path.dst, port, path.dev.index),
      offender: null, payload,
    });
  }

  // ---- multicast

  membership(group: Ip, dev: NetDevice): Membership | undefined {
    return this.memberships.find((x) => x.group === group && x.dev === dev);
  }
  /** Whether a multicast packet that arrived on `dev` is for this socket. */
  listensTo(group: Ip, src: Ip, dev: NetDevice): boolean {
    const m = this.membership(group, dev);
    if (!m) return typeof group === 'number' ? this.multicastAll : this.multicastAll6;
    return m.exclude !== m.sources.has(src);
  }
  leaveAll(): void {
    this.ns.anycast.release(this);
    this.ns.labels.release(this);
    for (const m of this.memberships.splice(0)) if (m.dev.ns === this.ns) this.ns.groupsFor(m.group).leave(m.dev, m.group, m);
  }

  // ---- options

  /** An IPv6 socket has a use for them as soon as it talks to IPv4 addresses. Raw ones never do. */
  private get takesIpOptions(): boolean {
    return this.family === C.AF_INET || this.type !== C.SOCK_RAW;
  }
  protected override setLevelOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    if (level === C.SOL_IP && this.takesIpOptions) setIpOption(task, this, name, value);
    else if (level === C.SOL_IPV6 && this.family === C.AF_INET6) setIp6Option(task, this, name, value);
    else this.setProtocolOption(task, level, name, value);
  }
  protected override getLevelOption(task: TaskContext, level: number, name: number, length: number, input: OptionInput): OptionValue {
    if (level === C.SOL_IP && this.takesIpOptions) return getIpOption(task, this, name, length, input);
    if (level === C.SOL_IPV6 && this.family === C.AF_INET6) return getIp6Option(task, this, name, length, input);
    return this.getProtocolOption(task, level, name, length);
  }
  protected setProtocolOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    fail(ENOPROTOOPT);
  }
  protected getProtocolOption(task: TaskContext, level: number, name: number, length: number): OptionValue {
    return fail(this.family === C.AF_INET ? EOPNOTSUPP : ENOPROTOOPT);
  }
  /** IPV6_ADDRFORM and bind can fix the family of the addresses in use. */
  get usesV6(): boolean {
    return this.family === C.AF_INET6 && typeof (this.remoteIp ?? this.localIp) === 'string';
  }
}

const NO_OPTIONS = new Uint8Array(0);

export const isAny6 = (ip: Ip): ip is Ip6 => ip === ANY6;
