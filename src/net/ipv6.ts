/** IPv6: RFC 8200, with the parts of RFC 4443 and RFC 4861 in icmp6.ts and discovery.ts. */
import { EACCES, EINVAL, EMSGSIZE, EPERM } from '../kernel/errno.ts';
import { ALL_NODES, ALL_NODES_HOST, ALL_ROUTERS, ANY6, isLinkLocal6, isMulticast6, LOOPBACK6, needsScope, readIp6, solicitedNode, writeIp } from './addr.ts';
import type { Ip6 } from './addr.ts';
import { get16, put16, put32 } from './checksum.ts';
import {
  AF_INET6, ETH_P_IPV6, IPPROTO_DSTOPTS, IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ICMPV6, IPPROTO_NONE, IPPROTO_ROUTING, IPPROTO_TCP, IPPROTO_UDP,
  IPPROTO_UDPLITE, PACKET_BROADCAST, PACKET_HOST, PACKET_MULTICAST, PACKET_OTHERHOST,
} from './constants.ts';
import { countMarks } from './mib.ts';
import type { NetDevice } from './device.ts';
import { Discovery } from './discovery.ts';
import { RTN_ANYCAST, RTN_LOCAL, RTN_MULTICAST, RTN_UNICAST } from './fib.ts';
import { Reassembler } from './fragment.ts';
import { isWatched, mayLeave } from './group-programs.ts';
import { ICMP6_PARAM_PROBLEM, ICMP6_TIME_EXCEEDED, ICMP6_TOO_BIG, ICMP6_UNREACHABLE, Icmp6 } from './icmp6.ts';
import type { SendOptions } from './ipv4.ts';
import { Mld } from './mld.ts';
import type { NetNamespace } from './namespace.ts';
import { NeighbourTable } from './neighbour.ts';
import { HOOK_FORWARD, HOOK_IN, HOOK_OUT, HOOK_POST, HOOK_PRE } from './nf/hooks.ts';
import { finishAnySum, skipExtensions, splitSegments } from './offload.ts';
import { Packet } from './packet.ts';
import { query } from './routing.ts';
import type { Path } from './routing.ts';
import { Routers } from './routers.ts';

// Options of extension headers, see the IANA registry of IPv6 parameters.
const ROUTER_ALERT = 5;
const JUMBO = 0xc2;
const HOME_ADDRESS = 0xc9;
/** Security labels, which nobody has set up here. */
const CALIPSO = 7;
/** Measurements on the way, RFC 9486. */
const IOAM = 0x31;

// What can be wrong with a header.
const GOOD = 0;
const NO_HEADER = 1;
const CUT = 2;

/** Groups that never leave a machine: those with the scope of an interface, and the reserved scope 0. */
const staysHere = (ip: Ip6): boolean => isMulticast6(ip) && (ip.charCodeAt(1) & 15) < 2;
const hasOptions = (next: number): boolean => next === IPPROTO_HOPOPTS || next === IPPROTO_DSTOPTS || next === IPPROTO_ROUTING || next === IPPROTO_FRAGMENT;

const inGroup = (dev: NetDevice, group: Ip6): boolean => dev.groups.has(group);
/** What a router belongs to in addition: all routers of the link, of the interface and of the site. */
const ROUTER_GROUPS: Ip6[] = [ALL_ROUTERS, `\xff\x01${'\0'.repeat(13)}\x02`, `\xff\x05${'\0'.repeat(13)}\x02`];

export class Ipv6 {
  readonly ns: NetNamespace;
  readonly icmp: Icmp6;
  readonly discovery: Discovery;
  readonly routers: Routers;
  readonly mld: Mld;
  readonly neighbours: NeighbourTable;
  readonly fragments: Reassembler;
  private fragmentId: number;

  constructor(ns: NetNamespace) {
    this.ns = ns;
    this.icmp = new Icmp6(ns);
    this.discovery = new Discovery(ns);
    this.routers = new Routers(ns);
    this.mld = new Mld(ns);
    this.neighbours = new NeighbourTable(ns, AF_INET6, (n) => this.discovery.solicit(n), (p) => this.unreachable(p), (dev, ip, gone) => {
      if (gone) this.mld.leave(dev, solicitedNode(ip as Ip6));
      else this.mld.join(dev, solicitedNode(ip as Ip6));
    });
    this.fragments = new Reassembler(ns, true);
    this.fragmentId = ns.kernel.random(4).reduce((a, x) => a * 256 + x, 0);
  }
  destroy(): void {
    this.neighbours.clear();
    this.fragments.clear();
  }

  // ---- groups every host is in, RFC 4291 2.8

  joinSolicited(dev: NetDevice, ip: Ip6): void {
    this.mld.join(dev, solicitedNode(ip));
  }
  leaveSolicited(dev: NetDevice, ip: Ip6): void {
    this.mld.leave(dev, solicitedNode(ip));
  }
  joinAllNodes(dev: NetDevice): void {
    this.mld.join(dev, ALL_NODES_HOST);
    this.mld.join(dev, ALL_NODES);
  }
  leaveAllNodes(dev: NetDevice): void {
    this.mld.leave(dev, ALL_NODES);
    this.mld.leave(dev, ALL_NODES_HOST);
  }
  joinRouters(dev: NetDevice, groups: number): void {
    for (const g of ROUTER_GROUPS.slice(0, groups)) this.mld.join(dev, g);
  }
  leaveRouters(dev: NetDevice, groups: number): void {
    for (const g of ROUTER_GROUPS.slice(0, groups)) this.mld.leave(dev, g);
  }
  advertise(dev: NetDevice, ip: Ip6, to: Ip6 | null, mac: Uint8Array | null, override: boolean): void {
    this.discovery.advertise(dev, ip, to, mac, override);
  }

  // ---- receiving

  receive(p: Packet, dev: NetDevice): void {
    const { mib, filter } = this.ns;
    if (p.kind === PACKET_OTHERHOST || dev.conf6.disable_ipv6) return;
    mib.ip6.InReceives++;
    mib.ip6.InOctets += p.length;
    const state = this.read(p);
    if (state !== NO_HEADER) countMarks(mib.ip6, p.tos, p.pieces);
    const src = p.src as Ip6;
    const loop = p.homeType !== 0 || p.looped;
    const dst = p.dst as Ip6;
    if (state === NO_HEADER || isMulticast6(src) || (!loop && (src === LOOPBACK6 || dst === LOOPBACK6 || staysHere(dst)))) {
      mib.ip6.InHdrErrors++;
      return;
    }
    if (state === CUT) {
      mib.ip6.InTruncatedPkts++;
      return;
    }
    if (p.buf[p.net + 6] === IPPROTO_HOPOPTS && !this.knowsOptions(p, p.net + 40, true)) return;
    if (filter !== null) {
      const q = filter.pass(HOOK_PRE, AF_INET6, p, dev, null);
      if (!q) return;
      p = q;
      if (p.dst !== dst) p.home = null;
    }
    this.route(p, dev, loop);
  }

  parse(p: Packet): boolean {
    return this.read(p) === GOOD;
  }
  private read(p: Packet): number {
    if (p.end - p.off < 40) p.flatten();
    const b = p.buf;
    const at = p.off;
    if (p.end - at < 40 || b[at]! >> 4 !== 6) return NO_HEADER;
    p.net = at;
    p.src = readIp6(b, at + 8);
    p.dst = readIp6(b, at + 24);
    p.ttl = b[at + 7]!;
    p.tos = ((b[at]! & 15) << 4) | (b[at + 1]! >> 4);
    p.proto = b[at + 6]!;
    p.transport = at + 40;
    const length = get16(b, at + 4) + 40;
    if (length > p.length) return CUT;
    // Nobody knows the length of a jumbogram but its options.
    if (length < p.length && !(length === 40 && p.proto === IPPROTO_HOPOPTS)) p.trim(length);
    if (p.proto !== IPPROTO_TCP && p.proto !== IPPROTO_UDP && p.proto !== IPPROTO_ICMPV6) {
      p.flatten();
      const last = skipExtensions(p.buf, at, p.end);
      // A broken header only matters to the receiver.
      p.proto = last.protocol < 0 ? IPPROTO_NONE : last.protocol;
      p.transport = last.at;
    }
    return GOOD;
  }

  private route(p: Packet, dev: NetDevice, loop: boolean): void {
    const { routes, mib } = this.ns;
    const dst = p.dst as Ip6;
    if (isMulticast6(dst)) {
      mib.ip6.InMcastPkts++;
      mib.ip6.InMcastOctets += p.length;
      if (inGroup(dev, dst) || p.looped) this.deliver(p, dev, RTN_MULTICAST);
      return;
    }
    if (dev.conf6.drop_unicast_in_l2_multicast && !loop && (p.kind === PACKET_BROADCAST || p.kind === PACKET_MULTICAST)) return;
    const own = p.home ?? (isLinkLocal6(dst) && !loop ? (dev.address6(dst) ? dev : null) : routes.localDevice(dst));
    if (own) return this.deliver(p, dev, RTN_LOCAL);
    if (routes.isAnycast(dst)) return this.deliver(p, dev, RTN_ANYCAST);
    this.forward(p, dev);
  }

  private forward(p: Packet, dev: NetDevice): void {
    const { routes, mib, filter, sysctl } = this.ns;
    const src = p.src as Ip6;
    const dst = p.dst as Ip6;
    if (dst === ANY6) {
      mib.ip6.InAddrErrors++;
      this.icmp.error(p, ICMP6_UNREACHABLE, 0, 0);
      return;
    }
    const path = routes.follow6(query(dst, { iif: dev.index, oif: needsScope(dst) ? dev.index : 0, tos: p.tos, mark: p.mark, protocol: p.proto, src }), dst);
    if (typeof path === 'number') {
      if (path === -EINVAL) return;
      mib.ip6.InNoRoutes++;
      this.icmp.error(p, ICMP6_UNREACHABLE, path === -EACCES ? 1 : 0, 0);
      return;
    }
    if (path.type === RTN_LOCAL) return this.deliver(p, dev, RTN_LOCAL);
    if (!(dev.conf6.force_forwarding || sysctl.all6.forwarding)) {
      mib.ip6.InAddrErrors++;
      return;
    }
    if (path.type !== RTN_UNICAST || p.kind !== PACKET_HOST) return;
    if (p.alert >= 0 && this.ns.raw.active && this.ns.raw.alert6(p)) return;
    if (this.neighbours.proxies.some((x) => x.dev === dev && x.ip === dst) && p.proto === IPPROTO_ICMPV6 && [133, 134, 135, 136, 137].includes(p.buf[p.transport]!)) {
      return this.deliver(p, dev, RTN_LOCAL);
    }
    if (p.ttl <= 1) {
      mib.ip6.InHdrErrors++;
      this.icmp.error(p, ICMP6_TIME_EXCEEDED, 0, 0);
      return;
    }
    if (path.dev === dev) this.routers.redirect(p, path);
    else if (src === ANY6 || isLinkLocal6(src)) {
      // Such an address means nothing on another link.
      mib.ip6.InAddrErrors++;
      this.icmp.error(p, ICMP6_UNREACHABLE, 2, 0);
      return;
    }
    mib.ip6.OutForwDatagrams++;
    const size = p.biggest;
    if (size > path.mtu && !(p.mayFragment && p.fragmentSize <= path.mtu)) {
      mib.ip6.InTooBigErrors++;
      mib.ip6.FragFails++;
      this.icmp.error(p, ICMP6_TOO_BIG, 0, path.mtu);
      return;
    }
    p.buf[p.net + 7] = p.ttl = p.ttl - 1;
    if (filter !== null) {
      const q = filter.pass(HOOK_FORWARD, AF_INET6, p, dev, path.dev);
      if (!q) return;
      p = q;
    }
    this.finish(p, path);
  }

  private deliver(p: Packet, dev: NetDevice, type: number): void {
    const { filter, mib } = this.ns;
    this.field = 6;
    if (hasOptions(p.buf[p.net + 6]!)) {
      const whole = this.unwrap(p, dev);
      if (!whole) return;
      p = whole;
    }
    const { field } = this;
    if (filter !== null) {
      const q = filter.pass(HOOK_IN, AF_INET6, p, dev, null);
      if (!q) return;
      p = q;
    }
    p.off = p.transport;
    dev = p.dev = p.home ?? dev;
    const { raw } = this.ns;
    const taken = raw.active && raw.receive(p, dev);
    if (p.proto === IPPROTO_TCP) {
      this.ns.tcp.receive(p, dev, type !== RTN_LOCAL);
    } else if (p.proto === IPPROTO_UDP) this.ns.udp.receive(p, dev, type === RTN_MULTICAST);
    else if (p.proto === IPPROTO_UDPLITE) this.ns.udplite.receive(p, dev, type === RTN_MULTICAST);
    else if (p.proto === IPPROTO_ICMPV6) this.icmp.receive(p, dev, type);
    else if (p.proto !== IPPROTO_NONE && !taken) {
      mib.ip6.InUnknownProtos++;
      this.icmp.error(p, ICMP6_PARAM_PROBLEM, 1, field);
      return;
    }
    mib.ip6.InDelivers++;
  }

  /** Where the packet names its transport protocol: in the last header before it. */
  private field = 6;

  /** Act on the extension headers. Fragments may complete a packet, and null means that nothing is left to deliver. */
  private unwrap(p: Packet, dev: NetDevice): Packet | null {
    let at = p.net + 40;
    // The one for every hop only counts at the start. It was looked at when the packet came.
    if (p.buf[p.net + 6] === IPPROTO_HOPOPTS) {
      this.field = 40;
      at += (p.buf[at + 1]! + 1) * 8;
    }
    let apart = false;
    for (;;) {
      const next = p.buf[p.net + this.field]!;
      if (next === IPPROTO_FRAGMENT) {
        if (apart) {
          this.ns.mib.ip6.InHdrErrors++;
          this.icmp.error(p, ICMP6_PARAM_PROBLEM, 0, at - p.net);
          return null;
        }
        apart = true;
        const whole = this.fragments.add(p, dev, at);
        if (!whole) return null;
        whole.fragmented = true;
        if (whole === p) {
          this.field = at - p.net;
          at += 8;
        } else {
          p = whole;
          at = p.transport;
          this.field = 6;
          for (let h = p.net + 40; h < at; h += (p.buf[h + 1]! + 1) * 8) this.field = h - p.net;
        }
        continue;
      }
      if (next === IPPROTO_DSTOPTS) {
        if (!this.knowsOptions(p, at, false)) return null;
      } else if (next === IPPROTO_ROUTING) {
        if (!this.endsRoute(p, dev, at)) return null;
      } else {
        p.proto = next;
        p.transport = at;
        return p;
      }
      this.field = at - p.net;
      at += (p.buf[at + 1]! + 1) * 8;
    }
  }
  /** Put fragments together for somebody who only wants whole packets, long before they are delivered. */
  gather(p: Packet, dev: NetDevice): Packet | null {
    if (p.transport === p.net + 40) return p;
    const { fragment } = skipExtensions(p.buf, p.net, p.end);
    if (fragment < 0 || (get16(p.buf, fragment + 2) & 0xfff9) === 0) return p;
    const whole = this.fragments.add(p, dev, fragment);
    if (!whole) return null;
    whole.fragmented = true;
    const last = skipExtensions(whole.buf, whole.net, whole.end);
    whole.proto = last.protocol < 0 ? IPPROTO_NONE : last.protocol;
    whole.transport = last.at;
    return whole;
  }
  /** Whether there is nothing in a header with options that has to be understood, RFC 8200 4.2. */
  private knowsOptions(p: Packet, header: number, everyHop: boolean): boolean {
    const { mib, sysctl } = this.ns;
    const b = p.buf;
    const size = header + 8 > p.end ? 8 : (b[header + 1]! + 1) * 8;
    const end = header + size;
    const bad = (code = -1, at = 0): false => {
      mib.ip6.InHdrErrors++;
      if (code >= 0) this.icmp.error(p, ICMP6_PARAM_PROBLEM, code, at - p.net);
      return false;
    };
    if (end > p.end || size > (everyHop ? sysctl.max_hbh_length : sysctl.max_dst_opts_length)) return bad();
    const most = everyHop ? sysctl.max_hbh_opts_number : sysctl.max_dst_opts_number;
    let left = Math.abs(most);
    let padding = 0;
    for (let at = header + 2; at < end; ) {
      const type = b[at]!;
      const next = type === 0 ? at + 1 : at + 2 + (b[at + 1] ?? 256);
      if (next > end) return bad();
      if (type < 2) {
        // More is never needed, and nothing may hide in it.
        padding += next - at;
        if (padding > 7 || b.subarray(at + 2, next).some((x) => x !== 0)) return bad();
      } else {
        padding = 0;
        if (--left < 0) return bad();
        if (everyHop && type === ROUTER_ALERT) {
          if (next - at !== 4) return bad();
          p.alert = get16(b, at + 2);
        } else if (everyHop && type === JUMBO) {
          // RFC 2675. No link here carries a packet as long as that.
          if (next - at !== 6 || (at - header) % 4 !== 2) return bad();
          if (get16(b, at + 2) === 0) return bad(0, at + 2);
          return get16(b, p.net + 4) !== 0 ? bad(0, at) : bad();
        } else if (everyHop && (type === CALIPSO || (type === IOAM && (at - header) % 4 !== 0))) return bad();
        else if (!everyHop && type === HOME_ADDRESS) return bad();
        // The first two bits of others tell what to do.
        else if (most < 0 || type >> 6 === 1) return bad();
        else if (type >> 6 !== 0) return type >> 6 === 3 && isMulticast6(p.dst as Ip6) ? bad() : bad(2, at);
      }
      at = next;
    }
    return true;
  }
  /** Whether a packet with a routing header is where it wanted to go. We do not send it on, RFC 5095. */
  private endsRoute(p: Packet, dev: NetDevice, header: number): boolean {
    const { mib, sysctl } = this.ns;
    if (header + 8 > p.end || header + (p.buf[header + 1]! + 1) * 8 > p.end) {
      mib.ip6.InHdrErrors++;
      return false;
    }
    if (isMulticast6(p.dst as Ip6) || p.kind !== PACKET_HOST) {
      mib.ip6.InAddrErrors++;
      return false;
    }
    const type = p.buf[header + 2]!;
    const left = p.buf[header + 3]!;
    // Those that only mobile hosts and special networks use, RFC 6275, 6554 and 8754.
    if (type === 3 || type === 4) return false;
    if (type === 2 && (left === 0 || Math.min(dev.conf6.accept_source_route, sysctl.all6.accept_source_route) >= 0)) {
      mib.ip6.InAddrErrors++;
      return false;
    }
    if (left === 0) return true;
    mib.ip6.InHdrErrors++;
    this.icmp.error(p, ICMP6_PARAM_PROBLEM, 0, header + 2 - p.net);
    return false;
  }

  // ---- sending

  send(p: Packet, path: Path, o: SendOptions): number {
    const length = p.length;
    const extra = o.headers?.length ?? 0;
    p.transport = p.off;
    p.push(40 + extra);
    p.net = p.off;
    const b = p.buf;
    const at = p.off;
    put32(b, at, 0x60000000 + o.tos * 0x100000 + (o.flow ?? 0));
    put16(b, at + 4, length + extra);
    b[at + 6] = extra > 0 ? o.headers!.write(b, at + 40, o.protocol) : o.protocol;
    b[at + 7] = o.ttl;
    writeIp(b, at + 8, path.src);
    writeIp(b, at + 24, path.dst);
    p.src = path.src;
    p.dst = path.dst;
    p.proto = o.protocol;
    if (o.protocol === IPPROTO_HOPOPTS) {
      // Reports of groups bring this header themselves. Filters want to know what comes after it.
      const last = skipExtensions(b, at, p.end);
      if (last.protocol >= 0) [p.proto, p.transport] = [last.protocol, last.at];
    }
    p.ttl = o.ttl;
    p.tos = o.tos;
    if (o.noLoop) p.looped = true;
    return this.output(p, path);
  }

  output(p: Packet, path: Path): number {
    this.ns.mib.ip6.OutRequests++;
    return this.outputWhole(p, path);
  }
  /** The same for a header that a program wrote, which does not count as a request. */
  outputWhole(p: Packet, path: Path): number {
    const { filter } = this.ns;
    if (filter !== null) {
      const before = p.dst;
      const { mark } = p;
      const q = filter.pass(HOOK_OUT, AF_INET6, p, null, path.dev);
      if (!q) return this.discarded(p, -EPERM);
      p = q;
      if (p.dst !== before || p.mark !== mark) {
        const again = this.ns.routes.output(query(p.dst, { src: p.src, tos: p.tos, mark: p.mark, protocol: p.proto }));
        if (typeof again === 'number') return again;
        path = again;
      }
    }
    if (path.type === RTN_MULTICAST) this.loopBack(p, path);
    p.looped = false;
    return this.finish(p, path);
  }

  private loopBack(p: Packet, path: Path): void {
    this.ns.mib.ip6.OutMcastPkts++;
    this.ns.mib.ip6.OutMcastOctets += p.length;
    if (p.looped || path.dev === this.ns.lo || !inGroup(path.dev, path.dst as Ip6)) return;
    let c: Packet | null = p.copy();
    c.off = c.net;
    if (this.ns.filter !== null) c = this.ns.filter.pass(HOOK_POST, AF_INET6, c, null, path.dev);
    if (!c) return;
    c.looped = true;
    c.kind = PACKET_HOST;
    c.dev = path.dev;
    c.protocol = ETH_P_IPV6;
    c.sock = null;
    c.flow = null;
    c.untracked = false;
    c.unsummed = true;
    this.ns.stack.enqueue(c);
  }

  private finish(p: Packet, path: Path): number {
    const { filter } = this.ns;
    p.protocol = ETH_P_IPV6;
    p.off = p.net;
    if (p.ttl === 0 && path.type === RTN_MULTICAST && path.dev !== this.ns.lo) return 0;
    if (filter !== null) {
      const q = filter.pass(HOOK_POST, AF_INET6, p, null, path.dev);
      if (!q) return this.discarded(p, -EPERM);
      p = q;
    }
    if (p.sock !== null && isWatched(p.sock)) {
      const e = mayLeave(p, path.dev);
      if (e < 0) return this.discarded(p, e);
    }
    if (p.length > path.mtu) {
      if (p.segmentSize > 0) {
        if (p.biggest > path.mtu) {
          for (const s of splitSegments(p)) this.fragment(s, path);
          return 0;
        }
      } else return this.fragment(p, path);
    }
    this.emit(p, path);
    return 0;
  }

  private discarded(p: Packet, e: number): number {
    if (p.conn === null) this.ns.mib.ip6.OutDiscards++;
    return e;
  }
  tooBig(quoted: Packet, mtu: number): void {
    const { routes } = this.ns;
    const oif = quoted.dev && needsScope(quoted.dst as Ip6) ? quoted.dev.index : 0;
    const path = routes.output(query(quoted.dst, { src: quoted.src, oif, protocol: quoted.proto }));
    if (typeof path !== 'number') routes.lessons.tooBig(path, mtu);
  }

  private emit(p: Packet, path: Path): void {
    const { mib } = this.ns;
    mib.ip6.OutOctets += p.length;
    mib.ip6.OutTransmits++;
    p.homeType = path.dev === this.ns.lo ? path.type : 0;
    p.home = p.homeType === RTN_LOCAL || p.homeType === RTN_UNICAST ? (path.localDev ?? path.dev) : null;
    if (path.mac) {
      path.dev.frame(p, ETH_P_IPV6, path.mac);
      path.dev.send(p);
    } else this.neighbours.output(p, path.dev, path.hop);
  }

  /** Only the sender may fragment, RFC 8200 5. */
  private fragment(p: Packet, path: Path): number {
    const { mib } = this.ns;
    if (p.length <= path.mtu) {
      this.emit(p, path);
      return 0;
    }
    if (p.unsummed) finishAnySum(p);
    p.flatten();
    // Headers that routers look at come first in every fragment.
    let prefix = 40;
    let field = 6;
    let next = p.buf[p.net + 6]!;
    while (next === 0 || next === IPPROTO_ROUTING) {
      field = prefix;
      next = p.buf[p.net + prefix]!;
      prefix += (p.buf[p.net + prefix + 1]! + 1) * 8;
    }
    const data = p.buf.subarray(p.net + prefix, p.end);
    const room = (path.mtu - prefix - 8) & ~7;
    if (room < 8) return -EMSGSIZE;
    const id = (this.fragmentId = (this.fragmentId + 1) >>> 0);
    for (let at = 0; at < data.length; at += room) {
      const n = Math.min(room, data.length - at);
      const f = Packet.make(prefix + 8 + n);
      const b = f.buf;
      b.set(p.buf.subarray(p.net, p.net + prefix), f.off);
      b[f.off + field] = IPPROTO_FRAGMENT;
      put16(b, f.off + 4, prefix - 40 + 8 + n);
      const h = f.off + prefix;
      b[h] = next;
      put16(b, h + 2, at | (at + n < data.length ? 1 : 0));
      put32(b, h + 4, id);
      b.set(data.subarray(at, at + n), h + 8);
      f.net = f.off;
      f.transport = h + 8;
      f.protocol = ETH_P_IPV6;
      f.mark = p.mark;
      f.priority = p.priority;
      mib.ip6.FragCreates++;
      this.emit(f, path);
    }
    mib.ip6.FragOKs++;
    return 0;
  }

  private unreachable(p: Packet): void {
    if (p.net < 0) return;
    p.off = p.net;
    this.icmp.error(p, ICMP6_UNREACHABLE, 3, 0);
  }
}
