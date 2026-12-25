/** IPv4: RFC 791, with the host and router requirements of RFC 1122 and RFC 1812. */
import { EACCES, EHOSTUNREACH, EINVAL, EMSGSIZE, ENETUNREACH, EPERM } from '../kernel/errno.ts';
import {
  BROADCAST4, isLoopback4, isMulticast4, readIp4, writeIp,
} from './addr.ts';
import type { Ip4 } from './addr.ts';
import { Arp } from './arp.ts';
import { adjust, checksum, get16, put16 } from './checksum.ts';
import {
  AF_INET, ETH_P_IP, IFF_LOOPBACK, IPPROTO_ICMP, IPPROTO_IGMP, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_UDPLITE, PACKET_BROADCAST, PACKET_HOST, PACKET_MULTICAST, PACKET_OTHERHOST,
} from './constants.ts';
import { countMarks } from './mib.ts';
import type { NetDevice } from './device.ts';
import { RT_SCOPE_LINK, RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST, RTN_UNICAST } from './fib.ts';
import { Reassembler } from './fragment.ts';
import { isWatched, mayLeave } from './group-programs.ts';
import { ICMP_DEST_UNREACH, ICMP_PARAMETERPROB, ICMP_TIME_EXCEEDED, Icmp4 } from './icmp.ts';
import { Igmp } from './igmp.ts';
import type { SentHeaders } from './headers6.ts';
import type { NetNamespace } from './namespace.ts';
import { NeighbourTable } from './neighbour.ts';
import { HOOK_FORWARD, HOOK_IN, HOOK_OUT, HOOK_POST, HOOK_PRE } from './nf/hooks.ts';
import { finishAnySum, splitSegments } from './offload.ts';
import { departing, findOptions, optionsForAnswer, record, stopAt, takeStop, timeOfDay } from './options4.ts';
import type { Found, Station } from './options4.ts';
import { Packet } from './packet.ts';
import { query } from './routing.ts';
import type { Path } from './routing.ts';

export const IP_DF = 0x4000;
const IP_MF = 0x2000;

export interface SendOptions {
  protocol: number;
  ttl: number;
  tos: number;
  dontFragment: boolean;
  /** Checked by programOptions. */
  options?: Uint8Array | null;
  /** Extension headers, for IPv6. */
  headers?: SentHeaders;
  /** Flow label, for IPv6. */
  flow?: number;
  id?: number;
  /** Keep multicast from coming back to this machine. */
  noLoop?: boolean;
}

export class Ipv4 {
  readonly ns: NetNamespace;
  readonly arp: Arp;
  readonly neighbours: NeighbourTable;
  readonly icmp: Icmp4;
  readonly igmp: Igmp;
  readonly fragments: Reassembler;
  private lastId: number;

  constructor(ns: NetNamespace) {
    this.ns = ns;
    this.arp = new Arp(ns);
    this.icmp = new Icmp4(ns);
    this.igmp = new Igmp(ns);
    this.neighbours = new NeighbourTable(ns, AF_INET, (n) => this.arp.solicit(n), (p) => this.unreachable(p));
    this.fragments = new Reassembler(ns, false);
    const r = ns.kernel.random(2);
    this.lastId = (r[0]! << 8) | r[1]!;
  }
  destroy(): void {
    this.neighbours.clear();
    this.fragments.clear();
  }

  nextId(): number {
    return (this.lastId = (this.lastId + 1) & 0xffff);
  }

  // ---- receiving

  receive(p: Packet, dev: NetDevice): void {
    const { mib } = this.ns;
    if (p.kind === PACKET_OTHERHOST) return;
    mib.ip.InReceives++;
    mib.ipExt.InOctets += p.length;
    if (!this.parse(p, dev)) return;
    const { filter } = this.ns;
    if (filter !== null) {
      const { dst } = p;
      const q = filter.pass(HOOK_PRE, AF_INET, p, dev, null);
      if (!q) return;
      p = q;
      // Sent somewhere else now, so what the sender knew is of no use.
      if (p.dst !== dst) p.home = null;
    }
    this.route(p, dev);
  }

  /** Check the header and note what it says. */
  parse(p: Packet, dev: NetDevice): boolean {
    if (p.end - p.off < 20 || p.end - p.off < (p.buf[p.off]! & 15) * 4) p.flatten();
    const { ip, ipExt } = this.ns.mib;
    if (!this.checkHeader(p, dev)) {
      ip.InHdrErrors++;
      return false;
    }
    const b = p.buf;
    const at = p.off;
    const total = get16(b, at + 2);
    if (total > p.length) {
      ipExt.InTruncatedPkts++;
      return false;
    }
    // Short frames carry padding.
    if (total < p.length) p.trim(total);
    p.net = at;
    p.transport = at + (b[at]! & 15) * 4;
    p.src = readIp4(b, at + 12);
    p.dst = readIp4(b, at + 16);
    p.proto = b[at + 9]!;
    p.ttl = b[at + 8]!;
    p.tos = b[at + 1]!;
    return true;
  }
  private checkHeader(p: Packet, dev: NetDevice): boolean {
    const { ipExt } = this.ns.mib;
    const b = p.buf;
    const at = p.off;
    const header = p.end - at < 20 ? 0 : (b[at]! & 15) * 4;
    if (header < 20 || b[at]! >> 4 !== 4) return false;
    countMarks(ipExt, b[at + 1]!, p.segmentSize > 0 ? Math.ceil(p.length / p.segmentSize) : 1);
    if (p.end - at < header) return false;
    if (!p.unsummed && !(dev.flags & IFF_LOOPBACK) && checksum(b, at, at + header) !== 0) {
      ipExt.InCsumErrors++;
      return false;
    }
    return get16(b, at + 2) >= header;
  }

  private route(p: Packet, dev: NetDevice): void {
    const { routes, mib } = this.ns;
    let found: Found | null = null;
    if (p.transport - p.net > 20) {
      found = this.arrivedWith(p, dev);
      if (!found) return;
    }
    const dst = p.dst as Ip4;
    const src = p.src as Ip4;
    const loop = p.homeType !== 0 || p.looped;
    if (!loop) {
      if (!this.credible(src, dev) || (isLoopback4(dst) && !this.localnet(dev))) return;
      // Who has no address yet can only talk to everybody.
      if (src === 0 && dst !== BROADCAST4 && !isMulticast4(dst)) return;
    }
    if (dst === BROADCAST4) return this.deliverToAll(p, dev);
    if (isMulticast4(dst)) {
      if (dev.groups.has(dst) || p.looped) {
        mib.ipExt.InMcastPkts++;
        mib.ipExt.InMcastOctets += p.length;
        this.deliver(p, dev, RTN_MULTICAST);
      }
      return;
    }
    if (dst === 0) return;
    if (!loop && !this.plausible(src, dst, p.tos, dev)) {
      mib.tcpExt.IPReversePathFilter++;
      return;
    }
    const broadcast = p.home === null && routes.addressType(dst) === RTN_BROADCAST;
    if (!loop && !broadcast && (p.kind === PACKET_BROADCAST || p.kind === PACKET_MULTICAST)) {
      if (dev.conf4.drop_unicast_in_l2_multicast || this.ns.sysctl.all4.drop_unicast_in_l2_multicast) return;
    }
    if (p.home !== null || routes.isLocal(dst)) {
      if (found?.source && !this.followSource(p, dev, found)) return;
      return this.deliver(p, dev, RTN_LOCAL);
    }
    if (broadcast) return this.deliverToAll(p, dev);
    if (p.looped || !dev.conf4.forwarding || p.kind !== PACKET_HOST) {
      if (p.kind === PACKET_HOST && routes.makesLocal(p, dev)) return this.deliver(p, dev, RTN_LOCAL);
      mib.ip.InAddrErrors++;
      return;
    }
    this.forward(p, dev, found);
  }
  private deliverToAll(p: Packet, dev: NetDevice): void {
    const { ipExt } = this.ns.mib;
    ipExt.InBcastPkts++;
    ipExt.InBcastOctets += p.length;
    this.deliver(p, dev, RTN_BROADCAST);
  }

  // ---- options

  /** Look at the options of a packet and sign the records. Null when it must not go on. */
  private arrivedWith(p: Packet, dev: NetDevice): Found | null {
    const { mib, sysctl, routes } = this.ns;
    const h = p.buf.subarray(p.net, p.transport);
    const found = findOptions(h, 'arriving');
    const dst = p.dst as Ip4;
    const address = routes.isLocal(dst) ? dst : (routes.sourceFor(dev, p.src as Ip4, RT_SCOPE_LINK) ?? 0);
    record(h, found, this.station(address));
    this.signHeader(p);
    if (found.bad) {
      mib.ip.InHdrErrors++;
      this.icmp.error(p, ICMP_PARAMETERPROB, 0, found.bad, optionsForAnswer(h, found));
      return null;
    }
    if (found.source && !(dev.conf4.accept_source_route && sysctl.all4.accept_source_route)) return null;
    return found;
  }
  private station(address: Ip4): Station {
    const { routes, kernel } = this.ns;
    return { address, time: timeOfDay(kernel.realtime()), isMeant: (ip) => routes.addressType(ip) !== RTN_UNICAST };
  }
  /** Something in the header changed. */
  private signHeader(p: Packet): void {
    put16(p.buf, p.net + 10, 0);
    put16(p.buf, p.net + 10, checksum(p.buf, p.net, p.transport));
  }

  /** We are a stop of a source route. Returns true when it ends here. */
  private followSource(p: Packet, dev: NetDevice, found: Found): boolean {
    const { routes } = this.ns;
    const h = p.buf.subarray(p.net, p.transport);
    // An answer to ourselves that wants to take the long way.
    const ours = routes.isLocal(p.src);
    for (let pointer = h[found.source + 2]!; ; pointer += 4) {
      const stop = stopAt(h, found, pointer);
      if (stop === undefined) return true;
      if (stop === null) {
        this.icmp.error(p, ICMP_PARAMETERPROB, 0, found.source + 2);
        return false;
      }
      if (ours || isLoopback4(stop) || stop === 0) return false;
      const path = routes.output(query(stop, { iif: dev.index, tos: p.tos, mark: p.mark }));
      if (typeof path === 'number') return false;
      if (path.type === RTN_LOCAL) continue;
      if (path.type !== RTN_UNICAST || !dev.conf4.forwarding) return false;
      if (found.strict && path.gateway !== null) {
        this.icmp.error(p, ICMP_DEST_UNREACH, 5, 0);
        return false;
      }
      takeStop(h, found, pointer, path.src as Ip4);
      writeIp(p.buf, p.net + 16, stop);
      p.dst = stop;
      this.signHeader(p);
      this.forward(p, dev, { ...found, strict: false });
      return false;
    }
  }

  /** Whether addresses of 127.0.0.0/8 may be used on a link. */
  localnet(dev: NetDevice): boolean {
    return (dev.conf4.route_localnet | this.ns.sysctl.all4.route_localnet) !== 0;
  }
  /** Whether somebody on a link can have this address at all. */
  credible(src: Ip4, dev: NetDevice): boolean {
    if (isMulticast4(src) || src === BROADCAST4 || (isLoopback4(src) && !this.localnet(dev))) return false;
    return (dev.conf4.accept_local | this.ns.sysctl.all4.accept_local) !== 0 || !this.ns.routes.isLocal(src);
  }
  /** Reverse path filtering, RFC 3704: would we answer through the same interface? */
  plausible(src: Ip4, dst: Ip4, tos: number, dev: NetDevice): boolean {
    const strict = Math.max(dev.conf4.rp_filter, this.ns.sysctl.all4.rp_filter);
    if (strict === 0) return true;
    const back = this.ns.routes.lookup(query(src, { src: dst, tos }));
    if (typeof back === 'number') return false;
    if (back.type !== RTN_UNICAST) return false;
    return strict === 2 || back.hops.some((h) => h.dev === dev);
  }

  private forward(p: Packet, dev: NetDevice, found: Found | null): void {
    const { routes, mib, filter } = this.ns;
    if (found?.alert && this.ns.raw.active && this.ns.raw.alert(p, dev)) return;
    const path = routes.output(query(p.dst, { src: null, iif: dev.index, tos: p.tos, mark: p.mark, protocol: p.proto }));
    if (typeof path === 'number') {
      // A blackhole does not even say no.
      if (path === -EINVAL) return;
      if (path === -ENETUNREACH) mib.ipExt.InNoRoutes++;
      this.icmp.noRoute(p, path === -EACCES ? 13 : path === -EHOSTUNREACH ? 1 : 0);
      return;
    }
    if (path.type === RTN_LOCAL) return this.deliver(p, dev, RTN_LOCAL);
    if (path.type !== RTN_UNICAST) return;
    // We are no stop of the source route, so nobody may send this through us.
    if (found?.strict) return this.icmp.error(p, ICMP_PARAMETERPROB, 0, 16);
    // A link-scope source must not leave its link, but that is up to the administrator. TTL is not.
    if (p.ttl <= 1) {
      mib.ip.InHdrErrors++;
      this.icmp.error(p, ICMP_TIME_EXCEEDED, 0, 0);
      return;
    }
    const size = p.segmentSize > 0 ? p.transport - p.net + 20 + p.segmentSize : p.length;
    if (size > path.mtu && get16(p.buf, p.net + 6) & IP_DF && !p.mayFragment) {
      mib.ip.FragFails++;
      this.icmp.error(p, ICMP_DEST_UNREACH, 4, path.mtu);
      return;
    }
    if (path.dev === dev && !found?.source && this.knowsBetter(p.src as Ip4, path, dev)) this.icmp.redirect(p, path.hop as Ip4);
    p.buf[p.net + 8] = p.ttl = p.ttl - 1;
    adjust(p.buf, p.net + 10, -0x100);
    mib.ip.ForwDatagrams++;
    if (filter !== null) {
      const q = filter.pass(HOOK_FORWARD, AF_INET, p, dev, path.dev);
      if (!q) return;
      p = q;
    }
    this.finish(p, path);
  }
  /** Whether `src` could talk to the next hop without us. */
  private knowsBetter(src: Ip4, path: Path, dev: NetDevice): boolean {
    const { all4 } = this.ns.sysctl;
    if (!dev.conf4.send_redirects && !all4.send_redirects) return false;
    if (!this.onLink(src, dev)) return false;
    return path.gateway === null || dev.conf4.shared_media !== 0 || all4.shared_media !== 0 || this.sameLink(src, path.gateway as Ip4, dev);
  }
  private sameLink(a: Ip4, b: Ip4, dev: NetDevice): boolean {
    return dev.addresses4.some((x) => this.ns.routes.sourceFor(dev, a, RT_SCOPE_LINK) === x.ip && this.ns.routes.sourceFor(dev, b, RT_SCOPE_LINK) === x.ip);
  }

  /** The packet is for this machine. */
  private deliver(p: Packet, dev: NetDevice, type: number): void {
    if (get16(p.buf, p.net + 6) & 0x3fff) {
      const whole = this.fragments.add(p, dev);
      if (!whole) return;
      whole.proto = p.proto;
      p = whole;
    }
    const { filter } = this.ns;
    if (filter !== null) {
      const q = filter.pass(HOOK_IN, AF_INET, p, dev, null);
      if (!q) return;
      p = q;
    }
    p.off = p.transport;
    this.dispatch(p, (p.dev = p.home ?? dev), type);
  }

  private dispatch(p: Packet, dev: NetDevice, type: number): void {
    const { raw, mib } = this.ns;
    const taken = raw.active && raw.receive(p, dev);
    switch (p.proto) {
      case IPPROTO_TCP:
        if (type === RTN_LOCAL) this.ns.tcp.receive(p, dev);
        break;
      case IPPROTO_UDP:
        this.ns.udp.receive(p, dev, type !== RTN_LOCAL);
        break;
      case IPPROTO_UDPLITE:
        this.ns.udplite.receive(p, dev, type !== RTN_LOCAL);
        break;
      case IPPROTO_ICMP:
        this.icmp.receive(p, dev, type);
        break;
      case IPPROTO_IGMP:
        this.igmp.receive(p, dev);
        break;
      default:
        if (taken) break;
        mib.ip.InUnknownProtos++;
        p.off = p.net;
        this.icmp.error(p, ICMP_DEST_UNREACH, 2, 0);
        return;
    }
    mib.ip.InDelivers++;
  }

  // ---- sending

  /** Put an IP header in front of a transport packet and send it. Returns 0 or a negative error number. */
  send(p: Packet, path: Path, o: SendOptions): number {
    if (o.options) return this.sendWithOptions(p, path, o, o.options);
    this.writeHeader(p, path, o, 0);
    put16(p.buf, p.off + 10, checksum(p.buf, p.off, p.transport));
    return this.output(p, path);
  }
  private sendWithOptions(p: Packet, path: Path, o: SendOptions, options: Uint8Array): number {
    this.writeHeader(p, path, o, options.length);
    p.buf.set(departing(options, path.dst as Ip4, this.station(path.src as Ip4)), p.net + 20);
    if (path.via !== undefined) {
      // Checksums are about the real destination, not about the first stop.
      if (p.unsummed) finishAnySum(p);
      writeIp(p.buf, p.net + 16, path.via);
      p.dst = path.via;
    }
    this.signHeader(p);
    return this.output(p, path);
  }
  private writeHeader(p: Packet, path: Path, o: SendOptions, extra: number): void {
    p.transport = p.off;
    p.push(20 + extra);
    p.net = p.off;
    const b = p.buf;
    const at = p.off;
    b[at] = 0x45 + (extra >> 2);
    b[at + 1] = o.tos;
    put16(b, at + 2, p.length);
    put16(b, at + 4, o.id ?? this.nextId());
    put16(b, at + 6, o.dontFragment ? IP_DF : 0);
    b[at + 8] = o.ttl;
    b[at + 9] = o.protocol;
    put16(b, at + 10, 0);
    writeIp(b, at + 12, path.src);
    writeIp(b, at + 16, path.dst);
    p.src = path.src;
    p.dst = path.dst;
    p.proto = o.protocol;
    p.ttl = o.ttl;
    p.tos = o.tos;
    if (o.noLoop) p.looped = true;
  }

  /** Send a complete packet that comes from a device on top of this network (ipvlan). */
  adopt(p: Packet): void {
    if (!this.parse(p, this.ns.lo)) return;
    const path = this.ns.routes.output(query(p.dst, { src: p.src, tos: p.tos, protocol: p.proto }));
    if (typeof path !== 'number') this.output(p, path);
  }

  /** Send a packet that has its IP header already. */
  output(p: Packet, path: Path): number {
    this.ns.mib.ip.OutRequests++;
    return this.outputWhole(p, path);
  }
  /** The same for a header that a program wrote, which does not count as a request. */
  outputWhole(p: Packet, path: Path): number {
    const { filter } = this.ns;
    if (filter !== null) {
      const before = p.dst;
      const { mark } = p;
      const q = filter.pass(HOOK_OUT, AF_INET, p, null, path.dev);
      if (!q) return this.discarded(p, -EPERM);
      p = q;
      if (p.dst !== before || p.mark !== mark) {
        // The filter changed something that routing depends on.
        const again = this.ns.routes.output(query(p.dst, { src: p.src, tos: p.tos, mark: p.mark, protocol: p.proto }));
        if (typeof again === 'number') return again;
        path = again;
      }
    }
    if (path.type === RTN_BROADCAST || path.type === RTN_MULTICAST) this.loopBack(p, path);
    p.looped = false;
    return this.finish(p, path);
  }

  /** Our own listeners hear what we send to a group or to everyone. */
  private loopBack(p: Packet, path: Path): void {
    const { mib } = this.ns;
    if (path.type === RTN_MULTICAST) {
      mib.ipExt.OutMcastPkts++;
      mib.ipExt.OutMcastOctets += p.length;
      if (p.looped || !path.dev.groups.has(path.dst)) return;
    } else {
      mib.ipExt.OutBcastPkts++;
      mib.ipExt.OutBcastOctets += p.length;
    }
    if (path.dev === this.ns.lo) return;
    let c: Packet | null = p.copy();
    c.off = c.net;
    if (this.ns.filter !== null) c = this.ns.filter.pass(HOOK_POST, AF_INET, c, null, path.dev);
    if (!c) return;
    c.looped = true;
    c.kind = PACKET_HOST;
    c.dev = path.dev;
    c.sock = null;
    c.flow = null;
    c.untracked = false;
    c.unsummed = true;
    this.ns.stack.enqueue(c);
  }

  private finish(p: Packet, path: Path): number {
    const { filter } = this.ns;
    p.protocol = ETH_P_IP;
    p.off = p.net;
    // Multicast with TTL 0 stays on this machine.
    if (p.ttl === 0 && path.type === RTN_MULTICAST && path.dev !== this.ns.lo) return 0;
    if (filter !== null) {
      const q = filter.pass(HOOK_POST, AF_INET, p, null, path.dev);
      if (!q) return this.discarded(p, -EPERM);
      p = q;
    }
    if (p.sock !== null && isWatched(p.sock)) {
      const e = mayLeave(p, path.dev);
      if (e < 0) return this.discarded(p, e);
    }
    if (p.length > path.mtu) {
      if (p.segmentSize > 0) {
        if (p.transport - p.net + 20 + p.segmentSize > path.mtu || !(path.dev.offloads || p.length - (p.transport - p.net) > p.segmentSize)) {
          for (const s of splitSegments(p)) this.fragment(s, path);
          return 0;
        }
      } else return this.fragment(p, path);
    }
    this.emit(p, path);
    return 0;
  }
  /** Nobody counts segments, because they will come again. */
  private discarded(p: Packet, e: number): number {
    if (p.conn === null) this.ns.mib.ip.OutDiscards++;
    return e;
  }
  private emit(p: Packet, path: Path): void {
    const { mib } = this.ns;
    mib.ipExt.OutOctets += p.length;
    mib.ip.OutTransmits++;
    p.homeType = path.dev === this.ns.lo ? path.type : 0;
    p.home = p.homeType === RTN_LOCAL || p.homeType === RTN_UNICAST ? (path.localDev ?? path.dev) : null;
    this.neighbours.output(p, path.dev, path.hop);
  }

  private fragment(p: Packet, path: Path): number {
    if (p.length <= path.mtu) {
      this.emit(p, path);
      return 0;
    }
    const { mib } = this.ns;
    const flags = get16(p.buf, p.net + 6);
    if (flags & IP_DF && !p.mayFragment) {
      mib.ip.FragFails++;
      return -EMSGSIZE;
    }
    if (p.unsummed) finishAnySum(p);
    p.flatten();
    const header = p.transport - p.net;
    const room = (path.mtu - header) & ~7;
    if (room < 8) return -EMSGSIZE;
    const data = p.buf.subarray(p.net + header, p.end);
    for (let at = 0; at < data.length; at += room) {
      const n = Math.min(room, data.length - at);
      const f = Packet.make(header + n);
      f.buf.set(p.buf.subarray(p.net, p.net + header), f.off);
      f.buf.set(data.subarray(at, at + n), f.off + header);
      f.net = f.off;
      f.transport = f.off + header;
      if (at > 0) dropUncopiedOptions(f.buf, f.net, header);
      put16(f.buf, f.net + 2, header + n);
      put16(f.buf, f.net + 6, (flags & ~IP_MF) + (at >> 3) + (at + n < data.length || flags & IP_MF ? IP_MF : 0));
      put16(f.buf, f.net + 10, 0);
      put16(f.buf, f.net + 10, checksum(f.buf, f.net, f.net + header));
      f.mark = p.mark;
      f.priority = p.priority;
      f.protocol = ETH_P_IP;
      mib.ip.FragCreates++;
      this.emit(f, path);
    }
    mib.ip.FragOKs++;
    return 0;
  }

  /** Nobody answered for the next hop. */
  private unreachable(p: Packet): void {
    if (p.net < 0) return;
    p.off = p.net;
    this.icmp.error(p, ICMP_DEST_UNREACH, 1, 0);
  }

  /** The way that a packet of ours took. */
  private wayOf(quoted: Packet): Path | number {
    return this.ns.routes.output(query(quoted.dst, { src: quoted.src, protocol: quoted.proto }));
  }
  tooBig(quoted: Packet, mtu: number): void {
    const path = this.wayOf(quoted);
    if (typeof path !== 'number') this.ns.routes.lessons.tooBig(path, mtu);
  }
  acceptRedirect(gateway: Ip4, quoted: Packet, from: Ip4, dev: NetDevice): void {
    const { routes, sysctl } = this.ns;
    const { all4 } = sysctl;
    // Redirects are only believed when they come from the gateway in use, RFC 1122 3.2.2.2.
    const path = this.wayOf(quoted);
    if (typeof path === 'number' || path.gateway !== from || path.dev !== dev || gateway === from) return;
    const wanted = dev.conf4.forwarding ? dev.conf4.accept_redirects && all4.accept_redirects : dev.conf4.accept_redirects || all4.accept_redirects;
    if (!wanted || routes.addressType(gateway) !== RTN_UNICAST) return;
    if (!dev.conf4.shared_media && !all4.shared_media) {
      if (!this.onLink(gateway, dev)) return;
      if ((dev.conf4.secure_redirects || all4.secure_redirects) && !this.isGateway(gateway, dev)) return;
    }
    routes.lessons.redirect(path, gateway);
  }
  private onLink(ip: Ip4, dev: NetDevice): boolean {
    const r = this.ns.routes.lookup(query(ip));
    return typeof r !== 'number' && r.hops.some((h) => h.dev === dev && h.gateway === null);
  }
  private isGateway(ip: Ip4, dev: NetDevice): boolean {
    for (const r of this.ns.routes.fib4.all()) if (r.hops.some((h) => h.dev === dev && h.gateway === ip)) return true;
    return false;
  }
}

/** Options without the copy bit only belong into the first fragment. They become no-operations. */
function dropUncopiedOptions(b: Uint8Array, net: number, header: number): void {
  let at = net + 20;
  const end = net + header;
  while (at < end) {
    const type = b[at]!;
    if (type === 0) return;
    if (type === 1) {
      at++;
      continue;
    }
    const n = b[at + 1]!;
    if (n < 2 || at + n > end) return;
    if (!(type & 0x80)) b.fill(1, at, at + n);
    at += n;
  }
}
