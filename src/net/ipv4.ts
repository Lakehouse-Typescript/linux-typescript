/** IPv4: RFC 791, with the host and router requirements of RFC 1122 and RFC 1812. */
import { EACCES, EHOSTUNREACH, EINVAL, EMSGSIZE, EPERM } from '../kernel/errno.ts';
import {
  BROADCAST4, isLoopback4, isMulticast4, readIp4, writeIp,
} from './addr.ts';
import type { Ip4 } from './addr.ts';
import { Arp } from './arp.ts';
import { adjust, checksum, get16, put16 } from './checksum.ts';
import {
  AF_INET, ETH_P_IP, IFF_LOOPBACK, IPPROTO_ICMP, IPPROTO_IGMP, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_UDPLITE, PACKET_HOST, PACKET_OTHERHOST,
} from './constants.ts';
import { countMarks } from './mib.ts';
import type { NetDevice } from './device.ts';
import { RT_SCOPE_LINK, RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST, RTN_UNICAST } from './fib.ts';
import { Reassembler } from './fragment.ts';
import { ICMP_DEST_UNREACH, ICMP_TIME_EXCEEDED, Icmp4 } from './icmp.ts';
import { Igmp } from './igmp.ts';
import type { NetNamespace } from './namespace.ts';
import { NeighbourTable } from './neighbour.ts';
import { HOOK_FORWARD, HOOK_IN, HOOK_OUT, HOOK_POST, HOOK_PRE } from './nf/hooks.ts';
import { finishAnySum, splitSegments } from './offload.ts';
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
  /** IP options, padded to a multiple of 4. */
  options?: Uint8Array | null;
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
    if (!this.parse(p, dev)) {
      mib.ip.InHdrErrors++;
      return;
    }
    countMarks(mib.ipExt, p.tos, p.segmentSize > 0 ? Math.ceil(p.length / p.segmentSize) : 1);
    const { filter } = this.ns;
    if (filter !== null) {
      const q = filter.pass(HOOK_PRE, AF_INET, p, dev, null);
      if (!q) return;
      p = q;
    }
    this.route(p, dev);
  }

  /** Check the header and note what it says. */
  parse(p: Packet, dev: NetDevice): boolean {
    if (p.end - p.off < 20) p.flatten();
    const b = p.buf;
    const at = p.off;
    if (p.end - at < 20 || b[at]! >> 4 !== 4) return false;
    const header = (b[at]! & 15) * 4;
    if (header < 20) return false;
    if (p.end - at < header) p.flatten();
    if (p.end - p.off < header) return false;
    return this.readHeader(p, header, dev);
  }
  private readHeader(p: Packet, header: number, dev: NetDevice): boolean {
    const b = p.buf;
    const at = p.off;
    if (!p.unsummed && !(dev.flags & IFF_LOOPBACK) && checksum(b, at, at + header) !== 0) {
      this.ns.mib.ipExt.InCsumErrors++;
      return false;
    }
    const total = get16(b, at + 2);
    if (total < header || total > p.length) {
      this.ns.mib.ipExt.InTruncatedPkts++;
      return false;
    }
    // Short frames carry padding.
    if (total < p.length) p.trim(total);
    p.net = at;
    p.transport = at + header;
    p.src = readIp4(b, at + 12);
    p.dst = readIp4(b, at + 16);
    p.proto = b[at + 9]!;
    p.ttl = b[at + 8]!;
    p.tos = b[at + 1]!;
    return true;
  }

  private route(p: Packet, dev: NetDevice): void {
    const { routes, mib, sysctl } = this.ns;
    const dst = p.dst as Ip4;
    const src = p.src as Ip4;
    const loop = (dev.flags & IFF_LOOPBACK) !== 0 || p.looped;
    if (!loop) {
      const { conf4 } = dev;
      const localnet = conf4.route_localnet | sysctl.all4.route_localnet;
      if (((isLoopback4(src) || isLoopback4(dst)) && !localnet) || isMulticast4(src) || src === BROADCAST4 || (routes.isLocal(src) && src !== 0 && !conf4.accept_local)) {
        mib.ip.InAddrErrors++;
        return;
      }
    }
    if (dst === BROADCAST4 || dst === 0) return this.deliver(p, dev, RTN_BROADCAST);
    if (isMulticast4(dst)) {
      mib.ipExt.InMcastPkts++;
      if (dev.groups.has(dst) || dst === 0xe0000001 || p.looped) this.deliver(p, dev, RTN_MULTICAST);
      return;
    }
    if (!loop) {
      const strict = Math.max(dev.conf4.rp_filter, sysctl.all4.rp_filter);
      if (strict > 0 && !this.plausible(p, dev, strict)) {
        mib.tcpExt.IPReversePathFilter++;
        return;
      }
    }
    if (routes.isLocal(dst)) return this.deliver(p, dev, RTN_LOCAL);
    if (routes.addressType(dst) === RTN_BROADCAST) {
      mib.ipExt.InBcastPkts++;
      return this.deliver(p, dev, RTN_BROADCAST);
    }
    if (loop || !dev.conf4.forwarding || p.kind !== PACKET_HOST) {
      if (p.kind === PACKET_HOST && routes.makesLocal(p, dev)) return this.deliver(p, dev, RTN_LOCAL);
      mib.ip.InAddrErrors++;
      return;
    }
    this.forward(p, dev);
  }

  /** Reverse path filtering, RFC 3704: would we answer through the same interface? */
  private plausible(p: Packet, dev: NetDevice, strict: number): boolean {
    const back = this.ns.routes.lookup(query(p.src, { src: p.dst, tos: p.tos }));
    if (typeof back === 'number') return false;
    if (back.type !== RTN_UNICAST) return false;
    return strict === 2 || back.hops.some((h) => h.dev === dev);
  }

  private forward(p: Packet, dev: NetDevice): void {
    const { routes, mib, filter } = this.ns;
    const path = routes.output(query(p.dst, { src: null, iif: dev.index, tos: p.tos, mark: p.mark, protocol: p.proto }));
    if (typeof path === 'number') {
      mib.ip.OutNoRoutes++;
      mib.ipExt.InNoRoutes++;
      const code = path === -EACCES ? 13 : path === -EHOSTUNREACH ? 1 : 0;
      // A blackhole does not even say no.
      if (path !== -EINVAL) this.icmp.error(p, ICMP_DEST_UNREACH, code, 0);
      return;
    }
    if (path.type === RTN_LOCAL) return this.deliver(p, dev, RTN_LOCAL);
    if (path.type !== RTN_UNICAST) return;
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
    if (path.dev === dev && dev.conf4.send_redirects && path.gateway !== null && this.sameLink(p.src as Ip4, path.gateway as Ip4, dev)) {
      this.icmp.redirect(p, path.gateway as Ip4);
    }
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
    this.dispatch(p, dev, type);
  }

  private dispatch(p: Packet, dev: NetDevice, type: number): void {
    const { raw, mib } = this.ns;
    const taken = raw.active && raw.receive(p, dev);
    switch (p.proto) {
      case IPPROTO_TCP:
        if (type === RTN_LOCAL) this.ns.tcp.receive(p, dev);
        break;
      case IPPROTO_UDP:
      case IPPROTO_UDPLITE:
        this.ns.udp.receive(p, dev, type !== RTN_LOCAL);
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
    const extra = o.options ? o.options.length : 0;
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
    if (extra > 0) b.set(o.options!, at + 20);
    put16(b, at + 10, checksum(b, at, at + 20 + extra));
    p.src = path.src;
    p.dst = path.dst;
    p.proto = o.protocol;
    p.ttl = o.ttl;
    p.tos = o.tos;
    if (o.noLoop) p.looped = true;
    return this.output(p, path);
  }

  /** Send a complete packet that comes from a device on top of this network (ipvlan). */
  adopt(p: Packet): void {
    if (!this.parse(p, this.ns.lo)) return;
    const path = this.ns.routes.output(query(p.dst, { src: p.src, tos: p.tos, protocol: p.proto }));
    if (typeof path !== 'number') this.output(p, path);
  }

  /** Send a packet that has its IP header already. */
  output(p: Packet, path: Path): number {
    const { mib, filter } = this.ns;
    mib.ip.OutRequests++;
    if (filter !== null) {
      const before = p.dst;
      const { mark } = p;
      const q = filter.pass(HOOK_OUT, AF_INET, p, null, path.dev);
      if (!q) return -EPERM;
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
      if (p.looped || !path.dev.groups.has(path.dst)) return;
    } else mib.ipExt.OutBcastPkts++;
    if (path.dev === this.ns.lo) return;
    const c = p.copy();
    c.off = c.net;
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
    const { mib, filter } = this.ns;
    p.protocol = ETH_P_IP;
    p.off = p.net;
    // Multicast with TTL 0 stays on this machine.
    if (p.ttl === 0) return 0;
    if (filter !== null) {
      const q = filter.pass(HOOK_POST, AF_INET, p, null, path.dev);
      if (!q) return -EPERM;
      p = q;
    }
    mib.ipExt.OutOctets += p.length;
    mib.ip.OutTransmits++;
    if (p.length > path.mtu) {
      if (p.segmentSize > 0) {
        if (p.transport - p.net + 20 + p.segmentSize > path.mtu || !(path.dev.offloads || p.length - (p.transport - p.net) > p.segmentSize)) {
          for (const s of splitSegments(p)) this.fragment(s, path);
          return 0;
        }
      } else return this.fragment(p, path);
    }
    this.neighbours.output(p, path.dev, path.hop);
    return 0;
  }

  private fragment(p: Packet, path: Path): number {
    if (p.length <= path.mtu) {
      this.neighbours.output(p, path.dev, path.hop);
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
      this.neighbours.output(f, path.dev, path.hop);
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

  acceptRedirect(gateway: Ip4, target: Ip4, from: Ip4, dev: NetDevice): void {
    // Redirects are only believed when they come from the gateway in use, RFC 1122 3.2.2.2.
    const path = this.ns.routes.output(query(target));
    if (typeof path === 'number' || path.gateway !== from || path.dev !== dev) return;
    if (dev.conf4.forwarding || !(dev.conf4.accept_redirects || this.ns.sysctl.all4.accept_redirects)) return;
    this.ns.routes.redirect(target, gateway);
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
