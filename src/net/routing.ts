/** From an address to a way out: route lookup, source address selection and path MTU. */
import { EACCES, EADDRNOTAVAIL, EHOSTUNREACH, EINVAL, ENETUNREACH, ENODEV } from '../kernel/errno.ts';
import {
  ANY6, BROADCAST4, fromMapped, inNetwork, isAny, isLinkLocal6, isLoopback4, isMapped, isMulticast, isMulticast4, isMulticast6, isSiteLocal6, LOOPBACK4,
  LOOPBACK6, mask4, needsScope,
} from './addr.ts';
import type { Ip, Ip4, Ip6 } from './addr.ts';
import { AF_INET, AF_INET6 } from './constants.ts';
import { IFA_F_DEPRECATED, IFA_F_OPTIMISTIC, IFA_F_SECONDARY, IFA_F_TEMPORARY, IFA_F_TENTATIVE } from './device.ts';
import type { NetDevice } from './device.ts';
import {
  Fib, SWEEP, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTAX_ADVMSS, RTAX_HOPLIMIT, RTAX_LOCK, RTAX_MTU, RTN_ANYCAST, RTN_BROADCAST, RTN_LOCAL,
  RTN_MULTICAST, RTN_UNICAST, RTNH_F_DEAD, RTNH_F_LINKDOWN, RTPROT_KERNEL,
} from './fib.ts';
import type { Hop, Route, RouteQuery } from './fib.ts';
import { AddressLabels } from './labels.ts';
import { Lessons, PATH_MTU_MIN6 } from './learned.ts';
import type { NetNamespace } from './namespace.ts';
import type { Packet } from './packet.ts';
import { LazyTimer } from './timer.ts';

/** A resolved way to a destination. Good until the generation counter moves. */
export interface Path {
  generation: number;
  dst: Ip;
  src: Ip;
  dev: NetDevice;
  /** Whom to hand the packet to on the link. */
  hop: Ip;
  gateway: Ip | null;
  /** RTN_*: UNICAST, LOCAL, BROADCAST or MULTICAST. */
  type: number;
  route: Route | null;
  mtu: number;
  /** Routers may fragment, although we usually do not want that. */
  mayFragment?: boolean;
  /** Where packets for this machine itself are delivered to. */
  localDev: NetDevice | null;
  /** First stop of a source route. The packet goes there, although it is meant for `dst`. */
  via?: Ip;
  /** Hardware address to send to, when the caller knows it. */
  mac?: Uint8Array | null;
}

// Of IPV6_ADDR_PREFERENCES, RFC 5014.
export const PREFER_TEMPORARY = 0x1;
export const PREFER_PUBLIC = 0x2;

export function query(dst: Ip, fields: Partial<RouteQuery> = {}): RouteQuery {
  return { dst, src: null, oif: 0, iif: 0, tos: 0, mark: 0, uid: 0, protocol: 0, sport: 0, dport: 0, preferences: 0, minScope: 0, ...fields };
}

/** The widest scope that a route may have when only hosts on the link will do, see SO_DONTROUTE. For IPv6 the option does nothing. */
export const nearest = (dst: Ip, direct: boolean): number => (direct && typeof dst === 'number' ? RT_SCOPE_LINK : RT_SCOPE_UNIVERSE);

export class Routes {
  readonly ns: NetNamespace;
  readonly fib4: Fib;
  readonly fib6: Fib;
  generation = 1;
  readonly lessons: Lessons;
  readonly labels = new AddressLabels();
  private readonly sweeper: LazyTimer;
  private localCache = new Map<Ip, Route | null>();
  private readonly devName = (index: number): string => this.ns.devices.get(index)?.name ?? '';

  constructor(ns: NetNamespace) {
    this.ns = ns;
    this.lessons = new Lessons(ns);
    const now = (): number => ns.kernel.now();
    this.fib4 = new Fib(AF_INET, now);
    this.fib6 = new Fib(AF_INET6, now);
    this.fib6.among = (list) => ns.ip6.routers.choose(list);
    this.sweeper = new LazyTimer(ns.kernel, () => this.sweep());
  }
  stop(): void {
    this.lessons.stop();
    this.sweeper.stop();
  }

  /** A route that has an end is not used after it, and some time later it goes. */
  watch(r: Route): void {
    if (r.expires !== 0 && !this.sweeper.active) this.sweeper.set(this.ns.kernel.now() + SWEEP);
  }
  private sweep(): void {
    const now = this.ns.kernel.now();
    const gone = this.fib6.purge((r) => r.expires !== 0 && r.expires <= now);
    if (gone.length > 0) this.changed();
    for (const r of gone) this.ns.announcer?.route(r, true);
    for (const r of this.fib6.all()) this.watch(r);
  }

  /** Something changed that may make a Path wrong. */
  changed(): void {
    this.generation++;
    if (this.localCache.size > 0) this.localCache = new Map();
  }
  fib(family: number): Fib {
    return family === AF_INET ? this.fib4 : this.fib6;
  }

  /** What the table of our own addresses says, remembered because every packet asks. */
  private ownRoute(ip: Ip): Route | null {
    let r = this.localCache.get(ip);
    if (r === undefined) {
      const fib = typeof ip === 'number' ? this.fib4 : this.fib6;
      r = fib.tables.get(RT_TABLE_LOCAL)!.find(ip, (x) => x.type >= RTN_LOCAL && x.type <= RTN_MULTICAST) ?? null;
      if (this.localCache.size > 4096) this.localCache.clear();
      this.localCache.set(ip, r);
    }
    return r;
  }
  /** The device whose address this is, or null when it is not one of ours. */
  localDevice(ip: Ip): NetDevice | null {
    const r = this.ownRoute(ip);
    return r?.type === RTN_LOCAL ? r.hops[0]!.dev : null;
  }
  isLocal(ip: Ip): boolean {
    return this.ownRoute(ip)?.type === RTN_LOCAL;
  }
  /** The broadcast address of one of our networks. */
  isBroadcast(ip: Ip): boolean {
    return this.ownRoute(ip)?.type === RTN_BROADCAST;
  }
  isAnycast(ip: Ip6): boolean {
    return this.ownRoute(ip)?.type === RTN_ANYCAST;
  }
  /** Routes of type "local" in other tables also make addresses ours. Transparent proxies depend on that. */
  makesLocal(p: Packet, dev: NetDevice): boolean {
    const r = this.lookup(query(p.dst, { iif: dev.index, src: p.src, tos: p.tos, mark: p.mark, protocol: p.proto }));
    return typeof r !== 'number' && r.type === RTN_LOCAL;
  }
  /** Local, or a broadcast address of one of our networks. */
  addressType(ip: Ip, dev?: NetDevice): number {
    if (isMulticast(ip)) return RTN_MULTICAST;
    if (ip === BROADCAST4 || ip === 0) return RTN_BROADCAST;
    const fib = typeof ip === 'number' ? this.fib4 : this.fib6;
    const r = fib.tables.get(RT_TABLE_LOCAL)!.find(ip, (x) => dev === undefined || x.hops[0]?.dev === dev);
    return r?.type ?? RTN_UNICAST;
  }

  lookup(q: RouteQuery): Route | number {
    return this.fib(typeof q.dst === 'number' ? AF_INET : AF_INET6).lookup(q, this.devName);
  }

  /** Find the way for a packet of our own, or a negative error number. */
  output(q: RouteQuery): Path | number {
    return typeof q.dst === 'number' ? this.output4(q, q.dst) : this.output6(q, q.dst);
  }

  private output4(q: RouteQuery, to: Ip4): Path | number {
    const path = this.search4(q, to);
    if (typeof path === 'number' || path.dev === this.ns.lo || !isLoopback4(path.src as Ip4)) return path;
    // Nobody else could answer to such an address.
    return this.ns.ip4.localnet(path.dev) ? path : -EINVAL;
  }
  private search4(q: RouteQuery, to: Ip4): Path | number {
    let dst = to;
    let oif: NetDevice | null = null;
    if (q.oif !== 0) {
      oif = this.ns.devices.get(q.oif) ?? null;
      if (!oif) return -ENODEV;
      if (!oif.up) return -ENETUNREACH;
    }
    if (dst === 0) dst = typeof q.src === 'number' && q.src !== 0 ? q.src : LOOPBACK4;
    const special = isMulticast4(dst) || dst === BROADCAST4;
    if (special && !oif && typeof q.src === 'number' && q.src !== 0) oif = this.localDevice(q.src);
    if (special && oif) {
      const src = q.src || this.sourceFor(oif, dst, RT_SCOPE_LINK) || 0;
      return this.direct(dst, src, oif, dst === BROADCAST4 ? RTN_BROADCAST : RTN_MULTICAST, null);
    }
    const r = this.lookup(q.dst === dst && q.oif === (oif?.index ?? 0) ? q : { ...q, dst, oif: oif?.index ?? 0 });
    if (typeof r === 'number') {
      if (!oif) return this.isLocal(dst) ? this.toSelf(dst, q.src || dst, null) : r;
      // Bound to a device, a program can talk to anyone it believes to be on the link.
      return this.direct(dst, q.src || this.sourceFor(oif, dst, RT_SCOPE_UNIVERSE) || 0, oif, RTN_UNICAST, null);
    }
    if (r.type === RTN_LOCAL) return this.toSelf(dst, q.src || r.prefsrc || dst, r);
    if (r.type === RTN_BROADCAST) {
      const dev = r.hops[0]!.dev!;
      return this.direct(dst, q.src || r.prefsrc || this.sourceFor(dev, dst, RT_SCOPE_LINK) || 0, dev, RTN_BROADCAST, r);
    }
    const hop = this.pickHop(r, q);
    if (!hop?.dev) return -ENETUNREACH;
    const src = q.src || r.prefsrc || this.sourceFor(hop.dev, typeof hop.gateway === 'number' ? hop.gateway : dst, r.scope) || 0;
    const path = this.direct(dst, src, hop.dev, special ? (dst === BROADCAST4 ? RTN_BROADCAST : RTN_MULTICAST) : RTN_UNICAST, special ? null : r);
    if (hop.gateway !== null && !special) path.hop = path.gateway = hop.gateway;
    return this.apply(path);
  }

  private output6(q: RouteQuery, to: Ip6): Path | number {
    if (isMapped(to)) return this.output4(q, fromMapped(to));
    const dst = to !== ANY6 ? to : typeof q.src === 'string' && q.src !== ANY6 ? q.src : LOOPBACK6;
    let { oif } = q;
    // A scoped address belongs to the interface it was bound on.
    if (needsScope(dst) && oif === 0 && typeof q.src === 'string' && isLinkLocal6(q.src)) oif = this.localDevice(q.src)?.index ?? 0;
    return this.follow6({ ...q, oif }, dst);
  }
  /** What the tables say about an address, whatever it means elsewhere. */
  follow6(q: RouteQuery, dst: Ip6): Path | number {
    if (q.oif !== 0 && !this.ns.devices.get(q.oif)?.up) return -ENETUNREACH;
    const src = q.src === null || q.src === ANY6 ? null : q.src;
    const r = this.lookup(q.dst === dst ? q : { ...q, dst });
    if (typeof r === 'number') return r;
    if (r.type === RTN_LOCAL) {
      // All of a network can be ours, without a single one of its addresses.
      const known = (r.protocol === RTPROT_KERNEL && r.prefix === 128) || [...this.ns.devices.values()].some((d) => d.address6(dst));
      return this.toSelf(dst, src ?? (known ? dst : (r.prefsrc ?? this.source6(r.hops[0]!.dev!, dst, q.preferences) ?? dst)), r);
    }
    if (r.type === RTN_ANYCAST) {
      const { dev } = r.hops[0]!;
      const own = src ?? this.source6(dev!, dst, q.preferences);
      return own === null ? -EADDRNOTAVAIL : { ...this.toSelf(dst, own, r), type: RTN_ANYCAST };
    }
    const hop = this.pickHop(r, q);
    if (!hop?.dev) return -ENETUNREACH;
    const multicast = isMulticast6(dst);
    const source = src ?? (r.prefsrc as Ip6 | null) ?? this.source6(hop.dev, dst, q.preferences);
    if (source === null) return -EADDRNOTAVAIL;
    const path = this.direct(dst, source, hop.dev, multicast ? RTN_MULTICAST : RTN_UNICAST, r);
    if (hop.gateway !== null && !multicast) path.hop = path.gateway = hop.gateway;
    return this.apply(path);
  }
  /** What routers told us goes beyond what the routes say. */
  private apply(path: Path): Path {
    if ((path.route?.metrics?.get(RTAX_LOCK) ?? 0) & (1 << RTAX_MTU)) path.mayFragment = true;
    const lesson = this.lessons.about(path.dst, path.route);
    if (!lesson) return path;
    if (lesson.mtu > 0) {
      path.mtu = Math.min(path.mtu, lesson.mtu);
      path.mayFragment ||= lesson.locked;
    }
    if (lesson.gateway !== null) {
      path.hop = lesson.gateway;
      // Or it is on this link itself.
      path.gateway = lesson.gateway === path.dst ? null : lesson.gateway;
    }
    return path;
  }

  private toSelf(dst: Ip, src: Ip, route: Route | null): Path {
    const { lo } = this.ns;
    return {
      generation: this.generation, dst, src, dev: lo, hop: dst, gateway: null, type: RTN_LOCAL, route, mtu: this.mtuFor(dst, lo, route),
      localDev: route?.hops[0]?.dev ?? this.localDevice(dst),
    };
  }
  private direct(dst: Ip, src: Ip, dev: NetDevice, type: number, route: Route | null): Path {
    return { generation: this.generation, dst, src, dev, hop: dst, gateway: null, type, route, mtu: this.mtuFor(dst, dev, route), localDev: null };
  }

  /** Several next hops share the traffic by weight. One pair of addresses always takes the same one. */
  private pickHop(r: Route, q: RouteQuery): Hop | null {
    const alive = r.hops.filter((h) => !(h.flags & RTNH_F_DEAD) && (q.oif === 0 || h.dev?.index === q.oif));
    if (alive.length <= 1) return alive[0] ?? null;
    const linked = alive.filter((h) => !(h.flags & RTNH_F_LINKDOWN));
    const from = linked.length > 0 ? linked : alive;
    let total = 0;
    for (const h of from) total += h.weight;
    let at = hash(q) % total;
    for (const h of from) {
      at -= h.weight;
      if (at < 0) return h;
    }
    return from[0]!;
  }

  mtuFor(dst: Ip, dev: NetDevice, route: Route | null): number {
    let mtu = typeof dst === 'number' ? dev.mtu : dev.conf6.mtu;
    const metric = route?.metrics?.get(RTAX_MTU);
    if (metric) mtu = Math.min(mtu, metric);
    if (typeof dst === 'string') mtu = Math.max(PATH_MTU_MIN6, mtu);
    return Math.min(mtu, typeof dst === 'number' ? 65535 : 65536);
  }
  hopLimit(path: Path): number {
    const metric = path.route?.metrics?.get(RTAX_HOPLIMIT);
    if (metric) return metric;
    if (typeof path.dst === 'number') return isMulticast(path.via ?? path.dst) ? 1 : this.ns.sysctl.ip_default_ttl;
    return path.dev.conf6.hop_limit;
  }
  advertisedMss(path: Path, headers: number): number {
    const metric = path.route?.metrics?.get(RTAX_ADVMSS);
    const mss = Math.max(path.mtu - headers, 88);
    return metric ? Math.min(metric, mss) : mss;
  }

  /** Our address for talking to `to` through `dev`. */
  sourceFor(dev: NetDevice, to: Ip4, scope: number): Ip4 | null {
    let first: Ip4 | null = null;
    for (const a of dev.addresses4) {
      if (a.scope > scope && a.scope !== RT_SCOPE_LINK) continue;
      if (a.flags & IFA_F_SECONDARY) continue;
      if (inNetwork(to, a.peer, a.prefix)) return a.ip as Ip4;
      first ??= a.ip as Ip4;
    }
    if (first !== null) return first;
    // An interface without addresses borrows one from another interface.
    for (const d of [this.ns.lo, ...this.ns.devices.values()]) {
      for (const a of d.addresses4) if (a.scope <= scope && a.scope !== RT_SCOPE_HOST) return a.ip as Ip4;
    }
    return null;
  }

  /** The rules of RFC 6724 section 5 that apply without mobility. `preferences` are those of RFC 5014. */
  source6(out: NetDevice, dst: Ip6, preferences = 0): Ip6 | null {
    const want = scope6(dst);
    let best: Ip6 | null = null;
    let bestScore: number[] = [];
    const all = this.ns.sysctl.all6;
    const strict = isMulticast6(dst) || needsScope(dst) || out.conf6.use_oif_addrs_only !== 0 || all.use_oif_addrs_only !== 0;
    const label = this.labels.about(dst, out.index)?.label;
    for (const dev of strict ? [out] : this.ns.devices.values()) {
      for (const a of dev.addresses6) {
        const src = a.ip as Ip6;
        const optimistic = (a.flags & IFA_F_OPTIMISTIC) !== 0;
        if ((a.flags & IFA_F_TENTATIVE && !optimistic) || isMulticast6(src)) continue;
        const scope = scope6(src);
        const score = [
          src === dst ? 1 : 0,
          scope >= want ? 100 - scope : scope - 100,
          a.flags & IFA_F_DEPRECATED || (optimistic && !(dev.conf6.use_optimistic || all.use_optimistic)) ? 0 : 1,
          dev === out ? 1 : 0,
          label !== undefined && this.labels.about(src, dev.index)?.label === label ? 1 : 0,
          ((a.flags & IFA_F_TEMPORARY) !== 0) === this.wantsTemporary(dev, preferences) ? 1 : 0,
          // Those of one network are equally near.
          Math.min(commonPrefix(src, dst), a.prefix),
        ];
        if (best === null || better(score, bestScore)) {
          best = src;
          bestScore = score;
        }
      }
    }
    return best;
  }
  private wantsTemporary(dev: NetDevice, preferences: number): boolean {
    return (preferences & PREFER_TEMPORARY) !== 0 || ((preferences & PREFER_PUBLIC) === 0 && dev.conf6.use_tempaddr >= 2);
  }
}

function better(a: number[], b: number[]): boolean {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i]! > b[i]!;
  return false;
}

/** Scope number of RFC 4291 for unicast and multicast. */
export function scope6(ip: Ip6): number {
  if (isMulticast6(ip)) return ip.charCodeAt(1) & 15;
  if (ip === ANY6) return 0;
  if (ip === LOOPBACK6 || isLinkLocal6(ip)) return 2;
  if (isSiteLocal6(ip)) return 5;
  return 14;
}

function commonPrefix(a: Ip6, b: Ip6): number {
  for (let i = 0; i < 16; i++) {
    const x = a.charCodeAt(i) ^ b.charCodeAt(i);
    if (x !== 0) return i * 8 + Math.clz32(x) - 24;
  }
  return 128;
}

/** Spreads flows. Only needs to be stable and even. */
export function hash(q: RouteQuery): number {
  let h = 2166136261;
  const mix = (v: Ip | null): void => {
    if (typeof v === 'string') for (let i = 0; i < v.length; i++) h = Math.imul(h ^ v.charCodeAt(i), 16777619);
    else for (let i = 0, n = v ?? 0; i < 4; i++, n = Math.floor(n / 256)) h = Math.imul(h ^ (n & 255), 16777619);
  };
  mix(q.src);
  mix(q.dst);
  h ^= h >>> 15;
  return h >>> 0;
}

/** The directed broadcast address of a network. */
export const broadcastOf = (ip: Ip4, prefix: number): Ip4 => (ip | ~mask4(prefix)) >>> 0;

/** Text for an error of route lookup that `ip route get` prints. */
export const isUnreachable = (e: number): boolean => [-ENETUNREACH, -EHOSTUNREACH, -EACCES, -EINVAL].includes(e);
export const isUsableSource = (ip: Ip): boolean => !isAny(ip) && !isMulticast(ip) && ip !== BROADCAST4;
export const loopbackOnly = (ip: Ip): boolean => (typeof ip === 'number' ? isLoopback4(ip) : ip === LOOPBACK6);
export const MAIN = RT_TABLE_MAIN;
