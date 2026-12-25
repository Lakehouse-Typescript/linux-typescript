/** What routers tell the hosts of a link: RFC 4861 6 and 8 and RFC 4191. Hosts ask for it as in RFC 7559. */
import { ALL_ROUTERS, ANY6, isLinkLocal6, isMulticast6, readIp6 } from './addr.ts';
import type { Ip, Ip6 } from './addr.ts';
import { Autoconf } from './autoconf.ts';
import { get16, get32 } from './checksum.ts';
import { ASKED_ROUTERS, DHCP_MANAGED, DHCP_OTHER, HEARD_ROUTER, IFA_F_TENTATIVE } from './device.ts';
import type { Address, NetDevice } from './device.ts';
import { hardwareAddress, REDIRECT, ROUTER_SOLICIT, SOURCE_MAC, TARGET_MAC } from './discovery.ts';
import type { Option } from './discovery.ts';
import { hopTo, makeRoute, RT_TABLE_MAIN, RTAX_HOPLIMIT, RTAX_MTU, RTN_UNICAST, RTNH_F_LINKDOWN, RTPROT_RA } from './fib.ts';
import type { Route } from './fib.ts';
import { RateLimit } from './icmp.ts';
import type { NetNamespace } from './namespace.ts';
import { NTF_ROUTER, NUD_FAILED, NUD_STALE, NUD_VALID } from './neighbour.ts';
import type { Neighbour } from './neighbour.ts';
import type { Packet } from './packet.ts';
import { query } from './routing.ts';
import type { Path } from './routing.ts';

// Options.
const PREFIX = 3;
const REDIRECTED_PACKET = 4;
const MTU = 5;
const ROUTE = 24;
/** What programs that watch the network want to see: prefixes, name servers, search domains, captive portals and NAT64. */
const FOR_PROGRAMS = [PREFIX, 25, 31, 34, 37, 38];
/** What DHCP is good for: addresses, or only the rest. The interface has them the other way round. */
const MANAGED = 0x80;
const OTHER = 0x40;
const dhcpFlags = (flags: number): number => (flags & MANAGED ? DHCP_MANAGED : 0) | (flags & OTHER ? DHCP_OTHER : 0);
const FOREVER = 0xffffffff;
/** Nobody can keep us busy with neighbours all the time. Milliseconds. */
const LEAST_REACHABLE = 100;
const LEAST_RETRANSMIT = 8;
const SECOND = 1e9;
const MS = 1e6;
const SOON = 5 * MS;
/** Metric of the routes that a router names. That of the one to the router itself can be set. */
const METRIC = 1024;

/** RFC 4191 2.1: 1 is high, 3 is low, and 2 is reserved. */
const preferenceOf = (flags: number): number => (flags >> 3) & 3;

export class Routers {
  private readonly ns: NetNamespace;
  readonly autoconf: Autoconf;
  /** Devices on which we are asking for routers. */
  private readonly asking = new Map<NetDevice, object>();
  /** Routers that do not answer: when each was asked the last time, and whether we wait to do it again. */
  private readonly lost = new WeakMap<Neighbour, { asked: number; waiting: boolean }>();
  /** Nobody hears of better ways all the time. */
  private readonly told = new Map<Ip, RateLimit>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
    this.autoconf = new Autoconf(ns);
  }

  /** Routers do not listen to other routers, unless told to. */
  believes(dev: NetDevice): boolean {
    const { accept_ra: accept, forwarding } = dev.conf6;
    return forwarding !== 0 ? accept === 2 : accept !== 0;
  }

  // ---- asking

  /** We have an address that routers can answer to. */
  linkLocalReady(dev: NetDevice, a: Address): void {
    if (!isLinkLocal6(a.ip as Ip6)) return;
    const { kernel } = this.ns;
    // Who switches the device on finds it quiet first.
    kernel.addTimer(kernel.now() + SOON, () => {
      if (!dev.addresses6.includes(a) || this.asking.has(dev) || dev.flags6 & HEARD_ROUTER) return;
      this.ask(dev);
    });
  }
  ask(dev: NetDevice): void {
    const { kernel, ip6, routes } = this.ns;
    const { conf6: conf } = dev;
    if (conf.router_solicitations === 0 || !this.believes(dev)) return;
    const run = {};
    this.asking.set(dev, run);
    let left = conf.router_solicitations;
    let wait = 0;
    /** A tenth more or less, so that those who were switched on together part. */
    const about = (time: number): number => time * (0.9 + (get16(kernel.random(2), 0) / 65536) * 0.2);
    const step = (): void => {
      if (this.asking.get(dev) !== run) return;
      const src = routes.source6(dev, ALL_ROUTERS);
      if (!this.believes(dev) || src === null) return this.stopAsking(dev);
      const options = dev.framed ? [{ type: SOURCE_MAC, value: dev.address }] : [];
      ip6.discovery.send(dev, ROUTER_SOLICIT, src, ALL_ROUTERS, [0], options);
      dev.flags6 |= ASKED_ROUTERS;
      if (left > 0 && --left === 0) return this.stopAsking(dev);
      const most = conf.router_solicitation_max_interval * SECOND;
      wait = wait === 0 ? about(conf.router_solicitation_interval * SECOND) : wait + about(wait);
      if (most > 0 && wait > most) wait = about(most);
      kernel.addTimer(kernel.now() + Math.max(wait, left < 0 ? 4 * MS : 0), step);
    };
    step();
  }
  private stopAsking(dev: NetDevice): void {
    this.asking.delete(dev);
  }
  /** The device does not take part in IPv6 any more, or begins anew. */
  forget(dev: NetDevice): void {
    this.stopAsking(dev);
    dev.flags6 &= ~(ASKED_ROUTERS | HEARD_ROUTER);
    dev.routerMtu = 0;
  }

  /** A host wants to know who routes. The answer is up to programs, but we know the host now. */
  solicited(src: Ip6, dev: NetDevice, options: Option[]): void {
    if (dev.conf6.forwarding !== 0 && src !== ANY6) this.meet(dev, src, options, SOURCE_MAC, false);
  }
  /** Whoever speaks to us is a neighbour. */
  private meet(dev: NetDevice, ip: Ip6, options: Option[], type: number, router: boolean): void {
    const n = this.ns.ip6.neighbours.get(dev, ip);
    const mac = hardwareAddress(options, type);
    if (mac) n.hear(mac, NUD_STALE, true, router);
  }

  // ---- routes

  /** The route through a router, or the one straight to a network, that a router told us. */
  private known(dev: NetDevice, dst: Ip6, prefix: number, gateway: Ip6 | null): Route | undefined {
    const same = this.ns.routes.fib6.table(RT_TABLE_MAIN).same(dst, prefix);
    return same.find((r) => r.learned && r.hops[0]!.dev === dev && r.hops[0]!.gateway === gateway);
  }
  private drop(r: Route): void {
    const { routes, announcer } = this.ns;
    routes.fib6.table(RT_TABLE_MAIN).remove(r);
    routes.changed();
    announcer?.route(r, true);
  }
  /** Returns nothing when somebody else made such a route already. */
  private learn(dev: NetDevice, dst: Ip6, prefix: number, gateway: Ip6 | null, fields: Partial<Route>): Route | undefined {
    const { routes, announcer } = this.ns;
    const hop = { ...hopTo(dev, gateway), flags: dev.carrier ? 0 : RTNH_F_LINKDOWN };
    const r = makeRoute(dst, prefix, RT_TABLE_MAIN, RTN_UNICAST, { learned: true, hops: [hop], ...fields });
    const equal = routes.fib6.equal6(r);
    if (equal.some((o) => o.hops.some((h) => h.dev === dev && h.gateway === gateway)) || (gateway !== null && routes.isLocal(gateway))) return undefined;
    routes.fib6.table(RT_TABLE_MAIN).insert(r);
    routes.changed();
    announcer?.route(r, false, equal.length > 0 ? 'beside' : 'add');
    return r;
  }
  private lasts(r: Route, seconds: number): void {
    r.expires = seconds === FOREVER ? 0 : this.ns.kernel.now() + seconds * SECOND;
    this.ns.routes.watch(r);
  }

  /** The way to everywhere leads through a router. Returns false when that is known from somebody else. */
  private lead(dev: NetDevice, router: Ip6, life: number, pref: number): boolean {
    const metric = dev.conf6.ra_defrtr_metric;
    let r = this.known(dev, ANY6, 0, router);
    if (r && (life === 0 || r.priority !== metric)) {
      this.drop(r);
      r = undefined;
    }
    if (life === 0) return true;
    if (!r) {
      const expires = this.ns.kernel.now() + life * SECOND;
      r = this.learn(dev, ANY6, 0, router, { protocol: RTPROT_RA, priority: metric, pref, expires });
      if (!r) return false;
      this.ns.ip6.neighbours.get(dev, router).flags |= NTF_ROUTER;
    } else this.prefer(r, pref);
    this.lasts(r, life);
    return true;
  }
  private prefer(r: Route, pref: number): void {
    if (r.pref === pref) return;
    r.pref = pref;
    this.ns.routes.changed();
    this.ns.announcer?.route(r, false, 'replace');
  }
  private measure(r: Route | undefined, metric: number, v: number): void {
    if (r) (r.metrics ??= new Map()).set(metric, v);
  }

  /** It is no router any more. */
  resigned(dev: NetDevice, router: Ip6): void {
    const r = this.known(dev, ANY6, 0, router);
    if (r) this.drop(r);
  }
  /** We are a router now and know ourselves where to send packets. */
  retire(dev: NetDevice): void {
    if (this.believes(dev)) return;
    for (const r of this.ns.routes.fib6.table(RT_TABLE_MAIN).same(ANY6, 0).slice()) if (r.learned && r.protocol === RTPROT_RA && r.hops[0]!.dev === dev) this.drop(r);
  }

  // ---- advertisements

  advertised(p: Packet, dev: NetDevice, options: Option[]): void {
    const { buf: b, transport: at } = p;
    const src = p.src as Ip6;
    const { conf6: conf } = dev;
    if (!isLinkLocal6(src)) return;
    if (!this.believes(dev)) return this.meet(dev, src, options, SOURCE_MAC, true);
    const [hops, flags, life] = [b[at + 4]!, b[at + 5]!, get16(b, at + 6)];
    const own = dev.address6(src) !== undefined && conf.accept_ra_from_local === 0;
    const tooShort = (seconds: number): boolean => seconds !== 0 && seconds < conf.accept_ra_min_lft;
    const preference = preferenceOf(flags);
    if (conf.accept_ra_defrtr && !own && !tooShort(life)) {
      if (!this.lead(dev, src, life, conf.accept_ra_rtr_pref && preference !== 2 ? preference : 0)) return;
      if (hops !== 0 && hops >= conf.accept_ra_min_hop_limit) {
        conf.hop_limit = hops;
        this.measure(this.known(dev, ANY6, 0, src), RTAX_HOPLIMIT, hops);
      }
    }
    this.stopAsking(dev);
    const before = dev.flags6 & (DHCP_MANAGED | DHCP_OTHER);
    const dhcp = dhcpFlags(flags);
    let news = before !== dhcp;
    // Only what we asked for counts as an answer.
    dev.flags6 = (dev.flags6 & ~before) | dhcp | (dev.flags6 & ASKED_ROUTERS ? HEARD_ROUTER : 0);
    if (this.times(dev, get32(b, at + 8), get32(b, at + 12))) news = true;
    this.meet(dev, src, options, SOURCE_MAC, true);
    if (!own && conf.accept_ra_rtr_pref) {
      for (const o of options) if (o.type === ROUTE) this.named(dev, src, o.value, tooShort);
    }
    if (conf.accept_ra_pinfo) for (const o of options) if (o.type === PREFIX) this.prefix(dev, o.value, tooShort);
    const mtu = options.find((o) => o.type === MTU)?.value;
    if (mtu && conf.accept_ra_mtu && this.size(dev, src, get32(mtu, 2))) news = true;
    for (const o of options) if (FOR_PROGRAMS.includes(o.type)) this.ns.announcer?.routerOption(dev, src, o);
    if (news) this.ns.announcer?.inet6(dev);
    this.ns.routes.changed();
  }

  /** How long neighbours count as reachable, and how long to wait for their answers. */
  private times(dev: NetDevice, reachable: number, retransmit: number): boolean {
    const conf = dev.neigh6;
    const other = reachable !== 0 && Math.max(reachable, LEAST_REACHABLE) !== conf.base_reachable_time_ms;
    if (retransmit !== 0) conf.retrans_time_ms = Math.max(retransmit, LEAST_RETRANSMIT);
    if (other) conf.base_reachable_time_ms = Math.max(reachable, LEAST_REACHABLE);
    return other || retransmit !== 0;
  }

  /** Every packet that IPv6 sends has to fit. Returns whether the router said something new. */
  private size(dev: NetDevice, router: Ip6, mtu: number): boolean {
    const news = dev.routerMtu !== mtu;
    dev.routerMtu = mtu;
    if (mtu >= 1280 && mtu <= dev.mtu) {
      dev.conf6.mtu = mtu;
      this.measure(this.known(dev, ANY6, 0, router), RTAX_MTU, mtu);
    }
    return news;
  }

  /** A network that is best reached through this router, RFC 4191 2.3. */
  private named(dev: NetDevice, router: Ip6, o: Uint8Array, tooShort: (seconds: number) => boolean): void {
    const { conf6: conf } = dev;
    const length = o[0]!;
    const pref = preferenceOf(o[1]!);
    const life = get32(o, 2);
    if (length > 128 || o.length - 6 < Math.ceil(length / 64) * 8 || pref === 2 || tooShort(life)) return;
    if (length < conf.accept_ra_rt_info_min_plen || length > conf.accept_ra_rt_info_max_plen || (length === 0 && !conf.accept_ra_defrtr)) return;
    const whole = new Uint8Array(16);
    whole.set(o.subarray(6, 22));
    const dst = makeRoute(readIp6(whole, 0), length, 0, 0).dst as Ip6;
    let r = this.known(dev, dst, length, router);
    if (life === 0) {
      if (r) this.drop(r);
      return;
    }
    if (r) {
      r.pref = pref;
      this.ns.routes.changed();
    } else r = this.learn(dev, dst, length, router, { protocol: RTPROT_RA, priority: METRIC, pref });
    if (r) this.lasts(r, life);
  }

  /** A network of this link, RFC 4861 6.3.4, in which hosts may choose addresses. */
  private prefix(dev: NetDevice, o: Uint8Array, tooShort: (seconds: number) => boolean): void {
    if (o.length < 30) return;
    const length = o[0]!;
    const [valid, preferred, net] = [get32(o, 2), get32(o, 6), readIp6(o, 14)];
    if (length > 128 || isMulticast6(net) || isLinkLocal6(net) || preferred > valid || tooShort(valid)) return;
    const onLink = (o[1]! & 0x80) !== 0;
    // Some networks give every host a prefix of its own and want no addresses from the shared one, RFC 9762.
    const free = (o[1]! & 0x40) !== 0 && !((o[1]! & 0x10) !== 0 && dev.conf6.ra_honor_pio_pflag !== 0);
    if (onLink) this.near(dev, makeRoute(net, length, 0, 0).dst as Ip6, length, valid);
    if (free && dev.conf6.autoconf) {
      if (length !== 64) return;
      this.autoconf.choose(dev, net, valid, preferred);
    }
    this.ns.announcer?.routerPrefix(dev, net, length, o[1]!, valid, preferred);
  }
  private near(dev: NetDevice, net: Ip6, length: number, valid: number): void {
    const { fib6 } = this.ns.routes;
    // That of an address which ends counts as well.
    let r = this.known(dev, net, length, null) ?? fib6.table(RT_TABLE_MAIN).same(net, length).find((o) => o.expires !== 0 && o.hops[0]!.dev === dev && o.hops[0]!.gateway === null);
    if (r && valid === 0) return this.drop(r);
    if (valid === 0) return;
    r ??= this.learn(dev, net, length, null, { priority: 256, expires: valid === FOREVER ? 0 : this.ns.kernel.now() + valid * SECOND });
    if (r) this.lasts(r, valid);
  }

  // ---- redirects

  /** A router knows a better first step towards a destination, RFC 4861 8.3. */
  redirected(p: Packet, dev: NetDevice, options: Option[]): void {
    const { conf6: conf } = dev;
    const target = readIp6(p.buf, p.transport + 8);
    const dst = readIp6(p.buf, p.transport + 24);
    if (!isLinkLocal6(p.src as Ip6) || isMulticast6(dst) || (target !== dst && !isLinkLocal6(target))) return;
    if (conf.forwarding !== 0 || conf.accept_redirects === 0) return;
    const { routes } = this.ns;
    const path = routes.output(query(dst, { oif: dev.index }));
    if (typeof path === 'number') return;
    // Only the router that we use can tell us to use another one, or the one that the first sent us to.
    if (path.gateway !== p.src && !path.route?.hops.some((h) => h.dev === dev && h.gateway === p.src)) return;
    this.meet(dev, target, options, TARGET_MAC, target !== dst);
    // It got our packet, or it would not have told us.
    this.ns.ip6.neighbours.find(dev, p.src!)?.confirm();
    routes.lessons.redirect(path, target);
  }

  /** A packet leaves us by the device it came from, so its sender could have sent it there directly, RFC 4861 8.2. */
  redirect(p: Packet, path: Path): void {
    const { routes, ip6, kernel } = this.ns;
    const { dev } = path;
    const dst = p.dst as Ip6;
    const src = p.src as Ip6;
    const target = path.hop as Ip6;
    if (src === ANY6 || (target !== dst && !isLinkLocal6(target))) return;
    const back = routes.lookup(query(src, { oif: dev.index }));
    if (typeof back === 'number' || back.type !== RTN_UNICAST || back.hops[0]?.gateway !== null) return;
    const own = dev.addresses6.find((a) => isLinkLocal6(a.ip as Ip6) && !(a.flags & IFA_F_TENTATIVE));
    if (!own || !this.mayTell(dst, kernel.now()) || !this.mayTell(src, kernel.now())) return;
    const options: Option[] = [];
    const n = ip6.neighbours.find(dev, target);
    if (n?.mac && n.current() & NUD_VALID) options.push({ type: TARGET_MAC, value: n.mac });
    // As much of the packet as fits into the least that every link can carry.
    const room = 1280 - 40 - 40 - options.length * 8 - 8;
    p.flatten();
    const quoted = p.buf.subarray(p.net, p.net + (Math.min(p.end - p.net, room) & ~7));
    const value = new Uint8Array(6 + quoted.length);
    value.set(quoted, 6);
    options.push({ type: REDIRECTED_PACKET, value });
    ip6.discovery.send(dev, REDIRECT, own.ip as Ip6, src, [0, target, dst], options);
  }
  private mayTell(ip: Ip, now: number): boolean {
    let limit = this.told.get(ip);
    if (!limit) {
      if (this.told.size > 1024) this.told.clear();
      this.told.set(ip, (limit = new RateLimit(6)));
    }
    return limit.allow(now, SECOND);
  }

  // ---- choosing

  /** The best of several routers for the same: one that answers, and then the preferred one. RFC 4191 3.2. */
  choose(routes: Route[]): Route {
    let best = routes[0]!;
    let score = -1;
    const failed: Neighbour[] = [];
    for (const r of routes) {
      const { dev, gateway } = r.hops[0]!;
      const n = this.ns.ip6.neighbours.find(dev!, gateway!);
      const lost = n !== undefined && n.state === NUD_FAILED;
      if (lost) failed.push(n);
      const s = (lost ? 0 : 3) + (r.pref === 1 ? 2 : r.pref === 3 ? 0 : 1);
      if (s > score) {
        best = r;
        score = s;
      }
    }
    if (score >= 3) for (const n of failed) this.isBack(n);
    return best;
  }
  /** Ask now and then whether a router answers again, RFC 4191 3.5. */
  private isBack(n: Neighbour): void {
    const { kernel, ip6, routes } = this.ns;
    const now = kernel.now();
    let known = this.lost.get(n);
    if (!known) this.lost.set(n, (known = { asked: n.updated, waiting: false }));
    const next = Math.max(known.asked, n.updated) + n.dev.conf6.router_probe_interval * SECOND;
    if (now < next) {
      if (known.waiting) return;
      known.waiting = true;
      // Whoever has a route already looks for one again then.
      kernel.addTimer(next, () => {
        known.waiting = false;
        routes.changed();
      });
      return;
    }
    known.asked = now;
    kernel.post(() => {
      if (ip6.neighbours.find(n.dev, n.ip) === n && n.dev.up) ip6.discovery.ask(n, null);
    });
  }
}
