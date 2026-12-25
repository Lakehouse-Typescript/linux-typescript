/**
 * Interface addresses and the routes that come and go with them. Follows what
 * `ip addr` and `ip route show table all` show on a real system.
 */
import { EACCES, EADDRNOTAVAIL, EEXIST, EINVAL, fail } from '../kernel/errno.ts';
import {
  ANY6, BROADCAST4, formatIp, formatMac, inNetwork, interfaceId, isLinkLocal6, isMulticast, isMulticast6, isSiteLocal6, LOOPBACK4, LOOPBACK6, network,
} from './addr.ts';
import type { Ip, Ip4, Ip6 } from './addr.ts';
import { sha256 } from '../lib/sha256.ts';
import { fromBytes, toBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { get16 } from './checksum.ts';
import { ARPHRD_ETHER, ARPHRD_NONE, IFF_LOOPBACK, IFF_MULTICAST, IFF_NOARP } from './constants.ts';
import {
  IFA_F_DADFAILED, IFA_F_DEPRECATED, IFA_F_MANAGETEMPADDR, IFA_F_MCAUTOJOIN, IFA_F_NODAD, IFA_F_NOPREFIXROUTE, IFA_F_OPTIMISTIC, IFA_F_PERMANENT, IFA_F_SECONDARY, IFA_F_STABLE_PRIVACY,
  IFA_F_TENTATIVE, Loopback,
} from './device.ts';
import type { Address, NetDevice } from './device.ts';
import {
  hopTo, makeRoute, routesInOrder, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_SITE, RT_SCOPE_UNIVERSE, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST,
  RTN_UNICAST, RTNH_F_DEAD, RTNH_F_LINKDOWN,
} from './fib.ts';
import type { Route } from './fib.ts';
import { ALL_HOSTS } from './igmp.ts';
import type { NetNamespace } from './namespace.ts';
import { broadcastOf } from './routing.ts';
import { LazyTimer } from './timer.ts';

// Origins of automatic addresses, IFAPROT_*.
const FROM_LOOPBACK = 1;
export const FROM_ROUTER = 2;
const FROM_LINK = 3;

/** fe80::/64. */
const LINK: ByteString = `\xfe\x80${'\0'.repeat(6)}`;
// How automatic addresses are made, addr_gen_mode.
const FROM_MAC = 0;
const NONE = 1;
const STABLE = 2;
const RANDOM = 3;

/** The address itself says how far it reaches. */
function scopeOf(ip: Ip6): number {
  if (isMulticast6(ip)) return [RT_SCOPE_UNIVERSE, RT_SCOPE_HOST, RT_SCOPE_LINK, 0, 0, RT_SCOPE_SITE][ip.charCodeAt(1) & 15] ?? RT_SCOPE_UNIVERSE;
  if (ip === LOOPBACK6) return RT_SCOPE_HOST;
  return isLinkLocal6(ip) ? RT_SCOPE_LINK : isSiteLocal6(ip) ? RT_SCOPE_SITE : RT_SCOPE_UNIVERSE;
}

export function makeAddress(ns: NetNamespace, ip: Ip, prefix: number, fields: Partial<Address> = {}): Address {
  const now = ns.kernel.now();
  const a: Address = {
    ip, prefix, peer: ip, broadcast: null, scope: RT_SCOPE_UNIVERSE, label: '', flags: IFA_F_PERMANENT, validUntil: Infinity,
    preferredUntil: Infinity, created: now, updated: now, origin: 0, metric: 0, ...fields,
  };
  if (a.preferredUntil <= now) a.flags |= IFA_F_DEPRECATED;
  return a;
}

export class Addresses {
  private readonly ns: NetNamespace;
  /** Addresses whose solicited-node group was joined. */
  private readonly solicited = new WeakSet<Address>();
  /** Addresses that packets can be sent to. */
  private readonly serving = new WeakSet<Address>();
  /** Addresses that we are asking others about. */
  private readonly checks = new Map<Address, object>();
  /** How many before an automatic address turned out to belong to someone else. */
  private readonly attempts = new WeakMap<Address, number>();
  /** Those of addresses that get old. */
  private readonly ends = new WeakMap<Address, LazyTimer>();
  private readonly allHosts = new WeakSet<NetDevice>();
  /** How many groups of routers a device is in. */
  private readonly routing = new WeakMap<NetDevice, number>();
  /** Devices whose groups are not heard of at the moment. */
  readonly quiet = new WeakSet<NetDevice>();

  /** Checks that wait until other work is done, see `together`. */
  private postponed: Map<Address, () => void> | null = null;

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  private joinSolicited(dev: NetDevice, a: Address): void {
    if (dev.flags & (IFF_LOOPBACK | IFF_NOARP) || this.solicited.has(a)) return;
    this.solicited.add(a);
    this.ns.ip6.joinSolicited(dev, a.ip as Ip6);
  }
  private leaveSolicited(dev: NetDevice, a: Address): void {
    if (this.solicited.delete(a)) this.ns.ip6.leaveSolicited(dev, a.ip as Ip6);
  }

  private install(r: Route): void {
    const table = this.ns.routes.fib4.table(r.table);
    const twin = table.same(r.dst, r.prefix).some(
      (o) => o.type === r.type && o.priority === r.priority && o.hops[0]?.dev === r.hops[0]?.dev && o.protocol === r.protocol,
    );
    if (twin) return;
    table.insert(r);
    this.ns.routes.changed();
    this.ns.announcer?.route(r, false);
  }
  private uninstall(match: (r: Route) => boolean, told: (r: Route) => boolean = () => true): void {
    // First how to reach others, then who we are.
    const order = (r: Route): number => (r.type === RTN_LOCAL ? 2 : r.type === RTN_BROADCAST ? 1 : 0);
    const gone = this.ns.routes.fib4.purge(match).sort((a, b) => order(a) - order(b));
    for (const r of gone) if (told(r)) this.ns.announcer?.route(r, true);
    this.ns.routes.changed();
  }
  private linkFlags(dev: NetDevice): number {
    return dev.carrier ? 0 : RTNH_F_LINKDOWN;
  }

  // ---- IPv4

  add4(dev: NetDevice, a: Address): void {
    const ip = a.ip as Ip4;
    // Accepted, but without any effect.
    if (ip === 0) return;
    const list = dev.addresses4;
    a.label ||= dev.name;
    const twin = list.find((o) => o.prefix === a.prefix && inNetwork(a.peer, o.peer, o.prefix) && !(o.flags & IFA_F_SECONDARY));
    if (list.some((o) => o.ip === ip && o.prefix === a.prefix && inNetwork(o.peer, a.peer, a.prefix))) fail(EEXIST);
    let at = list.length;
    if (twin) a.flags |= IFA_F_SECONDARY;
    else {
      a.flags &= ~IFA_F_SECONDARY;
      // Primary addresses come first, narrow scopes before wide ones.
      at = list.findIndex((o) => o.flags & IFA_F_SECONDARY || o.scope < a.scope);
      if (at < 0) at = list.length;
    }
    list.splice(at, 0, a);
    this.ns.announcer?.address(dev, a, false);
    this.route4(dev, a);
    if (dev.up) this.revive(dev, false);
    this.expire(dev, a);
  }

  private route4(dev: NetDevice, a: Address): void {
    const ip = a.ip as Ip4;
    const primary = a.flags & IFA_F_SECONDARY ? dev.addresses4.find((o) => !(o.flags & IFA_F_SECONDARY) && o.prefix === a.prefix && inNetwork(ip, o.ip, o.prefix)) : a;
    const src = (primary ?? a).ip;
    this.install(makeRoute(ip, 32, RT_TABLE_LOCAL, RTN_LOCAL, { scope: RT_SCOPE_HOST, prefsrc: src, hops: [hopTo(dev)] }));
    if (!dev.up) return;
    const flags = this.linkFlags(dev);
    const link = (dst: Ip, prefix: number, table: number, type: number, scope: number, priority = 0): void =>
      this.install(makeRoute(dst, prefix, table, type, { scope, prefsrc: src, priority, hops: [{ ...hopTo(dev), flags }] }));
    if (a.broadcast !== null && a.broadcast !== BROADCAST4 && a.broadcast !== ip) link(a.broadcast, 32, RT_TABLE_LOCAL, RTN_BROADCAST, RT_SCOPE_LINK);
    if (a.flags & IFA_F_SECONDARY) return;
    const net = network(a.peer, a.prefix);
    if (a.prefix < 32 || a.peer !== ip) {
      if (dev.flags & IFF_LOOPBACK) link(net, a.prefix, RT_TABLE_LOCAL, RTN_LOCAL, RT_SCOPE_HOST);
      else if (!(a.flags & IFA_F_NOPREFIXROUTE)) link(net, a.prefix, RT_TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, a.metric);
    }
    if (a.prefix < 31) link(broadcastOf(a.peer as Ip4, a.prefix), 32, RT_TABLE_LOCAL, RTN_BROADCAST, RT_SCOPE_LINK);
  }

  remove4(dev: NetDevice, a: Address): void {
    this.ns.filter?.forget(dev);
    const list = dev.addresses4;
    const gone = [a];
    if (!(a.flags & IFA_F_SECONDARY)) {
      const dependents = list.filter((o) => o.flags & IFA_F_SECONDARY && o.prefix === a.prefix && inNetwork(o.ip, a.ip, a.prefix));
      if (dev.conf4.promote_secondaries || this.ns.sysctl.all4.promote_secondaries) {
        if (dependents[0]) dependents[0].flags &= ~IFA_F_SECONDARY;
      } else gone.unshift(...dependents);
    }
    for (const g of gone) this.strike4(dev, g);
    if (list.length === 0) {
      // Without an address the device has no part in IPv4 any more.
      this.dropRoutes4(dev, true);
      this.ns.ip4.neighbours.flush(dev, 'everything');
      return;
    }
    // What the removed address shared with others has to come back.
    for (const o of list) this.route4(dev, o);
  }

  /** Take one address away, with all that depends on it. */
  private strike4(dev: NetDevice, a: Address): void {
    dev.addresses4.splice(dev.addresses4.indexOf(a), 1);
    this.ns.announcer?.address(dev, a, true);
    const own = (r: Route): boolean => r.protocol === 2 && r.hops[0]?.dev === dev;
    const self = (r: Route): boolean => r.type === RTN_LOCAL && r.prefix === 32 && r.dst === a.ip;
    // The addresses that depend on this one tell about themselves.
    this.uninstall((r) => own(r) && (r.prefsrc === a.ip || self(r)), (r) => r.type !== RTN_LOCAL || r.prefix < 32 || self(r));
    // Routes that name a lost address as their source do not outlive it, at least in the main table.
    this.uninstall((r) => r.table === RT_TABLE_MAIN && r.prefsrc === a.ip);
  }

  // ---- IPv6

  /** The MTU is large enough, RFC 8200 5, and nobody switched IPv6 off. */
  enabled6(dev: NetDevice): boolean {
    return dev.conf6.disable_ipv6 === 0 && dev.inet6;
  }
  /** Whether others may use the address to reach us. */
  serves(a: Address): boolean {
    return this.serving.has(a);
  }

  /** `quiet`: nobody hears of the address before it is ready for use. `routed`: its network is on this link. */
  add6(dev: NetDevice, a: Address, { quiet = false, routed = true } = {}): void {
    const ip = a.ip as Ip6;
    const scope = scopeOf(ip);
    if (ip === ANY6 || (isMulticast(ip) && !(a.flags & IFA_F_MCAUTOJOIN))) fail(EADDRNOTAVAIL);
    if (scope === RT_SCOPE_HOST && !(dev.flags & IFF_LOOPBACK)) fail(EADDRNOTAVAIL);
    if (dev.address6(ip)) fail(EEXIST);
    if (!this.enabled6(dev)) fail(dev.inet6 ? EACCES : EINVAL);
    a.scope = scope;
    if (!(a.flags & IFA_F_NODAD)) {
      a.flags |= IFA_F_TENTATIVE;
      if (quiet && this.optimistic(dev)) a.flags |= IFA_F_OPTIMISTIC;
    }
    // The latest one comes first and is preferred.
    dev.addresses6.unshift(a);
    dev.addresses6.sort((x, y) => x.scope - y.scope);
    if (dev.up && a.origin !== FROM_LOOPBACK) {
      this.groupRoute(dev);
      if (routed) this.prefixRoute(dev, a);
    }
    this.joinSolicited(dev, a);
    const later = quiet || (a.flags & IFA_F_OPTIMISTIC) !== 0;
    if (!later) this.ns.announcer?.address(dev, a, false);
    if (a.flags & (IFA_F_NODAD | IFA_F_OPTIMISTIC)) this.serve(dev, a);
    if (a.flags & IFA_F_NODAD) this.peerRoute(dev, a);
    this.check(dev, a);
    if (a.flags & IFA_F_NODAD && dev.running) this.ns.ip6.routers.linkLocalReady(dev, a);
    this.expire(dev, a);
    if (a.flags & IFA_F_MANAGETEMPADDR) this.ns.ip6.routers.autoconf.follow(dev, a);
  }
  /** RFC 4429: the address is used while we still ask whether anybody else has it. */
  optimistic(dev: NetDevice): boolean {
    const all = this.ns.sysctl.all6;
    return (dev.conf6.optimistic_dad | all.optimistic_dad) !== 0 && (dev.conf6.forwarding | all.forwarding) === 0;
  }

  /** Add one of our own routes, unless there is one like it. */
  add(r: Route): void {
    const fib = this.ns.routes.fib6;
    if (fib.equal6(r).some((o) => o.hops[0]?.dev === r.hops[0]?.dev && o.hops[0]?.gateway == null)) return;
    const news = fib.add6(r, { create: true, exclusive: false, replace: false, append: false });
    this.ns.routes.changed();
    this.ns.announcer?.route(news.told, false, news.how);
  }
  private drop(r: Route | undefined): void {
    if (!r || !this.ns.routes.fib6.tables.get(r.table)?.remove(r)) return;
    this.ns.routes.changed();
    this.ns.announcer?.route(r, true);
  }
  /** The first route that leads straight to a network, or the one with a given metric. */
  private find(dev: NetDevice, table: number, ip: Ip, prefix: number, metric?: number): Route | undefined {
    const fits = (r: Route): boolean => (metric === undefined || r.priority === metric) && r.hops[0]?.dev === dev && r.hops[0].gateway === null;
    return this.ns.routes.fib6.tables.get(table)?.same(ip, prefix).find(fits);
  }
  private groupRoute(dev: NetDevice): void {
    if (dev instanceof Loopback) return;
    this.add(makeRoute(`\xff${ANY6.slice(1)}`, 8, RT_TABLE_LOCAL, RTN_MULTICAST, { priority: 256, hops: [{ ...hopTo(dev), flags: this.linkFlags(dev) }] }));
  }

  private wayTo(dev: NetDevice, ip: Ip, prefix: number, a: Address): void {
    const priority = a.metric || 256;
    const old = this.find(dev, RT_TABLE_MAIN, ip, prefix, priority);
    const expires = a.validUntil === Infinity ? 0 : a.validUntil;
    // What is there forever does not begin to end because of a newcomer.
    if (!old) return this.add(makeRoute(ip, prefix, RT_TABLE_MAIN, RTN_UNICAST, { priority, expires, hops: [{ ...hopTo(dev), flags: this.linkFlags(dev) }] }));
    if (expires === 0) old.learned = false;
    if (old.expires !== 0) old.expires = expires;
  }
  /** The way to those who share a network with an address. */
  private prefixRoute(dev: NetDevice, a: Address): void {
    if (!(a.flags & IFA_F_NOPREFIXROUTE)) this.wayTo(dev, a.ip, a.prefix, a);
  }
  /** The way to the other end of the line. It comes when our own address is ready. */
  private peerRoute(dev: NetDevice, a: Address): void {
    if (a.peer !== a.ip && dev.up) this.wayTo(dev, a.peer, 128, a);
  }
  /** Others in the same network may still need the route. */
  private dropPrefixRoute(dev: NetDevice, a: Address, lasting = (a.flags & IFA_F_PERMANENT) !== 0): void {
    const old = this.find(dev, RT_TABLE_MAIN, a.ip, a.prefix);
    if (!old) return;
    const others = dev.addresses6.filter((o) => o !== a && o.prefix === a.prefix && inNetwork(o.ip, a.ip, a.prefix));
    if (others.length === 0) return this.drop(old);
    // The route was never there because of an address that ends anyway.
    if (!lasting) return;
    const last = Math.max(...others.map((o) => o.validUntil));
    old.expires = last === Infinity ? 0 : last;
  }

  /** From now on packets to the address are for us. */
  private serve(dev: NetDevice, a: Address): void {
    if (this.serving.has(a)) return;
    this.serving.add(a);
    this.add(makeRoute(a.ip, 128, RT_TABLE_LOCAL, RTN_LOCAL, { hops: [hopTo(dev)] }));
    this.ns.anycast.addressCame(dev, a);
  }
  private ready(dev: NetDevice, a: Address): void {
    a.flags &= ~(IFA_F_TENTATIVE | IFA_F_OPTIMISTIC);
    this.ns.routes.changed();
    this.ns.announcer?.address(dev, a, false);
    this.serve(dev, a);
    this.peerRoute(dev, a);
    if (dev.conf6.ndisc_notify || this.ns.sysctl.all6.ndisc_notify) this.ns.ip6.advertise(dev, a.ip as Ip6, null, null, true);
    this.ns.ip6.routers.linkLocalReady(dev, a);
    this.ns.ip6.routers.autoconf.ready(dev, a);
  }

  /** Do everything else first, and only then make addresses ready that need no check. */
  private together(work: () => void): void {
    if (this.postponed) return work();
    const list = (this.postponed = new Map<Address, () => void>());
    try {
      work();
    } finally {
      this.postponed = null;
    }
    for (const f of list.values()) f();
  }

  /** RFC 4862 5.4: ask whether someone else has the address before using it. */
  private check(dev: NetDevice, a: Address): void {
    if (this.postponed && a.origin !== FROM_LOOPBACK) {
      this.postponed.set(a, () => {
        if (dev.addresses6.includes(a)) this.check(dev, a);
      });
      return;
    }
    if (!(a.flags & IFA_F_TENTATIVE) && !this.serving.has(a) && dev.up) {
      // It was kept while the device was down.
      this.ns.announcer?.address(dev, a, false);
      this.serve(dev, a);
    }
    if (!(a.flags & IFA_F_TENTATIVE) || a.flags & IFA_F_DADFAILED) return;
    const { kernel, ip6, sysctl } = this.ns;
    const conf = dev.conf6;
    if (dev.flags & (IFF_LOOPBACK | IFF_NOARP) || !dev.framed || Math.max(conf.accept_dad, sysctl.all6.accept_dad) < 1) return this.ready(dev, a);
    if (!dev.running || this.checks.has(a)) return;
    const run = {};
    this.checks.set(a, run);
    let left = conf.dad_transmits;
    const step = (): void => {
      if (this.checks.get(a) !== run) return;
      if (left-- > 0) {
        ip6.discovery.probe(dev, a);
        kernel.addTimer(kernel.now() + dev.neigh6.retrans_time_ms * 1e6, step);
        return;
      }
      this.checks.delete(a);
      this.ready(dev, a);
    };
    // Machines that were switched on together do not all ask at once.
    const wait = Math.max(0, conf.router_solicitation_delay) * (get16(kernel.random(2), 0) / 65536);
    const pause = (this.attempts.get(a) ?? 0) > 0 ? sysctl.idgen_delay : 0;
    kernel.addTimer(kernel.now() + (pause + wait) * 1e9, step);
  }
  /** `mac`: who has the address already. */
  duplicateFound(dev: NetDevice, a: Address, mac: Uint8Array | null): void {
    const { kernel, announcer, sysctl, ip6 } = this.ns;
    const conf = dev.conf6;
    let again = 0;
    this.checks.delete(a);
    a.flags |= IFA_F_DADFAILED;
    kernel.log(6, `IPv6: ${dev.name}: IPv6 duplicate address ${formatIp(a.ip)} ${mac ? `used by ${formatMac(mac)} ` : ''}detected!`);
    if (a.flags & IFA_F_STABLE_PRIVACY) {
      const tries = (this.attempts.get(a) ?? 0) + 1;
      if (tries <= sysctl.idgen_retries) {
        kernel.log(6, `IPv6: ${dev.name}: generating new stable privacy address because of DAD conflict`);
        again = tries;
      } else kernel.log(6, `IPv6: ${dev.name}: privacy stable address generation failed because of DAD conflicts!`);
    }
    if (ip6.routers.autoconf.taken(dev, a)) return;
    // What was to stay for ever stays, so that everybody can see what happened.
    if (a.flags & IFA_F_PERMANENT) announcer?.address(dev, a, false);
    else this.remove6(dev, a);
    if (again > 0) this.another(dev, a, again);
    // Two machines with the same hardware address would only disturb each other.
    if (Math.max(conf.accept_dad, sysctl.all6.accept_dad) > 1 && a.ip === LINK + (interfaceId(dev.address) ?? '')) {
      kernel.log(6, `IPv6: ${dev.name}: IPv6 being disabled!`);
      this.switch6([dev], 1);
    }
  }

  /** The next automatic address after one that was taken. */
  private another(dev: NetDevice, a: Address, attempt: number): void {
    if (!dev.running || !this.enabled6(dev)) return;
    const net = (a.ip as Ip6).slice(0, 8);
    const own = this.interfacePart(dev, net, attempt);
    if (own === null || dev.address6(net + own)) return;
    const flags = a.flags & ~(IFA_F_TENTATIVE | IFA_F_DADFAILED | IFA_F_OPTIMISTIC);
    const next = makeAddress(this.ns, net + own, a.prefix, { flags, validUntil: a.validUntil, preferredUntil: a.preferredUntil });
    this.attempts.set(next, attempt);
    this.add6(dev, next, { quiet: true, routed: false });
  }

  remove6(dev: NetDevice, a: Address): void {
    this.ns.filter?.forget(dev);
    this.ns.ip6.routers.autoconf.end(dev, a);
    dev.addresses6.splice(dev.addresses6.indexOf(a), 1);
    this.ns.announcer?.address(dev, a, true);
    this.retire(dev, a);
    if (isMulticast(a.ip)) this.ns.ip6.mld.leave(dev, a.ip);
    if (a.peer !== a.ip) this.drop(this.find(dev, RT_TABLE_MAIN, a.peer, 128));
    this.drop(this.find(dev, RT_TABLE_LOCAL, a.ip, 128, 0));
    if (!(a.flags & IFA_F_NOPREFIXROUTE)) this.dropPrefixRoute(dev, a);
    this.forgetSource(a.ip);
  }
  /** Everything but the routes. */
  private retire(dev: NetDevice, a: Address): void {
    this.checks.delete(a);
    if (this.serving.delete(a)) this.ns.anycast.addressWent(dev, a);
    this.leaveSolicited(dev, a);
    this.ends.get(a)?.stop();
    this.ns.ip6.routers.autoconf.ended(a);
  }
  /** Routes that name a lost address as their source go on without it. */
  private forgetSource(ip: Ip): void {
    if ([...this.ns.devices.values()].some((d) => d.address6(ip as Ip6))) return;
    for (const r of this.ns.routes.fib6.all()) if (r.prefsrc === ip) r.prefsrc = null;
  }

  /** New lifetimes, flags, another peer or a new price for an address that exists. What was not given stays. */
  refresh6(dev: NetDevice, old: Address, a: Address): void {
    const had = (old.flags & (IFA_F_PERMANENT | IFA_F_NOPREFIXROUTE)) === IFA_F_PERMANENT;
    const lost = a.peer !== a.ip && a.peer !== old.peer && old.peer !== old.ip ? old.peer : null;
    const { validUntil, preferredUntil } = a;
    const kept = IFA_F_TENTATIVE | IFA_F_DADFAILED | IFA_F_OPTIMISTIC | IFA_F_STABLE_PRIVACY;
    Object.assign(old, { validUntil, preferredUntil, updated: this.ns.kernel.now(), flags: (old.flags & kept) | a.flags });
    if (a.metric !== 0) old.metric = a.metric;
    if (a.peer !== a.ip) old.peer = a.peer;
    if (a.origin !== 0) old.origin = a.origin;
    if (!(old.flags & IFA_F_TENTATIVE)) this.ns.announcer?.address(dev, old, false);
    if (dev.up) {
      if (lost !== null) this.drop(this.find(dev, RT_TABLE_MAIN, lost, old.prefix));
      if (!(old.flags & IFA_F_NOPREFIXROUTE)) for (const ip of new Set([old.ip, old.peer])) this.redirect(dev, ip, old, had);
      else if (had) this.dropPrefixRoute(dev, old, true);
    }
    this.expire(dev, old);
    this.ns.ip6.routers.autoconf.follow(dev, old);
  }
  private redirect(dev: NetDevice, ip: Ip, a: Address, had: boolean): void {
    const metric = a.metric || 256;
    const first = this.find(dev, RT_TABLE_MAIN, ip, a.prefix);
    if (had && first && first.priority !== metric) this.drop(first);
    const now = this.find(dev, RT_TABLE_MAIN, ip, a.prefix, metric);
    if (had && now) now.expires = a.validUntil === Infinity ? 0 : a.validUntil;
    else this.wayTo(dev, ip, a.prefix, a);
  }

  /** The device can carry IPv6 from now on. */
  open6(dev: NetDevice): void {
    dev.inet6 = true;
    this.ns.announcer?.inet6Exists(dev, true);
    this.ns.ip6.joinAllNodes(dev);
    // Whoever starts as a router only listens to those of its own link.
    if (dev.conf6.forwarding !== 0) this.routerGroups(dev, true, 1);
  }
  /** All addresses go at once, and then the routes. */
  private close6(dev: NetDevice, down: boolean): void {
    const keep = down && (this.ns.sysctl.all6.keep_addr_on_down | dev.conf6.keep_addr_on_down) !== 0;
    const stays = (a: Address): boolean => keep && (a.flags & IFA_F_PERMANENT) !== 0 && a.scope < RT_SCOPE_LINK;
    const all = dev.addresses6.slice();
    dev.addresses6.splice(0, all.length, ...all.filter(stays));
    for (const a of all) {
      if (!stays(a)) this.ns.announcer?.address(dev, a, true);
      else if (!(a.flags & IFA_F_NODAD)) a.flags |= IFA_F_TENTATIVE;
      this.serving.delete(a);
      this.retire(dev, a);
    }
    dev.ready6 = false;
    this.ns.ip6.routers.forget(dev);
    this.dropRoutes6(dev, down);
    this.ns.anycast.forget(dev);
    this.quiet.add(dev);
    for (const a of all) if (!stays(a)) this.forgetSource(a.ip);
  }
  private dropRoutes6(dev: NetDevice, down: boolean): void {
    const { routes } = this.ns;
    const gone: Route[] = [];
    for (const table of routes.fib6.listed()) {
      for (const r of routesInOrder(table)) {
        const mine = r.hops.filter((h) => h.dev === dev);
        if (mine.length === 0) continue;
        const rest = r.hops.filter((h) => h.dev !== dev);
        if (r.hops.length === 1 || rest.length === 0 || (down && rest.every((h) => h.flags & RTNH_F_DEAD))) {
          table.remove(r);
          for (const h of r.hops) gone.push({ ...r, hops: [{ ...h }] });
        } else if (down) for (const h of mine) h.flags |= RTNH_F_DEAD | RTNH_F_LINKDOWN;
        else {
          r.hops = rest;
          for (const h of mine) gone.push({ ...r, hops: [h] });
        }
      }
      routes.fib6.dropEmpty(table.id);
    }
    routes.changed();
    for (const r of gone) this.ns.announcer?.route(r, true);
  }

  /** The disable_ipv6 setting of one or more devices. */
  switch6(devs: NetDevice[], v: number): void {
    this.together(() => {
      for (const dev of devs) {
        const was = dev.conf6.disable_ipv6;
        dev.conf6.disable_ipv6 = v;
        if ((was === 0) === (v === 0) || !dev.inet6) continue;
        if (v !== 0) this.close6(dev, false);
        else if (dev.up) this.up6(dev);
      }
    });
  }
  /** The MTU changed. Below 1280 bytes there is no IPv6, and when it comes back nothing of the old one is left. */
  sizeChanged(dev: NetDevice): void {
    const can = dev.mtu >= 1280;
    if (can === dev.inet6) return;
    if (can) {
      dev.takeDefaults6(this.ns);
      this.open6(dev);
      if (dev.up) this.up6(dev);
      return;
    }
    this.close6(dev, false);
    this.leave6(dev);
  }
  private leave6(dev: NetDevice): void {
    if (!dev.inet6) return;
    this.routerGroups(dev, false);
    this.ns.ip6.leaveAllNodes(dev);
    dev.inet6 = false;
    this.ns.announcer?.inet6Exists(dev, false);
  }

  // ---- both

  remove(dev: NetDevice, a: Address): void {
    if (typeof a.ip === 'number') this.remove4(dev, a);
    else this.remove6(dev, a);
  }

  /** Addresses with a lifetime are used less and less, and then go away by themselves. */
  expire(dev: NetDevice, a: Address): void {
    const { kernel } = this.ns;
    let timer = this.ends.get(a);
    const soon = a.flags & IFA_F_DEPRECATED ? a.validUntil : Math.min(a.preferredUntil, a.validUntil);
    if (soon === Infinity) return timer?.stop();
    if (timer) return timer.set(soon);
    timer = new LazyTimer(kernel, () => {
      if (dev.dead || dev.ns !== this.ns || !(dev.addresses4.includes(a) || dev.addresses6.includes(a))) return;
      const now = kernel.now();
      if (a.validUntil <= now) return this.remove(dev, a);
      if (a.preferredUntil <= now && !(a.flags & IFA_F_DEPRECATED)) {
        a.flags |= IFA_F_DEPRECATED;
        this.ns.announcer?.address(dev, a, false);
      }
      this.expire(dev, a);
    });
    this.ends.set(a, timer);
    timer.set(soon);
  }

  /** The device was switched on. */
  up(dev: NetDevice): void {
    if (dev instanceof Loopback) {
      if (!dev.addresses4.some((a) => a.ip === LOOPBACK4)) {
        this.add4(dev, makeAddress(this.ns, LOOPBACK4, 8, { scope: RT_SCOPE_HOST }));
      }
    }
    for (const a of dev.addresses4) this.route4(dev, a);
    if (dev.addresses4.length > 0) this.revive(dev, false);
    if (!this.allHosts.has(dev)) {
      this.allHosts.add(dev);
      this.ns.ip4.igmp.join(dev, ALL_HOSTS);
    }
    this.ns.ip4.igmp.linkReady(dev);
    if (this.enabled6(dev)) this.up6(dev);
  }
  private up6(dev: NetDevice): void {
    this.quiet.delete(dev);
    dev.conf6.mtu = dev.mtu;
    this.together(() => {
      if (dev instanceof Loopback && !dev.address6(LOOPBACK6)) {
        this.add6(dev, makeAddress(this.ns, LOOPBACK6, 128, { origin: FROM_LOOPBACK }), { quiet: true });
      }
      this.revive(dev, true);
      for (const a of dev.addresses6) {
        if (a.origin !== FROM_LOOPBACK) this.prefixRoute(dev, a);
        this.joinSolicited(dev, a);
        this.check(dev, a);
      }
      this.ns.ip6.mld.linkReady(dev);
      if (dev.running) this.linkReady(dev);
    });
  }

  /** Routers listen to groups of their own. */
  routerGroups(dev: NetDevice, on: boolean, groups = 3): void {
    const now = this.routing.get(dev);
    if ((now !== undefined) === on || (on && !(dev.flags & IFF_MULTICAST))) return;
    if (now === undefined) {
      this.routing.set(dev, groups);
      this.ns.ip6.joinRouters(dev, groups);
    } else {
      this.routing.delete(dev);
      this.ns.ip6.leaveRouters(dev, now);
    }
  }

  /** There is a carrier now, so IPv6 can start talking. */
  linkReady(dev: NetDevice): void {
    if (!this.enabled6(dev)) return;
    if (!dev.ready6) {
      dev.ready6 = true;
      // Without a hardware address, a random number has to do.
      if (dev.type === ARPHRD_NONE && dev.conf6.addr_gen_mode === FROM_MAC) dev.conf6.addr_gen_mode = RANDOM;
      if (!(dev instanceof Loopback)) {
        this.groupRoute(dev);
        this.addLinkLocal(dev);
      }
      this.ns.announcer?.inet6(dev);
    }
    for (const a of dev.addresses6.slice()) this.check(dev, a);
  }
  /** Every interface gets an address for its link by itself, RFC 4862 5.3. */
  private addLinkLocal(dev: NetDevice, attempt = 0): void {
    if ((dev.type !== ARPHRD_ETHER && dev.type !== ARPHRD_NONE) || dev.master) return;
    const own = this.interfacePart(dev, LINK, attempt);
    if (own === null || dev.address6(LINK + own)) return;
    const flags = IFA_F_PERMANENT | (dev.conf6.addr_gen_mode >= STABLE ? IFA_F_STABLE_PRIVACY : 0);
    const a = makeAddress(this.ns, LINK + own, 64, { origin: FROM_LINK, flags });
    this.attempts.set(a, attempt);
    this.add6(dev, a, { quiet: true });
  }
  /** The second half of an automatic address, or null if the device makes none. */
  interfacePart(dev: NetDevice, net: ByteString, attempt = 0): ByteString | null {
    const { conf6: conf } = dev;
    if (conf.addr_gen_mode === FROM_MAC) return dev.type === ARPHRD_NONE ? null : interfaceId(dev.address);
    if (conf.addr_gen_mode === NONE) return null;
    if (conf.addr_gen_mode === RANDOM && conf.stable_secret === null) conf.stable_secret = fromBytes(this.ns.kernel.random(16));
    if (conf.stable_secret === null) return null;
    // RFC 7217: the same in the same network, and unrelated to those in others.
    const digest = sha256(toBytes(net + fromBytes(dev.address) + String.fromCharCode(attempt) + conf.stable_secret));
    return fromBytes(digest.subarray(0, 8));
  }

  /** Another kind of addresses is wanted. Those that are there stay. */
  generatorChanged(dev: NetDevice, before: number): void {
    if (dev.conf6.addr_gen_mode !== before && dev.ready6 && !(dev instanceof Loopback)) this.addLinkLocal(dev);
  }

  /** The device was switched off. IPv4 addresses stay, IPv6 addresses go. */
  down(dev: NetDevice): void {
    this.close6(dev, true);
    if (this.allHosts.delete(dev)) this.ns.ip4.igmp.leave(dev, ALL_HOSTS);
    this.dropRoutes4(dev, false);
  }
  /** The device leaves this namespace. */
  forget(dev: NetDevice): void {
    this.ns.filter?.forget(dev);
    for (const a of dev.addresses4.slice()) this.strike4(dev, a);
    this.close6(dev, false);
    this.leave6(dev);
    this.dropRoutes4(dev, true);
  }

  private dropRoutes4(dev: NetDevice, all: boolean): void {
    const fib = this.ns.routes.fib4;
    const uses = (r: Route): boolean => r.hops.some((h) => h.dev === dev);
    // A route with several next hops survives as long as one of them does.
    for (const r of fib.all()) if (r.hops.length > 1 && uses(r)) for (const h of r.hops) if (h.dev === dev) h.flags |= RTNH_F_DEAD | RTNH_F_LINKDOWN;
    // What leads to this machine itself does not need the link.
    const stays = (r: Route): boolean => !all && r.scope === RT_SCOPE_HOST;
    // Nobody is told about these on a real system. Listeners are expected to see that the link went down.
    fib.purge((r) => uses(r) && !stays(r) && r.hops.every((h) => h.dev === dev || (h.flags & RTNH_F_DEAD) !== 0));
    this.ns.routes.changed();
  }

  /** Next hops at this device that were given up can be used again. */
  private revive(dev: NetDevice, v6: boolean): void {
    for (const r of this.ns.routes.fib(v6 ? 10 : 2).all()) {
      for (const h of r.hops) if (h.dev === dev && h.flags & RTNH_F_DEAD) h.flags = (h.flags & ~(RTNH_F_DEAD | RTNH_F_LINKDOWN)) | this.linkFlags(dev);
    }
    this.ns.routes.changed();
  }

  /** The carrier came or went. */
  carrier(dev: NetDevice): void {
    for (const v6 of [false, true]) {
      for (const r of this.ns.routes.fib(v6 ? 10 : 2).all()) {
        if (r.type === RTN_LOCAL) continue;
        for (const h of r.hops) {
          if (h.dev !== dev) continue;
          if (dev.carrier) h.flags &= ~RTNH_F_LINKDOWN;
          else h.flags |= RTNH_F_LINKDOWN;
        }
      }
    }
    this.ns.routes.changed();
    this.ns.ip4.igmp.linkReady(dev);
    this.ns.ip6.mld.linkReady(dev);
    if (dev.running) this.linkReady(dev);
  }
}
