/**
 * Interface addresses and the routes that come and go with them. Follows what
 * `ip addr` and `ip route show table all` show on a real system.
 */
import { EADDRNOTAVAIL, EEXIST, EINVAL, fail } from '../kernel/errno.ts';
import {
  ANY6, BROADCAST4, inNetwork, ipBits, isLinkLocal6, isMulticast, linkLocalFor, LOOPBACK4, LOOPBACK6, multicastMac, network,
} from './addr.ts';
import type { Ip, Ip4, Ip6 } from './addr.ts';
import { ARPHRD_ETHER, IFF_LOOPBACK, IFF_NOARP } from './constants.ts';
import {
  IFA_F_DADFAILED, IFA_F_DEPRECATED, IFA_F_NODAD, IFA_F_NOPREFIXROUTE, IFA_F_OPTIMISTIC, IFA_F_PERMANENT, IFA_F_SECONDARY, IFA_F_TENTATIVE, Loopback,
} from './device.ts';
import type { Address, NetDevice } from './device.ts';
import {
  hopTo, makeRoute, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST,
  RTN_UNICAST, RTNH_F_DEAD, RTNH_F_LINKDOWN,
} from './fib.ts';
import type { Route } from './fib.ts';
import type { NetNamespace } from './namespace.ts';
import { broadcastOf } from './routing.ts';

// Origins of automatic addresses, IFAPROT_*.
const FROM_LOOPBACK = 1;
const FROM_LINK = 3;
const ALL_HOSTS = 0xe0000001;

export function makeAddress(ns: NetNamespace, ip: Ip, prefix: number, fields: Partial<Address> = {}): Address {
  const now = ns.kernel.now();
  return {
    ip, prefix, peer: ip, broadcast: null, scope: RT_SCOPE_UNIVERSE, label: '', flags: IFA_F_PERMANENT, validUntil: Infinity,
    preferredUntil: Infinity, created: now, updated: now, origin: 0, metric: 0, ...fields,
  };
}

export class Addresses {
  private readonly ns: NetNamespace;
  /** Addresses whose solicited-node group was joined, and devices that joined the groups of all nodes. */
  private readonly solicited = new WeakSet<Address>();
  private readonly allNodes = new WeakSet<NetDevice>();
  private readonly allHosts = new WeakSet<NetDevice>();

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
    const fib = this.ns.routes.fib(typeof r.dst === 'number' ? 2 : 10);
    const table = fib.table(r.table);
    const twin = table.same(r.dst, r.prefix).some(
      (o) => o.type === r.type && o.priority === r.priority && o.hops[0]?.dev === r.hops[0]?.dev && o.protocol === r.protocol,
    );
    if (twin) return;
    table.insert(r);
    this.ns.routes.changed();
    this.ns.announcer?.route(r, false);
  }
  private uninstall(match: (r: Route) => boolean, v6: boolean, told: (r: Route) => boolean = () => true): void {
    // First how to reach others, then who we are.
    const order = (r: Route): number => (r.type === RTN_LOCAL ? 2 : r.type === RTN_BROADCAST ? 1 : 0);
    const gone = this.ns.routes.fib(v6 ? 10 : 2).purge(match).sort((a, b) => order(a) - order(b));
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
      this.dropRoutes(dev, true, [false]);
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
    this.uninstall((r) => own(r) && (r.prefsrc === a.ip || self(r)), false, (r) => r.type !== RTN_LOCAL || r.prefix < 32 || self(r));
    // Routes that name a lost address as their source do not outlive it, at least in the main table.
    this.uninstall((r) => r.table === RT_TABLE_MAIN && r.prefsrc === a.ip, false);
  }

  // ---- IPv6

  enabled6(dev: NetDevice): boolean {
    return dev.conf6.disable_ipv6 === 0 && dev.mtu >= 1280;
  }

  add6(dev: NetDevice, a: Address): void {
    const ip = a.ip as Ip6;
    if (isMulticast(ip) || ip === ANY6) fail(EADDRNOTAVAIL);
    if (ip === LOOPBACK6 && !(dev.flags & IFF_LOOPBACK)) fail(EADDRNOTAVAIL);
    if (dev.address6(ip)) fail(EEXIST);
    if (!this.enabled6(dev)) fail(EINVAL);
    a.scope = ip === LOOPBACK6 ? RT_SCOPE_HOST : isLinkLocal6(ip) ? RT_SCOPE_LINK : RT_SCOPE_UNIVERSE;
    dev.addresses6.push(a);
    dev.addresses6.sort((x, y) => x.scope - y.scope);
    const quiet = (dev.flags & (IFF_LOOPBACK | IFF_NOARP)) !== 0 || !dev.framed;
    const conf = dev.conf6;
    if (!quiet && !(a.flags & IFA_F_NODAD) && conf.accept_dad > 0 && conf.dad_transmits > 0) {
      a.flags |= IFA_F_TENTATIVE;
    }
    this.route6(dev, a);
    if (dev.up) this.joinSolicited(dev, a);
    if (dev.running) this.detectDuplicate(dev, a);
    this.ns.announcer?.address(dev, a, false);
    this.expire(dev, a);
  }

  private route6(dev: NetDevice, a: Address): void {
    this.install(makeRoute(a.ip, 128, RT_TABLE_LOCAL, RTN_LOCAL, { hops: [hopTo(dev)] }));
    if (a.flags & IFA_F_NOPREFIXROUTE) return;
    if (a.peer !== a.ip) {
      this.install(makeRoute(a.peer, 128, RT_TABLE_MAIN, RTN_UNICAST, { priority: a.metric || 256, hops: [hopTo(dev)] }));
      return;
    }
    // The loopback address has its own entry in the main table too.
    this.install(makeRoute(a.ip, a.prefix, RT_TABLE_MAIN, RTN_UNICAST, {
      priority: a.metric || 256, expires: a.validUntil === Infinity ? 0 : a.validUntil, hops: [{ ...hopTo(dev), flags: this.linkFlags(dev) }],
    }));
  }

  /** The disable_ipv6 setting of a device. */
  switch6(dev: NetDevice, off: boolean): void {
    const was = dev.conf6.disable_ipv6 !== 0;
    dev.conf6.disable_ipv6 = off ? 1 : 0;
    if (off) {
      for (const a of dev.addresses6.slice()) this.remove6(dev, a);
      this.dropRoutes(dev, true, [true]);
    } else if (was && dev.up) this.up(dev);
  }

  /** RFC 4862 5.4: ask whether someone else has the address before using it. */
  detectDuplicate(dev: NetDevice, a: Address): void {
    if (!(a.flags & IFA_F_TENTATIVE)) return;
    let left = dev.conf6.dad_transmits;
    const step = (): void => {
      if (dev.dead || !dev.addresses6.includes(a) || !(a.flags & IFA_F_TENTATIVE) || a.flags & IFA_F_DADFAILED) return;
      if (left-- > 0) {
        this.ns.ip6.probeDuplicate(dev, a.ip as Ip6);
        this.ns.kernel.addTimer(this.ns.kernel.now() + this.ns.sysctl.neigh6.retrans_time_ms * 1e6, step);
        return;
      }
      a.flags &= ~(IFA_F_TENTATIVE | IFA_F_OPTIMISTIC);
      a.updated = this.ns.kernel.now();
      this.ns.routes.changed();
      this.ns.announcer?.address(dev, a, false);
      if (dev.conf6.ndisc_notify) this.ns.ip6.advertise(dev, a.ip as Ip6, null, null, true);
    };
    step();
  }
  duplicateFound(dev: NetDevice, a: Address): void {
    a.flags |= IFA_F_DADFAILED;
    this.ns.kernel.log(6, `IPv6: ${dev.name}: IPv6 duplicate address detected!`);
    this.ns.announcer?.address(dev, a, false);
  }

  remove6(dev: NetDevice, a: Address): void {
    this.ns.filter?.forget(dev);
    const list = dev.addresses6;
    list.splice(list.indexOf(a), 1);
    this.leaveSolicited(dev, a);
    const shared = list.some((o) => o.prefix === a.prefix && inNetwork(o.ip, a.ip, a.prefix) && !(o.flags & IFA_F_NOPREFIXROUTE));
    this.uninstall((r) => {
      if (r.hops[0]?.dev !== dev || r.protocol !== 2) return r.prefsrc === a.ip;
      if (r.table === RT_TABLE_LOCAL) return r.type === RTN_LOCAL && r.dst === a.ip;
      if (r.prefix === 128 && a.peer !== a.ip) return r.dst === a.peer;
      return !shared && !(a.flags & IFA_F_NOPREFIXROUTE) && r.prefix === a.prefix && r.dst === network(a.ip, a.prefix);
    }, true);
    this.ns.announcer?.address(dev, a, true);
  }

  // ---- both

  remove(dev: NetDevice, a: Address): void {
    if (typeof a.ip === 'number') this.remove4(dev, a);
    else this.remove6(dev, a);
  }

  /** Addresses with a lifetime are used less and less, and then go away by themselves. */
  expire(dev: NetDevice, a: Address): void {
    const { kernel } = this.ns;
    const soon = kernel.now() >= a.preferredUntil ? a.validUntil : Math.min(a.preferredUntil, a.validUntil);
    if (soon === Infinity) return;
    kernel.addTimer(soon, () => {
      if (dev.dead || dev.ns !== this.ns || !(dev.addresses4.includes(a) || dev.addresses6.includes(a))) return;
      const now = kernel.now();
      if (a.validUntil <= now) return this.remove(dev, a);
      if (a.preferredUntil <= now && !(a.flags & IFA_F_DEPRECATED)) {
        a.flags |= IFA_F_DEPRECATED;
        this.ns.announcer?.address(dev, a, false);
      }
      this.expire(dev, a);
    });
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
    if (dev.type === ARPHRD_ETHER && !this.allHosts.has(dev)) {
      this.allHosts.add(dev);
      dev.joinMac(multicastMac(ALL_HOSTS));
    }
    this.ns.ip4.igmp.linkReady(dev);
    if (!this.enabled6(dev)) return;
    if (!this.allNodes.has(dev)) {
      this.allNodes.add(dev);
      this.ns.ip6.joinAllNodes(dev);
    }
    if (dev instanceof Loopback) {
      if (!dev.address6(LOOPBACK6)) this.add6(dev, makeAddress(this.ns, LOOPBACK6, 128, { origin: FROM_LOOPBACK }));
      return;
    }
    this.revive(dev, true);
    this.install(makeRoute(`\xff${ANY6.slice(1)}`, 8, RT_TABLE_LOCAL, RTN_MULTICAST, { priority: 256, hops: [hopTo(dev)] }));
    for (const a of dev.addresses6) {
      this.route6(dev, a);
      this.joinSolicited(dev, a);
    }
    this.ns.ip6.mld.linkReady(dev);
    if (dev.running) this.linkReady(dev);
  }

  /** There is a carrier now, so IPv6 can start talking. */
  linkReady(dev: NetDevice): void {
    if (!this.enabled6(dev) || dev instanceof Loopback) return;
    if (dev.type === ARPHRD_ETHER && dev.conf6.addr_gen_mode === 0 && !dev.master && !dev.addresses6.some((a) => isLinkLocal6(a.ip as Ip6))) {
      this.add6(dev, makeAddress(this.ns, linkLocalFor(dev.address), 64, { origin: FROM_LINK }));
      return;
    }
    for (const a of dev.addresses6) this.detectDuplicate(dev, a);
  }

  /** The device was switched off. IPv4 addresses stay, IPv6 addresses go. */
  down(dev: NetDevice): void {
    if (!(this.ns.sysctl.all6.keep_addr_on_down || dev.conf6.keep_addr_on_down)) {
      for (const a of dev.addresses6.slice()) this.remove6(dev, a);
    }
    // Groups that sockets joined stay.
    for (const a of dev.addresses6) this.leaveSolicited(dev, a);
    if (this.allNodes.delete(dev)) this.ns.ip6.leaveAllNodes(dev);
    if (this.allHosts.delete(dev)) dev.leaveMac(multicastMac(ALL_HOSTS));
    this.dropRoutes(dev, false);
  }
  /** The device leaves this namespace. */
  forget(dev: NetDevice): void {
    this.ns.filter?.forget(dev);
    for (const a of dev.addresses4.slice()) this.strike4(dev, a);
    for (const a of dev.addresses6.slice()) this.remove6(dev, a);
    this.dropRoutes(dev, true);
  }

  private dropRoutes(dev: NetDevice, all: boolean, families = [false, true]): void {
    const uses = (r: Route): boolean => r.hops.some((h) => h.dev === dev);
    for (const v6 of families) {
      const fib = this.ns.routes.fib(v6 ? 10 : 2);
      // A route with several next hops survives as long as one of them does.
      for (const r of fib.all()) if (r.hops.length > 1 && uses(r)) for (const h of r.hops) if (h.dev === dev) h.flags |= RTNH_F_DEAD | RTNH_F_LINKDOWN;
      const stays = (r: Route): boolean => !all && r.type === RTN_LOCAL && r.table === RT_TABLE_LOCAL && r.prefix === ipBits(r.dst);
      // Nobody is told about IPv4 routes on a real system. Listeners are expected to see that the link went down.
      const gone = fib.purge((r) => uses(r) && !stays(r) && r.hops.every((h) => h.dev === dev || (h.flags & RTNH_F_DEAD) !== 0));
      if (v6) for (const r of gone) this.ns.announcer?.route(r, true);
    }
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
