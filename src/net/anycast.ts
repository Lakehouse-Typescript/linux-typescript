/** Addresses that several machines have, RFC 4291 2.6. Programs join them like groups, and routers have one in every network. */
import type { TaskContext } from '../kernel/context.ts';
import { EADDRNOTAVAIL, EINVAL, ENODEV, ENOENT, EPERM, fail } from '../kernel/errno.ts';
import { ANY6, inNetwork, isMulticast6, network } from './addr.ts';
import type { Ip6 } from './addr.ts';
import { AF_INET6, IFF_LOOPBACK, IFF_NOARP } from './constants.ts';
import type { Address, NetDevice } from './device.ts';
import { hopTo, makeRoute, RT_TABLE_LOCAL, RTN_ANYCAST } from './fib.ts';
import type { InetSocket } from './inet.ts';
import type { NetNamespace } from './namespace.ts';
import { query } from './routing.ts';
import { netAdmin } from './sockopt.ts';

/** Nobody asks for addresses there. */
const QUIET = IFF_LOOPBACK | IFF_NOARP;

function routerAddress(a: Address): Ip6 | null {
  const ip = network(a.ip, a.prefix) as Ip6;
  return a.prefix < 127 && ip !== ANY6 ? ip : null;
}

export class Anycast {
  private readonly ns: NetNamespace;
  /** How often each address was joined and since when, by device. */
  private readonly joined = new Map<NetDevice, Map<Ip6, { users: number; since: number }>>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  has(dev: NetDevice, ip: Ip6): boolean {
    return this.joined.get(dev)?.has(ip) === true;
  }
  /** The latest first. */
  *all(): Iterable<{ dev: NetDevice; ip: Ip6; users: number; since: number }> {
    for (const dev of this.ns.devices.values()) for (const [ip, j] of [...(this.joined.get(dev) ?? [])].reverse()) yield { dev, ip, ...j };
  }

  private add(dev: NetDevice, ip: Ip6): void {
    let own = this.joined.get(dev);
    if (!own) this.joined.set(dev, (own = new Map()));
    const old = own.get(ip);
    if (old) {
      old.users++;
      return;
    }
    const since = this.ns.kernel.now();
    own.set(ip, { users: 1, since });
    this.ns.announcer?.anycast(dev, ip, since, false);
    if (!dev.address6(ip)) {
      this.ns.addresses.add(makeRoute(ip, 128, RT_TABLE_LOCAL, RTN_ANYCAST, { hops: [hopTo(dev)] }));
    }
    if (!(dev.flags & QUIET)) this.ns.ip6.joinSolicited(dev, ip);
  }
  private drop(dev: NetDevice, ip: Ip6): void {
    const j = this.joined.get(dev)?.get(ip);
    if (!j || --j.users > 0) return;
    this.end(dev, ip, j.since);
    const gone = this.ns.routes.fib6.purge((r) => r.type === RTN_ANYCAST && r.dst === ip && r.hops[0]?.dev === dev);
    this.ns.routes.changed();
    for (const r of gone) this.ns.announcer?.route(r, true);
  }
  private end(dev: NetDevice, ip: Ip6, since: number): void {
    this.joined.get(dev)!.delete(ip);
    this.ns.announcer?.anycast(dev, ip, since, true);
    if (!(dev.flags & QUIET)) this.ns.ip6.leaveSolicited(dev, ip);
  }

  // ---- IPV6_JOIN_ANYCAST

  join(task: TaskContext, s: InetSocket, ip: Ip6, ifindex: number): void {
    const { ns } = this;
    if (!netAdmin(task, s)) fail(EPERM);
    if (isMulticast6(ip) || ns.routes.isLocal(ip)) fail(EINVAL);
    if (ip === ANY6) fail(EADDRNOTAVAIL);
    const router = ns.sysctl.all6.forwarding !== 0;
    let dev = ifindex !== 0 ? (ns.devices.get(ifindex) ?? fail(ENODEV)) : null;
    if (!dev) {
      const r = ns.routes.lookup(query(ip));
      if (typeof r !== 'number' && r.hops[0]?.dev) dev = r.hops[0].dev;
      else if (router) dev = [...ns.devices.values()].find((d) => d.up && !(d.flags & IFF_LOOPBACK)) ?? null;
      if (!dev) return fail(EADDRNOTAVAIL);
    }
    // Only routers can bring others to addresses outside of the networks they are in.
    if (!router && !dev.addresses6.some((a) => inNetwork(ip, a.ip, a.prefix))) fail(EADDRNOTAVAIL);
    this.add(dev, ip);
    s.anycast.push([dev, ip]);
  }
  leave(s: InetSocket, ip: Ip6, ifindex: number): void {
    const i = s.anycast.findIndex(([d, x]) => x === ip && (ifindex === 0 || d.index === ifindex));
    if (i < 0) fail(ENOENT);
    const [[dev]] = s.anycast.splice(i, 1) as [[NetDevice, Ip6]];
    this.drop(dev, ip);
  }
  release(s: InetSocket): void {
    for (const [dev, ip] of s.anycast.splice(0)) this.drop(dev, ip);
  }

  // ---- routers

  /** The router of a network can be reached as its first address, RFC 4291 2.6.1. */
  addressCame(dev: NetDevice, a: Address): void {
    const ip = routerAddress(a);
    if (dev.conf6.forwarding && ip !== null) this.add(dev, ip);
  }
  addressWent(dev: NetDevice, a: Address): void {
    const ip = routerAddress(a);
    if (dev.conf6.forwarding && ip !== null) this.drop(dev, ip);
  }
  /** A device starts or stops to be one of a router. */
  setRouter(dev: NetDevice, v: number): void {
    const { addresses } = this.ns;
    const before = dev.conf6.forwarding !== 0;
    const on = v !== 0;
    if (before === on) {
      dev.conf6.forwarding = v;
      return;
    }
    const mine = dev.addresses6.filter((a) => addresses.serves(a));
    addresses.routerGroups(dev, on);
    if (!on) for (const a of mine) this.addressWent(dev, a);
    dev.conf6.forwarding = v;
    if (on) for (const a of mine) this.addressCame(dev, a);
    this.ns.ip6.routers.retire(dev);
    this.ns.announcer?.setting(AF_INET6, dev.index, 'forwarding');
  }
  /** The device stops using IPv6. Its routes go with all others. */
  forget(dev: NetDevice): void {
    for (const [ip, j] of [...(this.joined.get(dev) ?? [])]) this.end(dev, ip, j.since);
    this.joined.delete(dev);
  }
}
