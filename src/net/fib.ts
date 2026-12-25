/** Routing tables and policy rules, for both families. See ip-route(8), ip-rule(8) and rtnetlink(7). */
import { EACCES, EEXIST, EHOSTUNREACH, EINVAL, ENETUNREACH, ENOENT, fail } from '../kernel/errno.ts';
import { ANY6, inNetwork, ipBits, network } from './addr.ts';
import type { Ip } from './addr.ts';
import { AF_INET } from './constants.ts';
import type { NetDevice } from './device.ts';

export const RT_TABLE_UNSPEC = 0;
export const RT_TABLE_DEFAULT = 253;
export const RT_TABLE_MAIN = 254;
export const RT_TABLE_LOCAL = 255;

// Route types.
export const RTN_UNSPEC = 0;
export const RTN_UNICAST = 1;
export const RTN_LOCAL = 2;
export const RTN_BROADCAST = 3;
export const RTN_ANYCAST = 4;
export const RTN_MULTICAST = 5;
export const RTN_BLACKHOLE = 6;
export const RTN_UNREACHABLE = 7;
export const RTN_PROHIBIT = 8;
export const RTN_THROW = 9;
export const RTN_NAT = 10;

export const RT_SCOPE_UNIVERSE = 0;
export const RT_SCOPE_SITE = 200;
export const RT_SCOPE_LINK = 253;
export const RT_SCOPE_HOST = 254;
export const RT_SCOPE_NOWHERE = 255;

export const RTPROT_KERNEL = 2;
export const RTPROT_BOOT = 3;
export const RTPROT_STATIC = 4;
export const RTPROT_RA = 9;

/** How often IPv6 routes that ended are cleared away, nanoseconds. */
export const SWEEP = 30e9;

export const RTNH_F_DEAD = 1;
export const RTNH_F_ONLINK = 4;
export const RTNH_F_LINKDOWN = 16;

// Metrics, RTAX_*.
export const RTAX_LOCK = 1;
export const RTAX_MTU = 2;
export const RTAX_WINDOW = 3;
export const RTAX_RTT = 4;
export const RTAX_INITCWND = 11;
export const RTAX_ADVMSS = 8;
export const RTAX_HOPLIMIT = 10;
export const RTAX_INITRWND = 14;
export const RTAX_QUICKACK = 15;

export interface Hop {
  dev: NetDevice | null;
  gateway: Ip | null;
  weight: number;
  flags: number;
}

export interface Route {
  dst: Ip;
  prefix: number;
  /** Only IPv6 can choose by source as well. */
  src: Ip | null;
  srcPrefix: number;
  table: number;
  type: number;
  scope: number;
  protocol: number;
  tos: number;
  priority: number;
  /** Source address to use, if the route names one. */
  prefsrc: Ip | null;
  metrics: Map<number, number> | null;
  /** RTAX_CC_ALGO. */
  congestion: string;
  flags: number;
  /** IPv6: router preference and expiry. */
  pref: number;
  expires: number;
  /** It depends on what routers say, and not on what somebody wrote down. */
  learned?: boolean;
  hops: Hop[];
}

export interface RouteQuery {
  dst: Ip;
  src: Ip | null;
  oif: number;
  iif: number;
  tos: number;
  mark: number;
  uid: number;
  protocol: number;
  sport: number;
  dport: number;
  /** Which of our addresses the sender would like, see IPV6_ADDR_PREFERENCES. */
  preferences: number;
  /** Only routes of at least this scope, for checking next hops. */
  minScope: number;
}

export const FR_ACT_TO_TBL = 1;
export const FR_ACT_GOTO = 2;
export const FR_ACT_NOP = 3;
export const FR_ACT_BLACKHOLE = 6;
export const FR_ACT_UNREACHABLE = 7;
export const FR_ACT_PROHIBIT = 8;
export const FIB_RULE_INVERT = 2;

export interface Rule {
  priority: number;
  action: number;
  table: number;
  flags: number;
  tos: number;
  from: Ip | null;
  fromPrefix: number;
  to: Ip | null;
  toPrefix: number;
  iif: string;
  oif: string;
  mark: number;
  markMask: number;
  target: number;
  uids: [number, number] | null;
  ipProtocol: number;
  sports: [number, number] | null;
  dports: [number, number] | null;
  suppressPrefix: number;
  suppressGroup: number;
  protocol: number;
}

export function makeRule(priority: number, table: number): Rule {
  return {
    priority, table, action: FR_ACT_TO_TBL, flags: 0, tos: 0, from: null, fromPrefix: 0, to: null, toPrefix: 0, iif: '', oif: '',
    mark: 0, markMask: 0, target: 0, uids: null, ipProtocol: 0, sports: null, dports: null, suppressPrefix: -1, suppressGroup: -1,
    protocol: RTPROT_KERNEL,
  };
}

/** One table: a map per prefix length, tried from the longest to the shortest. */
export class Table {
  readonly id: number;
  private readonly byLength = new Map<number, Map<Ip, Route[]>>();
  private lengths: number[] = [];

  constructor(id: number) {
    this.id = id;
  }
  get empty(): boolean {
    return this.lengths.length === 0;
  }
  *all(): Generator<Route> {
    for (const length of this.lengths.slice()) {
      for (const list of [...this.byLength.get(length)!.values()]) yield* list.slice();
    }
  }
  /** Routes for one exact destination, best first. */
  same(dst: Ip, prefix: number): Route[] {
    return this.byLength.get(prefix)?.get(network(dst, prefix)) ?? [];
  }
  insert(r: Route, at?: number): void {
    let map = this.byLength.get(r.prefix);
    if (!map) {
      this.byLength.set(r.prefix, (map = new Map()));
      this.lengths = [...this.byLength.keys()].sort((a, b) => b - a);
    }
    let list = map.get(r.dst);
    if (!list) map.set(r.dst, (list = []));
    if (at === undefined) {
      // A higher TOS is more specific, a lower priority number is better.
      at = list.findIndex((o) => o.tos < r.tos || (o.tos === r.tos && o.priority > r.priority));
      if (at < 0) at = list.length;
    }
    list.splice(at, 0, r);
  }
  remove(r: Route): boolean {
    const map = this.byLength.get(r.prefix);
    const list = map?.get(r.dst);
    const i = list ? list.indexOf(r) : -1;
    if (i < 0) return false;
    list!.splice(i, 1);
    if (list!.length === 0) map!.delete(r.dst);
    if (map!.size === 0) {
      this.byLength.delete(r.prefix);
      this.lengths = [...this.byLength.keys()].sort((a, b) => b - a);
    }
    return true;
  }
  /** The first acceptable route on the way from specific to general. */
  find(dst: Ip, accept: (r: Route) => boolean, minPrefix = -1): Route | null {
    for (const length of this.lengths) {
      if (length <= minPrefix) return null;
      const list = this.byLength.get(length)!.get(network(dst, length));
      if (list) for (const r of list) if (accept(r)) return r;
    }
    return null;
  }
}

export class Fib {
  readonly family: number;
  readonly tables = new Map<number, Table>();
  rules: Rule[];
  /** Nobody touched the rules, so the three standard tables can be tried directly. */
  plain = true;
  private readonly now: () => number;
  /** Chooses among IPv6 routes that lead through different routers to the same place at the same price. */
  among: ((routes: Route[]) => Route) | null = null;

  constructor(family: number, now: () => number) {
    this.family = family;
    this.now = now;
    this.rules = [makeRule(0, RT_TABLE_LOCAL), makeRule(32766, RT_TABLE_MAIN)];
    if (family === AF_INET) this.rules.push(makeRule(32767, RT_TABLE_DEFAULT));
    this.table(RT_TABLE_LOCAL);
    this.table(RT_TABLE_MAIN);
  }

  table(id: number): Table {
    let t = this.tables.get(id);
    if (!t) this.tables.set(id, (t = new Table(id)));
    return t;
  }
  /** An empty table with a number that nobody uses yet. */
  newTable(): number {
    let id = 1;
    while (this.tables.has(id)) id++;
    this.table(id);
    return id;
  }
  *all(): Generator<Route> {
    for (const id of [...this.tables.keys()].sort((a, b) => a - b)) yield* this.tables.get(id)!.all();
  }
  /** The tables in the order of listings. */
  listed(): Table[] {
    return [...this.tables.values()].sort((a, b) => (a.id & 255) - (b.id & 255) || a.id - b.id);
  }
  dropEmpty(id: number): void {
    if (id !== RT_TABLE_LOCAL && id !== RT_TABLE_MAIN && this.tables.get(id)?.empty) this.tables.delete(id);
  }

  addRule(r: Rule): void {
    this.plain = false;
    let at = this.rules.findIndex((o) => o.priority > r.priority);
    if (at < 0) at = this.rules.length;
    this.rules.splice(at, 0, r);
  }
  removeRule(r: Rule): void {
    this.plain = false;
    this.rules = this.rules.filter((o) => o !== r);
  }

  private usable(r: Route, q: RouteQuery): boolean {
    if (r.scope < q.minScope) return false;
    if (r.tos !== 0 && r.tos !== (q.tos & 0x1c)) return false;
    if (r.src !== null && (q.src === null || !inNetwork(q.src, r.src, r.srcPrefix))) return false;
    if (r.expires !== 0 && r.expires <= this.now()) return false;
    if (r.hops.length === 0) return true;
    for (const h of r.hops) {
      if (h.flags & RTNH_F_DEAD) continue;
      if (h.flags & RTNH_F_LINKDOWN && this.ignoresLinkdown(h.dev)) continue;
      if (q.oif !== 0 && h.dev?.index !== q.oif && !this.throughLoopback(r, h.dev, q.oif)) continue;
      return true;
    }
    return false;
  }
  /** The loopback device leads to every IPv6 address of the machine. */
  private throughLoopback(r: Route, dev: NetDevice | null, oif: number): boolean {
    return this.family !== AF_INET && r.type === RTN_LOCAL && dev?.ns.lo.index === oif;
  }
  private ignoresLinkdown(dev: NetDevice | null): boolean {
    if (!dev) return false;
    const { sysctl } = dev.ns;
    return this.family === AF_INET
      ? (dev.conf4.ignore_routes_with_linkdown | sysctl.all4.ignore_routes_with_linkdown) !== 0
      : (dev.conf6.ignore_routes_with_linkdown | sysctl.all6.ignore_routes_with_linkdown) !== 0;
  }

  private matches(rule: Rule, q: RouteQuery, devName: (index: number) => string): boolean {
    let ok = true;
    if (rule.iif !== '' && devName(q.iif) !== rule.iif) ok = false;
    else if (rule.oif !== '' && devName(q.oif) !== rule.oif) ok = false;
    else if (((q.mark ^ rule.mark) & rule.markMask) !== 0) ok = false;
    else if (rule.from !== null && rule.fromPrefix > 0 && !inNetwork(q.src ?? (typeof q.dst === 'number' ? 0 : ANY6), rule.from, rule.fromPrefix)) ok = false;
    else if (rule.to !== null && rule.toPrefix > 0 && !inNetwork(q.dst, rule.to, rule.toPrefix)) ok = false;
    else if (rule.tos !== 0 && rule.tos !== (q.tos & 0xfc)) ok = false;
    else if (rule.uids && (q.uid < rule.uids[0] || q.uid > rule.uids[1])) ok = false;
    else if (rule.ipProtocol !== 0 && rule.ipProtocol !== q.protocol) ok = false;
    else if (rule.sports && (q.sport < rule.sports[0] || q.sport > rule.sports[1])) ok = false;
    else if (rule.dports && (q.dport < rule.dports[0] || q.dport > rule.dports[1])) ok = false;
    return rule.flags & FIB_RULE_INVERT ? !ok : ok;
  }

  private search(id: number, dst: Ip, accept: (r: Route) => boolean): Route | null {
    const t = this.tables.get(id);
    const r = t?.find(dst, accept) ?? null;
    if (r === null || this.among === null || !shared(r)) return r;
    const rivals = this.equal6(r);
    return rivals.length < 2 ? r : this.among(rivals.filter((o) => o.hops.length === 1 && shared(o) && (o === r || accept(o))));
  }

  /** Find a route. Returns a negative error number when there is none. */
  lookup(q: RouteQuery, devName: (index: number) => string): Route | number {
    const accept = (r: Route): boolean => this.usable(r, q);
    if (this.plain) {
      for (const rule of this.rules) {
        const r = this.search(rule.table, q.dst, accept);
        if (!r || r.type === RTN_THROW) continue;
        return refusal(r) || r;
      }
      return -ENETUNREACH;
    }
    for (let i = 0; i < this.rules.length; i++) {
      const rule = this.rules[i]!;
      if (!this.matches(rule, q, devName)) continue;
      if (rule.action === FR_ACT_GOTO) {
        const to = this.rules.findIndex((o) => o.priority === rule.target);
        if (to > i) i = to - 1;
        continue;
      }
      if (rule.action === FR_ACT_BLACKHOLE) return -EINVAL;
      if (rule.action === FR_ACT_UNREACHABLE) return -ENETUNREACH;
      if (rule.action === FR_ACT_PROHIBIT) return -EACCES;
      if (rule.action !== FR_ACT_TO_TBL) continue;
      const r = this.search(rule.table, q.dst, accept);
      if (!r || r.type === RTN_THROW) continue;
      if (rule.suppressPrefix >= 0 && r.prefix <= rule.suppressPrefix) continue;
      if (rule.suppressGroup >= 0 && r.hops[0]?.dev?.group === rule.suppressGroup) continue;
      return refusal(r) || r;
    }
    return -ENETUNREACH;
  }

  /** Remove every route for which `gone` holds. Returns them. */
  purge(gone: (r: Route) => boolean): Route[] {
    const out: Route[] = [];
    for (const [id, t] of [...this.tables]) {
      for (const r of t.all()) {
        if (!gone(r)) continue;
        t.remove(r);
        out.push(r);
      }
      this.dropEmpty(id);
    }
    return out;
  }

  add(r: Route, how: { create: boolean; exclusive: boolean; replace: boolean; append: boolean }): Route | null {
    const t = this.table(r.table);
    const peers = t.same(r.dst, r.prefix).filter((o) => o.tos === r.tos && o.priority === r.priority);
    const twin = peers.find((o) => sameRoute(o, r));
    if (peers.length > 0) {
      if (how.exclusive) fail(EEXIST);
      if (how.replace) {
        const old = peers[0]!;
        if (twin && twin !== old) fail(EEXIST);
        // The new one takes the place of the old one among its equals.
        t.insert(r, t.same(r.dst, r.prefix).indexOf(old));
        t.remove(old);
        return old;
      }
      if (twin) fail(EEXIST);
      if (!how.create) fail(EEXIST);
      if (how.append) {
        t.insert(r);
        return null;
      }
      // Without NLM_F_APPEND a route goes in front of its equals.
      const list = t.same(r.dst, r.prefix);
      t.insert(r, list.indexOf(peers[0]!));
      return null;
    }
    if (!how.create) {
      this.dropEmpty(r.table);
      fail(ENOENT);
    }
    t.insert(r);
    return null;
  }

  /**
   * IPv6 routes with a gateway to the same place at the same price belong together: a new one becomes another next hop
   * of the first. Returns what listeners are told, which begins with what is new.
   */
  /** `listed`: the request had a list of next hops, even if there is only one in it. */
  add6(r: Route, how: { create: boolean; exclusive: boolean; replace: boolean; append: boolean; listed?: boolean }): { told: Route; how: News } {
    const t = this.table(r.table);
    const equal = this.equal6(r);
    if (equal.length > 0 && how.exclusive) fail(EEXIST);
    if (how.replace) {
      const old = equal.find((o) => shared(o) === shared(r)) ?? equal[0];
      if (old) {
        t.insert(r, t.same(r.dst, r.prefix).indexOf(old));
        t.remove(old);
        return { told: r, how: 'replace' };
      }
    }
    const same = (o: Route): boolean => (r.hops.length === 0 ? o.type === r.type : r.hops.some((h) => o.hops.some((x) => x.dev === h.dev && x.gateway === h.gateway)));
    if (equal.some(same)) fail(EEXIST);
    const first = equal.length === 0 && r.hops.length < 2 && !how.listed;
    const news = how.append ? (first ? 'append first' : 'append') : first ? 'add' : 'beside';
    // What a router says can end at any time, so it stays apart.
    const group = shared(r) ? equal.find((o) => shared(o) && !o.learned) : undefined;
    if (!group) {
      t.insert(r);
      return { told: r, how: news };
    }
    const before = group.hops;
    group.hops = [...before, ...r.hops];
    return { told: how.append && r.hops.length > 1 ? group : { ...group, hops: [...r.hops, ...before] }, how: news };
  }
  /** IPv6 routes to the same place at the same price. */
  equal6(r: Route): Route[] {
    return (this.tables.get(r.table)?.same(r.dst, r.prefix) ?? []).filter((o) => o.src === r.src && o.srcPrefix === r.srcPrefix && o.priority === r.priority);
  }
}

/**
 * The routes of a table as listings show them. IPv4 goes by address, with the longer prefix first for the same one. IPv6 has
 * every network behind the smaller ones inside of it.
 */
export function routesInOrder(t: Table | undefined): Route[] {
  const all = t ? [...t.all()] : [];
  const at = new Map(all.map((r, i) => [r, i]));
  const age = (a: Route, b: Route): number => at.get(a)! - at.get(b)!;
  const before = (a: Route, b: Route): number => (a.dst < b.dst ? -1 : a.dst > b.dst ? 1 : b.prefix - a.prefix || age(a, b));
  const inside = (a: Route, b: Route): number => {
    const both = Math.min(a.prefix, b.prefix);
    return network(a.dst, both) === network(b.dst, both) ? b.prefix - a.prefix || age(a, b) : a.dst < b.dst ? -1 : 1;
  };
  return all.sort(typeof all[0]?.dst === 'string' ? inside : before);
}

/** How a route came: as the first of its kind, next to equal ones, or in the place of another. */
export type News = 'add' | 'beside' | 'append' | 'append first' | 'replace';

/** Traffic can be shared only among routes with gateways. */
const shared = (r: Route): boolean => r.hops.length > 1 || (r.hops[0]?.gateway ?? null) !== null;

export function sameHops(a: Hop[], b: Hop[]): boolean {
  return a.length === b.length && a.every((h, i) => h.dev === b[i]!.dev && h.gateway === b[i]!.gateway && h.weight === b[i]!.weight);
}
function sameRoute(a: Route, b: Route): boolean {
  return a.type === b.type && a.scope === b.scope && a.protocol === b.protocol && a.prefsrc === b.prefsrc && sameHops(a.hops, b.hops);
}

/** The error of a route that exists in order to refuse. */
function refusal(r: Route): number {
  if (r.type === RTN_UNREACHABLE) return -EHOSTUNREACH;
  if (r.type === RTN_PROHIBIT) return -EACCES;
  if (r.type === RTN_BLACKHOLE) return -EINVAL;
  return 0;
}

export function makeRoute(dst: Ip, prefix: number, table: number, type: number, fields: Partial<Route> = {}): Route {
  return {
    dst: network(dst, Math.min(prefix, ipBits(dst))), prefix, src: null, srcPrefix: 0, table, type, scope: RT_SCOPE_UNIVERSE, protocol: RTPROT_KERNEL,
    tos: 0, priority: 0, prefsrc: null, metrics: null, congestion: '', flags: 0, pref: 0, expires: 0, hops: [], ...fields,
  };
}
export const hopTo = (dev: NetDevice | null, gateway: Ip | null = null): Hop => ({ dev, gateway, weight: 1, flags: 0 });
