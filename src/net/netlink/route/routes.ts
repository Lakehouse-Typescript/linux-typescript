/** RTM_NEWROUTE and friends, see rtnetlink(7) and ip-route(8). */
import {
  EACCES, EAFNOSUPPORT, EAGAIN, EHOSTUNREACH, EINVAL, ENETDOWN, ENETUNREACH, ENODEV, ENOENT, EOPNOTSUPP, ESRCH,
} from '../../../kernel/errno.ts';
import { ANY6, anyOf, ipBits, isAny, isLinkLocal6, isLoopback4, isMulticast, network } from '../../addr.ts';
import type { Ip } from '../../addr.ts';
import { AF_INET, AF_INET6, AF_UNSPEC } from '../../constants.ts';
import type { NetDevice } from '../../device.ts';
import {
  makeRoute, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTAX_LOCK, RTAX_MTU, RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST, RTN_UNICAST,
  RTN_UNSPEC, RTNH_F_DEAD, RTNH_F_LINKDOWN, RTNH_F_ONLINK, sameHops,
} from '../../fib.ts';
import type { Fib, Hop, Route } from '../../fib.ts';
import type { Lesson } from '../../learned.ts';
import type { NetNamespace } from '../../namespace.ts';
import { routesInOrder } from '../../procfs.ts';
import { query } from '../../routing.ts';
import type { Path } from '../../routing.ts';
import { CONGESTION_NAMES } from '../../tcp/congestion.ts';
import { Attributes, refuse, Writer } from '../attributes.ts';
import type { Attribute } from '../attributes.ts';
import type { Answer, Reply } from '../socket.ts';
import { NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE } from '../socket.ts';
import { RTM_DELROUTE, RTM_NEWROUTE, ticks } from './message.ts';
import type { Handler, Query } from './message.ts';

const RTA = {
  DST: 1, SRC: 2, IIF: 3, OIF: 4, GATEWAY: 5, PRIORITY: 6, PREFSRC: 7, METRICS: 8, MULTIPATH: 9, CACHEINFO: 12, TABLE: 15, MARK: 16, VIA: 18,
  PREF: 20, ENCAP_TYPE: 21, ENCAP: 22, EXPIRES: 23, UID: 25, IP_PROTO: 27, SPORT: 28, DPORT: 29, NH_ID: 30,
} as const;
const RTAX_MAX = 17;
const RTAX_CC_ALGO = 16;
const HIGHEST_TYPE = 11;
/** rtm_table for tables that do not fit into a byte. */
const RT_TABLE_COMPAT = 252;

const RTM_F_CLONED = 0x200;
const RTM_F_PREFIX = 0x800;
const RTM_F_LOOKUP_TABLE = 0x1000;
const RTM_F_FIB_MATCH = 0x2000;
// What the flags of `ip route get` say about the destination.
const RTCF_REDIRECTED = 0x40000;
const RTCF_LOCAL = 0x80000000;
const RTCF_BROADCAST = 0x10000000;
const RTCF_MULTICAST = 0x20000000;

/** Types that say how to refuse, without a next hop. */
const refusing = (type: number): boolean => type >= 6 && type <= 9;
/** The narrowest scope that makes sense for a type of destination. */
function leastScope(type: number): number {
  if (type === RTN_LOCAL) return RT_SCOPE_HOST;
  if (type === RTN_BROADCAST || type === 4) return RT_SCOPE_LINK;
  return type === RTN_UNSPEC || type > 9 ? RT_SCOPE_NOWHERE : RT_SCOPE_UNIVERSE;
}
const REFUSAL_ERRORS: Record<number, number> = { 6: EINVAL, 7: EHOSTUNREACH, 8: EACCES, 9: EAGAIN };

// ---- messages

function writeMetrics(w: Writer, r: Route | null, lesson: Lesson | null = null): void {
  if (!r?.metrics && !r?.congestion && !lesson?.mtu) return;
  w.nest(RTA.METRICS, () => {
    const metrics = new Map(r?.metrics ?? []);
    if (lesson?.mtu) metrics.set(RTAX_MTU, lesson.mtu);
    if (lesson?.locked) metrics.set(RTAX_LOCK, (metrics.get(RTAX_LOCK) ?? 0) | (1 << RTAX_MTU));
    for (const [type, v] of [...metrics].sort((a, b) => a[0] - b[0])) w.u32(type, v);
    if (r?.congestion) w.text(RTAX_CC_ALGO, r.congestion);
  });
}
function writeCacheInfo(w: Writer, uses: number, expires: number, error: number): void {
  w.nest(RTA.CACHEINFO, () => w.w(uses).w(0).w(expires).w(error).w(0).w(0).w(0).w(0));
}

const lifeLeft = (ns: NetNamespace, l: Lesson): number => ticks(l.until - ns.kernel.now());

/** What a router told us about the way to one destination looks like a route of its own. */
function lessonMessage(ns: NetNamespace, l: Lesson, r: Route): Reply {
  const w = new Writer();
  const v4 = typeof l.dst === 'number';
  w.b(v4 ? AF_INET : AF_INET6).b(ipBits(l.dst)).b(0).b(0).b(r.table < 256 ? r.table : RT_TABLE_COMPAT).b(0).b(0).b(RTN_UNICAST);
  w.w(RTM_F_CLONED + (l.gateway === null ? 0 : RTCF_REDIRECTED)).u32(RTA.TABLE, r.table).ip(RTA.DST, l.dst).u32(RTA.OIF, l.dev.index);
  const gateway = l.gateway ?? r.hops.find((h) => h.dev === l.dev)?.gateway ?? null;
  if (gateway !== null) w.ip(RTA.GATEWAY, gateway);
  writeMetrics(w, r, l);
  writeCacheInfo(w, 0, lifeLeft(ns, l), 0);
  return { type: RTM_NEWROUTE, body: w.finish() };
}

export function routeMessage(ns: NetNamespace, r: Route, gone = false, flags = 0): Reply {
  const w = new Writer();
  const v4 = typeof r.dst === 'number';
  const single = r.hops.length === 1 ? r.hops[0]! : null;
  w.b(v4 ? AF_INET : AF_INET6).b(r.prefix).b(r.srcPrefix).b(r.tos).b(r.table < 256 ? r.table : RT_TABLE_COMPAT).b(r.protocol).b(r.scope).b(r.type);
  w.w((single?.flags ?? 0) | r.flags);
  w.u32(RTA.TABLE, r.table);
  if (r.prefix > 0) w.ip(RTA.DST, r.dst);
  if (r.src !== null && r.srcPrefix > 0) w.ip(RTA.SRC, r.src);
  if (r.priority !== 0 || !v4) w.u32(RTA.PRIORITY, r.priority);
  writeMetrics(w, r);
  if (r.prefsrc !== null) w.ip(RTA.PREFSRC, r.prefsrc);
  if (single) {
    if (single.gateway !== null) w.ip(RTA.GATEWAY, single.gateway);
    if (single.dev) w.u32(RTA.OIF, single.dev.index);
  } else if (r.hops.length > 1) {
    w.nest(RTA.MULTIPATH, () => {
      for (const h of r.hops) {
        w.h(h.gateway === null ? 8 : typeof h.gateway === 'number' ? 16 : 28).b(h.flags).b(h.weight - 1).w(h.dev?.index ?? 0);
        if (h.gateway !== null) w.ip(RTA.GATEWAY, h.gateway);
      }
    });
  } else if (!v4) w.u32(RTA.OIF, ns.lo.index);
  if (!v4) {
    const left = r.expires === 0 ? 0 : ticks(r.expires - ns.kernel.now());
    writeCacheInfo(w, 0, left, -(REFUSAL_ERRORS[r.type] ?? 0));
    w.u8(RTA.PREF, r.pref);
  }
  return { type: gone ? RTM_DELROUTE : RTM_NEWROUTE, flags, body: w.finish() };
}

// ---- reading requests

interface Parsed {
  route: Route;
  /** Next hops were named at all, for deletion. */
  hops: Hop[] | null;
}

function gatewayOf(a: Attributes, v6: boolean): Ip | null {
  const plain = a.get(RTA.GATEWAY);
  const via = a.get(RTA.VIA);
  if (plain && via) refuse(EINVAL, 'Nexthop configuration can not contain both GATEWAY and VIA');
  if (plain) {
    const { ip } = plain;
    if ((typeof ip === 'string') !== v6) refuse(EINVAL);
    return isAny(ip) ? null : ip;
  }
  if (!via) return null;
  const family = via.u16;
  if (family !== (v6 ? AF_INET6 : AF_INET)) refuse(EAFNOSUPPORT, 'Next hops of another family are not supported');
  return new Attributes(rewrap(via)).get(1)!.ip;
}
/** RTA_VIA carries a family in front of the address. */
function rewrap(a: Attribute): Uint8Array {
  const b = new Uint8Array(4 + a.bytes.length - 2);
  b[0] = b.length;
  b[2] = 1;
  b.set(a.bytes.subarray(2), 4);
  return b;
}
function noEncap(a: Attributes): void {
  if (a.has(RTA.ENCAP) || a.has(RTA.ENCAP_TYPE)) refuse(EOPNOTSUPP, 'lwt encapsulation type not supported');
}

function readHops(q: Query, v6: boolean, flags: number): Hop[] | null {
  const a = q.attributes;
  noEncap(a);
  const dev = (index: number): NetDevice | null => (index === 0 ? null : (q.ns.devices.get(index) ?? refuse(ENODEV)));
  const gateway = gatewayOf(a, v6);
  const mp = a.get(RTA.MULTIPATH);
  if (!mp || mp.bytes.length === 0) {
    const oif = a.get(RTA.OIF)?.u32 ?? 0;
    if (gateway === null && oif === 0) return null;
    return [{ dev: dev(oif), gateway, weight: 1, flags: flags & RTNH_F_ONLINK }];
  }
  const hops: Hop[] = [];
  const b = mp.bytes;
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  for (let at = 0; at + 8 <= b.length; ) {
    const length = dv.getUint16(at, true);
    if (length < 8 || at + length > b.length) refuse(EINVAL, 'Invalid nexthop configuration - extra data after nexthops');
    const f = b[at + 2]!;
    if (f & (RTNH_F_DEAD | RTNH_F_LINKDOWN)) refuse(EINVAL, 'Invalid flags for nexthop - can not contain DEAD or LINKDOWN');
    const inner = new Attributes(b.subarray(at + 8, at + length), mp.offset + 4 + at + 8);
    noEncap(inner);
    hops.push({ dev: dev(dv.getInt32(at + 4, true)), gateway: gatewayOf(inner, v6), weight: b[at + 3]! + 1, flags: f & RTNH_F_ONLINK });
    at += (length + 3) & ~3;
  }
  if (gateway !== null && hops[0]?.gateway !== gateway) refuse(EINVAL, 'Nexthop gateway does not match RTA_GATEWAY or RTA_VIA');
  return hops;
}

function readMetrics(a: Attributes): { metrics: Map<number, number> | null; congestion: string } {
  let metrics: Map<number, number> | null = null;
  let congestion = '';
  for (const m of a.get(RTA.METRICS)?.nested.list ?? []) {
    if (m.type === 0) continue;
    if (m.type > RTAX_MAX) refuse(EINVAL, 'Invalid metric type');
    if (m.type === RTAX_CC_ALGO) {
      congestion = m.text;
      if (!CONGESTION_NAMES.includes(congestion)) refuse(EINVAL, 'Unknown tcp congestion algorithm');
      continue;
    }
    let v = m.u32;
    if (m.type === 8) v = Math.min(v, 65535 - 40);
    if (m.type === 2) v = Math.min(v, 65535 - 15);
    if (m.type === 10) v = Math.min(v, 255);
    if (v !== 0) (metrics ??= new Map()).set(m.type, v);
  }
  return { metrics, congestion };
}

function read(q: Query): Parsed {
  q.needHeader('');
  const { head, attributes: a } = q;
  const v6 = q.family === AF_INET6;
  if (!v6 && q.family !== AF_INET) refuse(EAFNOSUPPORT);
  const bits = v6 ? 128 : 32;
  const prefix = head.getUint8(1);
  const srcPrefix = head.getUint8(2);
  if (prefix > bits || srcPrefix > bits) refuse(EINVAL, 'Invalid prefix length');
  const any: Ip = v6 ? ANY6 : 0;
  const dst = a.get(RTA.DST)?.ip ?? any;
  if (ipBits(dst) !== bits) refuse(EINVAL);
  if (network(dst, prefix) !== dst) refuse(EINVAL, 'Invalid prefix for given prefix length');
  const src = v6 && srcPrefix > 0 ? (a.get(RTA.SRC)?.ip ?? any) : null;
  const flags = head.getUint32(8, true);
  const { metrics, congestion } = readMetrics(a);
  if (a.has(RTA.NH_ID)) refuse(EINVAL, 'Nexthop id does not exist');
  const hops = readHops(q, v6, flags);
  const expires = a.get(RTA.EXPIRES)?.u32 ?? 0;
  const route = makeRoute(dst, prefix, a.get(RTA.TABLE)?.u32 ?? head.getUint8(4), head.getUint8(7), {
    src, srcPrefix, protocol: head.getUint8(5), scope: v6 ? 0 : head.getUint8(6), tos: head.getUint8(3), priority: a.get(RTA.PRIORITY)?.u32 ?? 0,
    prefsrc: a.get(RTA.PREFSRC)?.ip ?? null, metrics, congestion, pref: a.get(RTA.PREF)?.u8 ?? 0, hops: hops ?? [],
    expires: expires === 0 ? 0 : q.ns.kernel.now() + expires * 1e9,
  });
  if (route.table === 0) route.table = RT_TABLE_MAIN;
  return { route, hops };
}

// ---- checking next hops

/** Make sure that a next hop can be reached, and find its device. */
function resolve4(ns: NetNamespace, r: Route, h: Hop): void {
  if (h.gateway === null) {
    if (!h.dev) refuse(ENODEV);
    if (!h.dev.up) refuse(ENETDOWN, 'Device for nexthop is not up');
    return;
  }
  const invalid = (e: number): never => refuse(e, 'Nexthop has invalid gateway');
  if (h.flags & RTNH_F_ONLINK) {
    if (ns.routes.addressType(h.gateway) !== RTN_UNICAST) invalid(EINVAL);
    if (!h.dev) refuse(ENODEV, 'Nexthop device required for onlink');
    if (!h.dev.up) refuse(ENETDOWN, 'Nexthop device is not up');
    return;
  }
  const found = ns.routes.lookup(query(h.gateway, { oif: h.dev?.index ?? 0, minScope: r.scope + 1 }));
  if (typeof found === 'number') return invalid(-found === EINVAL ? EINVAL : -found);
  if (found.type !== RTN_UNICAST && found.type !== RTN_LOCAL) invalid(EINVAL);
  h.dev ??= found.hops[0]?.dev ?? null;
  if (!h.dev) invalid(EINVAL);
  if (!h.dev!.up) refuse(ENETDOWN, 'Device for nexthop is not up');
}

function resolve6(ns: NetNamespace, h: Hop): void {
  const { gateway } = h;
  if (gateway === null) {
    if (!h.dev) refuse(ENODEV);
  } else if (typeof gateway === 'string') {
    if (isMulticast(gateway) || ns.routes.isLocal(gateway)) refuse(EINVAL, 'Invalid gateway address');
    if (isLinkLocal6(gateway) || h.flags & RTNH_F_ONLINK) {
      if (!h.dev) refuse(EINVAL, 'Egress device not specified');
    } else {
      const found = ns.routes.lookup(query(gateway, { oif: h.dev?.index ?? 0 }));
      if (typeof found === 'number' || found.type !== RTN_UNICAST || found.hops[0]?.gateway) refuse(EHOSTUNREACH);
      h.dev ??= (found as Route).hops[0]?.dev ?? null;
    }
  }
  if (!h.dev) refuse(ENODEV);
  if (h.dev.conf6.disable_ipv6) refuse(EACCES, 'IPv6 is disabled on nexthop device');
  if (!h.dev.up) refuse(ENETDOWN, 'Nexthop device is not up');
}

export function prepare(ns: NetNamespace, r: Route, hops: Hop[] | null): void {
  const v6 = typeof r.dst === 'string';
  if (r.type > HIGHEST_TYPE) refuse(EINVAL, 'Invalid route type');
  if (v6) {
    if (r.type === RTN_UNSPEC) r.type = RTN_UNICAST;
    if (r.priority === 0) r.priority = 1024;
  } else if (r.scope < leastScope(r.type)) refuse(EINVAL, 'Invalid scope');
  if (refusing(r.type)) {
    if (!v6 && hops) refuse(EINVAL, 'Gateway, device and multipath can not be specified for this route type');
    r.hops = [];
  } else {
    if (!hops) refuse(ENODEV);
    if (!v6 && r.scope >= RT_SCOPE_HOST) {
      if (hops.length > 1) refuse(EINVAL, 'Route with host scope can not have multiple nexthops');
      if (hops[0]!.gateway !== null) refuse(EINVAL, 'Route with host scope can not have a gateway');
    }
    for (const h of hops) {
      if (v6) resolve6(ns, h);
      else resolve4(ns, r, h);
      if (!h.dev!.carrier) h.flags |= RTNH_F_LINKDOWN;
    }
  }
  if (r.prefsrc !== null && !ns.routes.isLocal(r.prefsrc) && (r.type !== RTN_LOCAL || r.prefsrc !== r.dst)) {
    refuse(EINVAL, v6 ? 'Invalid source address' : 'Invalid prefsrc address');
  }
}

export const newRoute: Handler = {
  header: 12,
  run(q): Answer {
    q.admin();
    const { route: r, hops } = read(q);
    prepare(q.ns, r, hops);
    const how = { create: q.has(NLM_F_CREATE), exclusive: q.has(NLM_F_EXCL), replace: q.has(NLM_F_REPLACE), append: q.has(NLM_F_APPEND) };
    const fib = q.ns.routes.fib(q.family);
    if (typeof r.dst === 'string' && how.append && !how.replace) joinSiblings(q.ns, fib, r);
    else fib.add(r, how);
    q.ns.routes.changed();
    q.ns.announcer?.route(r, false, how.replace ? 'replace' : how.append ? 'append' : 'add');
  },
};

/** IPv6 has one route per destination and metric, so a second gateway becomes another next hop of it. */
function joinSiblings(ns: NetNamespace, fib: Fib, r: Route): void {
  const old = fib.table(r.table).same(r.dst, r.prefix).find((o) => o.priority === r.priority && o.src === r.src && o.hops[0]?.gateway);
  if (old && r.hops[0]?.gateway) r.hops = [...old.hops, ...r.hops];
  fib.add(r, { create: true, exclusive: false, replace: old !== undefined, append: old === undefined });
  ns.routes.changed();
}

export const delRoute: Handler = {
  header: 12,
  run(q): Answer {
    q.admin();
    const { route: want, hops } = read(q);
    const v6 = typeof want.dst === 'string';
    const fib = q.ns.routes.fib(q.family);
    const table = fib.tables.get(want.table) ?? refuse(ESRCH, 'FIB table does not exist');
    const scope = q.head.getUint8(6);
    const fits = (r: Route): boolean => {
      if (want.type !== RTN_UNSPEC && r.type !== want.type && !(v6 && want.type === RTN_UNICAST)) return false;
      if (!v6 && (r.tos !== want.tos || (scope !== RT_SCOPE_NOWHERE && r.scope !== scope))) return false;
      if (want.protocol !== 0 && r.protocol !== want.protocol) return false;
      if (want.priority !== 0 && r.priority !== want.priority) return false;
      if (want.prefsrc !== null && r.prefsrc !== want.prefsrc) return false;
      if (v6 && r.src !== want.src) return false;
      if (want.metrics) for (const [k, v] of want.metrics) if (r.metrics?.get(k) !== v) return false;
      if (!hops) return true;
      const named = r.hops.map((h, i) => ({ ...h, dev: hops[i]?.dev ? h.dev : null, gateway: hops[i]?.gateway != null ? h.gateway : null }));
      return hops.length === r.hops.length ? sameHops(named, hops) : v6 && hops.length === 1 && r.hops.some((h) => h.gateway === hops[0]!.gateway);
    };
    const found = table.same(want.dst, want.prefix).find((r) => r.prefix === want.prefix && fits(r)) ?? refuse(ESRCH);
    if (v6 && hops?.length === 1 && found.hops.length > 1) {
      // Only one of several next hops goes away.
      const at = found.hops.findIndex((h) => h.gateway === hops[0]!.gateway && (!hops[0]!.dev || h.dev === hops[0]!.dev));
      const gone = { ...found, hops: found.hops.splice(at, 1) };
      q.ns.routes.changed();
      q.ns.announcer?.route(gone, true);
      return;
    }
    table.remove(found);
    fib.dropEmpty(want.table);
    q.ns.routes.changed();
    q.ns.announcer?.route(found, true);
  },
};

// ---- asking

export const getRoute: Handler = {
  header: 12,
  // Without a wish for one of the two, routes are shown but not what routers told us.
  filtered: (q) => q.r.sock.strict,
  *dump(q) {
    const { strict } = q.r.sock;
    const a = q.attributes;
    let table = 0;
    let oif = 0;
    let protocol = 0;
    let type = 0;
    if (strict) {
      table = a.get(RTA.TABLE)?.u32 ?? q.head.getUint8(4);
      oif = a.get(RTA.OIF)?.u32 ?? 0;
      protocol = q.head.getUint8(5);
      type = q.head.getUint8(7);
      if (oif !== 0 && !q.ns.devices.has(oif)) refuse(ENODEV);
    }
    const flags = q.complete ? q.head.getUint32(8, true) : 0;
    // No router announces prefixes to us.
    if (flags & RTM_F_PREFIX) return;
    const wants = { routes: !strict || !(flags & RTM_F_CLONED), lessons: !strict || (flags & RTM_F_CLONED) !== 0 };
    const lessons = wants.lessons ? [...q.ns.routes.lessons.all()] : [];
    for (const family of [AF_INET, AF_INET6]) {
      if (q.family !== AF_UNSPEC && q.family !== family) continue;
      const fib = q.ns.routes.fib(family);
      if (table !== 0 && !fib.tables.has(table)) {
        if (q.family === AF_UNSPEC) continue;
        refuse(ENOENT, family === AF_INET ? 'ipv4: FIB table does not exist' : 'FIB table does not exist');
      }
      for (const id of [...fib.tables.keys()].sort((x, y) => (x & 255) - (y & 255) || x - y)) {
        const t = fib.tables.get(id);
        if (!t || (table !== 0 && id !== table)) continue;
        for (const r of routesInOrder(t)) {
          if (protocol !== 0 && r.protocol !== protocol) continue;
          if (type !== 0 && r.type !== type) continue;
          if (oif !== 0 && !r.hops.some((h) => h.dev?.index === oif)) continue;
          if (wants.routes) yield routeMessage(q.ns, r);
          for (const l of lessons) if (l.route === r) yield lessonMessage(q.ns, l, r);
        }
      }
    }
  },
  run(q): Answer {
    q.needHeader(q.family === AF_INET6 ? 'Invalid header for get route request' : 'ipv4: Invalid header for route get request');
    const { ns, attributes: a, head } = q;
    const v6 = q.family === AF_INET6;
    if (!v6 && q.family !== AF_INET) refuse(EOPNOTSUPP);
    const any: Ip = v6 ? ANY6 : 0;
    const dst = a.get(RTA.DST)?.ip ?? any;
    const src = a.get(RTA.SRC)?.ip ?? null;
    if (typeof dst !== typeof any || (src !== null && typeof src !== typeof any)) refuse(EINVAL);
    const flags = head.getUint32(8, true);
    const port = (type: number): number => a.get(type)?.be16 ?? 0;
    const uid = a.get(RTA.UID)?.u32 ?? q.task.cred.uid;
    const lookup = query(dst, {
      src: src === null || isAny(src) ? null : src, oif: a.get(RTA.OIF)?.u32 ?? 0, iif: a.get(RTA.IIF)?.u32 ?? 0, tos: head.getUint8(3),
      mark: a.get(RTA.MARK)?.u32 ?? 0, uid, protocol: a.get(RTA.IP_PROTO)?.u8 ?? 0, sport: port(RTA.SPORT), dport: port(RTA.DPORT),
    });
    if (flags & RTM_F_FIB_MATCH) {
      const r = ns.routes.lookup(lookup);
      return typeof r === 'number' ? refuse(-r) : [routeMessage(ns, r)];
    }
    const iif = lookup.iif === 0 ? null : (ns.devices.get(lookup.iif) ?? refuse(ENODEV));
    if (iif === null && lookup.src !== null && lookup.oif === 0 && !ns.routes.isLocal(lookup.src)) refuse(ENETUNREACH);
    let path: Path | number;
    if (iif) path = incoming(ns, iif, dst, lookup);
    else path = ns.routes.output(lookup);
    if (typeof path === 'number') return refuse(-path);
    return [answer(q, path, lookup.src, iif, uid, flags)];
  },
};

/** What would happen to a packet that came in. */
function incoming(ns: NetNamespace, iif: NetDevice, dst: Ip, lookup: ReturnType<typeof query>): Path | number {
  if (iif === ns.lo && lookup.src === null) refuse(EINVAL);
  if (typeof dst === 'number' && isLoopback4(dst)) refuse(EINVAL);
  if (!ns.routes.isLocal(dst) && !(typeof dst === 'number' ? iif.conf4.forwarding : iif.conf6.forwarding)) return -EHOSTUNREACH;
  return ns.routes.output({ ...lookup, src: ns.routes.isLocal(dst) ? dst : lookup.src });
}

function answer(q: Query, p: Path, src: Ip | null, iif: NetDevice | null, uid: number, wants: number): Reply {
  const w = new Writer();
  const v4 = typeof p.dst === 'number';
  const bits = ipBits(p.dst);
  let flags = RTM_F_CLONED;
  if (p.type === RTN_LOCAL || (p.type === RTN_UNICAST && p.dev === q.ns.lo)) flags += RTCF_LOCAL;
  if (p.type === RTN_BROADCAST) flags += RTCF_LOCAL + RTCF_BROADCAST;
  if (p.type === RTN_MULTICAST) flags += RTCF_MULTICAST + (p.dst === 0xe0000001 || p.dev.groups.has(p.dst) ? RTCF_LOCAL : 0);
  const r = p.route;
  const lesson = q.ns.routes.lessons.about(p.dst, r);
  if (lesson && lesson.gateway !== null) flags += RTCF_REDIRECTED;
  // Linux does not say which table it was while the rules are the original ones.
  const real = !v4 || (wants & RTM_F_LOOKUP_TABLE && !q.ns.routes.fib(AF_INET).plain);
  const table = (real && r?.table) || RT_TABLE_MAIN;
  const show = p.dst;
  w.b(v4 ? AF_INET : AF_INET6).b(bits).b(src === null ? 0 : bits).b(q.head.getUint8(3)).b(table < 256 ? table : RT_TABLE_COMPAT);
  w.b(v4 ? 0 : (r?.protocol ?? 0)).b(0).b(p.type).w(flags);
  w.u32(RTA.TABLE, table).ip(RTA.DST, isAny(q.attributes.get(RTA.DST)?.ip ?? anyOf(show)) ? anyOf(show) : show);
  if (src !== null) w.ip(RTA.SRC, src);
  w.u32(RTA.OIF, p.dev.index);
  if (src === null && !iif) w.ip(RTA.PREFSRC, p.src);
  if (p.gateway !== null) w.ip(RTA.GATEWAY, p.gateway);
  writeMetrics(w, r, lesson);
  const mark = q.attributes.get(RTA.MARK)?.u32;
  if (mark) w.u32(RTA.MARK, mark);
  if (!v4 && r) w.u32(RTA.PRIORITY, r.priority);
  if (v4 && !iif) w.u32(RTA.UID, uid);
  if (iif) w.u32(RTA.IIF, iif.index);
  writeCacheInfo(w, p.type === RTN_LOCAL ? 1 : 2, lesson ? lifeLeft(q.ns, lesson) : 0, 0);
  if (!v4) w.u8(RTA.PREF, r?.pref ?? 0);
  return { type: RTM_NEWROUTE, body: w.finish() };
}
