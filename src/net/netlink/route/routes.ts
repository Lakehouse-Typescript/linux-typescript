/** RTM_NEWROUTE and friends, see rtnetlink(7) and ip-route(8). */
import { EAFNOSUPPORT, EHOSTUNREACH, EINVAL, ENETDOWN, ENETUNREACH, ENODEV, ENOENT, EOPNOTSUPP, ERANGE, ESRCH } from '../../../kernel/errno.ts';
import { ANY6, ipBits, isAny, isLoopback4, network } from '../../addr.ts';
import type { Ip } from '../../addr.ts';
import { AF_INET, AF_INET6 } from '../../constants.ts';
import type { NetDevice } from '../../device.ts';
import {
  makeRoute, routesInOrder, RTPROT_KERNEL, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST,
  RTN_UNICAST, RTN_UNSPEC, RTNH_F_DEAD, RTNH_F_LINKDOWN, RTNH_F_ONLINK, sameHops,
} from '../../fib.ts';
import type { Hop, Route, RouteQuery } from '../../fib.ts';
import type { NetNamespace } from '../../namespace.ts';
import { query } from '../../routing.ts';
import type { Path } from '../../routing.ts';
import { CONGESTION_NAMES } from '../../tcp/congestion.ts';
import { Attributes, refuse, Writer } from '../attributes.ts';
import type { Attribute } from '../attributes.ts';
import type { Answer, Reply } from '../socket.ts';
import { NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE } from '../socket.ts';
import { RTM_NEWROUTE } from './message.ts';
import type { Handler, Query } from './message.ts';
import {
  lessonMessage, lifeLeft, refusing, routeMessage, RT_TABLE_COMPAT, RTA, RTAX_CC_ALGO, RTCF_REDIRECTED, RTM_F_CLONED, writeCacheInfo, writeMetrics,
} from './route-message.ts';
import { addRoute6, deleteRoute6, getRoute6, prepare6 } from './routes6.ts';

const RTAX_MAX = 17;
const HIGHEST_TYPE = 11;
const RTM_F_PREFIX = 0x800;
const RTM_F_LOOKUP_TABLE = 0x1000;
const RTM_F_FIB_MATCH = 0x2000;
// What the flags of `ip route get` say about the destination.
const RTCF_LOCAL = 0x80000000;
const RTCF_BROADCAST = 0x10000000;
const RTCF_MULTICAST = 0x20000000;

/** The narrowest scope that makes sense for a type of destination. */
function leastScope(type: number): number {
  if (type === RTN_LOCAL) return RT_SCOPE_HOST;
  if (type === RTN_BROADCAST || type === 4) return RT_SCOPE_LINK;
  return type === RTN_UNSPEC || type > 9 ? RT_SCOPE_NOWHERE : RT_SCOPE_UNIVERSE;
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
  if (v6) {
    if (via) refuse(EINVAL, 'IPv6 does not support RTA_VIA attribute');
    if (plain && plain.bytes.length < 16) refuse(ERANGE, 'Attribute failed policy validation', plain.offset);
    return plain?.ip ?? null;
  }
  if (plain && via) refuse(EINVAL, 'Nexthop configuration can not contain both GATEWAY and VIA');
  if (plain) {
    const { ip } = plain;
    if (typeof ip === 'string') refuse(EINVAL);
    return isAny(ip) ? null : ip;
  }
  if (!via) return null;
  if (via.u16 !== AF_INET) refuse(EAFNOSUPPORT, 'Next hops of another family are not supported');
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
    const to = gatewayOf(inner, v6);
    if (v6 && to === null) refuse(EINVAL, 'Device only routes can not be added for IPv6 using the multipath API.');
    hops.push({ dev: dev(dv.getInt32(at + 4, true)), gateway: to, weight: b[at + 3]! + 1, flags: f & RTNH_F_ONLINK });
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
  if (!v6 && network(dst, prefix) !== dst) refuse(EINVAL, 'Invalid prefix for given prefix length');
  const src = v6 && srcPrefix > 0 ? network(a.get(RTA.SRC)?.ip ?? any, srcPrefix) : null;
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

export function prepare(ns: NetNamespace, r: Route, hops: Hop[] | null): void {
  if (r.type > HIGHEST_TYPE) refuse(EINVAL, 'Invalid route type');
  if (typeof r.dst === 'string') return prepare6(ns, r, hops);
  if (r.scope < leastScope(r.type)) refuse(EINVAL, 'Invalid scope');
  if (refusing(r.type)) {
    if (hops) refuse(EINVAL, 'Gateway, device and multipath can not be specified for this route type');
    r.hops = [];
  } else {
    if (!hops) refuse(ENODEV);
    if (r.scope >= RT_SCOPE_HOST) {
      if (hops.length > 1) refuse(EINVAL, 'Route with host scope can not have multiple nexthops');
      if (hops[0]!.gateway !== null) refuse(EINVAL, 'Route with host scope can not have a gateway');
    }
    for (const h of hops) {
      resolve4(ns, r, h);
      if (!h.dev!.carrier) h.flags |= RTNH_F_LINKDOWN;
    }
  }
  if (r.prefsrc !== null && !ns.routes.isLocal(r.prefsrc) && (r.type !== RTN_LOCAL || r.prefsrc !== r.dst)) refuse(EINVAL, 'Invalid prefsrc address');
}

export const newRoute: Handler = {
  header: 12,
  run(q): Answer {
    q.admin();
    const { route: r, hops } = read(q);
    prepare(q.ns, r, hops);
    const how = { create: q.has(NLM_F_CREATE), exclusive: q.has(NLM_F_EXCL), replace: q.has(NLM_F_REPLACE), append: q.has(NLM_F_APPEND), listed: q.attributes.has(RTA.MULTIPATH) };
    if (q.family === AF_INET6) return addRoute6(q.ns, r, how);
    q.ns.routes.fib4.add(r, how);
    q.ns.routes.changed();
    q.ns.announcer?.route(r, false, how.replace ? 'replace' : how.append ? 'append' : 'add');
  },
};

export const delRoute: Handler = {
  header: 12,
  run(q): Answer {
    q.admin();
    const { route: want, hops } = read(q);
    if (q.family === AF_INET6) {
      if (!(q.head.getUint32(8, true) & RTM_F_CLONED)) return deleteRoute6(q.ns, want, hops);
      return want.prefix === 128 && q.ns.routes.lessons.forget(want.dst) ? undefined : refuse(ESRCH);
    }
    const fib = q.ns.routes.fib4;
    const table = fib.tables.get(want.table) ?? refuse(ESRCH, 'FIB table does not exist');
    const scope = q.head.getUint8(6);
    const fits = (r: Route): boolean => {
      if (want.type !== RTN_UNSPEC && r.type !== want.type) return false;
      if (r.tos !== want.tos || (scope !== RT_SCOPE_NOWHERE && r.scope !== scope)) return false;
      if (want.protocol !== 0 && r.protocol !== want.protocol) return false;
      if (want.priority !== 0 && r.priority !== want.priority) return false;
      if (want.prefsrc !== null && r.prefsrc !== want.prefsrc) return false;
      if (want.metrics) for (const [k, v] of want.metrics) if (r.metrics?.get(k) !== v) return false;
      if (!hops) return true;
      const named = r.hops.map((h, i) => ({ ...h, dev: hops[i]?.dev ? h.dev : null, gateway: hops[i]?.gateway != null ? h.gateway : null }));
      return sameHops(named, hops);
    };
    const found = table.same(want.dst, want.prefix).find((r) => r.prefix === want.prefix && fits(r)) ?? refuse(ESRCH);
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
  filtered: (q) => {
    if (!q.r.sock.strict) return false;
    const { head, attributes: a } = q;
    const wishes = head.getUint8(4) || head.getUint8(5) || head.getUint8(7) || head.getUint32(8, true) & RTM_F_CLONED;
    return wishes || a.has(RTA.TABLE) || a.has(RTA.OIF) ? true : 'entries';
  },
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
    const wants = { routes: !strict || !(flags & RTM_F_CLONED), lessons: !strict || (flags & RTM_F_CLONED) !== 0 };
    const lessons = wants.lessons ? [...q.ns.routes.lessons.all()] : [];
    for (const family of [AF_INET, AF_INET6]) {
      if (!q.wants(family)) continue;
      const fib = q.ns.routes.fib(family);
      if (table !== 0 && !fib.tables.has(table)) {
        if (q.family !== family) continue;
        refuse(ENOENT, `ipv${family === AF_INET ? 4 : 6}: FIB table does not exist`);
      }
      for (const t of fib.listed()) {
        if (table !== 0 && t.id !== table) continue;
        for (const r of routesInOrder(t)) {
          if (protocol !== 0 && r.protocol !== protocol) continue;
          if (type !== 0 && r.type !== type) continue;
          if (oif !== 0 && !r.hops.some((h) => h.dev?.index === oif)) continue;
          // Only the networks that routers announced.
          if (flags & RTM_F_PREFIX && !(r.learned && r.protocol === RTPROT_KERNEL)) continue;
          if (wants.routes) yield routeMessage(q.ns, r);
          for (const l of lessons) if (l.route === r) yield lessonMessage(q.ns, l, r);
        }
      }
    }
  },
  run(q): Answer {
    if (q.family === AF_INET6) return getRoute6(q);
    q.needHeader('ipv4: Invalid header for route get request');
    const { ns, head } = q;
    if (q.family !== AF_INET) refuse(EOPNOTSUPP);
    const flags = head.getUint32(8, true);
    const lookup = readQuestion(q);
    if (flags & RTM_F_FIB_MATCH) {
      const r = ns.routes.lookup(lookup);
      return typeof r === 'number' ? refuse(-r) : [routeMessage(ns, r)];
    }
    const iif = lookup.iif === 0 ? null : (ns.devices.get(lookup.iif) ?? refuse(ENODEV));
    if (iif === null && lookup.src !== null && lookup.oif === 0 && !ns.routes.isLocal(lookup.src)) refuse(ENETUNREACH);
    let path: Path | number;
    if (iif) path = incoming(ns, iif, lookup.dst, lookup);
    else path = ns.routes.output(lookup);
    if (typeof path === 'number') return refuse(-path);
    return [answer(q, path, lookup.src, iif, lookup.uid, flags)];
  },
};

/** Where a program wants to go. */
export function readQuestion(q: Query): RouteQuery {
  const { attributes: a, head } = q;
  const any: Ip = q.family === AF_INET6 ? ANY6 : 0;
  const dst = a.get(RTA.DST)?.ip ?? any;
  const src = a.get(RTA.SRC)?.ip ?? any;
  if (typeof dst !== typeof any || typeof src !== typeof any) refuse(EINVAL);
  const port = (type: number): number => a.get(type)?.be16 ?? 0;
  return query(dst, {
    src: isAny(src) ? null : src, oif: a.get(RTA.OIF)?.u32 ?? 0, iif: a.get(RTA.IIF)?.u32 ?? 0, tos: head.getUint8(3), mark: a.get(RTA.MARK)?.u32 ?? 0,
    uid: a.get(RTA.UID)?.u32 ?? q.task.cred.uid, protocol: a.get(RTA.IP_PROTO)?.u8 ?? 0, sport: port(RTA.SPORT), dport: port(RTA.DPORT),
  });
}

/** What would happen to a packet that came in. */
function incoming(ns: NetNamespace, iif: NetDevice, dst: Ip, lookup: RouteQuery): Path | number {
  if (iif === ns.lo && lookup.src === null) refuse(EINVAL);
  if (typeof dst === 'number' && isLoopback4(dst)) refuse(EINVAL);
  if (!ns.routes.isLocal(dst) && !iif.conf4.forwarding) return -EHOSTUNREACH;
  return ns.routes.output({ ...lookup, src: ns.routes.isLocal(dst) ? dst : lookup.src });
}

function answer(q: Query, p: Path, src: Ip | null, iif: NetDevice | null, uid: number, wants: number): Reply {
  const w = new Writer();
  let flags = RTM_F_CLONED;
  if (p.type === RTN_LOCAL || (p.type === RTN_UNICAST && p.dev === q.ns.lo)) flags += RTCF_LOCAL;
  if (p.type === RTN_BROADCAST) flags += RTCF_LOCAL + RTCF_BROADCAST;
  if (p.type === RTN_MULTICAST) flags += RTCF_MULTICAST + (p.dev.groups.has(p.dst) ? RTCF_LOCAL : 0);
  const r = p.route;
  const lesson = q.ns.routes.lessons.about(p.dst, r);
  if (lesson && lesson.gateway !== null) flags += RTCF_REDIRECTED;
  // Linux does not say which table it was while the rules are the original ones.
  const table = (wants & RTM_F_LOOKUP_TABLE && !q.ns.routes.fib4.plain && r?.table) || RT_TABLE_MAIN;
  w.b(AF_INET).b(32).b(src === null ? 0 : 32).b(q.head.getUint8(3)).b(table < 256 ? table : RT_TABLE_COMPAT).b(0).b(0).b(p.type).w(flags);
  w.u32(RTA.TABLE, table).ip(RTA.DST, isAny(q.attributes.get(RTA.DST)?.ip ?? 0) ? 0 : p.dst);
  if (src !== null) w.ip(RTA.SRC, src);
  w.u32(RTA.OIF, p.dev.index);
  if (src === null && !iif) w.ip(RTA.PREFSRC, p.src);
  if (p.gateway !== null) w.ip(RTA.GATEWAY, p.gateway);
  writeMetrics(w, r, lesson);
  const mark = q.attributes.get(RTA.MARK)?.u32;
  if (mark) w.u32(RTA.MARK, mark);
  if (iif) w.u32(RTA.IIF, iif.index);
  else w.u32(RTA.UID, uid);
  writeCacheInfo(w, p.type === RTN_LOCAL ? 1 : 2, lesson ? lifeLeft(q.ns, lesson) : 0, 0);
  return { type: RTM_NEWROUTE, body: w.finish() };
}
