/** Where RTM_NEWROUTE and friends treat IPv6 in another way. */
import { EACCES, EEXIST, EHOSTUNREACH, EINVAL, EMSGSIZE, ENETDOWN, ENETUNREACH, ENODEV, ENOENT, ESRCH, fail } from '../../../kernel/errno.ts';
import { ANY6, isAny, isLinkLocal6, isMulticast, isMulticast6 } from '../../addr.ts';
import type { Ip6 } from '../../addr.ts';
import { AF_INET6 } from '../../constants.ts';
import type { NetDevice } from '../../device.ts';
import { RT_TABLE_MAIN, RTN_LOCAL, RTN_UNICAST, RTN_UNSPEC, RTNH_F_LINKDOWN, RTNH_F_ONLINK, RTPROT_BOOT } from '../../fib.ts';
import type { Hop, Route } from '../../fib.ts';
import type { NetNamespace } from '../../namespace.ts';
import { query } from '../../routing.ts';
import type { Path } from '../../routing.ts';
import { refuse, Writer } from '../attributes.ts';
import type { Answer, Reply } from '../socket.ts';
import { RTM_NEWROUTE } from './message.ts';
import type { Query } from './message.ts';
import {
  lifeLeft, refusing, routeMessage, RT_TABLE_COMPAT, RTA, RTCF_REDIRECTED, RTM_F_CLONED, writeCacheInfo, writeMetrics,
} from './route-message.ts';
import { readQuestion } from './routes.ts';

const RTM_F_FIB_MATCH = 0x2000;

/** Make sure that a next hop can be reached, and find its device. */
function resolve(ns: NetNamespace, h: Hop): void {
  const gateway = h.gateway as Ip6 | null;
  if (gateway !== null) {
    if (ns.routes.isLocal(gateway)) refuse(EINVAL, 'Gateway can not be a local address');
    if (isMulticast(gateway) || isAny(gateway)) refuse(EINVAL, 'Invalid gateway address');
    if (isLinkLocal6(gateway) || h.flags & RTNH_F_ONLINK) {
      if (!h.dev) refuse(EINVAL, 'Egress device not specified');
    } else {
      const found = ns.routes.lookup(query(gateway, { oif: h.dev?.index ?? 0 }));
      if (typeof found === 'number' || found.type !== RTN_UNICAST || found.hops[0]?.gateway) return refuse(EHOSTUNREACH);
      h.dev ??= found.hops[0]?.dev ?? null;
    }
    if (h.dev === ns.lo) refuse(EINVAL, 'Egress device can not be loopback device for this route');
  }
  if (!h.dev?.inet6) return refuse(ENODEV);
  if (h.dev.conf6.disable_ipv6) refuse(EACCES, 'IPv6 is disabled on nexthop device');
  if (!h.dev.up) refuse(ENETDOWN, 'Nexthop device is not up');
}

export function prepare6(ns: NetNamespace, r: Route, hops: Hop[] | null): void {
  if (r.type === RTN_UNSPEC) r.type = RTN_UNICAST;
  if (r.priority === 0) r.priority = 1024;
  if (r.protocol === 0) r.protocol = RTPROT_BOOT;
  // RFC 4191 2.1 takes what is reserved for medium.
  if (r.pref !== 1 && r.pref !== 3) r.pref = 0;
  if (refusing(r.type)) r.hops = [];
  else {
    if (!hops) refuse(ENODEV);
    for (const h of hops) {
      resolve(ns, h);
      if (!h.dev!.carrier) h.flags |= RTNH_F_LINKDOWN;
    }
  }
  if (r.prefsrc !== null && !ns.routes.isLocal(r.prefsrc) && (r.type !== RTN_LOCAL || r.prefsrc !== r.dst)) refuse(EINVAL, 'Invalid source address');
}

const sameWay = (a: Hop, b: Hop): boolean => a.dev === b.dev && a.gateway === b.gateway;

export function addRoute6(ns: NetNamespace, r: Route, how: { create: boolean; exclusive: boolean; replace: boolean; append: boolean; listed?: boolean }): void {
  if (r.hops.some((h, i) => r.hops.findIndex((o) => sameWay(o, h)) !== i)) fail(EEXIST);
  if (how.replace && !how.create && ns.routes.fib6.equal6(r).length === 0) refuse(ENOENT, 'Can not replace route - no match found');
  const news = ns.routes.fib6.add6(r, how);
  ns.routes.changed();
  ns.routes.watch(r);
  ns.announcer?.route(news.told, false, news.how);
}

/** Naming a gateway takes one next hop away. Everything else takes the whole route. */
export function deleteRoute6(ns: NetNamespace, want: Route, hops: Hop[] | null): void {
  const fib = ns.routes.fib6;
  const table = fib.tables.get(want.table) ?? refuse(ESRCH, 'FIB table does not exist');
  const fits = (r: Route): boolean =>
    r.src === want.src && r.srcPrefix === want.srcPrefix && (want.protocol === 0 || r.protocol === want.protocol) && (want.priority === 0 || r.priority === want.priority)
    && (want.prefsrc === null || r.prefsrc === want.prefsrc);
  const gone = (r: Route): void => {
    ns.routes.changed();
    ns.announcer?.route(r, true);
  };
  for (const h of hops ?? [null]) {
    const leads = (o: Hop): boolean => (!h?.dev || o.dev === h.dev) && (!h || h.gateway === null || o.gateway === h.gateway);
    // Routes that refuse lead to the loopback device, as far as others can see.
    const refused = h?.dev === ns.lo && h.gateway === null;
    const found = table.same(want.dst, want.prefix).find((r) => fits(r) && (h === null || r.hops.some(leads) || (refused && r.hops.length === 0))) ?? refuse(ESRCH);
    const at = h === null ? 0 : Math.max(0, found.hops.findIndex(leads));
    if (h && h.gateway !== null && found.hops.length > 1) {
      gone({ ...found, hops: found.hops.splice(at, 1) });
      continue;
    }
    table.remove(found);
    gone({ ...found, hops: [...found.hops.slice(at), ...found.hops.slice(0, at)] });
  }
  fib.dropEmpty(want.table);
}

/** What SIOCDELRT does: one next hop goes, whether or not it is alone. */
export function deleteHop6(ns: NetNamespace, dst: Ip6, prefix: number, priority: number, way: { dev: NetDevice | null; gateway: Ip6 | null }): void {
  const fib = ns.routes.fib6;
  const leads = (h: Hop): boolean => (!way.dev || h.dev === way.dev) && (way.gateway === null || h.gateway === way.gateway);
  const table = fib.table(RT_TABLE_MAIN);
  const found = table.same(dst, prefix).find((r) => (priority === 0 || r.priority === priority) && (r.hops.length === 0 || r.hops.some(leads))) ?? fail(ESRCH);
  const gone = found.hops.length > 1 ? { ...found, hops: found.hops.splice(found.hops.findIndex(leads), 1) } : found;
  if (gone === found) table.remove(found);
  ns.routes.changed();
  ns.announcer?.route(gone, true);
}

export function getRoute6(q: Query): Answer {
  q.needHeader('Invalid header for get route request');
  const { ns } = q;
  const ask = readQuestion(q);
  const dst = ask.dst as Ip6;
  if (q.head.getUint32(8, true) & RTM_F_FIB_MATCH) {
    const r = ns.routes.lookup(ask);
    return typeof r === 'number' ? refuse(-r) : [routeMessage(ns, r)];
  }
  if (ask.iif !== 0) {
    if (!ns.devices.has(ask.iif)) refuse(ENODEV);
    if (isMulticast6(dst)) refuse(EMSGSIZE);
  }
  const path = ns.routes.follow6(ask, dst);
  return typeof path === 'number' ? refuse(-path) : [answer(q, path, (ask.src ?? ANY6) as Ip6, ask.iif)];
}

function answer(q: Query, p: Path, src: Ip6, iif: number): Reply {
  const { ns } = q;
  const w = new Writer();
  const r = p.route ?? refuse(ENETUNREACH);
  const lesson = ns.routes.lessons.about(p.dst, r);
  const flags = (lesson ? RTM_F_CLONED : 0) + (lesson && lesson.gateway !== null ? RTCF_REDIRECTED : 0);
  w.b(AF_INET6).b(128).b(128).b(0).b(r.table < 256 ? r.table : RT_TABLE_COMPAT).b(r.protocol).b(r.scope).b(r.type).w(flags);
  w.u32(RTA.TABLE, r.table).ip(RTA.DST, p.dst).ip(RTA.SRC, src);
  if (iif !== 0) w.u32(RTA.IIF, iif);
  else {
    const own = r.prefsrc ?? ns.routes.source6(r.hops[0]?.dev ?? p.dev, p.dst as Ip6);
    if (own !== null) w.ip(RTA.PREFSRC, own);
  }
  if (r.prefsrc !== null) w.ip(RTA.PREFSRC, r.prefsrc);
  writeMetrics(w, r, lesson);
  w.u32(RTA.PRIORITY, r.priority);
  if (p.gateway !== null) w.ip(RTA.GATEWAY, p.gateway);
  w.u32(RTA.OIF, p.dev.index);
  writeCacheInfo(w, 2, lesson ? lifeLeft(ns, lesson) : 0, 0);
  w.u8(RTA.PREF, r.pref);
  return { type: RTM_NEWROUTE, body: w.finish() };
}
