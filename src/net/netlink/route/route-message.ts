/** How a route looks in messages, see rtnetlink(7). The order of the attributes is the one that a real system uses. */
import { ipBits } from '../../addr.ts';
import { AF_INET, AF_INET6 } from '../../constants.ts';
import { RTAX_LOCK, RTAX_MTU, RTN_UNICAST } from '../../fib.ts';
import type { Hop, Route } from '../../fib.ts';
import type { Lesson } from '../../learned.ts';
import type { NetNamespace } from '../../namespace.ts';
import { Writer } from '../attributes.ts';
import type { Reply } from '../socket.ts';
import { RTM_DELROUTE, RTM_NEWROUTE, ticks } from './message.ts';

export const RTA = {
  DST: 1, SRC: 2, IIF: 3, OIF: 4, GATEWAY: 5, PRIORITY: 6, PREFSRC: 7, METRICS: 8, MULTIPATH: 9, CACHEINFO: 12, TABLE: 15, MARK: 16, VIA: 18,
  PREF: 20, ENCAP_TYPE: 21, ENCAP: 22, EXPIRES: 23, UID: 25, IP_PROTO: 27, SPORT: 28, DPORT: 29, NH_ID: 30,
} as const;
export const RTAX_CC_ALGO = 16;
/** rtm_table for tables that do not fit into a byte. */
export const RT_TABLE_COMPAT = 252;

export const RTM_F_CLONED = 0x200;
export const RTCF_REDIRECTED = 0x40000;

/** Types that say how to refuse, without a next hop. */
export const refusing = (type: number): boolean => type >= 6 && type <= 9;

export function writeMetrics(w: Writer, r: Route | null, lesson: Lesson | null = null): void {
  if (!r?.metrics && !r?.congestion && !lesson?.mtu) return;
  w.nest(RTA.METRICS, () => {
    const metrics = new Map(r?.metrics ?? []);
    if (lesson?.mtu) metrics.set(RTAX_MTU, lesson.mtu);
    if (lesson?.locked) metrics.set(RTAX_LOCK, (metrics.get(RTAX_LOCK) ?? 0) | (1 << RTAX_MTU));
    for (const [type, v] of [...metrics].sort((a, b) => a[0] - b[0])) w.u32(type, v);
    if (r?.congestion) w.text(RTAX_CC_ALGO, r.congestion);
  });
}
export function writeCacheInfo(w: Writer, uses: number, expires: number, error: number): void {
  w.nest(RTA.CACHEINFO, () => w.w(uses).w(0).w(expires).w(error).w(0).w(0).w(0).w(0));
}

/** Nobody hears when an IPv6 router's better way ends. */
export const lifeLeft = (ns: NetNamespace, l: Lesson): number => (typeof l.dst === 'string' && l.mtu === 0 ? 0 : ticks(l.until - ns.kernel.now()));

/** What a router told us about the way to one destination looks like a route of its own. */
export function lessonMessage(ns: NetNamespace, l: Lesson, r: Route): Reply {
  const w = new Writer();
  const v4 = typeof l.dst === 'number';
  w.b(v4 ? AF_INET : AF_INET6).b(ipBits(l.dst)).b(0).b(0).b(r.table < 256 ? r.table : RT_TABLE_COMPAT).b(0).b(0).b(RTN_UNICAST);
  w.w(RTM_F_CLONED + (l.gateway === null ? 0 : RTCF_REDIRECTED)).u32(RTA.TABLE, r.table).ip(RTA.DST, l.dst).u32(RTA.OIF, l.dev.index);
  const gateway = l.gateway ?? r.hops.find((h) => h.dev === l.dev)?.gateway ?? null;
  if (gateway !== null && gateway !== l.dst) w.ip(RTA.GATEWAY, gateway);
  writeMetrics(w, r, l);
  if (!v4) w.u32(RTA.PRIORITY, r.priority);
  writeCacheInfo(w, 0, lifeLeft(ns, l), 0);
  if (!v4) w.u8(RTA.PREF, r.pref);
  return { type: RTM_NEWROUTE, body: w.finish() };
}

/** Several next hops, with their shares of the traffic. */
function writeHops(w: Writer, hops: Hop[]): void {
  w.nest(RTA.MULTIPATH, () => {
    for (const h of hops) {
      w.h(h.gateway === null ? 8 : typeof h.gateway === 'number' ? 16 : 28).b(h.flags).b(h.weight - 1).w(h.dev?.index ?? 0);
      if (h.gateway !== null) w.ip(RTA.GATEWAY, h.gateway);
    }
  });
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
  if (v4) {
    if (r.priority !== 0) w.u32(RTA.PRIORITY, r.priority);
    writeMetrics(w, r);
    if (r.prefsrc !== null) w.ip(RTA.PREFSRC, r.prefsrc);
  } else {
    if (r.prefsrc !== null) w.ip(RTA.PREFSRC, r.prefsrc);
    writeMetrics(w, r);
    w.u32(RTA.PRIORITY, r.priority);
  }
  if (single) {
    if (single.gateway !== null) w.ip(RTA.GATEWAY, single.gateway);
    if (single.dev) w.u32(RTA.OIF, single.dev.index);
  } else if (r.hops.length > 1) writeHops(w, r.hops);
  else if (!v4) w.u32(RTA.OIF, ns.lo.index);
  if (!v4) {
    writeCacheInfo(w, 0, gone ? 0 : timeLeft(ns, r), 0);
    w.u8(RTA.PREF, r.pref);
  }
  return { type: gone ? RTM_DELROUTE : RTM_NEWROUTE, flags, body: w.finish() };
}
/** Until an IPv6 route expires. */
export const timeLeft = (ns: NetNamespace, r: Route): number => (r.expires === 0 ? 0 : Math.min(0x7fffffff, Math.round((r.expires - ns.kernel.now()) / 1e7)));
