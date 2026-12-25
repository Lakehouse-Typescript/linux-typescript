/** RTM_NEWRULE and friends: which routing table a packet uses. See ip-rule(8). */
import { EAFNOSUPPORT, EEXIST, EINVAL, ENOENT } from '../../../kernel/errno.ts';
import { ipBits, network } from '../../addr.ts';
import type { Ip } from '../../addr.ts';
import { AF_INET, AF_INET6, AF_UNSPEC } from '../../constants.ts';
import { FIB_RULE_INVERT, FR_ACT_GOTO, FR_ACT_PROHIBIT, FR_ACT_TO_TBL, makeRule } from '../../fib.ts';
import type { Fib, Rule } from '../../fib.ts';
import type { NetNamespace } from '../../namespace.ts';
import { refuse, Writer } from '../attributes.ts';
import type { Answer, Reply } from '../socket.ts';
import { NLM_F_EXCL } from '../socket.ts';
import { RTM_DELRULE, RTM_NEWRULE } from './message.ts';
import type { Handler, Query } from './message.ts';

const FRA = {
  DST: 1, SRC: 2, IIFNAME: 3, GOTO: 4, PRIORITY: 6, FWMARK: 10, SUPPRESS_IFGROUP: 13, SUPPRESS_PREFIXLEN: 14, TABLE: 15, FWMASK: 16,
  OIFNAME: 17, L3MDEV: 19, UID_RANGE: 20, PROTOCOL: 21, IP_PROTO: 22, SPORT_RANGE: 23, DPORT_RANGE: 24,
} as const;
const UNRESOLVED = 4;
const IIF_DETACHED = 8;
const OIF_DETACHED = 16;

export function ruleMessage(ns: NetNamespace, r: Rule, family: number, gone = false): Reply {
  const w = new Writer();
  const fib = ns.routes.fib(family);
  let flags = r.flags & FIB_RULE_INVERT;
  if (r.action === FR_ACT_GOTO && !fib.rules.some((o) => o.priority === r.target)) flags |= UNRESOLVED;
  if (r.iif !== '' && !ns.byName(r.iif)) flags |= IIF_DETACHED;
  if (r.oif !== '' && !ns.byName(r.oif)) flags |= OIF_DETACHED;
  w.b(family).b(r.toPrefix).b(r.fromPrefix).b(r.tos).b(r.table < 256 ? r.table : 252).b(0).b(0).b(r.action).w(flags);
  w.u32(FRA.TABLE, r.table).u32(FRA.SUPPRESS_PREFIXLEN, r.suppressPrefix).u8(FRA.PROTOCOL, r.protocol);
  if (r.action === FR_ACT_GOTO) w.u32(FRA.GOTO, r.target);
  if (r.iif !== '') w.text(FRA.IIFNAME, r.iif);
  if (r.oif !== '') w.text(FRA.OIFNAME, r.oif);
  if (r.priority !== 0) w.u32(FRA.PRIORITY, r.priority);
  if (r.mark !== 0 || r.markMask !== 0) w.u32(FRA.FWMARK, r.mark).u32(FRA.FWMASK, r.markMask);
  if (r.uids) w.nest(FRA.UID_RANGE, () => w.w(r.uids![0]).w(r.uids![1]));
  if (r.suppressGroup !== -1) w.u32(FRA.SUPPRESS_IFGROUP, r.suppressGroup);
  if (r.sports) w.nest(FRA.SPORT_RANGE, () => w.h(r.sports![0]).h(r.sports![1]));
  if (r.dports) w.nest(FRA.DPORT_RANGE, () => w.h(r.dports![0]).h(r.dports![1]));
  if (r.ipProtocol !== 0) w.u8(FRA.IP_PROTO, r.ipProtocol);
  if (r.toPrefix > 0) w.ip(FRA.DST, r.to!);
  if (r.fromPrefix > 0) w.ip(FRA.SRC, r.from!);
  return { type: gone ? RTM_DELRULE : RTM_NEWRULE, body: w.finish() };
}

function read(q: Query): Rule {
  q.needHeader('Invalid msg length');
  const { head, attributes: a } = q;
  const bits = q.family === AF_INET6 ? 128 : 32;
  const r = makeRule(a.get(FRA.PRIORITY)?.u32 ?? 0, a.get(FRA.TABLE)?.u32 ?? head.getUint8(4));
  r.toPrefix = head.getUint8(1);
  r.fromPrefix = head.getUint8(2);
  r.tos = head.getUint8(3);
  r.action = head.getUint8(7);
  r.flags = head.getUint32(8, true) & FIB_RULE_INVERT;
  r.protocol = a.get(FRA.PROTOCOL)?.u8 ?? 0;
  if (r.toPrefix > bits || r.fromPrefix > bits) refuse(EINVAL, 'Invalid prefix length');
  const address = (type: number, prefix: number): Ip | null => {
    if (prefix === 0) return null;
    const ip = a.need(type, 'Invalid address length').ip;
    return ipBits(ip) === bits ? network(ip, prefix) : refuse(EINVAL, 'Invalid address length');
  };
  r.to = address(FRA.DST, r.toPrefix);
  r.from = address(FRA.SRC, r.fromPrefix);
  r.iif = a.get(FRA.IIFNAME)?.text ?? '';
  r.oif = a.get(FRA.OIFNAME)?.text ?? '';
  const mark = a.get(FRA.FWMARK);
  r.mark = mark?.u32 ?? 0;
  r.markMask = a.get(FRA.FWMASK)?.u32 ?? (mark && r.mark !== 0 ? 0xffffffff : 0);
  r.target = a.get(FRA.GOTO)?.u32 ?? 0;
  const pair = (type: number, half: 2 | 4, name: string): [number, number] | null => {
    const b = a.get(type)?.bytes;
    if (!b) return null;
    if (b.length < half * 2) refuse(EINVAL, 'Invalid range');
    const dv = new DataView(b.buffer, b.byteOffset);
    const p: [number, number] = half === 2 ? [dv.getUint16(0, true), dv.getUint16(2, true)] : [dv.getUint32(0, true), dv.getUint32(4, true)];
    // The first and the last port cannot be part of a range.
    const fits = p[0] <= p[1] && (half === 4 || (p[0] > 0 && p[1] < 0xffff));
    return fits ? p : refuse(EINVAL, `Invalid ${name} range`);
  };
  r.uids = pair(FRA.UID_RANGE, 4, 'uid');
  r.sports = pair(FRA.SPORT_RANGE, 2, 'sport');
  r.dports = pair(FRA.DPORT_RANGE, 2, 'dport');
  r.ipProtocol = a.get(FRA.IP_PROTO)?.u8 ?? 0;
  r.suppressPrefix = a.get(FRA.SUPPRESS_PREFIXLEN)?.i32 ?? -1;
  r.suppressGroup = a.get(FRA.SUPPRESS_IFGROUP)?.i32 ?? -1;
  if (a.has(FRA.L3MDEV)) refuse(EINVAL, 'l3mdev support is not enabled');
  return r;
}

const same = (a: Rule, b: Rule): boolean => JSON.stringify({ ...a, protocol: 0 }) === JSON.stringify({ ...b, protocol: 0 });

/** One below the lowest of the others, so that new rules come first. */
function freePriority(fib: Fib): number {
  const others = fib.rules.filter((o) => o.priority > 0);
  return others.length > 0 ? Math.max(0, others[0]!.priority - 1) : 0;
}

const family = (q: Query): number => (q.family === AF_INET || q.family === AF_INET6 ? q.family : refuse(EAFNOSUPPORT, 'Rule family not supported'));

export const newRule: Handler = {
  header: 12,
  run(q): Answer {
    q.admin();
    const fib = q.ns.routes.fib(family(q));
    const r = read(q);
    if (!q.attributes.has(FRA.PRIORITY)) r.priority = freePriority(fib);
    if (r.action === 0 || r.action > FR_ACT_PROHIBIT || r.action === 4 || r.action === 5) refuse(EINVAL, 'Invalid action');
    // Whoever names no table gets one that is still free.
    if (r.action === FR_ACT_TO_TBL && r.table === 0) r.table = fib.newTable();
    if (r.action === FR_ACT_GOTO) {
      if (!q.attributes.has(FRA.GOTO)) refuse(EINVAL, 'Missing goto target for action goto');
      if (r.target <= r.priority) refuse(EINVAL, 'Backward goto not supported');
    }
    if (q.has(NLM_F_EXCL) && fib.rules.some((o) => same(o, r))) refuse(EEXIST);
    fib.addRule(r);
    q.ns.routes.changed();
    q.ns.announcer?.rule(r, q.family, false);
  },
};

export const delRule: Handler = {
  header: 12,
  run(q): Answer {
    q.admin();
    const fib = q.ns.routes.fib(family(q));
    const w = read(q);
    const a = q.attributes;
    const pairs = (x: [number, number] | null, y: [number, number] | null): boolean => !x || (!!y && x[0] === y[0] && x[1] === y[1]);
    // Whatever the request leaves out does not matter.
    const found = fib.rules.find((r) =>
      (w.action === 0 || r.action === w.action) && (w.table === 0 || r.table === w.table) && (!a.has(FRA.PRIORITY) || r.priority === w.priority)
      && (w.tos === 0 || r.tos === w.tos) && (w.fromPrefix === 0 || (r.from === w.from && r.fromPrefix === w.fromPrefix))
      && (w.toPrefix === 0 || (r.to === w.to && r.toPrefix === w.toPrefix)) && (w.iif === '' || r.iif === w.iif) && (w.oif === '' || r.oif === w.oif)
      && (!a.has(FRA.FWMARK) || r.mark === w.mark) && (!a.has(FRA.FWMASK) || r.markMask === w.markMask) && (!a.has(FRA.GOTO) || r.target === w.target)
      && (w.ipProtocol === 0 || r.ipProtocol === w.ipProtocol) && pairs(w.uids, r.uids) && pairs(w.sports, r.sports) && pairs(w.dports, r.dports)
      && (!a.has(FRA.SUPPRESS_PREFIXLEN) || w.suppressPrefix === -1 || r.suppressPrefix === w.suppressPrefix)
      && (!a.has(FRA.PROTOCOL) || w.protocol === 0 || r.protocol === w.protocol));
    if (!found) refuse(ENOENT);
    fib.removeRule(found);
    q.ns.routes.changed();
    q.ns.announcer?.rule(found, q.family, true);
  },
};

export const getRule: Handler = {
  header: 12,
  joined: () => true,
  *dump(q) {
    if (![AF_UNSPEC, AF_INET, AF_INET6].includes(q.family)) refuse(EAFNOSUPPORT);
    for (const f of [AF_INET, AF_INET6]) {
      if (!q.wants(f)) continue;
      for (const r of q.ns.routes.fib(f).rules) yield ruleMessage(q.ns, r, f);
    }
  },
};
