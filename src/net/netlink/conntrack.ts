/** The table of connections for conntrack(8) and other programs that use libnetfilter_conntrack. */
import { EBUSY, EEXIST, EINVAL, ENOENT, EOPNOTSUPP, fail } from '../../kernel/errno.ts';
import type { Ip } from '../addr.ts';
import { IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP } from '../constants.ts';
import { hasPorts } from '../nf/conntrack.ts';
import type { FlowEvent } from '../nf/conntrack.ts';
import { setMark } from '../nf/expr-flow.ts';
import type { PacketFilter } from '../nf/filter.ts';
import {
  Flow, IPS_ASSURED, IPS_CONFIRMED, IPS_DYING, IPS_EXPECTED, IPS_FIXED_TIMEOUT, IPS_SEEN_REPLY,
} from '../nf/flow.ts';
import type { Side, Tuple } from '../nf/flow.ts';
import { RANGE_MAP_IPS, RANGE_PROTO_SPECIFIED } from '../nf/nat.ts';
import { TcpTrack } from '../nf/track-tcp.ts';
import type { Attribute, Attributes } from './attributes.ts';
import { Writer } from './attributes.ts';
import { encode, NetlinkHub, NLM_F_CREATE, NLM_F_EXCL, NLM_F_MULTI } from './socket.ts';
import type { Answer, Reply } from './socket.ts';

export const SUBSYS_CONNTRACK = 1;
export const SUBSYS_EXPECT = 2;
const PROTOCOL = 12;

const NEW = 0;
const GET = 1;
const DELETE = 2;
const GET_CTRZERO = 3;
const GET_STATS_CPU = 4;
const GET_STATS = 5;
const GET_DYING = 6;
const GET_UNCONFIRMED = 7;
const EXPECT_STATS = 3;

/** Attributes, the names are those of nfnetlink_conntrack.h without the prefix. */
const A = {
  ORIG: 1, REPLY: 2, STATUS: 3, PROTOINFO: 4, HELP: 5, NAT_SRC: 6, TIMEOUT: 7, MARK: 8, COUNTERS_ORIG: 9, COUNTERS_REPLY: 10, USE: 11, ID: 12, NAT_DST: 13,
  MASTER: 14, ZONE: 18, TIMESTAMP: 20, MARK_MASK: 21, LABELS: 22, FILTER: 25, STATUS_MASK: 26, EVENT_TIME: 27,
} as const;

// ---- writing

function writeTuple(w: Writer, type: number, t: Tuple): void {
  w.nest(type, () => {
    w.nest(1, () => {
      const v4 = typeof t.src === 'number';
      w.ip(v4 ? 1 : 3, t.src).ip(v4 ? 2 : 4, t.dst);
    }, true);
    w.nest(2, () => {
      w.u8(1, t.proto);
      if (hasPorts(t.proto)) w.be16(2, t.sport).be16(3, t.dport);
      else if (t.proto === IPPROTO_ICMP) w.be16(4, t.sport).u8(5, t.dport >> 8).u8(6, t.dport & 255);
      else if (t.proto === IPPROTO_ICMPV6) w.be16(7, t.sport).u8(8, t.dport >> 8).u8(9, t.dport & 255);
    }, true);
  }, true);
}
function writeCounters(w: Writer, f: Flow, reset: boolean): void {
  if (!f.counted) return;
  const one = (type: number, s: Side): void => {
    w.nest(type, () => w.be64(1, s.packets).be64(2, s.bytes), true);
    if (reset) s.packets = s.bytes = 0;
  };
  one(A.COUNTERS_ORIG, f.original);
  one(A.COUNTERS_REPLY, f.answer);
}
function writeTcp(w: Writer, t: TcpTrack, short: boolean): void {
  const [from, to] = t.ends;
  const bits = (e: typeof from, other: typeof from): Uint8Array => Uint8Array.of((e.scale >= 0 ? 1 : 0) | (e.sack ? 2 : 0) | (other.acked !== 0 ? 0x20 : 0), 0);
  w.nest(A.PROTOINFO, () => w.nest(1, () => {
    w.u8(1, t.state);
    if (short) return;
    w.u8(2, Math.max(0, from.scale)).u8(3, Math.max(0, to.scale)).bytes(4, bits(from, to)).bytes(5, bits(to, from));
  }, true), true);
}
function writeTimes(w: Writer, f: Flow): void {
  if (!f.started) return;
  w.nest(A.TIMESTAMP, () => {
    w.be64(1, f.started);
    if (f.stopped) w.be64(2, f.stopped);
  }, true);
}
function writeRest(w: Writer, f: Flow): void {
  if (f.helper) w.nest(A.HELP, () => w.text(1, f.helper), true);
  if (f.master) writeTuple(w, A.MASTER, f.master.original);
}
function secondsLeft(filter: PacketFilter, f: Flow): number {
  // What just began has all of its time, even though some microseconds went by.
  return Math.max(0, Math.floor((f.expires - filter.ns.kernel.now() + 4e6) / 1e9));
}
const message = (type: number, flags: number, w: Writer): Reply => ({ type: (SUBSYS_CONNTRACK << 8) | type, flags, body: w.finish() });

function describe(filter: PacketFilter, f: Flow, flags: number, uses: number, reset = false): Reply {
  const w = new Writer().b(f.family).b(0).n(0);
  writeTuple(w, A.ORIG, f.original);
  writeTuple(w, A.REPLY, f.answer);
  if (f.zone) w.be16(A.ZONE, f.zone);
  w.be32(A.STATUS, f.status).be32(A.MARK, f.mark).be32(A.ID, f.id).be32(A.USE, uses).be32(A.TIMEOUT, secondsLeft(filter, f));
  if (f.tcp) writeTcp(w, f.tcp, false);
  writeCounters(w, f, reset);
  writeTimes(w, f);
  writeRest(w, f);
  if (f.labels) w.bytes(A.LABELS, f.labels);
  return message(NEW, flags, w);
}
function describeEvent(filter: PacketFilter, f: Flow, event: FlowEvent): Reply {
  const w = new Writer().b(f.family).b(0).n(0);
  writeTuple(w, A.ORIG, f.original);
  writeTuple(w, A.REPLY, f.answer);
  if (f.zone) w.be16(A.ZONE, f.zone);
  w.be32(A.ID, f.id).be32(A.STATUS, f.status).be32(A.TIMEOUT, secondsLeft(filter, f));
  if (event === 'destroy') {
    writeCounters(w, f, false);
    writeTimes(w, f);
  }
  if (f.tcp) writeTcp(w, f.tcp, event === 'destroy');
  writeRest(w, f);
  if (f.mark) w.be32(A.MARK, f.mark);
  if (f.labels) w.bytes(A.LABELS, f.labels);
  if (f.started) w.be64(A.EVENT_TIME, filter.ns.kernel.realtime());
  return message(event === 'destroy' ? DELETE : NEW, event === 'new' ? NLM_F_CREATE | NLM_F_EXCL : 0, w);
}

const GROUPS: Record<FlowEvent, number> = { new: 1, update: 2, destroy: 3 };
/** Tell programs like `conntrack -E`, as long as there are any. */
export function announceFlows(filter: PacketFilter): void {
  const hub = NetlinkHub.of(filter.ns);
  const listening = [1, 2, 3].some((g) => hub.listening(PROTOCOL, g));
  filter.conntrack.onEvent = listening ? (f, event) => {
    const group = GROUPS[event];
    if (hub.listening(PROTOCOL, group)) hub.publish(PROTOCOL, group, encode(describeEvent(filter, f, event), 0, hub.cause?.sock.port ?? 0));
  } : null;
}

// ---- reading

/** What a tuple in a request says. Parts that are missing stay undefined. */
type Partial4 = { [K in keyof Tuple]?: Tuple[K] };
function readParts(a: Attribute): Partial4 {
  const t = a.nested;
  const ip = t.get(1)?.nested;
  const proto = t.get(2)?.nested;
  const number = proto?.get(1)?.u8;
  const parts: Partial4 = {};
  const src: Ip | undefined = (ip?.get(1) ?? ip?.get(3))?.ip;
  const dst: Ip | undefined = (ip?.get(2) ?? ip?.get(4))?.ip;
  if (src !== undefined) parts.src = src;
  if (dst !== undefined) parts.dst = dst;
  if (number !== undefined) parts.proto = number;
  const icmp = number === IPPROTO_ICMP ? 4 : number === IPPROTO_ICMPV6 ? 7 : 0;
  if (icmp) {
    if (proto!.has(icmp)) parts.sport = proto!.get(icmp)!.be16;
    if (proto!.has(icmp + 1)) parts.dport = (proto!.get(icmp + 1)!.u8 << 8) | (proto!.get(icmp + 2)?.u8 ?? 0);
  } else {
    if (proto?.has(2)) parts.sport = proto.get(2)!.be16;
    if (proto?.has(3)) parts.dport = proto.get(3)!.be16;
  }
  return parts;
}
function readTuple(a: Attribute): Tuple {
  const { src, dst, proto, sport, dport } = readParts(a);
  if (src === undefined || dst === undefined || proto === undefined || typeof src !== typeof dst) return fail(EINVAL);
  if ((hasPorts(proto) || proto === IPPROTO_ICMP || proto === IPPROTO_ICMPV6) && (sport === undefined || dport === undefined)) return fail(EINVAL);
  return { src, dst, proto, sport: sport ?? 0, dport: dport ?? 0 };
}

// Which parts of a tuple in a filter count.
const PART_BITS: [number, keyof Tuple][] = [[1, 'src'], [2, 'dst'], [8, 'proto'], [0x10 | 0x100 | 0x800, 'sport'], [0x20 | 0x40 | 0x80 | 0x200 | 0x400, 'dport']];

/** Which connections a request is about. */
function selector(family: number, a: Attributes): ((f: Flow) => boolean) & { narrow: boolean } {
  const tests: ((f: Flow) => boolean)[] = [];
  if (a.has(A.MARK)) {
    const mask = a.get(A.MARK_MASK)?.be32 ?? 0xffffffff;
    const mark = a.get(A.MARK)!.be32;
    tests.push((f) => (f.mark & mask) >>> 0 === mark);
  }
  if (a.has(A.STATUS)) {
    const status = a.get(A.STATUS)!.be32;
    const mask = a.get(A.STATUS_MASK)?.be32 ?? status;
    tests.push((f) => (f.status & mask) >>> 0 === status);
  }
  const filter = a.get(A.FILTER)?.nested;
  if (filter) {
    for (const [type, bits, reply] of [[A.ORIG, filter.get(1), false], [A.REPLY, filter.get(2), true]] as const) {
      if (!bits || !a.has(type)) continue;
      const want = readParts(a.get(type)!);
      const flags = bits.u32;
      for (const [bit, part] of PART_BITS) if (flags & bit) tests.push((f) => f.side(reply)[part] === want[part]);
    }
  }
  if (a.has(A.ZONE)) {
    const zone = a.get(A.ZONE)!.be16;
    tests.push((f) => f.zone === zone);
  }
  return Object.assign((f: Flow) => (family === 0 || f.family === family) && tests.every((t) => t(f)), { narrow: family !== 0 || tests.length > 0 });
}

// ---- changes

function findFlow(filter: PacketFilter, a: Attributes): Flow | null {
  const tuple = a.get(A.ORIG) ?? a.get(A.REPLY) ?? fail(EINVAL);
  return filter.conntrack.flows.find(readTuple(tuple), a.get(A.ZONE)?.be16 ?? 0)?.flow ?? null;
}
function changeStatus(f: Flow, status: number): void {
  const changed = f.status ^ status;
  if (changed & (IPS_EXPECTED | IPS_CONFIRMED | IPS_DYING)) fail(EBUSY);
  if (changed & (IPS_SEEN_REPLY | IPS_ASSURED) & ~status) fail(EBUSY);
  f.status |= status & (IPS_SEEN_REPLY | IPS_ASSURED | IPS_FIXED_TIMEOUT);
}
function change(filter: PacketFilter, f: Flow, a: Attributes, exists = true): void {
  if (exists && a.has(A.STATUS)) changeStatus(f, a.get(A.STATUS)!.be32);
  if (a.has(A.TIMEOUT)) filter.conntrack.flows.refresh(f, a.get(A.TIMEOUT)!.be32);
  if (a.has(A.MARK)) {
    const mask = a.get(A.MARK_MASK)?.be32 ?? 0xffffffff;
    f.mark = ((f.mark & ~mask) ^ a.get(A.MARK)!.be32) >>> 0;
  }
  if (a.has(A.LABELS)) {
    const labels = new Uint8Array(16);
    labels.set(a.get(A.LABELS)!.bytes.subarray(0, 16));
    f.labels = labels;
  }
  const state = a.get(A.PROTOINFO)?.nested.get(1)?.nested.get(1)?.u8;
  if (f.tcp && state !== undefined) f.tcp.state = state;
}
function readNat(a: Attribute): { from: Ip | null; to: Ip | null; port: number; flags: number } {
  const n = a.nested;
  const from = (n.get(1) ?? n.get(4))?.ip ?? null;
  const port = n.get(3)?.nested.get(2)?.be16 ?? 0;
  return { from, to: (n.get(2) ?? n.get(5))?.ip ?? from, port, flags: (from === null ? 0 : RANGE_MAP_IPS) | (port ? RANGE_PROTO_SPECIFIED : 0) };
}
function create(filter: PacketFilter, family: number, a: Attributes): void {
  if (!a.has(A.ORIG) || !a.has(A.REPLY) || !a.has(A.TIMEOUT)) fail(EINVAL);
  if (a.has(A.HELP)) fail(EOPNOTSUPP);
  const { kernel, sysctl } = filter.ns;
  const id = new DataView(kernel.random(4).buffer).getUint32(0);
  const f = new Flow(id, family, a.get(A.ZONE)?.be16 ?? 0, readTuple(a.get(A.ORIG)!), readTuple(a.get(A.REPLY)!), kernel.now());
  if (f.original.proto === IPPROTO_TCP) f.tcp = new TcpTrack();
  f.counted = sysctl.nf_conntrack_acct !== 0;
  if (sysctl.nf_conntrack_timestamp) f.started = kernel.realtime();
  for (const [type, source] of [[A.NAT_SRC, true], [A.NAT_DST, false]] as const) {
    if (!a.has(A.NAT_SRC) && !a.has(A.NAT_DST)) break;
    const n = a.has(type) ? readNat(a.get(type)!) : null;
    filter.nat.setup(f, source, n && { from: n.from, to: n.to, fromPort: n.port, toPort: n.port, flags: n.flags });
  }
  // Here the status is not a change of anything, so it may lack bits.
  f.status |= IPS_CONFIRMED | ((a.get(A.STATUS)?.be32 ?? 0) & (IPS_SEEN_REPLY | IPS_ASSURED | IPS_FIXED_TIMEOUT));
  change(filter, f, a, false);
  if (!filter.conntrack.flows.insert(f)) fail(EEXIST);
  filter.conntrack.onEvent?.(f, 'new', null);
}
/** Requests about connections. */
export function answerConntrack(filter: PacketFilter, type: number, flags: number, family: number, a: Attributes, dumping: boolean): Answer {
  const { conntrack } = filter;
  const { flows } = conntrack;
  switch (type) {
    case GET: case GET_CTRZERO: {
      const reset = type === GET_CTRZERO;
      if (dumping) {
        const wanted = selector(family, a);
        return { dump: [...flows].filter(wanted).map((f) => describe(filter, f, 0, 1, reset)), filtered: wanted.narrow && flows.size > 0 };
      }
      return [describe(filter, findFlow(filter, a) ?? fail(ENOENT), NLM_F_MULTI, 2, reset)];
    }
    case NEW: {
      if (!a.has(A.ORIG) && !a.has(A.REPLY)) return fail(EINVAL);
      const f = findFlow(filter, a);
      if (!f) return flags & NLM_F_CREATE ? create(filter, family, a) : fail(ENOENT);
      if (flags & NLM_F_EXCL) return fail(EEXIST);
      if (a.has(A.NAT_SRC) || a.has(A.NAT_DST) || a.has(A.MASTER)) return fail(EOPNOTSUPP);
      const { mark } = f;
      change(filter, f, a);
      if (mark !== f.mark) setMark(filter, f, f.mark);
      else conntrack.onEvent?.(f, 'update', null);
      return;
    }
    case DELETE: {
      if (!a.has(A.ORIG) && !a.has(A.REPLY)) {
        // Without any condition this is about all families, whatever the header says.
        const wanted = selector(a.list.length > 0 ? family : 0, a);
        for (const f of [...flows]) if (wanted(f)) flows.remove(f);
        return;
      }
      const f = findFlow(filter, a);
      if (!f || (a.has(A.ID) && a.get(A.ID)!.be32 !== f.id)) return fail(ENOENT);
      flows.remove(f);
      return;
    }
    case GET_STATS_CPU: {
      if (!dumping) return;
      const s = conntrack.stats;
      const w = new Writer().b(0).b(0).n(0);
      // Of the numbers that used to be there, most are 0 forever.
      [[2, s.found], [4, s.invalid], [8, s.insert], [9, s.insertFailed], [10, s.drop], [11, s.earlyDrop], [12, s.error], [13, 0], [14, 0], [15, 0]].forEach(([t, v]) => w.be32(t!, v!));
      return { dump: [message(GET_STATS_CPU, 0, w)] };
    }
    case GET_STATS: return [message(GET_STATS, NLM_F_MULTI, new Writer().b(0).b(0).n(0).be32(1, flows.size).be32(2, filter.ns.sysctl.nf_conntrack_max))];
    case GET_DYING: case GET_UNCONFIRMED: return { dump: [] };
    default: return fail(EINVAL);
  }
}
/** There are no helpers, so nothing is ever expected. */
export function answerExpect(type: number, a: Attributes, dumping: boolean): Answer {
  if (type === EXPECT_STATS) {
    const w = new Writer().b(0).b(0).n(0).be32(1, 0).be32(2, 0).be32(3, 0);
    return { dump: [message(EXPECT_STATS, 0, w)] };
  }
  if (type === GET && dumping) return { dump: [] };
  if (type === DELETE && a.list.length === 0) return;
  return fail(type > EXPECT_STATS ? EINVAL : type === NEW ? EOPNOTSUPP : ENOENT);
}
