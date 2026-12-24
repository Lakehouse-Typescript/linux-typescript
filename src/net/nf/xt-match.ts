/** Matches of iptables(8) that have no counterpart in nftables, see iptables-extensions(8). iptables-nft sends them as they are. */
import { fromBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { ipBytes, isAny, readIp4, readIp6 } from '../addr.ts';
import type { Ip } from '../addr.ts';
import { ClassicFilter } from '../bpf.ts';
import { get16, get32 } from '../checksum.ts';
import { IFF_LOOPBACK, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP } from '../constants.ts';
import type { NetDevice } from '../device.ts';
import type { NetNamespace } from '../namespace.ts';
import type { Builder } from './build.ts';
import { hasPorts } from './conntrack.ts';
import type { Eval } from './eval.ts';
import { findOption, routeBack, socketOf } from './expr-packet.ts';
import { FlowCount } from './expr-flow.ts';
import type { PacketFilter } from './filter.ts';
import { IPS_DST_NAT, IPS_SRC_NAT } from './flow.ts';
import type { Side } from './flow.ts';
import { HOOK_FORWARD, HOOK_IN, HOOK_OUT, HOOK_POST, HOOK_PRE, NFPROTO_IPV4, NFPROTO_IPV6 } from './hooks.ts';

/** The settings of an extension: a C structure in the byte order of the machine. */
export class Blob {
  readonly bytes: Uint8Array;
  private readonly dv: DataView;
  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  }
  get length(): number {
    return this.bytes.length;
  }
  u8(at: number): number {
    return this.bytes[at]!;
  }
  u16(at: number): number {
    return this.dv.getUint16(at, true);
  }
  u32(at: number): number {
    return this.dv.getUint32(at, true);
  }
  u64(at: number): number {
    return Number(this.dv.getBigUint64(at, true));
  }
  be16(at: number): number {
    return this.dv.getUint16(at, false);
  }
  text(at: number, length: number): ByteString {
    const end = this.bytes.subarray(at, at + length).indexOf(0);
    return fromBytes(this.bytes, at, at + (end < 0 ? length : end));
  }
  /** An address in a field with room for both kinds. */
  ip(at: number, v4: boolean): Ip {
    return v4 ? readIp4(this.bytes, at) : readIp6(this.bytes, at);
  }
}

export type Test = (e: Eval) => boolean;
export interface Match {
  size: number;
  make(v: Blob, b: Builder): Test;
  /** It is about connections. */
  tracks?: boolean;
  /** Where it can be used, everywhere unless given. */
  hooks?: number[];
}

const IPPROTO_SCTP = 132;

const same = (a: Ip, b: Ip, mask: Uint8Array, at: number): boolean => {
  const [x, y] = [ipBytes(a), ipBytes(b)];
  if (x.length !== y.length) return false;
  for (let i = 0; i < x.length; i++) if ((x[i]! ^ y[i]!) & mask[at + i]!) return false;
  return true;
};
const compareIp = (a: Ip, b: Ip): number => (a < b ? -1 : a > b ? 1 : 0);
const sport = ({ p }: Eval): number => get16(p.buf, p.transport);
const dport = ({ p }: Eval): number => get16(p.buf, p.transport + 2);
/** Whether ports can be read. Fragments behind the first one have none. */
const ported = (e: Eval): boolean => hasPorts(e.p.proto) && !(e.family === NFPROTO_IPV4 && get16(e.p.buf, e.p.net + 6) & 0x1fff) && e.has(e.p.transport, 4);
const within = (v: number, low: number, high: number): boolean => v >= low && v <= high;
const isV4 = (e: Eval): boolean => e.family === NFPROTO_IPV4;
const ALL_IN = [HOOK_PRE, HOOK_IN, HOOK_FORWARD];
const ALL_OUT = [HOOK_FORWARD, HOOK_OUT, HOOK_POST];

/** Connection tracking, xt_conntrack. */
function conntrack(revision: number): Match['make'] {
  return (v) => {
    const wide = revision > 1;
    const flags = v.u16(146);
    const inverted = v.u16(148);
    const states = wide ? v.u16(150) : v.u8(150);
    const statuses = wide ? v.u16(152) : v.u8(151);
    const port = (at: number, high: number): [number, number] => (revision === 3 ? [v.u16(at), v.u16(high)] : [v.be16(at), v.be16(at)]);
    const ports = [port(138, 154), port(140, 156), port(142, 158), port(144, 160)];
    const [minimum, maximum] = [v.u32(128), v.u32(132)];
    return (e) => {
      const { p } = e;
      const { flow } = p;
      const holds = (bit: number, value: () => boolean): boolean => !(flags & bit) || value() !== ((inverted & bit) !== 0);
      let state: number;
      if (!flow) state = p.untracked ? 256 : 1;
      else state = p.flowState | (flow.status & IPS_SRC_NAT ? 64 : 0) | (flow.status & IPS_DST_NAT ? 128 : 0);
      if (!holds(1, () => (state & states) !== 0)) return false;
      if (!flow) return (flags & ~0x2001) === 0;
      const address = (ip: Ip, at: number): boolean => same(ip, v.ip(at, typeof ip === 'number'), v.bytes, at + 16);
      const { original: o, answer: a } = flow;
      const inRange = (x: number, i: number): boolean => within(x, ports[i]![0], ports[i]![1]);
      return holds(1 << 12, () => !p.flowReply) && holds(2, () => o.proto === v.u16(136))
        && holds(4, () => address(o.src, 0)) && holds(8, () => address(o.dst, 32)) && holds(16, () => address(a.src, 64)) && holds(32, () => address(a.dst, 96))
        && holds(1 << 8, () => inRange(o.sport, 0)) && holds(1 << 9, () => inRange(o.dport, 1)) && holds(1 << 10, () => inRange(a.sport, 2)) && holds(1 << 11, () => inRange(a.dport, 3))
        && holds(64, () => (flow.status & statuses) !== 0) && holds(128, () => within(Math.max(0, Math.floor((flow.expires - e.now) / 1e9)), minimum, maximum));
    };
  };
}

function multiport(revision: number): Match['make'] {
  return (v) => {
    const kind = v.u8(0);
    const ranges: [number, number][] = [];
    for (let i = 0; i < Math.min(15, v.u8(1)); i++) {
      const low = v.u16(2 + i * 2);
      const range = revision === 1 && v.u8(32 + i) !== 0;
      ranges.push([low, range ? v.u16(2 + ++i * 2) : low]);
    }
    const inverted = revision === 1 && v.u8(47) !== 0;
    const listed = (port: number): boolean => ranges.some(([low, high]) => within(port, low, high));
    return (e) => ported(e) && ((kind !== 1 && listed(sport(e))) || (kind !== 0 && listed(dport(e)))) !== inverted;
  };
}

/** Ports of tcp and udp come in the same layout. */
const portsMatch = (v: Blob, flags: number, e: Eval): boolean =>
  ported(e) && within(sport(e), v.u16(0), v.u16(2)) !== ((flags & 1) !== 0) && within(dport(e), v.u16(4), v.u16(6)) !== ((flags & 2) !== 0);

const icmp = (proto: number): Match['make'] => (v) => {
  const [type, low, high, inverted] = [v.u8(0), v.u8(1), v.u8(2), v.u8(3) !== 0];
  return ({ p }) => p.proto === proto && p.end - p.transport >= 2
    && ((type === 255 && proto === IPPROTO_ICMP) || (p.buf[p.transport] === type && within(p.buf[p.transport + 1]!, low, high))) !== inverted;
};

/** Tokens that fill up with time, one bucket for each key. */
class Buckets {
  private readonly buckets = new Map<string, { level: number; at: number }>();
  private readonly most: number;
  private readonly idle: number;
  private readonly full: number;
  constructor(full: number, idle: number, most: number) {
    this.full = full;
    this.idle = idle;
    this.most = most || Infinity;
  }
  /** Everything is in nanoseconds. Returns whether there was enough. */
  take(key: string, cost: number, now: number): boolean {
    let b = this.buckets.get(key);
    if (!b) {
      if (this.buckets.size >= this.most || this.buckets.size > 65536) for (const [k, x] of this.buckets) if (x.at + this.idle < now) this.buckets.delete(k);
      if (this.buckets.size >= this.most) return false;
      this.buckets.set(key, (b = { level: this.full, at: now }));
    }
    b.level = Math.min(this.full, b.level + now - b.at);
    b.at = now;
    if (b.level < cost) return false;
    b.level -= cost;
    return true;
  }
}

function hashlimit(revision: number): Match['make'] {
  return (v, b) => {
    const wide = revision > 1;
    // Before revision 3 the name is as long as that of an interface.
    const name = revision === 1 ? 16 : 256;
    const average = wide ? v.u64(name) : v.u32(name + 4);
    const burst = wide ? v.u64(name + 8) : v.u32(name + 8);
    const mode = wide ? v.u32(name + 16) : v.u32(name);
    const [max, , expire] = wide ? [v.u32(name + 24), 0, v.u32(name + 32)] : [v.u32(name + 16), 0, v.u32(name + 24)];
    const masks = revision === 1 ? name + 28 : revision === 2 ? name + 36 : name + 40;
    const [srcMask, dstMask] = [v.u8(masks), v.u8(masks + 1)];
    // Rates by bytes or without tokens are not known here.
    if (mode & 0x60 || average === 0) return () => false;
    const cost = (average * 1e9) / (wide ? 1e6 : 1e4);
    const key = `hashlimit/${v.text(0, name)}/${b.family}`;
    const buckets = shared(b.filter, key, () => new Buckets(cost * burst, expire * 1e6, max));
    return (e) => {
      const { p } = e;
      let k = '';
      if (mode & 1) k += prefixOf(p.dst, dstMask);
      if (mode & 4) k += `>${prefixOf(p.src, srcMask)}`;
      if (mode & 10) {
        if (!ported(e)) return false;
        k += `:${mode & 2 ? dport(e) : 0}:${mode & 8 ? sport(e) : 0}`;
      }
      // With INVERT it is about what goes over the limit.
      return buckets.take(k, cost, e.now) !== ((mode & 16) !== 0);
    };
  };
}
function prefixOf(ip: Ip, bits: number): string {
  const b = ipBytes(ip);
  return Array.from(b, (x, i) => x & (0xff00 >> Math.max(0, Math.min(8, bits - i * 8)))).join('.');
}
/** Some extensions keep lists that all rules with the same name share. */
function shared<T>(filter: PacketFilter, key: string, make: () => T): T {
  let x = filter.shared.get(key) as T | undefined;
  if (x === undefined) filter.shared.set(key, (x = make()));
  return x;
}

const RECENT = { CHECK: 1, SET: 2, UPDATE: 4, REMOVE: 8, TTL: 16, REAP: 32 } as const;
const RECENT_STAMPS = 20;

function recent(revision: number): Match['make'] {
  return (v, b) => {
    const [seconds, hits, action, inverted] = [v.u32(0), v.u32(4), v.u8(8), v.u8(9) !== 0];
    const bySource = v.u8(210) === 0;
    const mask = revision === 1 ? v.bytes.subarray(212, 228) : new Uint8Array(16).fill(255);
    const seen = shared(b.filter, `recent/${v.text(10, 200)}/${b.family}`, () => new Map<Ip, { stamps: number[]; ttl: number }>());
    return (e) => {
      const { p, now } = e;
      const full = ipBytes(bySource ? p.src : p.dst).map((x, i) => x & mask[i]!);
      const ip: Ip = full.length === 4 ? get32(full, 0) : fromBytes(full);
      let entry = seen.get(ip);
      const note = (): void => {
        if (!entry) {
          if (seen.size >= 100) seen.delete(seen.keys().next().value!);
          seen.set(ip, (entry = { stamps: [], ttl: p.ttl }));
        }
        entry.stamps.push(now);
        entry.ttl = p.ttl;
        if (entry.stamps.length > Math.max(RECENT_STAMPS, hits)) entry.stamps.shift();
      };
      if (action & RECENT.SET) {
        note();
        return !inverted;
      }
      if (!entry || (action & RECENT.TTL && entry.ttl !== p.ttl)) return inverted;
      if (action & RECENT.REMOVE) {
        seen.delete(ip);
        return !inverted;
      }
      const recentOnes = seconds === 0 ? entry.stamps.length : entry.stamps.filter((t) => t + seconds * 1e9 >= now).length;
      const found = recentOnes >= Math.max(1, hits);
      if (found && action & RECENT.UPDATE) note();
      else if (!found && action & RECENT.REAP && seconds > 0) {
        entry.stamps = entry.stamps.filter((t) => t + seconds * 1e9 >= now);
        if (entry.stamps.length === 0) seen.delete(ip);
      }
      return found !== inverted;
    };
  };
}

/** Interface names with a mask, so that `eth+` works. */
const deviceMatches = (v: Blob, at: number, dev: NetDevice | null): boolean => {
  const name = dev?.name ?? '';
  for (let i = 0; i < 16; i++) if (((name.charCodeAt(i) || 0) ^ v.u8(at + i)) & v.u8(at + 16 + i)) return false;
  return true;
};

const time: Match['make'] = (v, b) => {
  const [from, to, dayFrom, dayTo, monthDays, weekDays, flags] = [v.u32(0), v.u32(4), v.u32(8), v.u32(12), v.u32(16), v.u8(20), v.u8(21)];
  return () => {
    const now = Number(b.ns.kernel.realtime() / 1000000000n);
    if (now < from || now > to) return false;
    let day = Math.floor(now / 86400);
    const second = now % 86400;
    if (dayFrom <= dayTo) {
      if (!within(second, dayFrom, dayTo)) return false;
    } else {
      if (second < dayFrom && second > dayTo) return false;
      // The part after midnight belongs to the day before.
      if (flags & 2 && second <= dayTo) day--;
    }
    // Monday is 1 and Sunday 7.
    if (!(weekDays & (1 << (((day + 3) % 7) + 1)))) return false;
    return (monthDays & (1 << new Date(day * 86400000).getUTCDate())) !== 0;
  };
};

function owner(v: Blob): Test {
  const [flags, inverted] = [v.u8(16), v.u8(17)];
  return ({ p }) => {
    const s = p.sock && !p.sock.ownerless ? p.sock : null;
    if (!s) return ((flags ^ inverted) & 7) === 0;
    if (flags & inverted & 4) return false;
    if (flags & 1 && within(s.creator.uid, v.u32(0), v.u32(4)) === ((inverted & 1) !== 0)) return false;
    return !(flags & 2 && within(s.creator.gid, v.u32(8), v.u32(12)) === ((inverted & 2) !== 0));
  };
}

function rpfilter(ns: NetNamespace, flags: number): Test {
  return (e) => {
    const { p, input } = e;
    const inverted = (flags & 8) !== 0;
    if (!input || input.flags & IFF_LOOPBACK || isAny(p.src)) return !inverted;
    const local = flags & 4 && ns.routes.isLocal(p.src);
    return (local || routeBack(ns, p.src, p.dst, p, flags & 1 ? null : input, (flags & 2) !== 0) !== null) !== inverted;
  };
}

function text(revision: number): Match['make'] {
  return (v) => {
    const [from, to, length, flags] = [v.u16(0), v.u16(2), v.u8(148), v.u8(149)];
    const plain = revision === 1 && flags & 2 ? (s: ByteString): ByteString => s.toLowerCase() : (s: ByteString): ByteString => s;
    const pattern = plain(fromBytes(v.bytes, 20, 20 + length));
    return ({ p }) => {
      const at = plain(fromBytes(p.view())).indexOf(pattern, from);
      return (at >= 0 && at <= to) !== ((flags & 1) !== 0);
    };
  };
}

/** Quite a language: numbers from the packet that lead to other places in the packet. */
function u32(v: Blob): Test {
  const TEST = 11 * 8 + 11 * 8 + 4;
  const inverted = v.u8(11 * TEST + 1) !== 0;
  return ({ p }) => {
    const b = p.view();
    const read = (at: number): number => (at < 0 || at + 4 > b.length ? NaN : get32(b, at));
    for (let t = 0; t < v.u8(11 * TEST); t++) {
      const at = t * TEST;
      const [numbers, values] = [v.u8(at + 176), v.u8(at + 177)];
      let base = 0;
      let x = read(v.u32(at));
      for (let i = 1; i < numbers; i++) {
        const n = v.u32(at + i * 8);
        const op = v.u8(at + (i - 1) * 8 + 4);
        if (op === 0) x = (x & n) >>> 0;
        else if (op === 1) x = (x << n) >>> 0;
        else if (op === 2) x >>>= n;
        else {
          base += x;
          x = read(base + n);
        }
        if (Number.isNaN(x)) return false;
      }
      let found = false;
      for (let i = 0; i < values; i++) found ||= within(x, v.u32(at + 88 + i * 8), v.u32(at + 92 + i * 8));
      if (!found) return inverted;
    }
    return !inverted;
  };
}

const socket = (v: Blob, b: Builder): Test => {
  const flags = v.u8(0);
  return (e) => {
    const found = socketOf(b.ns, e);
    if (!found) return false;
    if (!(flags & 2) && found.sock.listening && isAny(found.sock.localIp)) return false;
    if (flags & 1 && !found.sock.transparent) return false;
    if (flags & 4) e.p.mark = found.sock.mark;
    return true;
  };
};

const markMatch: Match['make'] = (v) => ({ p }) => (((p.mark & v.u32(4)) >>> 0) === v.u32(0)) !== (v.u8(8) !== 0);

const tos: Match['make'] = (v) => ({ p }) => ((p.tos & v.u8(0)) === v.u8(1)) !== (v.u8(2) !== 0);

export const matches: Record<string, Match> = {
  'comment/0': { size: 256, make: () => () => true },
  'addrtype/0': { size: 12, make: (v, b) => ({ p }) => {
    const { routes } = b.ns;
    return (!v.u16(0) || ((v.u16(0) & (1 << routes.addressType(p.src))) !== 0) !== (v.u32(4) !== 0)) && (!v.u16(2) || ((v.u16(2) & (1 << routes.addressType(p.dst))) !== 0) !== (v.u32(8) !== 0));
  } },
  'addrtype/1': { size: 8, make: (v, b) => ({ p, input, output }) => {
    const [source, dest, flags] = [v.u16(0), v.u16(2), v.u32(4)];
    const dev = flags & 4 ? input : flags & 8 ? output : null;
    const is = (ip: Ip, mask: number, inverted: number): boolean => mask === 0 || ((mask & (1 << b.ns.routes.addressType(ip, dev ?? undefined))) !== 0) !== (inverted !== 0);
    return is(p.src, source, flags & 1) && is(p.dst, dest, flags & 2);
  } },
  'conntrack/1': { size: 152, make: conntrack(1), tracks: true },
  'conntrack/2': { size: 154, make: conntrack(2), tracks: true },
  'conntrack/3': { size: 162, make: conntrack(3), tracks: true },
  'state/0': { size: 4, tracks: true, make: (v) => ({ p }) => (v.u32(0) & (p.flow ? p.flowState : p.untracked ? 64 : 1)) !== 0 },
  'multiport/0': { size: 32, make: multiport(0) },
  'multiport/1': { size: 48, make: multiport(1) },
  'tcp/0': { size: 12, make: (v) => (e) => {
    const { p } = e;
    if (p.proto !== IPPROTO_TCP || !e.has(p.transport, 20) || !portsMatch(v, v.u8(11), e)) return false;
    const flags = v.u8(11);
    if (((p.buf[p.transport + 13]! & v.u8(9)) === v.u8(10)) === ((flags & 4) !== 0)) return false;
    if (v.u8(8) === 0) return true;
    const end = p.transport + (p.buf[p.transport + 12]! >> 4) * 4;
    return (findOption(p.buf, p.transport + 20, end, v.u8(8)) !== null) !== ((flags & 8) !== 0);
  } },
  'udp/0': { size: 9, make: (v) => (e) => portsMatch(v, v.u8(8), e) },
  'udplite/0': { size: 9, make: (v) => (e) => portsMatch(v, v.u8(8), e) },
  'sctp/0': { size: 296, make: (v) => (e) => {
    const [flags, inverted] = [v.u32(288), v.u32(292)];
    const { p } = e;
    if (p.proto !== IPPROTO_SCTP || !ported(e)) return false;
    const holds = (bit: number, value: () => boolean): boolean => !(flags & bit) || value() !== ((inverted & bit) !== 0);
    return holds(1, () => within(sport(e), v.u16(4), v.u16(6))) && holds(2, () => within(dport(e), v.u16(0), v.u16(2))) && holds(4, () => chunks(v, e));
  } },
  'ecn/0': { size: 4, make: (v) => (e) => {
    const [what, inverted] = [v.u8(0), v.u8(1)];
    const { p } = e;
    if (what & 1 && ((p.tos & 3) === v.u8(2)) === ((inverted & 1) !== 0)) return false;
    if (!(what & 0x30)) return true;
    if (p.proto !== IPPROTO_TCP || !e.has(p.transport, 20)) return false;
    const flags = p.buf[p.transport + 13]!;
    return (!(what & 0x10) || ((flags & 0x40) !== 0) !== ((inverted & 0x10) !== 0)) && (!(what & 0x20) || ((flags & 0x80) !== 0) !== ((inverted & 0x20) !== 0));
  } },
  'icmp/0': { size: 4, make: icmp(IPPROTO_ICMP) },
  'icmp6/0': { size: 4, make: icmp(IPPROTO_ICMPV6) },
  'statistic/0': { size: 16, make: (v) => {
    const inverted = (v.u16(2) & 1) !== 0;
    if (v.u16(0) === 0) return () => Math.random() * 2 ** 31 < v.u32(4) !== inverted;
    const every = v.u32(4);
    let count = v.u32(8);
    return () => {
      const hit = count === every;
      count = hit ? 0 : count + 1;
      return hit !== inverted;
    };
  } },
  'iprange/1': { size: 65, make: (v) => (e) => {
    const flags = v.u8(64);
    const inside = (ip: Ip, at: number): boolean => compareIp(ip, v.ip(at, isV4(e))) >= 0 && compareIp(ip, v.ip(at + 16, isV4(e))) <= 0;
    return (!(flags & 1) || inside(e.p.src, 0) !== ((flags & 16) !== 0)) && (!(flags & 2) || inside(e.p.dst, 32) !== ((flags & 32) !== 0));
  } },
  'pkttype/0': { size: 8, make: (v) => ({ p }) => (p.kind === v.u32(0)) !== (v.u32(4) !== 0) },
  'mac/0': { size: 12, hooks: ALL_IN, make: (v) => ({ p }) =>
    p.mac >= 0 && p.net - p.mac >= 14 && [0, 1, 2, 3, 4, 5].every((i) => p.buf[p.mac + 6 + i] === v.u8(i)) !== (v.u32(8) !== 0) },
  'length/0': { size: 5, make: (v) => ({ p }) => within(p.length, v.u16(0), v.u16(2)) !== (v.u8(4) !== 0) },
  'mark/1': { size: 9, make: markMatch },
  'connmark/1': { size: 9, tracks: true, make: (v) => ({ p }) => p.flow !== null && (((p.flow.mark & v.u32(4)) >>> 0) === v.u32(0)) !== (v.u8(8) !== 0) },
  'recent/0': { size: 212, make: recent(0) },
  'recent/1': { size: 228, make: recent(1) },
  'physdev/0': { size: 66, make: (v) => (e) => {
    const [flags, inverted] = [v.u8(65), v.u8(64)];
    const holds = (bit: number, value: boolean): boolean => !(flags & bit) || value !== ((inverted & bit) !== 0);
    return holds(1, deviceMatches(v, 0, e.physIn)) && holds(2, deviceMatches(v, 32, e.physOut)) && holds(4, e.physIn !== null && e.physOut !== null)
      && holds(8, e.physIn !== null) && holds(16, e.physOut !== null);
  } },
  'limit/0': { size: 40, make: (v) => {
    const cost = v.u32(0) * 1e5;
    const buckets = new Buckets(cost * v.u32(4), Infinity, 1);
    return (e) => buckets.take('', cost, e.now);
  } },
  'hashlimit/1': { size: 48, make: hashlimit(1) },
  'hashlimit/2': { size: 296, make: hashlimit(2) },
  'hashlimit/3': { size: 304, make: hashlimit(3) },
  'connlimit/1': { size: 24, tracks: true, make: (v) => {
    const [limit, flags] = [v.u32(16), v.u32(20)];
    const counts = new Map<string, FlowCount>();
    return ({ p }) => {
      if (!p.flow) return false;
      const ip = ipBytes(flags & 2 ? p.flow.original.dst : p.flow.original.src).map((x, i) => x & v.u8(i));
      const key = ip.join('.');
      let c = counts.get(key);
      if (!c) counts.set(key, (c = new FlowCount()));
      return c.count(p.flow) > limit !== ((flags & 1) !== 0);
    };
  } },
  'connbytes/0': { size: 18, tracks: true, make: (v, b) => {
    b.ns.sysctl.nf_conntrack_acct = 1;
    const [from, to, what, direction] = [v.u64(0), v.u64(8), v.u8(16), v.u8(17)];
    return ({ p }) => {
      if (!p.flow) return false;
      const { original, answer } = p.flow;
      const sum = (use: (s: Side) => number): number => (direction === 1 ? 0 : use(original)) + (direction === 0 ? 0 : use(answer));
      const [packets, bytes] = [sum((s) => s.packets), sum((s) => s.bytes)];
      const x = what === 0 ? packets : what === 1 ? bytes : packets === 0 ? 0 : Math.floor(bytes / packets);
      return to >= from ? within(x, from, to) : !within(x, to, from);
    };
  } },
  'helper/0': { size: 34, tracks: true, make: (v) => ({ p }) => (p.flow !== null && p.flow.helper !== '' && (v.u8(4) === 0 || p.flow.helper === v.text(4, 30))) !== (v.u32(0) !== 0) },
  'string/0': { size: 152, make: text(0) },
  'string/1': { size: 152, make: text(1) },
  'dscp/0': { size: 2, make: (v) => ({ p }) => (p.tos >> 2 === v.u8(0)) !== (v.u8(1) !== 0) },
  'tos/1': { size: 3, make: tos },
  'ttl/0': { size: 2, make: (v) => (e) => isV4(e) && compareHops(v, e.p.ttl) },
  'hl/0': { size: 2, make: (v) => (e) => e.family === NFPROTO_IPV6 && compareHops(v, e.p.ttl) },
  'socket/1': { size: 1, hooks: [HOOK_PRE, HOOK_IN], make: socket },
  'socket/2': { size: 1, hooks: [HOOK_PRE, HOOK_IN], make: socket },
  'socket/3': { size: 1, hooks: [HOOK_PRE, HOOK_IN], make: socket },
  'time/0': { size: 22, make: time },
  'owner/1': { size: 18, hooks: ALL_OUT, make: owner },
  'rpfilter/0': { size: 1, hooks: [HOOK_PRE], make: (v, b) => rpfilter(b.ns, v.u8(0)) },
  'quota/0': { size: 16, make: (v) => {
    let left = v.u64(8);
    return ({ p }) => {
      const enough = left >= p.length;
      left = enough ? left - p.length : 0;
      return enough !== ((v.u32(0) & 1) !== 0);
    };
  } },
  'bpf/0': { size: 520, make: (v) => bytecode(v, v.u16(0), 4) },
  'bpf/1': { size: 520, make: (v) => bytecode(v, v.u16(2), 8) },
  'u32/0': { size: 1984, make: u32 },
  'tcpmss/0': { size: 5, make: (v) => ({ p }) => {
    if (p.proto !== IPPROTO_TCP || p.end - p.transport < 20) return false;
    const x = findOption(p.buf, p.transport + 20, p.transport + (p.buf[p.transport + 12]! >> 4) * 4, 2);
    return (x !== null && within(get16(p.buf, x.at + 2), v.u16(0), v.u16(2))) !== (v.u8(4) !== 0);
  } },
  'devgroup/0': { size: 20, make: (v) => ({ input, output }) => {
    const flags = v.u32(0);
    const is = (dev: NetDevice | null, at: number): boolean => (((dev?.group ?? 0) & v.u32(at + 4)) >>> 0) === v.u32(at);
    return (!(flags & 1) || is(input, 4) !== ((flags & 2) !== 0)) && (!(flags & 4) || is(output, 12) !== ((flags & 8) !== 0));
  } },
};

/** Which kinds of chunks an SCTP packet carries: any, all or only those in the list. */
function chunks(v: Blob, { p }: Eval): boolean {
  const [how, count] = [v.u32(264), v.u32(280)];
  const wanted = (type: number): boolean => (v.u32(8 + (type >> 5) * 4) & (1 << (type & 31))) !== 0;
  const missing = new Set<number>();
  for (let t = 0; t < 256; t++) if (wanted(t)) missing.add(t);
  p.flatten();
  for (let at = p.transport + 12; at + 4 <= p.end; ) {
    const type = p.buf[at]!;
    let hit = wanted(type);
    // A condition on the flags of that kind of chunk.
    for (let i = 0; hit && i < Math.min(4, count); i++) if (v.u8(268 + i * 3) === type) hit = (p.buf[at + 1]! & v.u8(270 + i * 3)) === v.u8(269 + i * 3);
    if (hit) {
      if (how === 1) return true;
      missing.delete(type);
    } else if (how === 4) return false;
    at += (Math.max(4, get16(p.buf, at + 2)) + 3) & ~3;
  }
  return how === 4 || (how === 2 && missing.size === 0);
}

const compareHops = (v: Blob, hops: number): boolean => {
  const than = v.u8(1);
  return [hops === than, hops !== than, hops < than, hops > than][v.u8(0)] ?? false;
};
function bytecode(v: Blob, count: number, at: number): Test {
  const filter = new ClassicFilter(v.bytes.slice(at, at + count * 8));
  return ({ p }) => filter.run({ data: p.view(), length: p.length, protocol: p.protocol, kind: p.kind, ifindex: p.dev?.index, mark: p.mark }) !== 0;
}
