/**
 * Network address translation, RFC 3022 and 4787. A connection keeps the
 * addresses of both directions, and translating a packet means to write the
 * addresses that the other direction names.
 */
import { get32 } from '../checksum.ts';
import type { Ip } from '../addr.ts';
import { fromBytes } from '../../lib/bytes.ts';
import { ipBytes, writeIp } from '../addr.ts';
import { adjust, checksum, get16, put16 } from '../checksum.ts';
import { AF_INET, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_UDPLITE } from '../constants.ts';
import type { NetNamespace } from '../namespace.ts';
import type { Packet } from '../packet.ts';
import { finishSum } from '../packet.ts';
import { hasPorts, inverse } from './conntrack.ts';
import type { Conntrack } from './conntrack.ts';
import { spread } from './expr-basic.ts';
import { CT_RELATED, IPS_DST_NAT, IPS_DST_NAT_DONE, IPS_SRC_NAT, IPS_SRC_NAT_DONE } from './flow.ts';
import type { Flow, NatRange, Tuple } from './flow.ts';
import { HOOK_OUT, HOOK_PRE } from './hooks.ts';

export const RANGE_MAP_IPS = 1;
export const RANGE_PROTO_SPECIFIED = 2;
export const RANGE_PROTO_RANDOM = 4;
export const RANGE_PERSISTENT = 8;
export const RANGE_PROTO_RANDOM_FULLY = 16;
export const RANGE_PROTO_OFFSET = 32;
export const RANGE_NETMAP = 64;
const RANGE_RANDOM = RANGE_PROTO_RANDOM | RANGE_PROTO_RANDOM_FULLY;

/** Ports to try before giving up. */
const MAX_TRIES = 4096;

/** Destinations change before routing, sources after it. */
export const changesSource = (hook: number): boolean => hook !== HOOK_PRE && hook !== HOOK_OUT;

export class Nat {
  private readonly ns: NetNamespace;
  private readonly conntrack: Conntrack;
  private readonly seed: number;

  constructor(ns: NetNamespace, conntrack: Conntrack) {
    this.ns = ns;
    this.conntrack = conntrack;
    this.seed = get32(ns.kernel.random(4), 0);
  }

  static decided(f: Flow, source: boolean): boolean {
    return (f.status & (source ? IPS_SRC_NAT_DONE : IPS_DST_NAT_DONE)) !== 0;
  }

  /** Decide about the source or destination of a new connection. Null leaves it alone as far as possible. */
  setup(f: Flow, source: boolean, range: NatRange | null): void {
    if (Nat.decided(f, source)) return;
    // The way packets look now, after what was decided before.
    const now = inverse(f.answer)!;
    const t: Tuple = { ...now };
    if (range) this.map(t, source, range);
    if (range || source) this.makeUnique(f, t, source, range);
    if (t.src !== now.src || t.dst !== now.dst || t.sport !== now.sport || t.dport !== now.dport) {
      const back = inverse(t)!;
      f.answer.src = back.src;
      f.answer.dst = back.dst;
      f.answer.sport = back.sport;
      f.answer.dport = back.dport;
      f.status |= source ? IPS_SRC_NAT : IPS_DST_NAT;
    }
    f.status |= source ? IPS_SRC_NAT_DONE : IPS_DST_NAT_DONE;
  }

  private map(t: Tuple, source: boolean, r: NatRange): void {
    if (r.from !== null) {
      const old = source ? t.src : t.dst;
      const ip = r.flags & RANGE_NETMAP ? sameHost(old, r.from, r.to!) : this.choose(t, r);
      if (source) t.src = ip;
      else t.dst = ip;
    }
  }
  /** The same client gets the same address, and with PERSISTENT for all its destinations. */
  private choose(t: Tuple, r: NatRange): Ip {
    if (r.to === null || r.from === r.to) return r.from!;
    const a = ipBytes(r.from!);
    const b = ipBytes(r.to);
    const key = new Uint8Array(32);
    writeIp(key, 0, t.src);
    if (!(r.flags & RANGE_PERSISTENT)) writeIp(key, 16, t.dst);
    let h = spread(key, 0, 32, this.seed);
    // Only the part after the common beginning varies.
    let from = 0n;
    let to = 0n;
    for (let i = 0; i < a.length; i++) {
      from = (from << 8n) | BigInt(a[i]!);
      to = (to << 8n) | BigInt(b[i]!);
    }
    if (to < from) return r.from!;
    let v = from + (BigInt(h) % (to - from + 1n));
    const out = new Uint8Array(a.length);
    for (let i = a.length - 1; i >= 0; i--, v >>= 8n) out[i] = Number(v & 255n);
    h = 0;
    return a.length === 4 ? get32(out, 0) : fromBytes(out);
  }

  private taken(t: Tuple, f: Flow): boolean {
    const back = inverse(t);
    const other = back && this.conntrack.flows.find(back, f.zone);
    return !!other && other.flow !== f;
  }

  /** Find a port that makes the connection different from all others. */
  private makeUnique(f: Flow, t: Tuple, source: boolean, r: NatRange | null): void {
    const icmp = t.proto === IPPROTO_ICMP || t.proto === IPPROTO_ICMPV6;
    const flags = r?.flags ?? 0;
    if (!hasPorts(t.proto) && !icmp) return;
    const old = source || icmp ? t.sport : t.dport;
    const put = (port: number): void => {
      if (source || icmp) t.sport = port;
      else t.dport = port;
    };
    let low: number;
    let high: number;
    if (flags & RANGE_PROTO_SPECIFIED && !icmp) {
      low = r!.fromPort;
      high = Math.max(low, r!.toPort);
      if (flags & RANGE_PROTO_OFFSET) {
        put(low + ((old - (r!.basePort ?? 0)) & 0xffff) % (high - low + 1));
        return;
      }
      if (low === high) return put(low);
      if (!(flags & RANGE_RANDOM) && old >= low && old <= high && !this.taken(t, f)) return;
      if (!source) {
        put(low + (spreadPorts(t, this.seed) % (high - low + 1)));
        return;
      }
    } else {
      if (!(flags & RANGE_RANDOM && source) && !this.taken(t, f)) return;
      if (!source && !icmp) return;
      // The classes of iptables-extensions(8): privileged ports stay privileged.
      if (icmp) [low, high] = [0, 65535];
      else if (old < 512) [low, high] = [1, 511];
      else if (old < 1024) [low, high] = [600, 1023];
      else [low, high] = [1024, 65535];
    }
    const n = high - low + 1;
    const start = flags & RANGE_RANDOM ? get32(this.ns.kernel.random(4), 0) : spreadPorts(t, this.seed);
    for (let i = 0; i < Math.min(n, MAX_TRIES); i++) {
      put(low + ((start + i) % n));
      if (!this.taken(t, f)) return;
    }
    // Confirming the connection fails then.
  }

  // ---- packets

  /** Write the addresses that the packet should have from this hook on. */
  translate(p: Packet, family: number, source: boolean): void {
    const f = p.flow!;
    // A changed source of the connection is the destination of its answers.
    const concerns = source !== p.flowReply ? IPS_SRC_NAT : IPS_DST_NAT;
    if (!(f.status & concerns)) return;
    const other = f.side(!p.flowReply);
    if (p.flowState === CT_RELATED && isIcmp(p.proto)) {
      this.translateError(p, family, source, f);
      return;
    }
    const icmp = isIcmp(p.proto);
    if (source) rewrite(p, true, other.dst, icmp ? other.sport : other.dport);
    else rewrite(p, false, other.src, other.sport);
  }

  /** An ICMP error, and the packet that it quotes, which went the other way. */
  private translateError(p: Packet, family: number, source: boolean, f: Flow): void {
    const quoted = this.conntrack.readQuoted(p, family);
    if (!quoted) return;
    const own = f.side(p.flowReply);
    const other = f.side(!p.flowReply);
    const b = p.buf;
    const field = family === AF_INET ? 12 : 8;
    const width = family === AF_INET ? 4 : 16;
    if (!source) {
      rewriteAddress(p, false, other.src);
      writeIp(b, quoted.net + field, other.src);
      if (hasPorts(quoted.proto) || isIcmp(quoted.proto)) put16(b, quoted.transport + (isIcmp(quoted.proto) ? 4 : 0), other.sport);
    } else {
      // Routers in between speak for themselves, only the end of the connection is hidden.
      if (p.src === own.src) rewriteAddress(p, true, other.dst);
      writeIp(b, quoted.net + field + width, other.dst);
      if (hasPorts(quoted.proto)) put16(b, quoted.transport + 2, other.dport);
    }
    if (family === AF_INET) {
      put16(b, quoted.net + 10, 0);
      put16(b, quoted.net + 10, checksum(b, quoted.net, quoted.transport));
      put16(b, p.transport + 2, 0);
      put16(b, p.transport + 2, checksum(b, p.transport, p.end));
    } else finishSum(p, IPPROTO_ICMPV6, 2);
  }
}

const isIcmp = (proto: number): boolean => proto === IPPROTO_ICMP || proto === IPPROTO_ICMPV6;
const spreadPorts = (t: Tuple, seed: number): number => {
  const key = new Uint8Array(36);
  writeIp(key, 0, t.src);
  writeIp(key, 16, t.dst);
  put16(key, 32, t.sport);
  put16(key, 34, t.dport);
  return spread(key, 0, 36, seed);
};

/** Keep the host part and change the network, NETMAP. */
function sameHost(ip: Ip, from: Ip, to: Ip): Ip {
  const [a, b, h] = [ipBytes(from), ipBytes(to), ipBytes(ip)];
  // The bits in which first and last address agree are the network.
  const out = a.map((v, i) => (v & ~(v ^ b[i]!)) | (h[i]! & (v ^ b[i]!)));
  return out.length === 4 ? get32(out, 0) : fromBytes(out);
}

/** Where the checksum of a transport header is that covers the addresses, or -1. */
function sumField(p: Packet): number {
  switch (p.proto) {
    case IPPROTO_TCP: return 16;
    case IPPROTO_UDP: return get16(p.buf, p.transport + 6) === 0 ? -1 : 6;
    case IPPROTO_UDPLITE: return 6;
    case IPPROTO_ICMPV6: return 2;
    default: return -1;
  }
}
function adjustTransport(p: Packet, field: number, delta: number): void {
  if (field < 0 || p.unsummed) return;
  adjust(p.buf, p.transport + field, delta);
  if (field === 6 && get16(p.buf, p.transport + 6) === 0) put16(p.buf, p.transport + 6, 0xffff);
}

export function rewriteAddress(p: Packet, source: boolean, ip: Ip): void {
  if ((source ? p.src : p.dst) === ip) return;
  const b = p.buf;
  const v4 = typeof ip === 'number';
  const n = v4 ? 4 : 16;
  const at = p.net + (v4 ? (source ? 12 : 16) : source ? 8 : 24);
  if (p.end - p.transport < 20) p.flatten();
  let delta = 0;
  for (let i = 0; i < n; i += 2) delta -= get16(b, at + i);
  writeIp(b, at, ip);
  for (let i = 0; i < n; i += 2) delta += get16(b, at + i);
  if (v4) adjust(b, p.net + 10, delta);
  if (source) p.src = ip;
  else p.dst = ip;
  adjustTransport(p, sumField(p), delta);
}

function rewrite(p: Packet, source: boolean, ip: Ip, port: number): void {
  if (p.end - p.transport < 8) p.flatten();
  rewriteAddress(p, source, ip);
  const icmp = isIcmp(p.proto);
  if (!icmp && !hasPorts(p.proto)) return;
  const at = p.transport + (icmp ? 4 : source ? 0 : 2);
  const delta = port - get16(p.buf, at);
  if (delta === 0) return;
  put16(p.buf, at, port);
  adjustTransport(p, p.proto === IPPROTO_ICMP ? 2 : sumField(p), delta);
}
