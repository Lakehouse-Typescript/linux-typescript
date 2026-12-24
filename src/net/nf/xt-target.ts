/** Targets of iptables(8) that have no counterpart in nftables, see iptables-extensions(8). */
import { get16, get32, put16 } from '../checksum.ts';
import { IPPROTO_TCP } from '../constants.ts';
import { finishAnySum } from '../offload.ts';
import { query } from '../routing.ts';
import type { Builder } from './build.ts';
import { ACCEPT, CONTINUE, DROP } from './eval.ts';
import type { Eval } from './eval.ts';
import { masquerade, redirect, setMark } from './expr-flow.ts';
import { findOption, refresh, steer, writeBytes } from './expr-packet.ts';
import type { NatRange } from './flow.ts';
import { HOOK_FORWARD, HOOK_IN, HOOK_OUT, HOOK_POST, HOOK_PRE, NFPROTO_IPV4 } from './hooks.ts';
import { logPacket } from './log.ts';
import { RANGE_MAP_IPS, RANGE_NETMAP, RANGE_PROTO_SPECIFIED } from './nat.ts';
import { refusePacket } from './reject.ts';
import type { Blob } from './xt-match.ts';

/** Returns a verdict. CONTINUE goes on with the next rule. */
export type Act = (e: Eval) => number;
export interface Target {
  size: number;
  make(v: Blob, b: Builder): Act;
  tracks?: boolean;
  hooks?: number[];
  /** Only for chains of the type nat. */
  nat?: boolean;
}

/** Ranges for IPv4 have their own shape in old revisions. */
function natRange(v: Blob, v4: boolean): NatRange {
  if (v.length < 40) return { flags: v.u32(4), from: get32(v.bytes, 8), to: get32(v.bytes, 12), fromPort: v.be16(16), toPort: v.be16(18) };
  return { flags: v.u32(0), from: v.ip(4, v4), to: v.ip(20, v4), fromPort: v.be16(36), toPort: v.be16(38), basePort: v.length >= 48 ? v.be16(40) : 0 };
}
const nat = (source: boolean): Target['make'] => (v, b) => (e) => {
  if (!e.p.flow) return ACCEPT;
  const r = natRange(v, e.family === NFPROTO_IPV4);
  if (!(r.flags & RANGE_MAP_IPS)) r.from = r.to = null;
  b.filter.nat.setup(e.p.flow, source, r);
  return ACCEPT;
};
const own = (how: typeof masquerade): Target['make'] => (v, b) => (e) => {
  const { flags, fromPort, toPort } = natRange(v, e.family === NFPROTO_IPV4);
  return how(b.filter, e, flags & ~RANGE_MAP_IPS & (0x3e | RANGE_PROTO_SPECIFIED), fromPort, toPort) ? ACCEPT : DROP;
};
/** The same host in another network, for both directions. */
const netmap: Target['make'] = (v, b) => (e) => {
  const { flow } = e.p;
  if (!flow) return ACCEPT;
  const r = natRange(v, e.family === NFPROTO_IPV4);
  b.filter.nat.setup(flow, e.hook === HOOK_POST || e.hook === HOOK_IN, { ...r, flags: (r.flags & ~RANGE_PROTO_SPECIFIED) | RANGE_MAP_IPS | RANGE_NETMAP });
  return ACCEPT;
};
const SOURCES = [HOOK_POST, HOOK_IN];
const DESTINATIONS = [HOOK_PRE, HOOK_OUT];

const REJECT4 = [0, 1, 2, 3, -1, 9, 10, null, 13];
const REJECT6 = [0, 1, 2, 3, 4, -1, null, 5, 6];

/** Change one byte of the network header. */
function headerByte(e: Eval, offset: number, value: number): void {
  const { p } = e;
  if (p.buf[p.net + offset] === value) return;
  writeBytes(e, p.net + offset, Uint8Array.of(value), e.family === NFPROTO_IPV4 ? p.net + 10 : -1, false);
}
function setTos(e: Eval, tos: number): void {
  if (e.family === NFPROTO_IPV4) return headerByte(e, 1, tos);
  // It lies across two bytes there.
  const { p } = e;
  put16(p.buf, p.net, (get16(p.buf, p.net) & 0xf00f) | (tos << 4));
  refresh(e);
}
const hops = (v4: boolean): Target['make'] => (v) => (e) => {
  if ((e.family === NFPROTO_IPV4) !== v4) return CONTINUE;
  const [mode, by] = [v.u8(0), v.u8(1)];
  const now = e.p.ttl;
  headerByte(e, v4 ? 8 : 7, mode === 0 ? by : Math.max(0, Math.min(255, mode === 1 ? now + by : now - by)));
  return CONTINUE;
};

const CLAMP = 0xffff;
/** Make sure that segments fit through links that nobody reports about, RFC 2923. */
const mss: Target['make'] = (v, b) => (e) => {
  const { p } = e;
  if (p.proto !== IPPROTO_TCP || !e.has(p.transport, 20) || !(p.buf[p.transport + 13]! & 2)) return CONTINUE;
  let most = v.u16(0);
  if (most === CLAMP) {
    const mtu = (ip: typeof p.src): number => {
      const path = b.ns.routes.output(query(ip));
      return typeof path === 'number' ? 65535 : path.mtu;
    };
    most = Math.min(mtu(p.src), mtu(p.dst)) - (e.family === NFPROTO_IPV4 ? 40 : 60);
  }
  const x = findOption(p.buf, p.transport + 20, p.transport + (p.buf[p.transport + 12]! >> 4) * 4, 2);
  if (!x || get16(p.buf, x.at + 2) <= most) return CONTINUE;
  writeBytes(e, x.at + 2, Uint8Array.of(most >> 8, most & 255), p.unsummed ? -1 : p.transport + 16, false);
  return CONTINUE;
};

const connmark = (revision: number): Target['make'] => (v, b) => {
  const [mark, mask, packetMask] = [v.u32(0), v.u32(4), v.u32(8)];
  const mode = v.u8(revision === 2 ? 14 : 12);
  const by = revision === 2 ? v.u8(13) : 0;
  const right = revision === 2 && v.u8(12) !== 0;
  const shift = (x: number): number => (by === 0 ? x : (right ? x >>> by : x << by) >>> 0);
  return ({ p }) => {
    const { flow } = p;
    if (!flow) return CONTINUE;
    if (mode === 0) setMark(b.filter, flow, shift(((flow.mark & ~mask) ^ mark) >>> 0));
    else if (mode === 1) setMark(b.filter, flow, ((flow.mark & ~mask) ^ shift((p.mark & packetMask) >>> 0)) >>> 0);
    else p.mark = ((p.mark & ~packetMask) ^ shift((flow.mark & mask) >>> 0)) >>> 0;
    return CONTINUE;
  };
};

/** Settings for the connection that the packet is about to get. */
const ct: Target['make'] = (v) => {
  const [flags, zone] = [v.u16(0), v.u16(2)];
  return ({ p }) => {
    if (p.flow) return CONTINUE;
    if (flags & 1) p.untracked = true;
    else p.zone = flags & 16 ? p.mark & 0xffff : zone;
    return CONTINUE;
  };
};

export const targets: Record<string, Target> = {
  'SNAT/0': { size: 20, make: nat(true), tracks: true, hooks: SOURCES, nat: true },
  'SNAT/1': { size: 40, make: nat(true), tracks: true, hooks: SOURCES, nat: true },
  'SNAT/2': { size: 42, make: nat(true), tracks: true, hooks: SOURCES, nat: true },
  'DNAT/0': { size: 20, make: nat(false), tracks: true, hooks: DESTINATIONS, nat: true },
  'DNAT/1': { size: 40, make: nat(false), tracks: true, hooks: DESTINATIONS, nat: true },
  'DNAT/2': { size: 42, make: nat(false), tracks: true, hooks: DESTINATIONS, nat: true },
  'MASQUERADE/0': { size: 20, make: own(masquerade), tracks: true, hooks: [HOOK_POST], nat: true },
  'REDIRECT/0': { size: 20, make: own(redirect), tracks: true, hooks: DESTINATIONS, nat: true },
  'NETMAP/0': { size: 20, make: netmap, tracks: true, nat: true },
  'REJECT/0': { size: 4, hooks: [HOOK_IN, HOOK_FORWARD, HOOK_OUT], make: (v, b) => (e) => {
    const code = (e.family === NFPROTO_IPV4 ? REJECT4 : REJECT6)[v.u32(0)];
    if (code !== undefined && code !== -1) refusePacket(b.ns, e, code);
    return DROP;
  } },
  'LOG/0': { size: 32, make: (v, b) => (e) => {
    logPacket(b.ns, e, v.text(2, 30), v.u8(0), v.u8(1));
    return CONTINUE;
  } },
  'NFLOG/0': { size: 76, make: (v, b) => (e) => {
    b.filter.watchers.send(e, v.u16(4), v.text(12, 64), v.u16(8) & 1 ? v.u32(0) : -1, v.u16(6));
    return CONTINUE;
  } },
  'NFQUEUE/3': { size: 6, make: (v) => () => (v.u16(4) & 1 ? CONTINUE : DROP) },
  'MARK/2': { size: 8, make: (v) => ({ p }) => {
    p.mark = ((p.mark & ~v.u32(4)) ^ v.u32(0)) >>> 0;
    return CONTINUE;
  } },
  'CONNMARK/1': { size: 13, make: connmark(1), tracks: true },
  'CONNMARK/2': { size: 15, make: connmark(2), tracks: true },
  'CLASSIFY/0': { size: 4, make: (v) => ({ p }) => {
    p.priority = v.u32(0);
    return CONTINUE;
  } },
  'CT/0': { size: 28, make: ct, tracks: true, hooks: DESTINATIONS },
  'CT/1': { size: 60, make: ct, tracks: true, hooks: DESTINATIONS },
  'CT/2': { size: 60, make: ct, tracks: true, hooks: DESTINATIONS },
  'NOTRACK/0': { size: 0, hooks: DESTINATIONS, make: () => ({ p }) => {
    if (!p.flow) p.untracked = true;
    return CONTINUE;
  } },
  'TCPMSS/0': { size: 2, make: mss, hooks: [HOOK_FORWARD, HOOK_OUT, HOOK_POST] },
  'CHECKSUM/0': { size: 1, make: () => ({ p }) => {
    if (p.unsummed && p.segmentSize === 0) finishAnySum(p);
    return CONTINUE;
  } },
  'TTL/0': { size: 2, make: hops(true) },
  'HL/0': { size: 2, make: hops(false) },
  'DSCP/0': { size: 1, make: (v) => (e) => {
    setTos(e, (e.p.tos & 3) | (v.u8(0) << 2));
    return CONTINUE;
  } },
  'TOS/1': { size: 2, make: (v) => (e) => {
    setTos(e, (e.p.tos & ~v.u8(1)) ^ v.u8(0));
    return CONTINUE;
  } },
  'TPROXY/1': { size: 26, hooks: [HOOK_PRE], make: (v, b) => (e) => {
    const ip = v.ip(8, e.family === NFPROTO_IPV4);
    const none = typeof ip === 'number' ? ip === 0 : ip === '\0'.repeat(16);
    if (!steer(b.ns, e, none ? null : ip, v.be16(24))) return DROP;
    e.p.mark = ((e.p.mark & ~v.u32(0)) ^ v.u32(4)) >>> 0;
    return ACCEPT;
  } },
};
