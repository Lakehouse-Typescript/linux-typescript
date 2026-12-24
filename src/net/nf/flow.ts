/** The table of connections that pass through this host, or begin or end here. */
import type { Timer } from '../../kernel/services.ts';
import type { Ip } from '../addr.ts';
import type { NetNamespace } from '../namespace.ts';
import type { TcpTrack } from './track-tcp.ts';

/** What a packet means to its connection, as `ct state` shows it. */
export const CT_INVALID = 1;
export const CT_ESTABLISHED = 2;
export const CT_RELATED = 4;
export const CT_NEW = 8;
export const CT_UNTRACKED = 64;

/** Bits of `ct status`, the names are those of nf_conntrack_common.h. */
export const IPS_EXPECTED = 1;
export const IPS_SEEN_REPLY = 2;
export const IPS_ASSURED = 4;
export const IPS_CONFIRMED = 8;
export const IPS_SRC_NAT = 0x10;
export const IPS_DST_NAT = 0x20;
export const IPS_SRC_NAT_DONE = 0x80;
export const IPS_DST_NAT_DONE = 0x100;
export const IPS_DYING = 0x200;
export const IPS_FIXED_TIMEOUT = 0x400;

/** One direction: the ports of protocols without ports are 0. For ICMP they are the identifier, and type * 256 + code. */
export interface Tuple {
  src: Ip;
  dst: Ip;
  proto: number;
  sport: number;
  dport: number;
}

function hashIp(h: number, ip: Ip): number {
  if (typeof ip === 'number') return Math.imul(h ^ ip, 0x9e3779b1);
  for (let i = 0; i < 16; i += 2) h = Math.imul(h ^ ((ip.charCodeAt(i) << 8) | ip.charCodeAt(i + 1)), 0x01000193);
  return h;
}

/** A tuple as part of its connection, linked into a bucket of the table. */
export class Side implements Tuple {
  readonly flow: Flow;
  readonly reply: boolean;
  src: Ip;
  dst: Ip;
  proto: number;
  sport: number;
  dport: number;
  hash = 0;
  next: Side | null = null;
  packets = 0;
  bytes = 0;

  constructor(flow: Flow, reply: boolean, t: Tuple) {
    this.flow = flow;
    this.reply = reply;
    this.src = t.src;
    this.dst = t.dst;
    this.proto = t.proto;
    this.sport = t.sport;
    this.dport = t.dport;
  }
}

export interface NatRange {
  /** Null keeps the address or the port. */
  from: Ip | null;
  to: Ip | null;
  fromPort: number;
  toPort: number;
  flags: number;
  /** For NF_NAT_RANGE_PROTO_OFFSET: which port of the packet `fromPort` stands for. */
  basePort?: number;
}

export class Flow {
  readonly id: number;
  readonly family: number;
  readonly zone: number;
  readonly original: Side;
  readonly answer: Side;
  status = 0;
  /** Monotonic nanoseconds. */
  expires = 0;
  mark = 0;
  /** 128 bits, or null as long as nobody set one. */
  labels: Uint8Array | null = null;
  tcp: TcpTrack | null = null;
  /** The connection that led to this one. */
  master: Flow | null = null;
  helper = '';
  readonly born: number;
  /** 1970 clock, when nf_conntrack_timestamp is on. */
  started = 0n;
  stopped = 0n;
  /** Interface whose address masquerading borrowed. */
  masqueradeBy = 0;
  /** Timeouts of a `ct timeout` policy, by state. */
  policy: ReadonlyMap<number | string, number> | null = null;
  timer: Timer | null = null;
  /** Whether bytes and packets are shown. */
  counted = false;
  dead = false;

  constructor(id: number, family: number, zone: number, original: Tuple, answer: Tuple, born: number) {
    this.id = id;
    this.family = family;
    this.zone = zone;
    this.original = new Side(this, false, original);
    this.answer = new Side(this, true, answer);
    this.born = born;
  }
  side(reply: boolean): Side {
    return reply ? this.answer : this.original;
  }
  get confirmed(): boolean {
    return (this.status & IPS_CONFIRMED) !== 0;
  }
}

export class FlowTable {
  private readonly ns: NetNamespace;
  private heads: (Side | null)[] = new Array<Side | null>(256).fill(null);
  private readonly flows = new Set<Flow>();
  private readonly seed: number;
  onDeath: ((f: Flow) => void) | null = null;

  constructor(ns: NetNamespace) {
    this.ns = ns;
    const r = ns.kernel.random(4);
    this.seed = r[0]! | (r[1]! << 8) | (r[2]! << 16) | (r[3]! << 24);
  }
  get size(): number {
    return this.flows.size;
  }
  [Symbol.iterator](): IterableIterator<Flow> {
    return this.flows.values();
  }

  private hash(t: Tuple, zone: number): number {
    let h = hashIp(this.seed ^ zone, t.src);
    h = hashIp((h << 7) | (h >>> 25), t.dst);
    h = Math.imul(h ^ (t.sport * 65536 + t.dport), 0x85ebca6b) ^ t.proto;
    return (h ^ (h >>> 15)) >>> 0;
  }
  find(t: Tuple, zone: number): Side | null {
    const hash = this.hash(t, zone);
    for (let s = this.heads[hash & (this.heads.length - 1)] ?? null; s !== null; s = s.next) {
      if (s.hash !== hash || s.src !== t.src || s.dst !== t.dst || s.sport !== t.sport || s.dport !== t.dport || s.proto !== t.proto || s.flow.zone !== zone) continue;
      if (s.flow.expires > this.ns.kernel.now()) return s;
      this.remove(s.flow);
      return null;
    }
    return null;
  }

  private link(s: Side): void {
    const at = s.hash & (this.heads.length - 1);
    s.next = this.heads[at]!;
    this.heads[at] = s;
  }
  private unlink(s: Side): void {
    const at = s.hash & (this.heads.length - 1);
    if (this.heads[at] === s) this.heads[at] = s.next;
    else {
      let x = this.heads[at];
      while (x && x.next !== s) x = x.next;
      if (x) x.next = s.next;
    }
    s.next = null;
  }
  private grow(): void {
    this.heads = new Array<Side | null>(this.heads.length * 2).fill(null);
    for (const f of this.flows) {
      this.link(f.original);
      this.link(f.answer);
    }
  }

  /** Make a connection known. Returns false when another one uses the same addresses and ports. */
  insert(f: Flow): boolean {
    if (this.find(f.original, f.zone) || this.find(f.answer, f.zone)) return false;
    if (this.flows.size >= this.heads.length) this.grow();
    for (const s of [f.original, f.answer]) {
      s.hash = this.hash(s, f.zone);
      this.link(s);
    }
    this.flows.add(f);
    this.arm(f);
    return true;
  }
  /** One timer per connection. It is not moved with every packet, but looks again when it goes off. */
  private arm(f: Flow): void {
    f.timer?.cancel();
    f.timer = this.ns.kernel.addTimer(f.expires, () => {
      f.timer = null;
      if (f.expires > this.ns.kernel.now()) this.arm(f);
      else this.remove(f);
    });
  }
  /** Give a connection some more seconds. A shorter time than before needs the timer earlier. */
  refresh(f: Flow, seconds: number): void {
    const before = f.expires;
    f.expires = this.ns.kernel.now() + seconds * 1e9;
    if (f.expires < before && f.timer) this.arm(f);
  }
  remove(f: Flow): void {
    if (f.dead) return;
    f.dead = true;
    f.status |= IPS_DYING;
    f.timer?.cancel();
    f.timer = null;
    if (!this.flows.delete(f)) return;
    this.unlink(f.original);
    this.unlink(f.answer);
    this.onDeath?.(f);
  }
  clear(): void {
    this.onDeath = null;
    for (const f of [...this.flows]) this.remove(f);
  }
}
