/** Expressions that only work on registers, and those that count. */
import { EINVAL, EOPNOTSUPP, EOVERFLOW, ERANGE, fail } from '../../kernel/errno.ts';
import { get32 } from '../checksum.ts';
import type { Attributes, Writer } from '../netlink/attributes.ts';
import type { Builder } from './build.ts';
import { BREAK } from './eval.ts';
import type { Eval, Expression, Verdict } from './eval.ts';
import { writeData, writeRegister, writeVerdict } from './build.ts';
import { CHAIN_BINDING } from './ruleset.ts';
import type { Chain } from './ruleset.ts';

type Make = (a: Attributes, b: Builder) => Expression;

/** Puts a value into a register, or decides about the packet. */
export class Immediate implements Expression {
  readonly name = 'immediate';
  private readonly dreg: number;
  private readonly value: Uint8Array | null;
  readonly verdict: Verdict | null;

  constructor(dreg: number, value: Uint8Array | null, verdict: Verdict | null) {
    this.dreg = dreg;
    this.value = value;
    this.verdict = verdict;
  }
  static make: Make = (a, b) => {
    const data = a.need(2).nested;
    if (a.need(1).be32 === 0) return new Immediate(0, null, b.verdict(data));
    const value = b.value(data);
    return new Immediate(b.store(a.need(1), value.length), value, null);
  };
  run(e: Eval): void {
    if (this.verdict) {
      e.code = this.verdict.code;
      e.chain = this.verdict.chain;
      return;
    }
    const value = this.value!;
    if (value.length & 3) e.words.setUint32((this.dreg + value.length) & ~3, 0);
    e.regs.set(value, this.dreg);
  }
  describe(w: Writer): void {
    writeRegister(w, 1, this.verdict ? -1 : this.dreg);
    if (this.verdict) writeVerdict(w, 2, this.verdict);
    else writeData(w, 2, this.value!);
  }
  attach(): void {
    const chain = this.verdict?.chain;
    if (!chain) return;
    chain.references++;
    if (chain.flags & CHAIN_BINDING) chain.appear();
  }
  detach(): void {
    const chain = this.verdict?.chain;
    if (!chain) return;
    chain.references--;
    // `jump { ... }`: the chain is part of the rule.
    if (chain.flags & CHAIN_BINDING) chain.vanish();
  }
  targets(): Chain[] {
    return this.verdict?.chain ? [this.verdict.chain] : [];
  }
}

function compare(a: Uint8Array, at: number, b: Uint8Array): number {
  for (let i = 0; i < b.length; i++) {
    const d = a[at + i]! - b[i]!;
    if (d !== 0) return d;
  }
  return 0;
}

const EQ = 0;
const NEQ = 1;
const LT = 2;
const LTE = 3;
const GT = 4;
const GTE = 5;

class Compare implements Expression {
  readonly name = 'cmp';
  private readonly sreg: number;
  private readonly op: number;
  private readonly value: Uint8Array;

  constructor(sreg: number, op: number, value: Uint8Array) {
    this.sreg = sreg;
    this.op = op;
    this.value = value;
  }
  static make: Make = (a, b) => {
    const value = b.value(a.need(3).nested);
    const op = a.need(2).be32;
    const sreg = b.load(a.need(1), value.length);
    if (op > GTE) fail(EINVAL);
    return new Compare(sreg, op, value);
  };
  run(e: Eval): void {
    const d = compare(e.regs, this.sreg, this.value);
    switch (this.op) {
      case EQ: if (d === 0) return; break;
      case NEQ: if (d !== 0) return; break;
      case LT: if (d < 0) return; break;
      case LTE: if (d <= 0) return; break;
      case GT: if (d > 0) return; break;
      default: if (d >= 0) return;
    }
    e.code = BREAK;
  }
  describe(w: Writer): void {
    writeRegister(w, 1, this.sreg);
    w.be32(2, this.op);
    writeData(w, 3, this.value);
  }
}

class Range implements Expression {
  readonly name = 'range';
  private readonly sreg: number;
  private readonly op: number;
  private readonly from: Uint8Array;
  private readonly to: Uint8Array;

  constructor(sreg: number, op: number, from: Uint8Array, to: Uint8Array) {
    this.sreg = sreg;
    this.op = op;
    this.from = from;
    this.to = to;
  }
  static make: Make = (a, b) => {
    const from = b.value(a.need(3).nested);
    const to = b.value(a.need(4).nested);
    if (from.length !== to.length) fail(EINVAL);
    const op = a.need(2).be32;
    if (op > NEQ) fail(EINVAL);
    return new Range(b.load(a.need(1), from.length), op, from, to);
  };
  run(e: Eval): void {
    const inside = compare(e.regs, this.sreg, this.from) >= 0 && compare(e.regs, this.sreg, this.to) <= 0;
    if (inside !== (this.op === EQ)) e.code = BREAK;
  }
  describe(w: Writer): void {
    writeRegister(w, 1, this.sreg);
    w.be32(2, this.op);
    writeData(w, 3, this.from);
    writeData(w, 4, this.to);
  }
}

const MASK_XOR = 0;
const LSHIFT = 1;
const RSHIFT = 2;
const AND = 3;
const OR = 4;

class Bitwise implements Expression {
  readonly name = 'bitwise';
  private readonly sreg: number;
  private readonly sreg2: number;
  private readonly dreg: number;
  private readonly length: number;
  private readonly op: number;
  private readonly mask: Uint8Array | null;
  private readonly xor: Uint8Array | null;
  private readonly data: Uint8Array | null;

  constructor(a: Attributes, b: Builder) {
    this.length = b.length(a.need(3));
    this.sreg = b.load(a.need(1), this.length);
    this.op = a.get(6)?.be32 ?? MASK_XOR;
    if (this.op > 5) fail(EOPNOTSUPP);
    this.dreg = b.store(a.need(2), this.length);
    const same = (v: Uint8Array): Uint8Array => (v.length === this.length ? v : fail(EINVAL));
    this.mask = this.xor = this.data = null;
    this.sreg2 = -1;
    if (this.op === MASK_XOR) {
      if (a.has(7) || a.has(8)) fail(EINVAL);
      this.mask = same(b.value(a.need(4).nested));
      this.xor = same(b.value(a.need(5).nested));
      return;
    }
    if (a.has(4) || a.has(5)) fail(EINVAL);
    if (this.op === LSHIFT || this.op === RSHIFT) {
      if (a.has(8)) fail(EINVAL);
      this.data = b.value(a.need(7).nested);
      if (this.data.length !== 4 || this.shift > 31) fail(EINVAL);
    } else if (a.has(7) === a.has(8)) fail(EINVAL);
    else if (a.has(7)) this.data = same(b.value(a.get(7)!.nested));
    else this.sreg2 = b.load(a.get(8)!, this.length);
  }
  static make: Make = (a, b) => new Bitwise(a, b);
  private get shift(): number {
    const d = this.data!;
    return new DataView(d.buffer, d.byteOffset).getUint32(0, true);
  }

  run(e: Eval): void {
    const { regs, words } = e;
    const { sreg, dreg, length, op, mask, xor } = this;
    if (op === MASK_XOR) {
      for (let i = 0; i < length; i++) regs[dreg + i] = (regs[sreg + i]! & mask![i]!) ^ xor![i]!;
      return;
    }
    if (op === LSHIFT || op === RSHIFT) {
      // Words are numbers of this machine, the first word is the highest.
      const n = this.shift;
      const count = Math.ceil(length / 4);
      let carry = 0;
      for (let k = 0; k < count; k++) {
        const i = op === LSHIFT ? count - 1 - k : k;
        const v = words.getUint32(sreg + i * 4, true);
        words.setUint32(dreg + i * 4, (op === LSHIFT ? v << n : v >>> n) | carry, true);
        carry = n === 0 ? 0 : op === LSHIFT ? v >>> (32 - n) : v << (32 - n);
      }
      return;
    }
    for (let i = 0; i < length; i++) {
      const v = this.data ? this.data[i]! : regs[this.sreg2 + i]!;
      regs[dreg + i] = op === AND ? regs[sreg + i]! & v : op === OR ? regs[sreg + i]! | v : regs[sreg + i]! ^ v;
    }
  }
  describe(w: Writer): void {
    writeRegister(w, 1, this.sreg);
    if (this.sreg2 >= 0) writeRegister(w, 8, this.sreg2);
    writeRegister(w, 2, this.dreg);
    w.be32(3, this.length).be32(6, this.op);
    if (this.mask) writeData(w, 4, this.mask);
    if (this.xor) writeData(w, 5, this.xor);
    if (this.data) writeData(w, 7, this.data);
  }
}

/** Between the byte order of the network and that of the machine. Here both directions are a swap. */
class ByteOrder implements Expression {
  readonly name = 'byteorder';
  private readonly sreg: number;
  private readonly dreg: number;
  private readonly op: number;
  private readonly length: number;
  private readonly size: number;

  constructor(a: Attributes, b: Builder) {
    this.op = a.need(3).be32;
    if (this.op > 1) fail(EINVAL);
    this.size = a.need(5).be32;
    if (![2, 4, 8].includes(this.size)) fail(EINVAL);
    this.length = b.length(a.need(4));
    this.sreg = b.load(a.need(1), this.length);
    this.dreg = b.store(a.need(2), this.length);
  }
  static make: Make = (a, b) => new ByteOrder(a, b);
  run({ regs }: Eval): void {
    const { sreg, dreg, size, length } = this;
    for (let at = 0; at < length; at += size) {
      const v = regs.slice(sreg + at, sreg + at + size).reverse();
      regs.set(v, dreg + at);
    }
  }
  describe(w: Writer): void {
    writeRegister(w, 1, this.sreg);
    writeRegister(w, 2, this.dreg);
    w.be32(3, this.op).be32(4, this.length).be32(5, this.size);
  }
}

// ---- counting

export class Counter implements Expression {
  readonly name = 'counter';
  packets: number;
  bytes: number;
  constructor(packets = 0, bytes = 0) {
    this.packets = packets;
    this.bytes = bytes;
  }
  static make: Make = (a) => new Counter(Number(a.get(2)?.be64 ?? 0), Number(a.get(1)?.be64 ?? 0));
  run(e: Eval): void {
    this.packets++;
    this.bytes += e.p.length;
  }
  describe(w: Writer): void {
    w.be64(1, this.bytes).be64(2, this.packets);
  }
  copy(): Counter {
    return new Counter(this.packets, this.bytes);
  }
  reset(): void {
    this.packets = this.bytes = 0;
  }
}

/** A bucket that fills with time. What a packet takes out is measured in nanoseconds, too. */
export class Limit implements Expression {
  readonly name = 'limit';
  private readonly rate: number;
  private readonly unit: number;
  private readonly burst: number;
  private readonly bytes: boolean;
  private readonly over: boolean;
  private readonly most: number;
  private level: number;
  private at = -1;

  constructor(rate: number, unit: number, burst: number, bytes: boolean, over: boolean) {
    this.rate = rate;
    this.unit = unit;
    this.burst = burst;
    this.bytes = bytes;
    this.over = over;
    const time = unit * 1e9;
    this.most = bytes ? (time * (rate + burst)) / rate : (time / rate) * burst;
    this.level = this.most;
  }
  static make: Make = (a) => {
    const rate = Number(a.need(1).be64);
    const unit = Number(a.need(2).be64);
    if (rate === 0 || unit === 0) fail(EOVERFLOW);
    if (unit > 2 ** 33 || rate > 2 ** 62) fail(EOVERFLOW);
    const type = a.get(4)?.be32 ?? 0;
    if (type > 1) fail(EOPNOTSUPP);
    const flags = a.get(5)?.be32 ?? 0;
    if (flags & ~1) fail(EOPNOTSUPP);
    let burst = a.get(3)?.be32 ?? 0;
    if (type === 0 && burst === 0) burst = 5;
    return new Limit(rate, unit, burst, type === 1, (flags & 1) !== 0);
  };
  run(e: Eval): void {
    if (this.at < 0) this.at = e.now;
    this.level = Math.min(this.most, this.level + e.now - this.at);
    this.at = e.now;
    const cost = (this.unit * 1e9 * (this.bytes ? e.p.length : 1)) / this.rate;
    const fits = this.level >= cost;
    if (fits) this.level -= cost;
    if (fits === this.over) e.code = BREAK;
  }
  describe(w: Writer): void {
    w.be64(1, this.rate).be64(2, this.unit).be32(3, this.burst).be32(4, this.bytes ? 1 : 0).be32(5, this.over ? 1 : 0);
  }
  copy(): Limit {
    return new Limit(this.rate, this.unit, this.burst, this.bytes, this.over);
  }
}

const QUOTA_OVER = 1;
const QUOTA_DEPLETED = 2;

export class Quota implements Expression {
  readonly name = 'quota';
  private readonly limit: number;
  private readonly over: boolean;
  private used: number;

  constructor(limit: number, over: boolean, used: number) {
    this.limit = limit;
    this.over = over;
    this.used = used;
  }
  static make: Make = (a) => {
    const limit = Number(a.need(1).be64);
    if (limit > Number.MAX_SAFE_INTEGER * 1024) fail(EOVERFLOW);
    const flags = a.get(2)?.be32 ?? 0;
    if (flags & ~(QUOTA_OVER | QUOTA_DEPLETED)) fail(EOPNOTSUPP);
    const used = Number(a.get(4)?.be64 ?? 0);
    if (used > limit) fail(EINVAL);
    return new Quota(limit, (flags & QUOTA_OVER) !== 0, used);
  };
  run(e: Eval): void {
    this.used += e.p.length;
    if (this.used > this.limit !== this.over) e.code = BREAK;
  }
  describe(w: Writer): void {
    const depleted = this.used > this.limit;
    w.be64(1, this.limit).be64(4, Math.min(this.used, this.limit)).be32(2, (this.over ? QUOTA_OVER : 0) | (depleted ? QUOTA_DEPLETED : 0));
  }
  copy(): Quota {
    return new Quota(this.limit, this.over, 0);
  }
  reset(): void {
    this.used = 0;
  }
}

/** When the rule matched last. */
class Last implements Expression {
  readonly name = 'last';
  private at = -1;
  private readonly now: () => number;
  constructor(now: () => number, at: number) {
    this.now = now;
    this.at = at;
  }
  static make: Make = (a, b) => {
    const now = (): number => b.ns.kernel.now();
    return new Last(now, a.get(1)?.be32 ? now() - Number(a.get(2)?.be64 ?? 0) * 1e6 : -1);
  };
  run(e: Eval): void {
    this.at = e.now;
  }
  describe(w: Writer): void {
    w.be32(1, this.at === -1 ? 0 : 1).be64(2, this.at === -1 ? 0 : Math.floor((this.now() - this.at) / 1e6));
  }
  copy(): Last {
    return new Last(this.now, -1);
  }
}

class NumberGenerator implements Expression {
  readonly name = 'numgen';
  private readonly dreg: number;
  private readonly modulus: number;
  private readonly offset: number;
  private readonly random: boolean;
  private last = -1;

  constructor(a: Attributes, b: Builder) {
    this.modulus = a.need(2).be32;
    if (this.modulus === 0) fail(ERANGE);
    this.offset = a.get(4)?.be32 ?? 0;
    if (this.offset + this.modulus - 1 > 0xffffffff) fail(EOVERFLOW);
    const type = a.need(3).be32;
    if (type > 1) fail(EINVAL);
    this.random = type === 1;
    this.dreg = b.store(a.need(1), 4);
  }
  static make: Make = (a, b) => new NumberGenerator(a, b);
  run(e: Eval): void {
    this.last = this.random ? Math.floor(Math.random() * this.modulus) : (this.last + 1) % this.modulus;
    e.words.setUint32(this.dreg, this.last + this.offset, true);
  }
  describe(w: Writer): void {
    writeRegister(w, 1, this.dreg);
    w.be32(2, this.modulus).be32(3, this.random ? 1 : 0).be32(4, this.offset);
  }
}

/** Spreads keys evenly. The same key always gives the same number. */
export function spread(b: Uint8Array, at: number, length: number, seed: number): number {
  let h = seed ^ 0x811c9dc5;
  for (let i = 0; i < length; i++) h = Math.imul(h ^ b[at + i]!, 0x01000193);
  h = Math.imul(h ^ (h >>> 15), 0x85ebca6b);
  return (h ^ (h >>> 13)) >>> 0;
}

const HASH_SYMMETRIC = 1;

class Hash implements Expression {
  readonly name = 'hash';
  private readonly sreg: number;
  private readonly dreg: number;
  private readonly length: number;
  private readonly modulus: number;
  private readonly seed: number;
  private readonly seedGiven: boolean;
  private readonly offset: number;
  private readonly symmetric: boolean;
  private readonly flowHash: (e: Eval) => number;

  constructor(a: Attributes, b: Builder) {
    this.symmetric = (a.get(7)?.be32 ?? 0) === HASH_SYMMETRIC;
    this.modulus = a.need(4).be32;
    if (this.modulus < 1) fail(ERANGE);
    this.offset = a.get(6)?.be32 ?? 0;
    this.length = this.symmetric ? 0 : b.length(a.need(3));
    if (!this.symmetric && this.length === 0) fail(ERANGE);
    this.sreg = this.symmetric ? 0 : b.load(a.need(1), this.length);
    this.seedGiven = a.has(5);
    this.seed = a.get(5)?.be32 ?? get32(b.ns.kernel.random(4), 0);
    this.dreg = b.store(a.need(2), 4);
    this.flowHash = b.flowHash;
  }
  static make: Make = (a, b) => new Hash(a, b);
  run(e: Eval): void {
    const h = this.symmetric ? this.flowHash(e) : spread(e.regs, this.sreg, this.length, this.seed);
    e.words.setUint32(this.dreg, (h % this.modulus) + this.offset, true);
  }
  describe(w: Writer): void {
    if (!this.symmetric) writeRegister(w, 1, this.sreg);
    writeRegister(w, 2, this.dreg);
    if (!this.symmetric) w.be32(3, this.length);
    w.be32(4, this.modulus);
    if (this.seedGiven) w.be32(5, this.seed);
    if (this.offset !== 0) w.be32(6, this.offset);
    w.be32(7, this.symmetric ? HASH_SYMMETRIC : 0);
  }
}

export const basicExpressions: Record<string, Make> = {
  immediate: Immediate.make, cmp: Compare.make, range: Range.make, bitwise: Bitwise.make, byteorder: ByteOrder.make, counter: Counter.make,
  limit: Limit.make, quota: Quota.make, last: Last.make, numgen: NumberGenerator.make, hash: Hash.make,
};
