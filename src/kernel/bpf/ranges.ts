/**
 * What the checker knows about a number in a register.
 *
 * The values a register can hold are taken as a piece of a ring: all numbers
 * from `lo` on, `more` of them after the first, going round at 2**64. A piece
 * can cross the end of the unsigned or of the signed numbers, so one form does
 * for both ways to read a register. The low half has a ring of its own, because
 * programs compare 32 bits and then use all 64.
 */
import {
  ADD, AND, ARSH, compare, compute, DIV, JEQ, JGE, JGT, JLE, JLT, JNE, JSET, JSGE, JSGT, JSLE, JSLT, LSH, MOD, MOV, MUL, NEG, OR, RSH, SUB, XOR,
} from './instructions.ts';

export interface Piece {
  readonly lo: bigint;
  readonly more: bigint;
}

class Ring {
  readonly bits: 32 | 64;
  readonly last: bigint;
  readonly half: bigint;
  readonly all: Piece;
  constructor(bits: 32 | 64) {
    this.bits = bits;
    this.last = (1n << BigInt(bits)) - 1n;
    this.half = 1n << BigInt(bits - 1);
    this.all = { lo: 0n, more: this.last };
  }
  cut(v: bigint): bigint {
    return BigInt.asUintN(this.bits, v);
  }
  /** From `lo` up to `hi`, both included. */
  span(lo: bigint, hi: bigint): Piece {
    return hi - lo >= this.last ? this.all : { lo: this.cut(lo), more: hi - lo };
  }
  min(p: Piece): bigint {
    return p.lo + p.more > this.last ? 0n : p.lo;
  }
  max(p: Piece): bigint {
    return p.lo + p.more > this.last ? this.last : p.lo + p.more;
  }
  /** The same for numbers with a sign. */
  least(p: Piece): bigint {
    const lo = BigInt.asIntN(this.bits, p.lo);
    return lo + p.more >= this.half ? -this.half : lo;
  }
  most(p: Piece): bigint {
    const lo = BigInt.asIntN(this.bits, p.lo);
    return lo + p.more >= this.half ? this.half - 1n : lo + p.more;
  }
  contains(p: Piece, q: Piece): boolean {
    return p.more === this.last || this.cut(q.lo - p.lo) + q.more <= p.more;
  }
  /** What is in both. Two separate parts cannot be told, then the smaller of the two pieces is the answer. */
  meet(p: Piece, q: Piece): Piece | null {
    if (p.more === this.last) return q;
    if (q.more === this.last) return p;
    const start = this.cut(q.lo - p.lo);
    const round = start + q.more - this.last - 1n;
    const inside = start <= p.more;
    if (inside && round >= 0n) return p.more <= q.more ? p : q;
    if (inside) return { lo: q.lo, more: q.more < p.more - start ? q.more : p.more - start };
    return round >= 0n ? { lo: p.lo, more: round < p.more ? round : p.more } : null;
  }
  /** Everything but one value, as far as that can be told. */
  without(p: Piece, v: bigint): Piece | null {
    if (p.more === 0n) return p.lo === v ? null : p;
    if (p.more === this.last) return { lo: this.cut(v + 1n), more: this.last - 1n };
    if (p.lo === v) return { lo: this.cut(p.lo + 1n), more: p.more - 1n };
    if (this.cut(p.lo + p.more) === v) return { lo: p.lo, more: p.more - 1n };
    return p;
  }
}
const R64 = new Ring(64);
const R32 = new Ring(32);

/** How often 2 divides the number. */
function twos(v: bigint): number {
  if (v === 0n) return 64;
  let n = 0;
  while ((v & 0xffffffffn) === 0n) {
    v >>= 32n;
    n += 32;
  }
  const low = Number(v & 0xffffffffn);
  return n + 31 - Math.clz32(low & -low);
}
/** The smallest 2**n - 1 that is not below `v`. */
const filled = (v: bigint): bigint => (1n << BigInt(v.toString(2).length)) - 1n;

export class Num {
  readonly wide: Piece;
  readonly low: Piece;
  /** Every value is a multiple of 2**twos. */
  readonly twos: number;

  private constructor(wide: Piece, low: Piece, twos: number) {
    this.wide = wide;
    this.low = low;
    this.twos = twos;
  }

  static of(v: bigint | number): Num {
    const value = R64.cut(BigInt(v));
    return new Num({ lo: value, more: 0n }, { lo: R32.cut(value), more: 0n }, twos(value));
  }
  /** Puts together what the two halves tell. Null: no number is like this. */
  static make(wide: Piece | null, low: Piece | null, two = 0): Num | null {
    if (!wide || !low) return null;
    if (wide.more <= R32.last) {
      const seen = R32.meet(low, wide.more === R32.last ? R32.all : { lo: R32.cut(wide.lo), more: wide.more });
      if (!seen) return null;
      low = seen;
    }
    const high = wide.lo >> 32n;
    if (wide.lo + wide.more <= R64.last && high === (wide.lo + wide.more) >> 32n) {
      const seen = R64.meet(wide, R64.span((high << 32n) | R32.min(low), (high << 32n) | R32.max(low)));
      if (!seen) return null;
      wide = seen;
    }
    if (wide.more === 0n) return Num.of(wide.lo);
    return new Num(wide, low, two);
  }
  static between(lo: bigint, hi: bigint, two = 0): Num {
    return Num.make(R64.span(lo, hi), R32.all, two)!;
  }
  /** Any value of so many bytes. */
  static bytes(n: number, signed = false): Num {
    const top = 1n << BigInt(n * 8);
    if (n === 8) return Num.any;
    return signed ? Num.between(-(top >> 1n), (top >> 1n) - 1n) : Num.between(0n, top - 1n);
  }
  static readonly any: Num = new Num(R64.all, R32.all, 0);
  static readonly zero: Num = Num.of(0);

  get known(): boolean {
    return this.wide.more === 0n;
  }
  get value(): bigint {
    return this.wide.lo;
  }
  isConstant(v: bigint): boolean {
    return this.known && this.wide.lo === R64.cut(v);
  }
  // As numbers without a sign, and with one.
  get min(): bigint {
    return R64.min(this.wide);
  }
  get max(): bigint {
    return R64.max(this.wide);
  }
  get least(): bigint {
    return R64.least(this.wide);
  }
  get most(): bigint {
    return R64.most(this.wide);
  }
  /** Everything that `other` can be, this can be as well. */
  covers(other: Num): boolean {
    return this === other || (R64.contains(this.wide, other.wide) && R32.contains(this.low, other.low) && this.twos <= other.twos);
  }
  equals(other: Num): boolean {
    return this === other || (this.wide.lo === other.wide.lo && this.wide.more === other.wide.more && this.low.lo === other.low.lo && this.low.more === other.low.more && this.twos === other.twos);
  }
  toString(): string {
    if (this.known) return `${this.least}`;
    const parts: string[] = [];
    if (this.least !== -R64.half) parts.push(`smin=${this.least}`);
    if (this.most !== R64.half - 1n) parts.push(`smax=${this.most}`);
    if (this.min !== 0n) parts.push(`umin=${this.min}`);
    if (this.max !== R64.last) parts.push(`umax=${this.max}`);
    if (this.max > R32.last) {
      if (R32.min(this.low) !== 0n) parts.push(`umin32=${R32.min(this.low)}`);
      if (R32.max(this.low) !== R32.last) parts.push(`umax32=${R32.max(this.low)}`);
    }
    if (this.twos > 0) parts.push(`multiple_of=${1n << BigInt(this.twos)}`);
    return `scalar(${parts.join(',')})`;
  }
}

/** Arithmetic on pieces of one ring. */
function onRing(ring: Ring, op: number, a: Piece, b: Piece, off: number): Piece {
  if (a.more === 0n && b.more === 0n) return { lo: compute(op, a.lo, b.lo, ring.bits, off), more: 0n };
  const more = a.more + b.more;
  const [aMin, aMax, bMin, bMax] = [ring.min(a), ring.max(a), ring.min(b), ring.max(b)];
  switch (op) {
    case ADD:
      return more >= ring.last ? ring.all : { lo: ring.cut(a.lo + b.lo), more };
    case SUB:
      return more >= ring.last ? ring.all : { lo: ring.cut(a.lo - b.lo - b.more), more };
    case NEG:
      return { lo: ring.cut(-a.lo - a.more), more: a.more };
    case MUL:
      return aMax * bMax > ring.last ? ring.all : ring.span(aMin * bMin, aMax * bMax);
    case DIV:
      if (off === 1) return ring.all;
      return ring.span(bMin === 0n ? 0n : aMin / bMax, aMax / (bMin === 0n ? 1n : bMin));
    case MOD: {
      if (off === 1) return ring.all;
      // Nothing changes when the divisor is 0.
      if (bMin === 0n || aMax < bMin) return ring.span(aMax < bMin ? aMin : 0n, aMax);
      return ring.span(0n, aMax < bMax - 1n ? aMax : bMax - 1n);
    }
    case AND: {
      // Clearing low bits keeps the order.
      if (b.more === 0n && filled(ring.cut(~b.lo)) === ring.cut(~b.lo)) return ring.span(aMin & b.lo, aMax & b.lo);
      return ring.span(0n, aMax < bMax ? aMax : bMax);
    }
    case OR:
      return ring.span(aMin > bMin ? aMin : bMin, filled(aMax | bMax));
    case XOR:
      return ring.span(0n, filled(aMax | bMax));
    case LSH:
      if (b.more !== 0n) return ring.all;
      {
        const by = b.lo & BigInt(ring.bits - 1);
        return aMax << by > ring.last ? ring.all : ring.span(aMin << by, aMax << by);
      }
    case RSH: {
      if (b.more !== 0n) return ring.span(0n, aMax);
      const by = b.lo & BigInt(ring.bits - 1);
      return ring.span(aMin >> by, aMax >> by);
    }
    case ARSH: {
      const [least, most] = [ring.least(a), ring.most(a)];
      if (b.more !== 0n) return ring.span(least < 0n ? least : 0n, most < 0n ? -1n : most);
      const by = b.lo & BigInt(ring.bits - 1);
      return ring.span(least >> by, most >> by);
    }
    case MOV: {
      if (off === 0) return b;
      const half = 1n << BigInt(off - 1);
      const [least, most] = [ring.least(b), ring.most(b)];
      return least >= -half && most < half ? b : ring.span(-half, half - 1n);
    }
    default:
      return ring.all;
  }
}

/** Factors of two that the result has for sure. */
function twosAfter(op: number, a: Num, b: Num, bits: 32 | 64, off: number): number {
  const by = b.known ? Number(b.value & BigInt(bits - 1)) : 0;
  switch (op) {
    case ADD:
    case SUB:
    case OR:
    case XOR:
      return Math.min(a.twos, b.twos);
    case MOV:
      return off === 0 ? b.twos : 0;
    case MUL:
      return Math.min(64, a.twos + b.twos);
    case AND:
      return Math.max(a.twos, b.twos);
    case NEG:
      return a.twos;
    case LSH:
      return Math.min(63, a.twos + by);
    case RSH:
    case ARSH:
      return b.known ? Math.max(0, a.twos - by) : 0;
    default:
      return 0;
  }
}

/** The result of an instruction. With 32 bits the upper half becomes 0. */
export function arithmetic(op: number, a: Num, b: Num, bits: 32 | 64, off: number): Num {
  const two = twosAfter(op, a, b, bits, off);
  const low = narrow(op, a, b, bits, off);
  if (bits === 32) return Num.make(low, low, two) ?? Num.any;
  return Num.make(onRing(R64, op, a.wide, b.wide, off), low, two) ?? Num.any;
}
/** The low half of the result, where it follows from the low halves. */
function narrow(op: number, a: Num, b: Num, bits: 32 | 64, off: number): Piece {
  if (bits === 32) {
    const p = onRing(R32, op, a.low, b.low, off);
    // As 64 bits it does not go round at 2**32.
    return p.lo + p.more > R32.last ? R32.all : p;
  }
  if (op === MOV && off === 0) return b.low;
  if (op === ADD || op === SUB || op === AND || op === OR || op === XOR || op === MUL) return onRing(R32, op, a.low, b.low, 0);
  return R32.all;
}

/** What is known about both sides once a comparison came out as `taken`. Null: it cannot come out like that. */
export function assume(op: number, taken: boolean, a: Num, b: Num, bits: 32 | 64): [Num, Num] | null {
  const ring = bits === 64 ? R64 : R32;
  const [p, q] = bits === 64 ? [a.wide, b.wide] : [a.low, b.low];
  if (p.more === 0n && q.more === 0n) return compare(op, p.lo, q.lo, bits) === taken ? [a, b] : null;
  const sides = onSides(ring, op, taken, p, q);
  if (!sides) return null;
  const put = (n: Num, side: Piece | null): Num | null => (bits === 64 ? Num.make(R64.meet(n.wide, side ?? n.wide), n.low, n.twos) : Num.make(n.wide, R32.meet(n.low, side ?? n.low), n.twos));
  const [x, y] = [put(a, sides[0]), put(b, sides[1])];
  if (!x || !y) return null;
  if (((op === JEQ && taken) || (op === JNE && !taken)) && bits === 64) {
    const both = Num.make(R64.meet(x.wide, y.wide), R32.meet(x.low, y.low), Math.max(x.twos, y.twos));
    return both && [both, both];
  }
  return [x, y];
}

/** Which part of the ring each side is in now. */
function onSides(ring: Ring, op: number, taken: boolean, p: Piece, q: Piece): [Piece | null, Piece | null] | null {
  const opposite = OPPOSITE[op];
  if (!taken && opposite !== undefined) return onSides(ring, opposite, true, p, q);
  // `a < b` is `b > a`.
  const turned = TURNED[op];
  if (turned !== undefined) {
    const sides = onSides(ring, turned, true, q, p);
    return sides && [sides[1], sides[0]];
  }
  const more = (strict: bigint, min: bigint, max: bigint, bottom: bigint, top: bigint): [Piece, Piece] | null =>
    min + strict > top || max - strict < bottom ? null : [ring.span(min + strict, top), ring.span(bottom, max - strict)];
  switch (op) {
    case JEQ:
      return [q, p];
    case JNE: {
      const x = q.more === 0n ? ring.without(p, q.lo) : p;
      const y = p.more === 0n ? ring.without(q, p.lo) : q;
      return x && y && [x, y];
    }
    case JGT:
    case JGE:
      return more(op === JGT ? 1n : 0n, ring.min(q), ring.max(p), 0n, ring.last);
    case JSGT:
    case JSGE:
      return more(op === JSGT ? 1n : 0n, ring.least(q), ring.most(p), -ring.half, ring.half - 1n);
    case JSET: {
      if (q.more !== 0n) return [null, null];
      if (taken) {
        const some = q.lo === 0n ? null : ring.without(p, 0n);
        return some && [some, null];
      }
      // None of the upper bits is set, so the number is small.
      const rest = ring.cut(~q.lo);
      return [filled(rest) === rest ? ring.span(0n, rest) : null, null];
    }
    default:
      return [null, null];
  }
}
const OPPOSITE: Record<number, number> = { [JEQ]: JNE, [JNE]: JEQ, [JGT]: JLE, [JGE]: JLT, [JLT]: JGE, [JLE]: JGT, [JSGT]: JSLE, [JSGE]: JSLT, [JSLT]: JSGE, [JSLE]: JSGT };
const TURNED: Record<number, number> = { [JLT]: JGT, [JLE]: JGE, [JSLT]: JSGT, [JSLE]: JSGE };
