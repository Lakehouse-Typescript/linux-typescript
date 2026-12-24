/**
 * IEEE 754 arithmetic by the book, to check the processor against: every
 * finite number is an exact fraction of BigInts, and rounding happens once, on
 * the exact result. Slow and simple on purpose.
 */

export interface Format {
  /** Bits of precision, with the hidden one. */
  readonly p: number;
  readonly emin: number;
  readonly emax: number;
  readonly nan: bigint;
  readonly bits: number;
}
export const DOUBLE: Format = { p: 53, emin: -1022, emax: 1023, nan: 0x7ff8000000000000n, bits: 64 };
export const SINGLE: Format = { p: 24, emin: -126, emax: 127, nan: 0x7fc00000n, bits: 32 };

export const NX = 1, UF = 2, OF = 4, DZ = 8, NV = 16;
export const RNE = 0, RTZ = 1, RDN = 2, RUP = 3, RMM = 4;

export interface Result {
  bits: bigint;
  flags: number;
}

type Value =
  | { kind: 'nan'; signaling: boolean; sign: boolean }
  | { kind: 'inf'; sign: boolean }
  /** (-1)**sign * n / d */
  | { kind: 'number'; sign: boolean; n: bigint; d: bigint };

const pow2 = (e: number): bigint => 1n << BigInt(e);

export function unpack(bits: bigint, f: Format): Value {
  const sign = ((bits >> BigInt(f.bits - 1)) & 1n) === 1n;
  const man = bits & (pow2(f.p - 1) - 1n);
  const exp = Number((bits >> BigInt(f.p - 1)) & (pow2(f.bits - f.p) - 1n));
  if (exp === Number(pow2(f.bits - f.p) - 1n)) {
    return man === 0n ? { kind: 'inf', sign } : { kind: 'nan', sign, signaling: ((man >> BigInt(f.p - 2)) & 1n) === 0n };
  }
  const n = exp === 0 ? man : man | pow2(f.p - 1);
  const e = Math.max(exp, 1) - 1 + f.emin - (f.p - 1);
  return e >= 0 ? { kind: 'number', sign, n: n << BigInt(e), d: 1n } : { kind: 'number', sign, n, d: pow2(-e) };
}

const signBits = (sign: boolean, f: Format): bigint => (sign ? pow2(f.bits - 1) : 0n);
const infinity = (sign: boolean, f: Format): bigint => signBits(sign, f) | ((pow2(f.bits - f.p) - 1n) << BigInt(f.p - 1));
const length = (n: bigint): number => n.toString(2).length;

/** Whether a magnitude with this remainder (rest / unit, below 1) is rounded up. */
function roundsUp(odd: boolean, rest: bigint, unit: bigint, sign: boolean, rm: number): boolean {
  if (rest === 0n) return false;
  const half = rest * 2n - unit;
  switch (rm) {
    case RNE:
      return half > 0n || (half === 0n && odd);
    case RTZ:
      return false;
    case RDN:
      return sign;
    case RUP:
      return !sign;
    default:
      return half >= 0n;
  }
}

/** n / d as a multiple of 2**e, rounded. */
function quantize(n: bigint, d: bigint, e: number, sign: boolean, rm: number): { m: bigint; exact: boolean } {
  if (e >= 0) d <<= BigInt(e);
  else n <<= BigInt(-e);
  const m = n / d;
  const rest = n % d;
  return { m: m + (roundsUp((m & 1n) === 1n, rest, d, sign, rm) ? 1n : 0n), exact: rest === 0n };
}

/** Rounds (-1)**sign * n / d, which is not zero. */
export function round(sign: boolean, n: bigint, d: bigint, rm: number, f: Format): Result {
  // floor(log2(n / d))
  let e = length(n) - length(d);
  if (e >= 0 ? n < d << BigInt(e) : n << BigInt(-e) < d) e--;
  const unbounded = quantize(n, d, e - f.p + 1, sign, rm);
  const e2 = unbounded.m === pow2(f.p) ? e + 1 : e;
  const tiny = e2 < f.emin;
  if (e2 > f.emax) {
    const toInfinity = rm === RNE || rm === RMM || (rm === RUP && !sign) || (rm === RDN && sign);
    return { bits: infinity(sign, f) - (toInfinity ? 0n : 1n), flags: OF | NX };
  }
  if (!tiny && e >= f.emin) {
    const m = unbounded.m === pow2(f.p) ? unbounded.m >> 1n : unbounded.m;
    return { bits: signBits(sign, f) | (BigInt(e2 - f.emin + 1) << BigInt(f.p - 1)) | (m - pow2(f.p - 1)), flags: unbounded.exact ? 0 : NX };
  }
  const { m, exact } = quantize(n, d, f.emin - f.p + 1, sign, rm);
  return { bits: signBits(sign, f) | m, flags: exact ? 0 : NX | (tiny ? UF : 0) };
}

const nan = (f: Format, flags: number): Result => ({ bits: f.nan, flags });
const isSignaling = (...values: Value[]): boolean => values.some((v) => v.kind === 'nan' && v.signaling);

export function mulAdd(a: bigint, b: bigint, c: bigint, rm: number, f: Format): Result {
  const [x, y, z] = [unpack(a, f), unpack(b, f), unpack(c, f)];
  const zero = (v: Value): boolean => v.kind === 'number' && v.n === 0n;
  const invalid = (x.kind === 'inf' && zero(y)) || (zero(x) && y.kind === 'inf');
  if (x.kind === 'nan' || y.kind === 'nan' || z.kind === 'nan' || invalid) return nan(f, invalid || isSignaling(x, y, z) ? NV : 0);
  const sign = x.sign !== y.sign;
  if (x.kind === 'inf' || y.kind === 'inf') return z.kind === 'inf' && z.sign !== sign ? nan(f, NV) : { bits: infinity(sign, f), flags: 0 };
  if (z.kind === 'inf') return { bits: infinity(z.sign, f), flags: 0 };
  return sum({ sign, n: x.n * y.n, d: x.d * y.d }, z, rm, f);
}
interface Fraction {
  sign: boolean;
  n: bigint;
  d: bigint;
}
function sum(x: Fraction, z: Fraction, rm: number, f: Format): Result {
  const total = (x.sign ? -x.n : x.n) * z.d + (z.sign ? -z.n : z.n) * x.d;
  if (total === 0n) {
    // Two zeros of the same sign keep it, everything else gives +0, or -0 when rounding down.
    const sign = x.n === 0n && z.n === 0n && x.sign === z.sign ? x.sign : rm === RDN;
    return { bits: signBits(sign, f), flags: 0 };
  }
  return round(total < 0n, total < 0n ? -total : total, x.d * z.d, rm, f);
}
export function add(a: bigint, b: bigint, rm: number, f: Format): Result {
  const [x, y] = [unpack(a, f), unpack(b, f)];
  if (x.kind === 'nan' || y.kind === 'nan') return nan(f, isSignaling(x, y) ? NV : 0);
  if (x.kind === 'inf') return y.kind === 'inf' && y.sign !== x.sign ? nan(f, NV) : { bits: a, flags: 0 };
  if (y.kind === 'inf') return { bits: b, flags: 0 };
  return sum(x, y, rm, f);
}
export function mul(a: bigint, b: bigint, rm: number, f: Format): Result {
  const [x, y] = [unpack(a, f), unpack(b, f)];
  if (x.kind === 'nan' || y.kind === 'nan') return nan(f, isSignaling(x, y) ? NV : 0);
  const sign = x.sign !== y.sign;
  if (x.kind === 'inf' || y.kind === 'inf') {
    if ((x.kind === 'number' && x.n === 0n) || (y.kind === 'number' && y.n === 0n)) return nan(f, NV);
    return { bits: infinity(sign, f), flags: 0 };
  }
  if (x.n * y.n === 0n) return { bits: signBits(sign, f), flags: 0 };
  return round(sign, x.n * y.n, x.d * y.d, rm, f);
}
export function div(a: bigint, b: bigint, rm: number, f: Format): Result {
  const [x, y] = [unpack(a, f), unpack(b, f)];
  if (x.kind === 'nan' || y.kind === 'nan') return nan(f, isSignaling(x, y) ? NV : 0);
  const sign = x.sign !== y.sign;
  if (x.kind === 'inf') return y.kind === 'inf' ? nan(f, NV) : { bits: infinity(sign, f), flags: 0 };
  if (y.kind === 'inf') return { bits: signBits(sign, f), flags: 0 };
  if (y.n === 0n) return x.n === 0n ? nan(f, NV) : { bits: infinity(sign, f), flags: DZ };
  if (x.n === 0n) return { bits: signBits(sign, f), flags: 0 };
  return round(sign, x.n * y.d, x.d * y.n, rm, f);
}
function integerRoot(n: bigint): bigint {
  if (n < 2n) return n;
  let r = 1n << BigInt((length(n) + 1) >> 1);
  for (;;) {
    const next = (r + n / r) >> 1n;
    if (next >= r) return r;
    r = next;
  }
}
export function sqrt(a: bigint, rm: number, f: Format): Result {
  const x = unpack(a, f);
  if (x.kind === 'nan') return nan(f, x.signaling ? NV : 0);
  if (x.kind === 'number' && x.n === 0n) return { bits: a, flags: 0 };
  if (x.sign) return nan(f, NV);
  if (x.kind === 'inf') return { bits: a, flags: 0 };
  // sqrt(n / d) with many bits after the point. d is a power of two; make it an even one.
  let { n, d } = x;
  if (length(d) % 2 === 0) [n, d] = [n * 2n, d * 2n];
  const extra = 128n;
  const wide = n << (2n * extra);
  const root = integerRoot(wide);
  const den = integerRoot(d) << extra;
  // A remainder only has to be seen, its size does not matter.
  return root * root === wide ? round(false, root, den, rm, f) : round(false, root * 2n + 1n, den * 2n, rm, f);
}
export function convert(a: bigint, from: Format, to: Format, rm: number): Result {
  const x = unpack(a, from);
  if (x.kind === 'nan') return nan(to, x.signaling ? NV : 0);
  if (x.kind === 'inf') return { bits: infinity(x.sign, to), flags: 0 };
  return x.n === 0n ? { bits: signBits(x.sign, to), flags: 0 } : round(x.sign, x.n, x.d, rm, to);
}
export function toInt(a: bigint, f: Format, rm: number, width: number, signed: boolean): Result {
  const max = signed ? pow2(width - 1) - 1n : pow2(width) - 1n;
  const min = signed ? -pow2(width - 1) : 0n;
  const x = unpack(a, f);
  const done = (v: bigint, flags: number): Result => ({ bits: BigInt.asUintN(64, BigInt.asIntN(width, v)), flags });
  if (x.kind === 'nan') return done(max, NV);
  if (x.kind === 'inf') return done(x.sign ? min : max, NV);
  const { m, exact } = quantize(x.n, x.d, 0, x.sign, rm);
  const v = x.sign ? -m : m;
  if (v > max) return done(max, NV);
  if (v < min) return done(min, NV);
  return done(v, exact ? 0 : NX);
}
export function fromInt(v: bigint, rm: number, f: Format): Result {
  return v === 0n ? { bits: 0n, flags: 0 } : round(v < 0n, v < 0n ? -v : v, 1n, rm, f);
}
export function compare(a: bigint, b: bigint, f: Format, kind: 'feq' | 'flt' | 'fle'): Result {
  const [x, y] = [unpack(a, f), unpack(b, f)];
  if (x.kind === 'nan' || y.kind === 'nan') return { bits: 0n, flags: kind !== 'feq' || isSignaling(x, y) ? NV : 0 };
  const c = order(x, y);
  return { bits: (kind === 'feq' ? c === 0 : kind === 'flt' ? c < 0 : c <= 0) ? 1n : 0n, flags: 0 };
}
function order(x: Exclude<Value, { kind: 'nan' }>, y: Exclude<Value, { kind: 'nan' }>): number {
  const size = (v: typeof x): number => (v.kind === 'inf' ? (v.sign ? -1 : 1) : 0);
  if (x.kind === 'inf' || y.kind === 'inf') return size(x) - size(y);
  const d = (x.sign ? -x.n : x.n) * y.d - (y.sign ? -y.n : y.n) * x.d;
  return d < 0n ? -1 : d > 0n ? 1 : 0;
}
export function minMax(a: bigint, b: bigint, f: Format, max: boolean): Result {
  const [x, y] = [unpack(a, f), unpack(b, f)];
  const flags = isSignaling(x, y) ? NV : 0;
  if (x.kind === 'nan') return { bits: y.kind === 'nan' ? f.nan : b, flags };
  if (y.kind === 'nan') return { bits: a, flags };
  const c = order(x, y) || Number(y.sign) - Number(x.sign);
  return { bits: c > 0 === max ? a : b, flags };
}
export function classify(a: bigint, f: Format): bigint {
  const x = unpack(a, f);
  if (x.kind === 'nan') return x.signaling ? 1n << 8n : 1n << 9n;
  if (x.kind === 'inf') return x.sign ? 1n : 1n << 7n;
  if (x.n === 0n) return x.sign ? 1n << 3n : 1n << 4n;
  // Below the smallest normal number, 2**emin.
  const subnormal = x.n * pow2(-f.emin) < x.d;
  return subnormal ? (x.sign ? 1n << 2n : 1n << 5n) : x.sign ? 1n << 1n : 1n << 6n;
}
