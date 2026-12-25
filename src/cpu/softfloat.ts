/**
 * IEEE 754 arithmetic on bit patterns, with all rounding modes and flags,
 * generated as WebAssembly functions.
 *
 * Numbers are taken apart into a sign, an exponent and a 64-bit significand
 * whose top bit is set: value = sig * 2**(exp - 63). Bits that do not fit are
 * folded into the lowest bit ("jammed"), so one final rounding is exact.
 *
 * `fmt` is 0 for double and 1 for single precision. Bit patterns of singles
 * are passed in the low half of an i64. Flags are added to STATE_FFLAGS.
 *
 * Nearly all operations round to nearest and give an ordinary number. The host
 * computes the same then, and all that is left to find out is whether the result
 * is exact. Those ways come first, and what they do not cover goes on to the rest.
 */
import { STATE_FFLAGS } from './layout.ts';
import { FLAG_DIVZERO, FLAG_INEXACT, FLAG_INVALID, FLAG_OVERFLOW, FLAG_UNDERFLOW, RM_AWAY, RM_DOWN, RM_NEAREST, RM_UP } from './ops.ts';
import { call, F32, f32, type F32x, F64, f64, type F64x, type Fn, type Func, I32, i32, type I32x, I64, i64, type I64x, ifElse, type Local, type ModuleBuilder, select } from './wasm.ts';

export const NAN64 = 0x7ff8000000000000n;
export const NAN32 = 0x7fc00000;

export interface SoftFloat {
  /** (a, b, c, rm, fmt): a * b + c. */
  mulAdd: Func<typeof I64>;
  /** (a, b, rm, fmt) */
  add: Func<typeof I64>;
  mul: Func<typeof I64>;
  /** (a, b, rm, fmt) */
  div: Func<typeof I64>;
  /** (a, rm, fmt) */
  sqrt: Func<typeof I64>;
  /** (a, rm, fmt): from `fmt` to the other format. */
  convert: Func<typeof I64>;
  /** (a, rm, fmt, kind): kind 0 w, 1 wu, 2 l, 3 lu. */
  toInt: Func<typeof I64>;
  /** (x, rm, fmt, kind) */
  fromInt: Func<typeof I64>;
  /** (a, b, fmt, kind): kind 0 eq, 1 lt, 2 le. */
  compare: Func<typeof I32>;
  /** (a, b, fmt, max) */
  minMax: Func<typeof I64>;
  /** (a, b, c) on f64, to nearest, no flags. Fast unless exponents are extreme. */
  fma64: Func<typeof F64>;
  fma32: Func<typeof F32>;
}

const TOP = i64.const(-0x8000000000000000n);
const zero = i32.const(0);

function raise(f: Fn, flags: I32x): void {
  f.storeI32(zero, i32.or(i32.load(zero, STATE_FFLAGS), flags), STATE_FFLAGS);
}

/** High half of the 128-bit product of two unsigned numbers. */
export function mulHighU(f: Fn, a: Local<typeof I64>, b: Local<typeof I64>): I64x {
  const c32 = i64.const(32);
  const low = i64.const(0xffffffff);
  const al = f.keep(i64.and(a, low));
  const ah = f.keep(i64.shrU(a, c32));
  const bl = f.keep(i64.and(b, low));
  const bh = f.keep(i64.shrU(b, c32));
  const mid = f.keep(i64.add(i64.mul(ah, bl), i64.shrU(i64.mul(al, bl), c32)));
  const mid2 = f.keep(i64.add(i64.mul(al, bh), i64.and(mid, low)));
  return i64.add(i64.add(i64.mul(ah, bh), i64.shrU(mid, c32)), i64.shrU(mid2, c32));
}

/** v >> n, with every bit that is lost folded into bit 0. n may be anything from 0 up. */
function shiftJam(v: Local<typeof I64>, n: Local<typeof I32>): I64x {
  const wide = i64.extendU(n);
  const lost = i64.ne(i64.shl(i64.shrU(v, wide), wide), v);
  return ifElse(i32.geU(n, i32.const(64)), i64.extendU(i64.ne(v, i64.const(0))), i64.or(i64.shrU(v, wide), i64.extendU(lost)));
}

interface Unpacked {
  sign: Local<typeof I32>;
  exp: Local<typeof I32>;
  sig: Local<typeof I64>;
  nan: Local<typeof I32>;
  signaling: Local<typeof I32>;
  inf: Local<typeof I32>;
  zero: Local<typeof I32>;
}

/** The parts of a number of either format. sig and exp only mean something for finite, non-zero values. */
function unpack(f: Fn, bits: I64x, fmt: I32x): Unpacked {
  const sign = f.temp(I32);
  const exp = f.temp(I32);
  const sig = f.temp(I64);
  const field = f.temp(I32);
  const special = f.temp(I32);
  f.if(
    fmt,
    () => {
      f.set(sig, i64.shl(bits, i64.const(41)));
      f.set(sign, i32.and(i32.wrap(i64.shrU(bits, i64.const(31))), i32.const(1)));
      f.set(field, i32.and(i32.wrap(i64.shrU(bits, i64.const(23))), i32.const(0xff)));
      f.set(special, i32.eq(field, i32.const(0xff)));
      f.set(exp, i32.sub(field, i32.const(127)));
    },
    () => {
      f.set(sig, i64.shl(bits, i64.const(12)));
      f.set(sign, i32.wrap(i64.shrU(bits, i64.const(63))));
      f.set(field, i32.and(i32.wrap(i64.shrU(bits, i64.const(52))), i32.const(0x7ff)));
      f.set(special, i32.eq(field, i32.const(0x7ff)));
      f.set(exp, i32.sub(field, i32.const(1023)));
    },
  );
  // Here sig holds the fraction with its first bit on top, the hidden bit is still missing.
  const nan = f.keep(i32.and(special, i64.ne(sig, i64.const(0))));
  const signaling = f.keep(i32.and(nan, i64.geS(sig, i64.const(0))));
  const inf = f.keep(i32.and(special, i64.eqz(sig)));
  const isZero = f.keep(i32.and(i32.eqz(field), i64.eqz(sig)));
  f.if(
    field,
    () => f.set(sig, i64.or(i64.shrU(sig, i64.const(1)), TOP)),
    () => {
      // Subnormal: the first set bit becomes the top bit.
      f.set(exp, i32.sub(exp, i32.wrap(i64.clz(sig))));
      f.set(sig, i64.shl(sig, i64.clz(sig)));
    },
  );
  return { sign, exp, sig, nan, signaling, inf, zero: isZero };
}

const nanBits = (fmt: I32x): I64x => select(fmt, i64.const(NAN32), i64.const(NAN64));
const signBit = (sign: I32x, fmt: I32x): I64x => i64.shl(i64.extendU(sign), select(fmt, i64.const(31), i64.const(63)));
const infBits = (sign: I32x, fmt: I32x): I64x => i64.or(signBit(sign, fmt), select(fmt, i64.const(0x7f800000), i64.const(0x7ff0000000000000n)));

const ONE64 = i64.const(0x3ff0000000000000n);
const ONE32 = i64.const(0x3f800000);
const FRACTION = i64.const(0xfffffffffffffn);
const HIDDEN = i64.const(0x10000000000000n);

const single = (bits: I64x): F32x => f32.reinterpret(i32.wrap(bits));
const bits32 = (x: F32x): I64x => i64.extendU(i32.reinterpret(x));
const exponent = (bits: I64x): I32x => i32.and(i32.wrap(i64.shrU(bits, i64.const(52))), i32.const(0x7ff));
/** Neither infinity nor NaN. */
const finite64 = (x: F64x): I32x => f64.lt(f64.abs(x), f64.const(Infinity));
const finite32 = (x: F32x): I32x => f32.lt(f32.abs(x), f32.bits(0x7f800000));
/** Finite, and large enough that no bits got lost at the lower end. */
const ordinary64 = (x: Local<typeof F64>): I32x => i32.and(finite64(x), f64.gt(f64.abs(x), f64.const(2 ** -1022)));
const ordinary32 = (x: Local<typeof F32>): I32x => i32.and(finite32(x), f32.gt(f32.abs(x), f32.bits(0x00800000)));
const isInexact = i32.and(i32.load(zero, STATE_FFLAGS), i32.const(FLAG_INEXACT));

/** Whether a * b is c, for normal numbers of which one is the rounded result. A difference shows in the low half of the product. */
function isProduct(f: Fn, a: Local<typeof I64>, b: Local<typeof I64>, c: Local<typeof I64>): I32x {
  const whole = (x: I64x): I64x => i64.or(i64.and(x, FRACTION), HIDDEN);
  const shift = i32.sub(i32.add(exponent(c), i32.const(1075)), i32.add(exponent(a), exponent(b)));
  return i64.eq(i64.mul(whole(a), whole(b)), i64.shl(whole(c), i64.extendU(f.keep(shift))));
}

export function buildSoftFloat(m: ModuleBuilder): SoftFloat {
  /** (odd, rest, sign, rm): 1 when the magnitude has to go up. `rest` is what was cut off, a half is its top bit. */
  const roundUp = m.func([I32, I64, I32, I32], I32, (f) => {
    const odd = f.param(0, I32);
    const rest = f.param(1, I64);
    const sign = f.param(2, I32);
    const rm = f.param(3, I32);
    f.if(i32.eq(rm, i32.const(RM_NEAREST)), () => f.ret(i32.or(i64.gtU(rest, TOP), i32.and(i64.eq(rest, TOP), odd))));
    f.if(i32.eq(rm, i32.const(RM_AWAY)), () => f.ret(i64.geU(rest, TOP)));
    const directed = i32.or(i32.and(i32.eq(rm, i32.const(RM_DOWN)), sign), i32.and(i32.eq(rm, i32.const(RM_UP)), i32.eqz(sign)));
    f.push(i32.and(directed, i64.ne(rest, i64.const(0))));
  });

  /** (sign, exp, sig, rm, fmt): rounds and packs a non-zero number. */
  const roundPack = m.func([I32, I32, I64, I32, I32], I64, (f) => {
    const sign = f.param(0, I32);
    const exp = f.param(1, I32);
    const sig = f.param(2, I64);
    const rm = f.param(3, I32);
    const fmt = f.param(4, I32);
    const precision = f.keep(select(fmt, i64.const(24), i64.const(53)));
    const drop = f.keep(i64.sub(i64.const(64), precision));
    const emin = f.keep(select(fmt, i32.const(-126), i32.const(-1022)));
    const tiny = f.temp(I32);
    const field = f.temp(I32);
    const up = f.temp(I32);
    const kept = f.temp(I64);
    const rest = f.temp(I64);
    const shift = f.temp(I32);
    const cut = (): void => {
      f.set(kept, i64.shrU(sig, drop));
      f.set(rest, i64.shl(sig, precision));
      f.set(up, call(roundUp, i32.and(i32.wrap(kept), i32.const(1)), rest, sign, rm));
    };
    f.if(
      i32.ltS(exp, emin),
      () => {
        // Tiny is judged after rounding to full precision: just below the
        // smallest normal number, rounding up can still lift the result out.
        f.set(tiny, i32.const(1));
        f.if(i32.eq(exp, i32.sub(emin, i32.const(1))), () => {
          cut();
          f.set(tiny, i64.eqz(i64.shrU(i64.add(kept, i64.extendU(up)), precision)));
        });
        f.set(shift, i32.sub(emin, exp));
        f.set(sig, shiftJam(sig, shift));
        f.set(field, zero);
      },
      () => {
        f.set(tiny, zero);
        f.set(field, i32.sub(exp, emin));
      },
    );
    cut();
    // Adding the significand lets a carry move into the exponent by itself.
    const bits = f.keep(i64.add(i64.add(i64.shl(i64.extendU(field), i64.sub(precision, i64.const(1))), kept), i64.extendU(up)));
    const inf = f.keep(infBits(zero, fmt));
    f.if(i32.or(i64.geU(bits, inf), i32.geS(field, i32.const(0x7ff))), () => {
      raise(f, i32.const(FLAG_OVERFLOW | FLAG_INEXACT));
      // Rounding towards zero stops at the largest finite number.
      const toInf = call(roundUp, i32.const(1), i64.const(-1), sign, rm);
      f.ret(i64.or(signBit(sign, fmt), i64.sub(inf, i64.extendU(i32.eqz(toInf)))));
    });
    f.if(i64.ne(rest, i64.const(0)), () => raise(f, select(tiny, i32.const(FLAG_INEXACT | FLAG_UNDERFLOW), i32.const(FLAG_INEXACT))));
    f.push(i64.or(signBit(sign, fmt), bits));
  });

  const slowMulAdd = m.func([I64, I64, I64, I32, I32], I64, (f) => {
    const rm = f.param(3, I32);
    const fmt = f.param(4, I32);
    const a = unpack(f, f.param(0, I64), fmt);
    const b = unpack(f, f.param(1, I64), fmt);
    const c = unpack(f, f.param(2, I64), fmt);
    const sign = f.keep(i32.xor(a.sign, b.sign));
    const invalidProduct = f.keep(i32.or(i32.and(a.inf, b.zero), i32.and(a.zero, b.inf)));
    f.if(i32.or(i32.or(a.nan, b.nan), i32.or(c.nan, invalidProduct)), () => {
      f.if(i32.or(i32.or(a.signaling, b.signaling), i32.or(c.signaling, invalidProduct)), () => raise(f, i32.const(FLAG_INVALID)));
      f.ret(nanBits(fmt));
    });
    f.if(i32.or(a.inf, b.inf), () => {
      f.if(i32.and(c.inf, i32.ne(c.sign, sign)), () => {
        raise(f, i32.const(FLAG_INVALID));
        f.ret(nanBits(fmt));
      });
      f.ret(infBits(sign, fmt));
    });
    f.if(c.inf, () => f.ret(infBits(c.sign, fmt)));
    /** Sign of an exact zero that comes from numbers of opposite sign. */
    const zeroSign = i32.eq(rm, i32.const(RM_DOWN));
    f.if(i32.or(a.zero, b.zero), () => {
      f.if(i32.eqz(c.zero), () => f.ret(f.param(2, I64)));
      f.ret(signBit(ifElse(i32.eq(sign, c.sign), sign, zeroSign), fmt));
    });

    // The product as a 128-bit number with the top bit set.
    const hi = f.keep(mulHighU(f, a.sig, b.sig));
    const lo = f.keep(i64.mul(a.sig, b.sig));
    const exp = f.keep(i32.add(i32.add(a.exp, b.exp), i32.const(1)));
    f.if(i64.geS(hi, i64.const(0)), () => {
      f.set(hi, i64.or(i64.shl(hi, i64.const(1)), i64.shrU(lo, i64.const(63))));
      f.set(lo, i64.shl(lo, i64.const(1)));
      f.set(exp, i32.sub(exp, i32.const(1)));
    });
    const one = i64.const(1);
    f.if(i32.eqz(c.zero), () => {
      // y is the number with the smaller exponent. Both move one down to leave
      // room for a carry, which is exact because the low bits are zero.
      const yhi = f.keep(c.sig);
      const ylo = f.keep(i64.const(0));
      const distance = f.keep(i32.sub(exp, c.exp));
      f.if(i32.ltS(distance, zero), () => {
        f.set(yhi, hi);
        f.set(ylo, lo);
        f.set(hi, c.sig);
        f.set(lo, i64.const(0));
        f.set(exp, c.exp);
        f.set(distance, i32.sub(zero, distance));
        const t = f.keep(sign);
        f.set(sign, c.sign);
        f.set(c.sign, t);
      });
      f.set(lo, i64.or(i64.shrU(lo, one), i64.shl(hi, i64.const(63))));
      f.set(hi, i64.shrU(hi, one));
      f.set(exp, i32.add(exp, i32.const(1)));
      f.set(distance, i32.add(distance, i32.const(1)));
      f.if(
        i32.geU(distance, i32.const(64)),
        () => {
          const n = f.keep(i32.sub(distance, i32.const(64)));
          const sticky = f.keep(i64.extendU(i64.ne(ylo, i64.const(0))));
          f.set(ylo, i64.or(shiftJam(yhi, n), sticky));
          f.set(yhi, i64.const(0));
        },
        () => {
          const n = f.keep(i64.extendU(distance));
          const back = f.keep(i64.sub(i64.const(64), n));
          const sticky = f.keep(i64.extendU(i64.ne(i64.shl(ylo, back), i64.const(0))));
          f.set(ylo, i64.or(i64.or(i64.shrU(ylo, n), i64.shl(yhi, back)), sticky));
          f.set(yhi, i64.shrU(yhi, n));
        },
      );
      f.if(
        i32.eq(sign, c.sign),
        () => {
          f.set(lo, i64.add(lo, ylo));
          f.set(hi, i64.add(i64.add(hi, yhi), i64.extendU(i64.ltU(lo, ylo))));
        },
        () => {
          const borrow = f.keep(i64.extendU(i64.ltU(lo, ylo)));
          f.set(lo, i64.sub(lo, ylo));
          f.set(hi, i64.sub(i64.sub(hi, yhi), borrow));
          f.if(i64.ltS(hi, i64.const(0)), () => {
            f.set(lo, i64.sub(i64.const(0), lo));
            f.set(hi, i64.sub(i64.sub(i64.const(0), hi), i64.extendU(i64.ne(lo, i64.const(0)))));
            f.set(sign, i32.eqz(sign));
          });
          f.if(i64.eqz(i64.or(hi, lo)), () => f.ret(signBit(zeroSign, fmt)));
        },
      );
      f.if(i64.eqz(hi), () => {
        f.set(hi, lo);
        f.set(lo, i64.const(0));
        f.set(exp, i32.sub(exp, i32.const(64)));
      });
      const n = f.keep(i64.clz(hi));
      // Shifting by 64 - 0 would shift by nothing, so the low part goes in two steps.
      f.set(hi, i64.or(i64.shl(hi, n), i64.shrU(i64.shrU(lo, one), i64.sub(i64.const(63), n))));
      f.set(lo, i64.shl(lo, n));
      f.set(exp, i32.sub(exp, i32.wrap(n)));
    });
    f.push(call(roundPack, sign, exp, i64.or(hi, i64.extendU(i64.ne(lo, i64.const(0)))), rm, fmt));
  });

  /**
   * The way for ordinary results. `f64` and `f32` compute one, whether it needs a look at the
   * rest (`fits`), and whether it is inexact, which only matters as long as nothing else was.
   */
  interface Quick<T> {
    value: T;
    fits: I32x;
    /** When `inexact` can tell. */
    sure?: I32x;
    inexact: () => I32x;
  }
  const quickly = (f: Fn, rm: I32x, fmt: I32x, wide: () => Quick<I64x>, narrow: () => Quick<I64x>): void => {
    const settle = ({ value, fits, sure = i32.const(1), inexact }: Quick<I64x>): void =>
      f.if(fits, () => {
        f.if(isInexact, () => f.ret(value));
        f.if(sure, () => {
          f.if(inexact(), () => raise(f, i32.const(FLAG_INEXACT)));
          f.ret(value);
        });
      });
    f.if(i32.eqz(rm), () => f.if(fmt, () => settle(narrow()), () => settle(wide())));
  };
  const normal = (bits: I64x): I32x => i32.ltU(i32.sub(exponent(bits), i32.const(1)), i32.const(0x7fe));

  const add = m.func([I64, I64, I32, I32], I64, (f) => {
    const [x, y, rm, fmt] = [f.param(0, I64), f.param(1, I64), f.param(2, I32), f.param(3, I32)];
    // The error of a sum can be computed. Sums below the normal numbers are exact.
    quickly(
      f, rm, fmt,
      () => {
        const [a, b] = [f.keep(f64.reinterpret(x)), f.keep(f64.reinterpret(y))];
        const s = f.keep(f64.add(a, b));
        return {
          value: i64.reinterpret(s),
          fits: finite64(s),
          inexact: () => {
            const part = f.keep(f64.sub(s, a));
            return f64.ne(f64.add(f64.sub(a, f64.sub(s, part)), f64.sub(b, part)), f64.const(0));
          },
        };
      },
      () => {
        const [a, b] = [f.keep(single(x)), f.keep(single(y))];
        const s = f.keep(f32.add(a, b));
        return {
          value: bits32(s),
          fits: finite32(s),
          inexact: () => {
            const part = f.keep(f32.sub(s, a));
            return f32.ne(f32.add(f32.sub(a, f32.sub(s, part)), f32.sub(b, part)), f32.bits(0));
          },
        };
      },
    );
    f.push(call(slowMulAdd, x, select(fmt, ONE32, ONE64), y, rm, fmt));
  });

  const mul = m.func([I64, I64, I32, I32], I64, (f) => {
    const [x, y, rm, fmt] = [f.param(0, I64), f.param(1, I64), f.param(2, I32), f.param(3, I32)];
    quickly(
      f, rm, fmt,
      () => {
        const p = f.keep(f64.mul(f64.reinterpret(x), f64.reinterpret(y)));
        const bits = f.keep(i64.reinterpret(p));
        return { value: bits, fits: ordinary64(p), sure: i32.and(normal(x), normal(y)), inexact: () => i32.eqz(isProduct(f, x, y, bits)) };
      },
      () => {
        // The product of two singles is exact in a double.
        const whole = f.keep(f64.mul(f64.promote(single(x)), f64.promote(single(y))));
        const p = f.keep(f32.demote(whole));
        return { value: bits32(p), fits: ordinary32(p), inexact: () => f64.ne(f64.promote(p), whole) };
      },
    );
    // Adding a zero of the sign of the product changes nothing.
    f.push(call(slowMulAdd, x, y, i64.and(i64.xor(x, y), select(fmt, i64.const(0x80000000), TOP)), rm, fmt));
  });

  const div = m.func([I64, I64, I32, I32], I64, (f) => {
    const rm = f.param(2, I32);
    const fmt = f.param(3, I32);
    const [x, y] = [f.param(0, I64), f.param(1, I64)];
    quickly(
      f, rm, fmt,
      () => {
        const q = f.keep(f64.div(f64.reinterpret(x), f64.reinterpret(y)));
        const bits = f.keep(i64.reinterpret(q));
        return { value: bits, fits: ordinary64(q), sure: i32.and(normal(x), normal(y)), inexact: () => i32.eqz(isProduct(f, bits, y, x)) };
      },
      () => {
        const q = f.keep(f32.div(single(x), single(y)));
        return { value: bits32(q), fits: ordinary32(q), inexact: () => f64.ne(f64.mul(f64.promote(q), f64.promote(single(y))), f64.promote(single(x))) };
      },
    );
    const a = unpack(f, f.param(0, I64), fmt);
    const b = unpack(f, f.param(1, I64), fmt);
    const sign = f.keep(i32.xor(a.sign, b.sign));
    const invalid = f.keep(i32.or(i32.and(a.inf, b.inf), i32.and(a.zero, b.zero)));
    f.if(i32.or(i32.or(a.nan, b.nan), invalid), () => {
      f.if(i32.or(i32.or(a.signaling, b.signaling), invalid), () => raise(f, i32.const(FLAG_INVALID)));
      f.ret(nanBits(fmt));
    });
    f.if(i32.or(a.inf, b.zero), () => {
      f.if(i32.eqz(a.inf), () => raise(f, i32.const(FLAG_DIVZERO)));
      f.ret(infBits(sign, fmt));
    });
    f.if(i32.or(a.zero, b.inf), () => f.ret(signBit(sign, fmt)));
    const exp = f.keep(i32.sub(a.exp, b.exp));
    const rest = f.keep(a.sig);
    f.if(
      i64.ltU(rest, b.sig),
      () => f.set(exp, i32.sub(exp, i32.const(1))),
      () => f.set(rest, i64.shrU(rest, i64.const(1))),
    );
    // One quotient bit per step. rest stays below the divisor.
    const q = f.keep(i64.const(0));
    const n = f.keep(i32.const(64));
    const carry = f.temp(I32);
    f.loop((again) => {
      f.set(carry, i64.ltS(rest, i64.const(0)));
      f.set(rest, i64.shl(rest, i64.const(1)));
      f.set(q, i64.shl(q, i64.const(1)));
      f.if(i32.or(carry, i64.geU(rest, b.sig)), () => {
        f.set(rest, i64.sub(rest, b.sig));
        f.set(q, i64.or(q, i64.const(1)));
      });
      f.set(n, i32.sub(n, i32.const(1)));
      f.brIf(again, n);
    });
    f.push(call(roundPack, sign, exp, i64.or(q, i64.extendU(i64.ne(rest, i64.const(0)))), rm, fmt));
  });

  const sqrt = m.func([I64, I32, I32], I64, (f) => {
    const rm = f.param(1, I32);
    const fmt = f.param(2, I32);
    const x = f.param(0, I64);
    quickly(
      f, rm, fmt,
      () => {
        const r = f.keep(f64.sqrt(f64.reinterpret(x)));
        const bits = f.keep(i64.reinterpret(r));
        return { value: bits, fits: ordinary64(r), sure: normal(x), inexact: () => i32.eqz(isProduct(f, bits, bits, x)) };
      },
      () => {
        const r = f.keep(f32.sqrt(single(x)));
        return { value: bits32(r), fits: ordinary32(r), inexact: () => f64.ne(f64.mul(f64.promote(r), f64.promote(r)), f64.promote(single(x))) };
      },
    );
    const a = unpack(f, x, fmt);
    f.if(a.zero, () => f.ret(f.param(0, I64)));
    f.if(i32.or(a.nan, a.sign), () => {
      f.if(i32.or(a.signaling, i32.eqz(a.nan)), () => raise(f, i32.const(FLAG_INVALID)));
      f.ret(nanBits(fmt));
    });
    f.if(a.inf, () => f.ret(infBits(zero, fmt)));
    f.if(
      i32.and(a.exp, i32.const(1)),
      () => f.set(a.exp, i32.sub(a.exp, i32.const(1))),
      () => f.set(a.sig, i64.shrU(a.sig, i64.const(1))),
    );
    // Schoolbook square root: two bits of the number give one bit of the root.
    const rest = f.keep(i64.const(0));
    const root = f.keep(i64.const(0));
    const trial = f.temp(I64);
    const n = f.keep(i32.const(56));
    f.loop((again) => {
      f.set(rest, i64.or(i64.shl(rest, i64.const(2)), i64.shrU(a.sig, i64.const(62))));
      f.set(a.sig, i64.shl(a.sig, i64.const(2)));
      f.set(trial, i64.or(i64.shl(root, i64.const(2)), i64.const(1)));
      f.set(root, i64.shl(root, i64.const(1)));
      f.if(i64.geU(rest, trial), () => {
        f.set(rest, i64.sub(rest, trial));
        f.set(root, i64.or(root, i64.const(1)));
      });
      f.set(n, i32.sub(n, i32.const(1)));
      f.brIf(again, n);
    });
    f.push(call(roundPack, zero, i32.shrS(a.exp, i32.const(1)), i64.or(i64.shl(root, i64.const(8)), i64.extendU(i64.ne(rest, i64.const(0)))), rm, fmt));
  });

  const convert = m.func([I64, I32, I32], I64, (f) => {
    const rm = f.param(1, I32);
    const fmt = f.param(2, I32);
    const to = f.keep(i32.eqz(fmt));
    const x = f.param(0, I64);
    f.if(fmt, () => f.if(finite32(single(x)), () => f.ret(i64.reinterpret(f64.promote(single(x))))));
    quickly(
      f, rm, fmt,
      () => {
        const r = f.keep(f32.demote(f64.reinterpret(x)));
        return { value: bits32(r), fits: ordinary32(r), inexact: () => f64.ne(f64.promote(r), f64.reinterpret(x)) };
      },
      () => ({ value: x, fits: zero, inexact: () => zero }),
    );
    const a = unpack(f, x, fmt);
    f.if(a.nan, () => {
      f.if(a.signaling, () => raise(f, i32.const(FLAG_INVALID)));
      f.ret(nanBits(to));
    });
    f.if(a.inf, () => f.ret(infBits(a.sign, to)));
    f.if(a.zero, () => f.ret(signBit(a.sign, to)));
    f.push(call(roundPack, a.sign, a.exp, a.sig, rm, to));
  });

  const toInt = m.func([I64, I32, I32, I32], I64, (f) => {
    const rm = f.param(1, I32);
    const fmt = f.param(2, I32);
    const kind = f.param(3, I32);
    const a = unpack(f, f.param(0, I64), fmt);
    const unsigned = f.keep(i32.and(kind, i32.const(1)));
    // Largest magnitudes that fit, for positive and for negative numbers.
    const width = f.keep(select(i32.and(kind, i32.const(2)), i64.const(63), i64.const(31)));
    const bound = f.keep(i64.shl(i64.const(1), width));
    const maxPos = f.keep(select(unsigned, i64.sub(i64.shl(bound, i64.const(1)), i64.const(1)), i64.sub(bound, i64.const(1))));
    const maxNeg = f.keep(select(unsigned, i64.const(0), bound));
    const whole = f.keep(i64.const(0));
    const part = f.keep(i64.const(0));
    const shift = f.temp(I32);
    const sign = f.keep(i32.and(a.sign, i32.eqz(a.nan)));
    f.block((done) => {
      f.block((invalid) => {
        f.brIf(invalid, i32.or(a.nan, a.inf));
        f.if(i32.eqz(a.zero), () => {
          f.brIf(invalid, i32.gtS(a.exp, i32.const(63)));
          f.if(
            i32.ltS(a.exp, zero),
            () => {
              f.set(shift, i32.sub(i32.const(-1), a.exp));
              f.set(part, shiftJam(a.sig, shift));
            },
            () => {
              f.set(whole, i64.shrU(a.sig, i64.extendU(i32.sub(i32.const(63), a.exp))));
              f.set(part, i64.shl(i64.shl(a.sig, i64.extendU(a.exp)), i64.const(1)));
            },
          );
        });
        f.set(whole, i64.add(whole, i64.extendU(call(roundUp, i32.and(i32.wrap(whole), i32.const(1)), part, sign, rm))));
        f.brIf(invalid, i64.gtU(whole, select(sign, maxNeg, maxPos)));
        f.if(i64.ne(part, i64.const(0)), () => raise(f, i32.const(FLAG_INEXACT)));
        f.br(done);
      });
      raise(f, i32.const(FLAG_INVALID));
      f.set(whole, select(sign, maxNeg, maxPos));
    });
    f.if(sign, () => f.set(whole, i64.sub(i64.const(0), whole)));
    f.push(select(i32.and(kind, i32.const(2)), whole, i64.extend32S(whole)));
  });

  const fromInt = m.func([I64, I32, I32, I32], I64, (f) => {
    const x = f.param(0, I64);
    const kind = f.param(3, I32);
    f.if(i32.eqz(i32.and(kind, i32.const(2))), () => f.set(x, select(kind, i64.and(x, i64.const(0xffffffff)), i64.extend32S(x))));
    f.if(i64.eqz(x), () => f.ret(i64.const(0)));
    const sign = f.keep(i32.and(i64.ltS(x, i64.const(0)), i32.eqz(i32.and(kind, i32.const(1)))));
    f.if(sign, () => f.set(x, i64.sub(i64.const(0), x)));
    const n = f.keep(i64.clz(x));
    f.push(call(roundPack, sign, i32.sub(i32.const(63), i32.wrap(n)), i64.shl(x, n), f.param(1, I32), f.param(2, I32)));
  });

  /** Both operands as doubles, which is exact, plus NaN tests on the original bits. */
  const operands = (f: Fn): { a: Local<typeof F64>; b: Local<typeof F64>; nan: I32x; signaling: I32x } => {
    const fmt = f.param(2, I32);
    const a = f.temp(F64);
    const b = f.temp(F64);
    const wide = (bits: I64x): F64x => ifElse(fmt, f64.promote(f32.reinterpret(i32.wrap(bits))), f64.reinterpret(bits));
    f.set(a, wide(f.param(0, I64)));
    f.set(b, wide(f.param(1, I64)));
    const quietBit = select(fmt, i64.const(0x400000), i64.const(0x8000000000000n));
    const signaling = (x: F64x, bits: I64x): I32x => i32.and(f64.ne(x, x), i64.eqz(i64.and(bits, quietBit)));
    return { a, b, nan: i32.or(f64.ne(a, a), f64.ne(b, b)), signaling: i32.or(signaling(a, f.param(0, I64)), signaling(b, f.param(1, I64))) };
  };

  const compare = m.func([I64, I64, I32, I32], I32, (f) => {
    const kind = f.param(3, I32);
    const { a, b, nan, signaling } = operands(f);
    f.if(select(kind, nan, signaling), () => raise(f, i32.const(FLAG_INVALID)));
    f.push(ifElse(i32.eqz(kind), f64.eq(a, b), ifElse(i32.eq(kind, i32.const(1)), f64.lt(a, b), f64.le(a, b))));
  });

  const minMax = m.func([I64, I64, I32, I32], I64, (f) => {
    const fmt = f.param(2, I32);
    const { a, b, signaling } = operands(f);
    f.if(signaling, () => raise(f, i32.const(FLAG_INVALID)));
    f.if(f64.ne(a, a), () => f.ret(ifElse(f64.ne(b, b), nanBits(fmt), f.param(1, I64))));
    f.if(f64.ne(b, b), () => f.ret(f.param(0, I64)));
    // f64.min orders the zeros as RISC-V does. Going through it keeps equal numbers apart by sign.
    const r = f.keep(ifElse(f.param(3, I32), f64.max(a, b), f64.min(a, b)));
    f.push(ifElse(fmt, i64.extendU(i32.reinterpret(f32.demote(r))), i64.reinterpret(r)));
  });

  /** a + b with the error of the addition, in two doubles. */
  const twoSum = (f: Fn, a: Local<typeof F64>, b: Local<typeof F64>): [Local<typeof F64>, Local<typeof F64>] => {
    const s = f.keep(f64.add(a, b));
    const bb = f.keep(f64.sub(s, a));
    return [s, f.keep(f64.add(f64.sub(a, f64.sub(s, bb)), f64.sub(b, bb)))];
  };
  /** a + b rounded to odd: when inexact, the last bit of the result is 1. A later rounding to fewer bits is then exact. */
  const addOdd = (f: Fn, a: Local<typeof F64>, b: Local<typeof F64>): F64x => {
    const [s, e] = twoSum(f, a, b);
    const bits = f.keep(i64.reinterpret(s));
    // Written with < and > so that NaN and infinity stay as they are.
    f.if(i32.and(i32.or(f64.lt(e, f64.const(0)), f64.gt(e, f64.const(0))), i64.eqz(i64.and(bits, i64.const(1)))), () => {
      const away = i32.eq(f64.gt(e, f64.const(0)), f64.gt(s, f64.const(0)));
      f.set(bits, i64.add(bits, select(away, i64.const(1), i64.const(-1))));
    });
    return f64.reinterpret(bits);
  };

  const fma64 = m.func([F64, F64, F64], F64, (f) => {
    const a = f.param(0, F64);
    const b = f.param(1, F64);
    const c = f.param(2, F64);
    const ea = f.keep(exponent(i64.reinterpret(a)));
    const eb = f.keep(exponent(i64.reinterpret(b)));
    const product = f.keep(f64.mul(a, b));
    const zeroProduct = i32.or(f64.eq(a, f64.const(0)), f64.eq(b, f64.const(0)));
    f.if(zeroProduct, () => f.ret(f64.add(product, c)));
    // Away from the ends of the range no step below can overflow or lose bits.
    const near = (e: I32x, margin: number): I32x => i32.ltU(i32.sub(e, i32.const(1023 - margin)), i32.const(2 * margin));
    const safe = i32.and(i32.and(near(ea, 400), near(eb, 400)), i32.or(near(exponent(i64.reinterpret(c)), 800), f64.eq(c, f64.const(0))));
    f.if(i32.eqz(safe), () => f.ret(f64.reinterpret(call(slowMulAdd, i64.reinterpret(a), i64.reinterpret(b), i64.reinterpret(c), i32.const(RM_NEAREST), zero))));
    // The exact error of the product, from halves of 26 bits.
    const half = (x: Local<typeof F64>): [Local<typeof F64>, Local<typeof F64>] => {
      const p = f.keep(f64.mul(x, f64.const(134217729)));
      const h = f.keep(f64.sub(p, f64.sub(p, x)));
      return [h, f.keep(f64.sub(x, h))];
    };
    const [ah, al] = half(a);
    const [bh, bl] = half(b);
    const error = f.keep(f64.add(f64.add(f64.add(f64.sub(f64.mul(ah, bh), product), f64.mul(ah, bl)), f64.mul(al, bh)), f64.mul(al, bl)));
    const [th, tl] = twoSum(f, c, error);
    const [vh, vl] = twoSum(f, product, th);
    f.push(f64.add(vh, addOdd(f, tl, vl)));
  });

  const fma32 = m.func([F32, F32, F32], F32, (f) => {
    // The product of two singles is exact in a double.
    const product = f.keep(f64.mul(f64.promote(f.param(0, F32)), f64.promote(f.param(1, F32))));
    const c = f.keep(f64.promote(f.param(2, F32)));
    f.push(f32.demote(addOdd(f, product, c)));
  });

  const mulAdd = m.func([I64, I64, I64, I32, I32], I64, (f) => {
    const [x, y, z, rm, fmt] = [f.param(0, I64), f.param(1, I64), f.param(2, I64), f.param(3, I32), f.param(4, I32)];
    // Whether it is exact takes more than the result.
    f.if(i32.and(i32.eqz(rm), isInexact), () =>
      f.if(
        fmt,
        () => {
          const r = f.keep(call(fma32, single(x), single(y), single(z)));
          f.if(ordinary32(r), () => f.ret(bits32(r)));
        },
        () => {
          const r = f.keep(call(fma64, f64.reinterpret(x), f64.reinterpret(y), f64.reinterpret(z)));
          f.if(ordinary64(r), () => f.ret(i64.reinterpret(r)));
        },
      ),
    );
    f.push(call(slowMulAdd, x, y, z, rm, fmt));
  });

  return { mulAdd, add, mul, div, sqrt, convert, toInt, fromInt, compare, minMax, fma64, fma32 };
}
