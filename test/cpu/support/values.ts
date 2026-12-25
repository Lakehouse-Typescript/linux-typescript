/** Operands that are likely to find mistakes. */
import type { Random } from './random.ts';

const EDGES = [0n, 1n, 2n, 7n, 31n, 32n, 63n, 64n, 0x7fn, 0x80n, 0xffn, 0x7fffn, 0x8000n, 0xffffn, 0x7fffffffn, 0x80000000n, 0xffffffffn, 0x100000000n, 0x7fffffffffffffffn, 0x8000000000000000n];

export function integer(r: Random): bigint {
  const pick = r.range(0, 4);
  if (pick === 0) return BigInt.asUintN(64, r.pick(EDGES) * (r.chance(0.5) ? 1n : -1n));
  if (pick === 1) return BigInt.asUintN(64, BigInt(r.range(-1000, 1000)));
  const wide = r.u64();
  return pick === 2 ? wide >> BigInt(r.range(0, 64)) : wide;
}

const SPECIAL64 = [
  0n, 0x3ff0000000000000n, 0x4000000000000000n, 0x3fe0000000000000n, 0x3fdfffffffffffffn, 0x7ff0000000000000n, 0x7ff8000000000000n, 0x7ff0000000000001n, 0x7ffc000000001234n, 1n, 0x000fffffffffffffn,
  0x0010000000000000n, 0x0010000000000001n, 0x7fefffffffffffffn, 0x3ca0000000000000n, 0x3cafffffffffffffn, 0x41dfffffffc00000n, 0x41e0000000000000n, 0x41efffffffe00000n, 0x43e0000000000000n,
  0x43f0000000000000n, 0x380fffffffffffffn, 0x3810000000000000n, 0x47efffffe0000000n, 0x47efffffefffffffn, 0x47effffff0000000n, 0x36a0000000000000n, 0x3690000000000000n,
];
const SPECIAL32 = [
  0n, 0x3f800000n, 0x40000000n, 0x3f000000n, 0x3effffffn, 0x7f800000n, 0x7fc00000n, 0x7f800001n, 0x7fe01234n, 1n, 0x007fffffn, 0x00800000n, 0x00800001n, 0x7f7fffffn, 0x33800000n, 0x4effffffn,
  0x4f000000n, 0x4f7fffffn, 0x4f800000n, 0x5f000000n, 0x5f800000n,
];

/** Bits of a double. Exponents stay close together often, so that additions cancel and round. */
export function double(r: Random): bigint {
  const sign = r.chance(0.5) ? 1n << 63n : 0n;
  const fraction = (): bigint => {
    const v = r.u64() & 0xfffffffffffffn;
    // Many zeros or ones at the end make ties.
    const cut = BigInt(r.range(0, 53));
    return r.chance(0.4) ? (v >> cut) << cut : r.chance(0.2) ? v | ((1n << cut) - 1n) : v;
  };
  switch (r.range(0, 5)) {
    case 0:
      return sign | r.pick(SPECIAL64);
    case 1:
      return sign | (BigInt(r.range(1023 - 3, 1023 + 60)) << 52n) | fraction();
    case 2:
      return sign | (BigInt(r.pick([0, 1, 2, 54, 1023 - 511, 1023 + 511, 2045, 2046])) << 52n) | fraction();
    case 3:
      return sign | (BigInt(r.range(1023 - 160, 1023 + 135)) << 52n) | fraction();
    default:
      return r.u64();
  }
}
/** Bits of a single, without the boxing. */
export function single(r: Random): bigint {
  const sign = r.chance(0.5) ? 1n << 31n : 0n;
  const fraction = (): bigint => {
    const v = r.u64() & 0x7fffffn;
    const cut = BigInt(r.range(0, 24));
    return r.chance(0.4) ? (v >> cut) << cut : v;
  };
  switch (r.range(0, 4)) {
    case 0:
      return sign | r.pick(SPECIAL32);
    case 1:
      return sign | (BigInt(r.range(127 - 3, 127 + 30)) << 23n) | fraction();
    case 2:
      return sign | (BigInt(r.pick([0, 1, 2, 25, 64, 190, 253, 254])) << 23n) | fraction();
    default:
      return r.u64() & 0xffffffffn;
  }
}
/**
 * Three numbers: two short ones, and their product or one right beside it. A division or
 * a square root of such a product is exact or nearly so.
 */
export function product(r: Random, isSingle: boolean, square: boolean): { whole: bigint; part: bigint } {
  const view = new DataView(new ArrayBuffer(8));
  const short = (): number => (r.range(1, 2 ** (isSingle ? 12 : 26)) * 2 ** r.range(-40, 20)) * (square || r.chance(0.5) ? 1 : -1);
  const part = short();
  const put = (v: number): bigint => (isSingle ? (view.setFloat32(0, v), 0xffffffff00000000n | BigInt(view.getUint32(0))) : (view.setFloat64(0, v), view.getBigUint64(0)));
  return { whole: put(part * (square ? part : short())) + BigInt(r.pick([0, 0, 0, 1, -1])), part: put(part) };
}
/** What a floating point register may hold when the operand should be a single: sometimes not one at all. */
export const boxedSingle = (r: Random): bigint => (r.chance(0.05) ? double(r) : 0xffffffff00000000n | single(r));
