/** What each instruction should compute, written with BigInt straight from the manual. */
import type { OpName } from '../../../src/cpu/ops.ts';
import * as float from './float.ts';
import { DOUBLE, type Format, type Result, SINGLE } from './float.ts';

export interface Input {
  x1: bigint;
  x2: bigint;
  f1: bigint;
  f2: bigint;
  f3: bigint;
  imm: number;
  pc: bigint;
  rm: number;
}
export interface Output {
  value: bigint;
  flags: number;
}

const u = (v: bigint): bigint => BigInt.asUintN(64, v);
const s = (v: bigint): bigint => BigInt.asIntN(64, v);
const sw = (v: bigint): bigint => BigInt.asIntN(32, v);
const uw = (v: bigint): bigint => BigInt.asUintN(32, v);
const bool = (v: boolean): bigint => (v ? 1n : 0n);
const ALL = (1n << 64n) - 1n;

function divide(a: bigint, b: bigint): bigint {
  return b === 0n ? -1n : a / b;
}
const remainder = (a: bigint, b: bigint): bigint => (b === 0n ? a : a % b);
const rotate = (v: bigint, n: bigint, width: bigint): bigint => {
  n = ((n % width) + width) % width;
  const mask = (1n << width) - 1n;
  return ((v >> n) | (v << (width - n))) & mask;
};
const bitCount = (v: bigint): bigint => BigInt([...v.toString(2)].filter((c) => c === '1').length);
const leading = (v: bigint, width: number): bigint => BigInt(v === 0n ? width : width - v.toString(2).length);
const trailing = (v: bigint, width: number): bigint => {
  let n = 0;
  while (n < width && !((v >> BigInt(n)) & 1n)) n++;
  return BigInt(n);
};
const bytes = (v: bigint): bigint[] => Array.from({ length: 8 }, (_, i) => (v >> BigInt(8 * i)) & 255n);
const join = (b: bigint[]): bigint => b.reduce((v, x, i) => v | (x << BigInt(8 * i)), 0n);

type Binary = (a: bigint, b: bigint) => bigint;
/** Operands are unsigned, results are cut to 64 bits by the caller. The same table does for the immediate forms. */
const BINARY: Record<string, Binary> = {
  add: (a, b) => a + b,
  sub: (a, b) => a - b,
  sll: (a, b) => a << (b & 63n),
  srl: (a, b) => a >> (b & 63n),
  sra: (a, b) => s(a) >> (b & 63n),
  slt: (a, b) => bool(s(a) < s(b)),
  sltu: (a, b) => bool(a < b),
  xor: (a, b) => a ^ b,
  or: (a, b) => a | b,
  and: (a, b) => a & b,
  addw: (a, b) => sw(a + b),
  subw: (a, b) => sw(a - b),
  sllw: (a, b) => sw(a << (b & 31n)),
  srlw: (a, b) => sw(uw(a) >> (b & 31n)),
  sraw: (a, b) => sw(a) >> (b & 31n),
  mul: (a, b) => a * b,
  mulh: (a, b) => (s(a) * s(b)) >> 64n,
  mulhsu: (a, b) => (s(a) * b) >> 64n,
  mulhu: (a, b) => (a * b) >> 64n,
  div: (a, b) => divide(s(a), s(b)),
  divu: divide,
  rem: (a, b) => remainder(s(a), s(b)),
  remu: remainder,
  mulw: (a, b) => sw(a * b),
  divw: (a, b) => sw(divide(sw(a), sw(b))),
  divuw: (a, b) => sw(divide(uw(a), uw(b))),
  remw: (a, b) => sw(remainder(sw(a), sw(b))),
  remuw: (a, b) => sw(remainder(uw(a), uw(b))),
  add_uw: (a, b) => uw(a) + b,
  sh1add: (a, b) => (a << 1n) + b,
  sh2add: (a, b) => (a << 2n) + b,
  sh3add: (a, b) => (a << 3n) + b,
  sh1add_uw: (a, b) => (uw(a) << 1n) + b,
  sh2add_uw: (a, b) => (uw(a) << 2n) + b,
  sh3add_uw: (a, b) => (uw(a) << 3n) + b,
  sll_uw: (a, b) => uw(a) << b,
  andn: (a, b) => a & (ALL ^ b),
  orn: (a, b) => a | (ALL ^ b),
  xnor: (a, b) => ALL ^ a ^ b,
  max: (a, b) => (s(a) > s(b) ? a : b),
  maxu: (a, b) => (a > b ? a : b),
  min: (a, b) => (s(a) < s(b) ? a : b),
  minu: (a, b) => (a < b ? a : b),
  rol: (a, b) => rotate(a, -(b & 63n), 64n),
  ror: (a, b) => rotate(a, b & 63n, 64n),
  rolw: (a, b) => sw(rotate(uw(a), -(b & 31n), 32n)),
  rorw: (a, b) => sw(rotate(uw(a), b & 31n, 32n)),
  bclr: (a, b) => a & (ALL ^ (1n << (b & 63n))),
  bext: (a, b) => (a >> (b & 63n)) & 1n,
  binv: (a, b) => a ^ (1n << (b & 63n)),
  bset: (a, b) => a | (1n << (b & 63n)),
  czero_eqz: (a, b) => (b === 0n ? 0n : a),
  czero_nez: (a, b) => (b === 0n ? a : 0n),
};
const UNARY: Record<string, (a: bigint) => bigint> = {
  clz: (a) => leading(a, 64),
  ctz: (a) => trailing(a, 64),
  cpop: bitCount,
  clzw: (a) => leading(uw(a), 32),
  ctzw: (a) => trailing(uw(a), 32),
  cpopw: (a) => bitCount(uw(a)),
  sext_b: (a) => BigInt.asIntN(8, a),
  sext_h: (a) => BigInt.asIntN(16, a),
  zext_h: (a) => a & 0xffffn,
  orc_b: (a) => join(bytes(a).map((b) => (b ? 255n : 0n))),
  rev8: (a) => join(bytes(a).reverse()),
};
/** Immediate forms and the operation they stand for. */
const IMMEDIATE: Record<string, string> = {
  addi: 'add', slti: 'slt', sltiu: 'sltu', xori: 'xor', ori: 'or', andi: 'and', slli: 'sll', srli: 'srl', srai: 'sra', addiw: 'addw', slliw: 'sllw', srliw: 'srlw', sraiw: 'sraw',
  rori: 'ror', roriw: 'rorw', bclri: 'bclr', bexti: 'bext', binvi: 'binv', bseti: 'bset', slli_uw: 'sll_uw',
};

/** A single as a register holds it, and back. */
export const box = (v: bigint): bigint => 0xffffffff00000000n | v;
const unbox = (v: bigint): bigint => (v >> 32n === 0xffffffffn ? uw(v) : SINGLE.nan);

export function reference(name: OpName, i: Input): Output {
  const plain = (value: bigint): Output => ({ value: u(value), flags: 0 });
  const [a, b] = [u(i.x1), u(i.x2)];
  const imm = u(BigInt(i.imm));
  if (name === 'lui') return plain(imm);
  if (name === 'auipc') return plain(i.pc + imm);
  if (IMMEDIATE[name]) return plain(BINARY[IMMEDIATE[name]]!(a, imm));
  if (BINARY[name]) return plain(BINARY[name](a, b));
  if (UNARY[name]) return plain(UNARY[name](a));
  return floating(name, i);
}

function floating(name: OpName, i: Input): Output {
  const [op, second, third] = name.split('_') as [string, string, string | undefined];
  const f: Format = (third ?? second) === 's' ? SINGLE : DOUBLE;
  const take = (v: bigint, g: Format): bigint => (g === SINGLE ? unbox(v) : v);
  const give = ({ bits, flags }: Result, g: Format): Output => ({ value: g === SINGLE ? box(bits) : bits, flags });
  const whole = ({ bits, flags }: Result): Output => ({ value: bits, flags });
  const [a, b, c] = [take(i.f1, f), take(i.f2, f), take(i.f3, f)];
  const top = 1n << BigInt(f.bits - 1);
  const negate = (v: bigint): bigint => v ^ top;
  const { rm } = i;
  switch (op) {
    case 'fadd':
      return give(float.add(a, b, rm, f), f);
    case 'fsub':
      return give(float.add(a, negate(b), rm, f), f);
    case 'fmul':
      return give(float.mul(a, b, rm, f), f);
    case 'fdiv':
      return give(float.div(a, b, rm, f), f);
    case 'fsqrt':
      return give(float.sqrt(a, rm, f), f);
    case 'fmadd':
      return give(float.mulAdd(a, b, c, rm, f), f);
    case 'fmsub':
      return give(float.mulAdd(a, b, negate(c), rm, f), f);
    case 'fnmsub':
      return give(float.mulAdd(negate(a), b, c, rm, f), f);
    case 'fnmadd':
      return give(float.mulAdd(negate(a), b, negate(c), rm, f), f);
    case 'fmin':
    case 'fmax':
      return give(float.minMax(a, b, f, op === 'fmax'), f);
    case 'feq':
    case 'flt':
    case 'fle':
      return whole(float.compare(a, b, f, op));
    case 'fsgnj':
      return give({ bits: (a & (top - 1n)) | (b & top), flags: 0 }, f);
    case 'fsgnjn':
      return give({ bits: (a & (top - 1n)) | (negate(b) & top), flags: 0 }, f);
    case 'fsgnjx':
      return give({ bits: a ^ (b & top), flags: 0 }, f);
    case 'fclass':
      return whole({ bits: float.classify(a, f), flags: 0 });
    case 'fmv':
      if (name === 'fmv_x_w') return { value: u(sw(i.f1)), flags: 0 };
      if (name === 'fmv_x_d') return { value: i.f1, flags: 0 };
      if (name === 'fmv_w_x') return { value: box(uw(i.x1)), flags: 0 };
      if (name === 'fmv_d_x') return { value: u(i.x1), flags: 0 };
      break;
    case 'fcvt': {
      if (name === 'fcvt_s_d') return give(float.convert(i.f1, DOUBLE, SINGLE, rm), SINGLE);
      if (name === 'fcvt_d_s') return give(float.convert(unbox(i.f1), SINGLE, DOUBLE, rm), DOUBLE);
      if (/^(w|l)u?$/.test(second)) return whole(float.toInt(a, f, rm, second[0] === 'w' ? 32 : 64, second.length === 1));
      const to = second === 's' ? SINGLE : DOUBLE;
      const x = u(i.x1);
      const value = { w: sw(x), wu: uw(x), l: s(x), lu: x }[third!]!;
      return give(float.fromInt(value, rm, to), to);
    }
  }
  throw new Error(`no reference for ${name}`);
}
