/**
 * What every instruction does, written once.
 *
 * The interpreter and the compiler both call these emitters. They differ only
 * in the `Context` they pass in, which says where registers live and what a
 * memory access looks like.
 */
import { STATE_FFLAGS, STATE_FRM, STATE_RES_ADDR, STATE_RES_VALUE } from './layout.ts';
import { type OpName, RM_AWAY, RM_DOWN, RM_NEAREST, RM_UP, RM_ZERO } from './ops.ts';
import { mulHighU, NAN32, NAN64, type SoftFloat } from './softfloat.ts';
import { call, f32, type F32x, f64, type F64x, type Fn, type Func, I64, i32, type I32x, i64, type I64x, ifElse, type Local, relaxedMadd32, relaxedMadd64, select } from './wasm.ts';

export interface HostAddress {
  readonly base: I32x;
  readonly offset: number;
}

/** Functions in the core module that generated code may call. */
export interface Library extends SoftFloat {
  /** (value, single) -> the bit that fclass sets */
  classify: Func<typeof I64>;
  /** (action, value) -> old value. See core.ts for the encoding of the action. */
  csr: Func<typeof I64>;
}

export interface Context {
  readonly f: Fn;
  readonly lib: Library;
  /** Whether relaxed SIMD multiply-add rounds once on this machine. */
  readonly fusedMadd: boolean;

  /** Integer source registers. */
  readonly x1: I64x;
  readonly x2: I64x;
  readonly imm: I64x;
  /** The immediate as a shift count or other small number. */
  readonly imm32: I32x;
  /** Address of the instruction. */
  readonly pc: I64x;
  setX(value: I64x): void;

  /** Raw bits of floating point source registers 1 to 3. */
  bits(n: 1 | 2 | 3): I64x;
  double(n: 1 | 2 | 3): F64x;
  /** The single in a register, or the canonical NaN if the register does not hold a boxed single. */
  single(n: 1 | 2 | 3): F32x;
  setBits(value: I64x): void;
  /** `mayBeNaN` asks for NaN results to be replaced by the canonical one. */
  setDouble(value: F64x, mayBeNaN: boolean): void;
  setSingle(value: F32x, mayBeNaN: boolean): void;

  /** Checks access to rs1 + imm and yields where the bytes are. Does not return on a fault. */
  load(bytes: 1 | 2 | 4 | 8): HostAddress;
  /** Writes the low bytes of `value` to rs1 + imm. */
  store(bytes: 1 | 2 | 4 | 8, value: I64x | F64x): void;
  /** Address for an atomic access to rs1, which has to be aligned. */
  atomic(bytes: 4 | 8, write: boolean): I32x;
}

type Emitter = (c: Context) => void;

const n64 = i64.const;
const n32 = i32.const;
const low5 = (x: I64x): I64x => i64.and(x, n64(31));
const flag = (x: I32x): I64x => i64.extendU(x);
const sext = i64.extend32S;
const zext = (x: I64x): I64x => i64.and(x, n64(0xffffffff));
const fromI32 = (x: I32x): I64x => i64.extendS(x);
const w = i32.wrap;
/** x & ~y */
const without = (x: I64x, y: I64x): I64x => i64.and(x, i64.xor(y, n64(-1)));
const bitAt = (n: I64x): I64x => i64.shl(n64(1), n);

/** Integer instructions as plain functions of their operands. */
const ALU: Partial<Record<OpName, (c: Context) => I64x>> = {
  lui: (c) => c.imm,
  auipc: (c) => i64.add(c.pc, c.imm),
  addi: (c) => i64.add(c.x1, c.imm),
  slti: (c) => flag(i64.ltS(c.x1, c.imm)),
  sltiu: (c) => flag(i64.ltU(c.x1, c.imm)),
  xori: (c) => i64.xor(c.x1, c.imm),
  ori: (c) => i64.or(c.x1, c.imm),
  andi: (c) => i64.and(c.x1, c.imm),
  slli: (c) => i64.shl(c.x1, c.imm),
  srli: (c) => i64.shrU(c.x1, c.imm),
  srai: (c) => i64.shrS(c.x1, c.imm),
  addiw: (c) => sext(i64.add(c.x1, c.imm)),
  slliw: (c) => sext(i64.shl(c.x1, c.imm)),
  srliw: (c) => fromI32(i32.shrU(w(c.x1), c.imm32)),
  sraiw: (c) => fromI32(i32.shrS(w(c.x1), c.imm32)),
  add: (c) => i64.add(c.x1, c.x2),
  sub: (c) => i64.sub(c.x1, c.x2),
  sll: (c) => i64.shl(c.x1, c.x2),
  slt: (c) => flag(i64.ltS(c.x1, c.x2)),
  sltu: (c) => flag(i64.ltU(c.x1, c.x2)),
  xor: (c) => i64.xor(c.x1, c.x2),
  srl: (c) => i64.shrU(c.x1, c.x2),
  sra: (c) => i64.shrS(c.x1, c.x2),
  or: (c) => i64.or(c.x1, c.x2),
  and: (c) => i64.and(c.x1, c.x2),
  addw: (c) => sext(i64.add(c.x1, c.x2)),
  subw: (c) => sext(i64.sub(c.x1, c.x2)),
  sllw: (c) => sext(i64.shl(c.x1, low5(c.x2))),
  srlw: (c) => fromI32(i32.shrU(w(c.x1), w(c.x2))),
  sraw: (c) => fromI32(i32.shrS(w(c.x1), w(c.x2))),

  mul: (c) => i64.mul(c.x1, c.x2),
  mulw: (c) => sext(i64.mul(c.x1, c.x2)),
  mulhu: (c) => mulHighU(c.f, c.f.keep(c.x1), c.f.keep(c.x2)),
  // A negative operand counts 2**64 too much in the unsigned product.
  mulh: (c) => {
    const a = c.f.keep(c.x1);
    const b = c.f.keep(c.x2);
    return i64.sub(i64.sub(mulHighU(c.f, a, b), i64.and(i64.shrS(a, n64(63)), b)), i64.and(i64.shrS(b, n64(63)), a));
  },
  mulhsu: (c) => {
    const a = c.f.keep(c.x1);
    const b = c.f.keep(c.x2);
    return i64.sub(mulHighU(c.f, a, b), i64.and(i64.shrS(a, n64(63)), b));
  },
  // Wasm traps where RISC-V has a defined result, so zero and -1 are taken out first.
  div: (c) => {
    const a = c.f.keep(c.x1);
    const b = c.f.keep(c.x2);
    return ifElse(i64.leU(i64.add(b, n64(1)), n64(1)), ifElse(i64.eqz(b), n64(-1), i64.sub(n64(0), a)), i64.divS(a, b));
  },
  divu: (c) => {
    const b = c.f.keep(c.x2);
    return ifElse(i64.eqz(b), n64(-1), i64.divU(c.x1, b));
  },
  rem: (c) => {
    const a = c.f.keep(c.x1);
    const b = c.f.keep(c.x2);
    return ifElse(i64.leU(i64.add(b, n64(1)), n64(1)), ifElse(i64.eqz(b), a, n64(0)), i64.remS(a, b));
  },
  remu: (c) => {
    const a = c.f.keep(c.x1);
    const b = c.f.keep(c.x2);
    return ifElse(i64.eqz(b), a, i64.remU(a, b));
  },
  divw: (c) => {
    const a = c.f.keep(w(c.x1));
    const b = c.f.keep(w(c.x2));
    return fromI32(ifElse(i32.leU(i32.add(b, n32(1)), n32(1)), ifElse(i32.eqz(b), n32(-1), i32.sub(n32(0), a)), i32.divS(a, b)));
  },
  divuw: (c) => {
    const b = c.f.keep(w(c.x2));
    return fromI32(ifElse(i32.eqz(b), n32(-1), i32.divU(w(c.x1), b)));
  },
  remw: (c) => {
    const a = c.f.keep(w(c.x1));
    const b = c.f.keep(w(c.x2));
    return fromI32(ifElse(i32.leU(i32.add(b, n32(1)), n32(1)), ifElse(i32.eqz(b), a, n32(0)), i32.remS(a, b)));
  },
  remuw: (c) => {
    const a = c.f.keep(w(c.x1));
    const b = c.f.keep(w(c.x2));
    return fromI32(ifElse(i32.eqz(b), a, i32.remU(a, b)));
  },

  add_uw: (c) => i64.add(zext(c.x1), c.x2),
  sh1add: (c) => i64.add(i64.shl(c.x1, n64(1)), c.x2),
  sh2add: (c) => i64.add(i64.shl(c.x1, n64(2)), c.x2),
  sh3add: (c) => i64.add(i64.shl(c.x1, n64(3)), c.x2),
  sh1add_uw: (c) => i64.add(i64.shl(zext(c.x1), n64(1)), c.x2),
  sh2add_uw: (c) => i64.add(i64.shl(zext(c.x1), n64(2)), c.x2),
  sh3add_uw: (c) => i64.add(i64.shl(zext(c.x1), n64(3)), c.x2),
  slli_uw: (c) => i64.shl(zext(c.x1), c.imm),

  andn: (c) => without(c.x1, c.x2),
  orn: (c) => i64.or(c.x1, i64.xor(c.x2, n64(-1))),
  xnor: (c) => i64.xor(i64.xor(c.x1, c.x2), n64(-1)),
  max: (c) => pick(c, i64.gtS),
  maxu: (c) => pick(c, i64.gtU),
  min: (c) => pick(c, i64.ltS),
  minu: (c) => pick(c, i64.ltU),
  rol: (c) => i64.rotl(c.x1, c.x2),
  ror: (c) => i64.rotr(c.x1, c.x2),
  rori: (c) => i64.rotr(c.x1, c.imm),
  rolw: (c) => fromI32(i32.rotl(w(c.x1), w(c.x2))),
  rorw: (c) => fromI32(i32.rotr(w(c.x1), w(c.x2))),
  roriw: (c) => fromI32(i32.rotr(w(c.x1), c.imm32)),
  clz: (c) => i64.clz(c.x1),
  ctz: (c) => i64.ctz(c.x1),
  cpop: (c) => i64.popcnt(c.x1),
  clzw: (c) => flag(i32.clz(w(c.x1))),
  ctzw: (c) => flag(i32.ctz(w(c.x1))),
  cpopw: (c) => flag(i32.popcnt(w(c.x1))),
  sext_b: (c) => i64.extend8S(c.x1),
  sext_h: (c) => i64.extend16S(c.x1),
  zext_h: (c) => i64.and(c.x1, n64(0xffff)),
  orc_b: (c) => {
    // Gather each byte into its lowest bit, then spread that bit out again.
    const t = c.f.keep(c.x1);
    for (const n of [4, 2, 1]) c.f.set(t, i64.or(t, i64.and(i64.shrU(t, n64(n)), n64([0, 0x7f7f7f7f7f7f7f7fn, 0x3f3f3f3f3f3f3f3fn, 0, 0x0f0f0f0f0f0f0f0fn][n]!))));
    return i64.mul(i64.and(t, n64(0x0101010101010101n)), n64(0xff));
  },
  rev8: (c) => {
    const t = c.f.keep(c.x1);
    const swap = (n: number, mask: bigint): void => c.f.set(t, i64.or(i64.and(i64.shrU(t, n64(n)), n64(mask)), i64.shl(i64.and(t, n64(mask)), n64(n))));
    swap(8, 0x00ff00ff00ff00ffn);
    swap(16, 0x0000ffff0000ffffn);
    return i64.rotl(t, n64(32));
  },

  bclr: (c) => without(c.x1, bitAt(c.x2)),
  bclri: (c) => without(c.x1, bitAt(c.imm)),
  bext: (c) => i64.and(i64.shrU(c.x1, c.x2), n64(1)),
  bexti: (c) => i64.and(i64.shrU(c.x1, c.imm), n64(1)),
  binv: (c) => i64.xor(c.x1, bitAt(c.x2)),
  binvi: (c) => i64.xor(c.x1, bitAt(c.imm)),
  bset: (c) => i64.or(c.x1, bitAt(c.x2)),
  bseti: (c) => i64.or(c.x1, bitAt(c.imm)),

  czero_eqz: (c) => select(i64.eqz(c.x2), n64(0), c.x1),
  czero_nez: (c) => select(i64.eqz(c.x2), c.x1, n64(0)),
};

function pick(c: Context, better: (a: I64x, b: I64x) => I32x): I64x {
  const a = c.f.keep(c.x1);
  const b = c.f.keep(c.x2);
  return select(better(a, b), a, b);
}

const LOADS: Partial<Record<OpName, Emitter>> = {
  lb: (c) => intLoad(c, 1, i64.load8S),
  lh: (c) => intLoad(c, 2, i64.load16S),
  lw: (c) => intLoad(c, 4, i64.load32S),
  ld: (c) => intLoad(c, 8, i64.load),
  lbu: (c) => intLoad(c, 1, i64.load8U),
  lhu: (c) => intLoad(c, 2, i64.load16U),
  lwu: (c) => intLoad(c, 4, i64.load32U),
  flw: (c) => {
    const at = c.load(4);
    c.setSingle(f32.load(at.base, at.offset), false);
  },
  fld: (c) => {
    const at = c.load(8);
    c.setDouble(f64.load(at.base, at.offset), false);
  },
};
function intLoad(c: Context, bytes: 1 | 2 | 4 | 8, read: (addr: I32x, offset: number) => I64x): void {
  const at = c.load(bytes);
  c.setX(read(at.base, at.offset));
}

const STORES: Partial<Record<OpName, Emitter>> = {
  sb: (c) => c.store(1, c.x2),
  sh: (c) => c.store(2, c.x2),
  sw: (c) => c.store(4, c.x2),
  sd: (c) => c.store(8, c.x2),
  fsw: (c) => c.store(4, c.bits(2)),
  fsd: (c) => c.store(8, c.double(2)),
};

type Update = (old: Local<typeof I64>, x2: I64x) => I64x;
/** Operands of word operations arrive sign extended, so 64-bit comparisons do for both sizes. */
const AMOS: Record<string, Update> = {
  amoswap: (_, x2) => x2,
  amoadd: (old, x2) => i64.add(old, x2),
  amoxor: (old, x2) => i64.xor(old, x2),
  amoand: (old, x2) => i64.and(old, x2),
  amoor: (old, x2) => i64.or(old, x2),
  amomin: (old, x2) => select(i64.ltS(old, x2), old, x2),
  amomax: (old, x2) => select(i64.gtS(old, x2), old, x2),
  amominu: (old, x2) => select(i64.ltU(old, x2), old, x2),
  amomaxu: (old, x2) => select(i64.gtU(old, x2), old, x2),
};

function atomic(name: string, bytes: 4 | 8): Emitter {
  const read = bytes === 8 ? i64.load : i64.load32S;
  const zero = n32(0);
  if (name === 'lr') {
    return (c) => {
      const at = c.atomic(bytes, false);
      const value = c.f.keep(read(at));
      c.f.storeI64(zero, c.x1, STATE_RES_ADDR);
      c.f.storeI64(zero, value, STATE_RES_VALUE);
      c.setX(value);
    };
  }
  if (name === 'sc') {
    return (c) => {
      const { f } = c;
      const at = f.keep(c.atomic(bytes, true));
      const ok = f.keep(i32.and(i64.eq(c.x1, i64.load(zero, STATE_RES_ADDR)), i64.eq(read(at), i64.load(zero, STATE_RES_VALUE))));
      f.if(ok, () => f.storeLow(at, c.x2, bytes));
      f.storeI64(zero, n64(-1), STATE_RES_ADDR);
      c.setX(flag(i32.eqz(ok)));
    };
  }
  const update = AMOS[name]!;
  return (c) => {
    const { f } = c;
    const at = f.keep(c.atomic(bytes, true));
    const x2 = f.keep(bytes === 8 ? c.x2 : sext(c.x2));
    const old = f.keep(read(at));
    f.storeLow(at, update(old, x2), bytes);
    c.setX(old);
  };
}

const SIGN64 = n64(-0x8000000000000000n);
const SIGN32 = n32(-0x80000000);
/** Bits of a single after the boxing check. */
const singleBits = (c: Context, n: 1 | 2): I32x => i32.reinterpret(c.single(n));

const MOVES: Partial<Record<OpName, Emitter>> = {
  fsgnj_d: (c) => c.setDouble(f64.copysign(c.double(1), c.double(2)), false),
  fsgnjn_d: (c) => c.setDouble(f64.copysign(c.double(1), f64.neg(c.double(2))), false),
  fsgnjx_d: (c) => c.setBits(i64.xor(c.bits(1), i64.and(c.bits(2), SIGN64))),
  fsgnj_s: (c) => signSingle(c, (a, b) => i32.or(i32.and(a, n32(0x7fffffff)), i32.and(b, SIGN32))),
  fsgnjn_s: (c) => signSingle(c, (a, b) => i32.or(i32.and(a, n32(0x7fffffff)), i32.and(i32.xor(b, n32(-1)), SIGN32))),
  fsgnjx_s: (c) => signSingle(c, (a, b) => i32.xor(a, i32.and(b, SIGN32))),
  fmv_x_w: (c) => c.setX(sext(c.bits(1))),
  fmv_x_d: (c) => c.setX(c.bits(1)),
  fmv_w_x: (c) => c.setSingle(f32.reinterpret(w(c.x1)), false),
  fmv_d_x: (c) => c.setBits(c.x1),
  fclass_s: (c) => c.setX(call(c.lib.classify, flag(singleBits(c, 1)), n32(1))),
  fclass_d: (c) => c.setX(call(c.lib.classify, c.bits(1), n32(0))),
};
function signSingle(c: Context, combine: (a: I32x, b: I32x) => I32x): void {
  c.setSingle(f32.reinterpret(combine(singleBits(c, 1), singleBits(c, 2))), false);
}

/** Everything that is not control flow, a CSR access or rounded floating point. */
export const PLAIN: Partial<Record<OpName, Emitter>> = { ...LOADS, ...STORES, ...MOVES, fence: () => {} };
for (const [name, value] of Object.entries(ALU)) PLAIN[name as OpName] = (c) => c.setX(value!(c));
for (const name of ['lr', 'sc', ...Object.keys(AMOS)]) {
  PLAIN[`${name}_w` as OpName] = atomic(name, 4);
  PLAIN[`${name}_d` as OpName] = atomic(name, 8);
}

/** Conditions of the branches. */
export const BRANCH: Partial<Record<OpName, (a: I64x, b: I64x) => I32x>> = {
  beq: i64.eq,
  bne: i64.ne,
  blt: i64.ltS,
  bge: i64.geS,
  bltu: i64.ltU,
  bgeu: i64.geU,
};

/** Where jalr goes. */
export const jalrTarget = (c: Context): I64x => i64.and(i64.add(c.x1, c.imm), n64(-2));

// -- rounded floating point --------------------------------------------------

/**
 * Fast forms: round to nearest, no flags. The key is the instruction, or the
 * instruction and a rounding mode for conversions to integers. What is missing
 * here has to go through EXACT.
 */
export const FAST: Partial<Record<string, Emitter>> = {
  fadd_d: (c) => c.setDouble(f64.add(c.double(1), c.double(2)), true),
  fsub_d: (c) => c.setDouble(f64.sub(c.double(1), c.double(2)), true),
  fmul_d: (c) => c.setDouble(f64.mul(c.double(1), c.double(2)), true),
  fdiv_d: (c) => c.setDouble(f64.div(c.double(1), c.double(2)), true),
  fsqrt_d: (c) => c.setDouble(f64.sqrt(c.double(1)), true),
  fadd_s: (c) => c.setSingle(f32.add(c.single(1), c.single(2)), true),
  fsub_s: (c) => c.setSingle(f32.sub(c.single(1), c.single(2)), true),
  fmul_s: (c) => c.setSingle(f32.mul(c.single(1), c.single(2)), true),
  fdiv_s: (c) => c.setSingle(f32.div(c.single(1), c.single(2)), true),
  fsqrt_s: (c) => c.setSingle(f32.sqrt(c.single(1)), true),
  fmadd_d: (c) => c.setDouble(madd64(c, c.double(1), c.double(2), c.double(3)), true),
  fmsub_d: (c) => c.setDouble(madd64(c, c.double(1), c.double(2), f64.neg(c.double(3))), true),
  fnmsub_d: (c) => c.setDouble(madd64(c, f64.neg(c.double(1)), c.double(2), c.double(3)), true),
  fnmadd_d: (c) => c.setDouble(madd64(c, f64.neg(c.double(1)), c.double(2), f64.neg(c.double(3))), true),
  fmadd_s: (c) => c.setSingle(madd32(c, c.single(1), c.single(2), c.single(3)), true),
  fmsub_s: (c) => c.setSingle(madd32(c, c.single(1), c.single(2), f32.neg(c.single(3))), true),
  fnmsub_s: (c) => c.setSingle(madd32(c, f32.neg(c.single(1)), c.single(2), c.single(3)), true),
  fnmadd_s: (c) => c.setSingle(madd32(c, f32.neg(c.single(1)), c.single(2), f32.neg(c.single(3))), true),
  fcvt_s_d: (c) => c.setSingle(f32.demote(c.double(1)), true),
  fcvt_d_s: (c) => c.setDouble(f64.promote(c.single(1)), true),
  // f64.min treats -0 as smaller than +0, as fmin does, but gives NaN if either side is NaN.
  fmin_d: (c) => minMax64(c, f64.min),
  fmax_d: (c) => minMax64(c, f64.max),
  fmin_s: (c) => minMax32(c, f32.min),
  fmax_s: (c) => minMax32(c, f32.max),
  feq_d: (c) => c.setX(flag(f64.eq(c.double(1), c.double(2)))),
  flt_d: (c) => c.setX(flag(f64.lt(c.double(1), c.double(2)))),
  fle_d: (c) => c.setX(flag(f64.le(c.double(1), c.double(2)))),
  feq_s: (c) => c.setX(flag(f32.eq(c.single(1), c.single(2)))),
  flt_s: (c) => c.setX(flag(f32.lt(c.single(1), c.single(2)))),
  fle_s: (c) => c.setX(flag(f32.le(c.single(1), c.single(2)))),
  fcvt_d_w: (c) => c.setDouble(f64.convertI32S(w(c.x1)), false),
  fcvt_d_wu: (c) => c.setDouble(f64.convertI32U(w(c.x1)), false),
  fcvt_d_l: (c) => c.setDouble(f64.convertI64S(c.x1), false),
  fcvt_d_lu: (c) => c.setDouble(f64.convertI64U(c.x1), false),
  fcvt_s_w: (c) => c.setSingle(f32.convertI32S(w(c.x1)), false),
  fcvt_s_wu: (c) => c.setSingle(f32.convertI32U(w(c.x1)), false),
  fcvt_s_l: (c) => c.setSingle(f32.convertI64S(c.x1), false),
  fcvt_s_lu: (c) => c.setSingle(f32.convertI64U(c.x1), false),
};

const madd64 = (c: Context, a: F64x, b: F64x, d: F64x): F64x => (c.fusedMadd ? relaxedMadd64(a, b, d) : call(c.lib.fma64, a, b, d));
const madd32 = (c: Context, a: F32x, b: F32x, d: F32x): F32x => (c.fusedMadd ? relaxedMadd32(a, b, d) : call(c.lib.fma32, a, b, d));

function minMax64(c: Context, op: (a: F64x, b: F64x) => F64x): void {
  const a = c.f.keep(c.double(1));
  const b = c.f.keep(c.double(2));
  c.setDouble(ifElse(f64.ne(a, a), b, ifElse(f64.ne(b, b), a, op(a, b))), true);
}
function minMax32(c: Context, op: (a: F32x, b: F32x) => F32x): void {
  const a = c.f.keep(c.single(1));
  const b = c.f.keep(c.single(2));
  c.setSingle(ifElse(f32.ne(a, a), b, ifElse(f32.ne(b, b), a, op(a, b))), true);
}

/** Rounds a double to an integral double. */
const INTEGRAL: Partial<Record<number, (f: Fn, x: F64x) => F64x>> = {
  [RM_NEAREST]: (_, x) => f64.nearest(x),
  [RM_ZERO]: (_, x) => x,
  [RM_DOWN]: (_, x) => f64.floor(x),
  [RM_UP]: (_, x) => f64.ceil(x),
  [RM_AWAY]: (f, x) => {
    // The distance to the truncated value is exact, so the comparison is too.
    const v = f.keep(x);
    const t = f.keep(f64.trunc(v));
    return f64.add(t, f64.copysign(f64.convertI32U(f64.ge(f64.abs(f64.sub(v, t)), f64.const(0.5))), v));
  },
};
/** Wasm saturates as RISC-V does, except that NaN gives 0 and not the largest integer. */
const TO_INT: Record<string, { from: (x: F64x) => I64x; nan: number | bigint }> = {
  w: { from: (x) => fromI32(i32.truncSatF64S(x)), nan: 0x7fffffff },
  wu: { from: (x) => fromI32(i32.truncSatF64U(x)), nan: -1 },
  l: { from: i64.truncSatF64S, nan: 0x7fffffffffffffffn },
  lu: { from: i64.truncSatF64U, nan: -1 },
};
for (const [kind, { from, nan }] of Object.entries(TO_INT)) {
  for (const rm of [RM_NEAREST, RM_ZERO, RM_DOWN, RM_UP, RM_AWAY]) {
    const emit = (c: Context, value: F64x): void => {
      const x = c.f.keep(value);
      c.setX(select(f64.ne(x, x), n64(nan), from(INTEGRAL[rm]!(c.f, x))));
    };
    FAST[`fcvt_${kind}_d:${rm}`] = (c) => emit(c, c.double(1));
    FAST[`fcvt_${kind}_s:${rm}`] = (c) => emit(c, f64.promote(c.single(1)));
  }
}

/** The key under which FAST has an instruction. `rm` must not be dynamic. */
export function fastKey(name: OpName, rm: number): string {
  return /^fcvt_(w|l)u?_/.test(name) ? `${name}:${rm}` : name;
}

const ONE64 = n64(0x3ff0000000000000n);
const ONE32 = n64(0x3f800000);

/** All rounding modes and flags, for both formats. */
function exact(name: OpName): ((c: Context, rm: I32x) => void) | undefined {
  const [op, a, b] = name.split('_') as [string, string, string | undefined];
  const single = (b ?? a) === 's' ? 1 : 0;
  const fmt = n32(single);
  const sign = n64(single ? 0x80000000 : -0x8000000000000000n);
  const bits = (c: Context, n: 1 | 2 | 3): I64x => (single ? flag(i32.reinterpret(c.single(n))) : c.bits(n));
  const flip = (x: I64x, negate: boolean): I64x => (negate ? i64.xor(x, sign) : x);
  const set = (c: Context, value: I64x): void => (single ? c.setSingle(f32.reinterpret(w(value)), false) : c.setBits(value));
  const fused = (negateProduct: boolean, negateSum: boolean) => (c: Context, rm: I32x) => set(c, call(c.lib.mulAdd, flip(bits(c, 1), negateProduct), bits(c, 2), flip(bits(c, 3), negateSum), rm, fmt));
  const KINDS: Record<string, number> = { w: 0, wu: 1, l: 2, lu: 3 };
  switch (op) {
    case 'fmadd':
      return fused(false, false);
    case 'fmsub':
      return fused(false, true);
    case 'fnmsub':
      return fused(true, false);
    case 'fnmadd':
      return fused(true, true);
    case 'fadd':
    case 'fsub':
      return (c, rm) => set(c, call(c.lib.mulAdd, bits(c, 1), single ? ONE32 : ONE64, flip(bits(c, 2), op === 'fsub'), rm, fmt));
    case 'fmul':
      // Adding a zero of the sign of the product changes nothing.
      return (c, rm) => {
        const x = c.f.keep(bits(c, 1));
        const y = c.f.keep(bits(c, 2));
        set(c, call(c.lib.mulAdd, x, y, i64.and(i64.xor(x, y), sign), rm, fmt));
      };
    case 'fdiv':
      return (c, rm) => set(c, call(c.lib.div, bits(c, 1), bits(c, 2), rm, fmt));
    case 'fsqrt':
      return (c, rm) => set(c, call(c.lib.sqrt, bits(c, 1), rm, fmt));
    case 'fmin':
    case 'fmax':
      return (c) => set(c, call(c.lib.minMax, bits(c, 1), bits(c, 2), fmt, n32(op === 'fmax' ? 1 : 0)));
    case 'feq':
    case 'flt':
    case 'fle':
      return (c) => c.setX(flag(call(c.lib.compare, bits(c, 1), bits(c, 2), fmt, n32(['feq', 'flt', 'fle'].indexOf(op)))));
    case 'fcvt': {
      if (name === 'fcvt_s_d') return (c, rm) => c.setSingle(f32.reinterpret(w(call(c.lib.convert, c.bits(1), rm, n32(0)))), false);
      if (name === 'fcvt_d_s') return (c, rm) => c.setBits(call(c.lib.convert, flag(i32.reinterpret(c.single(1))), rm, n32(1)));
      const toInt = KINDS[a];
      if (toInt !== undefined) return (c, rm) => c.setX(call(c.lib.toInt, bits(c, 1), rm, fmt, n32(toInt)));
      const from = KINDS[b!]!;
      const to = a === 's' ? 1 : 0;
      return (c, rm) => {
        const value = call(c.lib.fromInt, c.x1, rm, n32(to), n32(from));
        if (to) c.setSingle(f32.reinterpret(w(value)), false);
        else c.setBits(value);
      };
    }
  }
  return undefined;
}

const exactCache = new Map<OpName, ((c: Context, rm: I32x) => void) | undefined>();
/** The form of a rounded instruction that obeys the rounding mode and records flags. */
export function exactForm(name: OpName): (c: Context, rm: I32x) => void {
  if (!exactCache.has(name)) exactCache.set(name, exact(name));
  return exactCache.get(name)!;
}

export const dynamicRm = (): I32x => i32.load(n32(0), STATE_FRM);
export const accruedFlags = (): I32x => i32.load(n32(0), STATE_FFLAGS);

/** Replaces any NaN by the one NaN that RISC-V arithmetic produces. */
export function canonical64(f: Fn, value: F64x): F64x {
  const v = f.keep(value);
  return select(f64.eq(v, v), v, f64.bits(NAN64));
}
export function canonical32(f: Fn, value: F32x): F32x {
  const v = f.keep(value);
  return select(f32.eq(v, v), v, f32.bits(NAN32));
}

/** A register that holds a single has all upper bits set. Anything else reads as NaN. */
export const unbox = (bits: Local<typeof I64>): F32x => f32.reinterpret(select(i64.geU(bits, n64(-0x100000000)), w(bits), n32(NAN32)));
export const box = (value: F32x): I64x => i64.or(i64.extendU(i32.reinterpret(value)), n64(-0x100000000));
