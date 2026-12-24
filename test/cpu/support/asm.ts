/** Encodes 32-bit instructions for tests. Written separately from the decoder so that one can check the other. */
import type { OpName } from '../../../src/cpu/ops.ts';

const r = (f7: number, f3: number, opcode: number) => (d: number, a: number, b: number): number => ((f7 << 25) | (b << 20) | (a << 15) | (f3 << 12) | (d << 7) | opcode) >>> 0;
const i = (f3: number, opcode: number) => (d: number, a: number, imm: number): number => (((imm & 0xfff) << 20) | (a << 15) | (f3 << 12) | (d << 7) | opcode) >>> 0;
const sh = (f6: number, f3: number, opcode: number) => (d: number, a: number, n: number): number => ((f6 << 26) | (n << 20) | (a << 15) | (f3 << 12) | (d << 7) | opcode) >>> 0;
const s = (f3: number, opcode: number) => (data: number, base: number, imm: number): number => ((((imm >> 5) & 127) << 25) | (data << 20) | (base << 15) | (f3 << 12) | ((imm & 31) << 7) | opcode) >>> 0;
const b = (f3: number) => (x: number, y: number, to: number): number =>
  ((((to >> 12) & 1) << 31) | (((to >> 5) & 63) << 25) | (y << 20) | (x << 15) | (f3 << 12) | (((to >> 1) & 15) << 8) | (((to >> 11) & 1) << 7) | 0x63) >>> 0;
const u = (opcode: number) => (d: number, value: number): number => ((value & 0xfffff000) | (d << 7) | opcode) >>> 0;
const amo = (f5: number, f3: number) => (d: number, base: number, src: number): number => r(f5 << 2, f3, 0x2f)(d, base, src);
const fused = (opcode: number, fmt: number) => (d: number, a: number, x: number, y: number, rm = 7): number => ((y << 27) | (fmt << 25) | (x << 20) | (a << 15) | (rm << 12) | (d << 7) | opcode) >>> 0;
/** Rounding mode in funct3. */
const fr = (f7: number) => (d: number, a: number, x: number, rm = 7): number => r(f7, rm, 0x53)(d, a, x);
const f1 = (f7: number, rs2: number) => (d: number, a: number, rm = 7): number => r(f7, rm, 0x53)(d, a, rs2);
const fx = (f7: number, rs2: number, f3: number) => (d: number, a: number): number => r(f7, f3, 0x53)(d, a, rs2);

/** Stores and branches take their operands in assembler order: sd(data, base, offset), beq(x, y, distance). */
export const asm = {
  lui: u(0x37), auipc: u(0x17),
  jal: (d: number, to: number): number => ((((to >> 20) & 1) << 31) | (((to >> 1) & 0x3ff) << 21) | (((to >> 11) & 1) << 20) | (to & 0xff000) | (d << 7) | 0x6f) >>> 0,
  jalr: i(0, 0x67),
  beq: b(0), bne: b(1), blt: b(4), bge: b(5), bltu: b(6), bgeu: b(7),
  lb: i(0, 3), lh: i(1, 3), lw: i(2, 3), ld: i(3, 3), lbu: i(4, 3), lhu: i(5, 3), lwu: i(6, 3),
  sb: s(0, 0x23), sh: s(1, 0x23), sw: s(2, 0x23), sd: s(3, 0x23),
  addi: i(0, 0x13), slti: i(2, 0x13), sltiu: i(3, 0x13), xori: i(4, 0x13), ori: i(6, 0x13), andi: i(7, 0x13),
  slli: sh(0, 1, 0x13), srli: sh(0, 5, 0x13), srai: sh(16, 5, 0x13),
  addiw: i(0, 0x1b), slliw: sh(0, 1, 0x1b), srliw: sh(0, 5, 0x1b), sraiw: sh(16, 5, 0x1b),
  add: r(0, 0, 0x33), sub: r(32, 0, 0x33), sll: r(0, 1, 0x33), slt: r(0, 2, 0x33), sltu: r(0, 3, 0x33), xor: r(0, 4, 0x33), srl: r(0, 5, 0x33), sra: r(32, 5, 0x33), or: r(0, 6, 0x33), and: r(0, 7, 0x33),
  addw: r(0, 0, 0x3b), subw: r(32, 0, 0x3b), sllw: r(0, 1, 0x3b), srlw: r(0, 5, 0x3b), sraw: r(32, 5, 0x3b),
  fence: (): number => 0x0ff0000f, fence_i: (): number => 0x0000100f, ecall: (): number => 0x73, ebreak: (): number => 0x100073, illegal: (): number => 0xffffffff,
  mul: r(1, 0, 0x33), mulh: r(1, 1, 0x33), mulhsu: r(1, 2, 0x33), mulhu: r(1, 3, 0x33), div: r(1, 4, 0x33), divu: r(1, 5, 0x33), rem: r(1, 6, 0x33), remu: r(1, 7, 0x33),
  mulw: r(1, 0, 0x3b), divw: r(1, 4, 0x3b), divuw: r(1, 5, 0x3b), remw: r(1, 6, 0x3b), remuw: r(1, 7, 0x3b),
  lr_w: (d: number, base: number): number => amo(2, 2)(d, base, 0), lr_d: (d: number, base: number): number => amo(2, 3)(d, base, 0), sc_w: amo(3, 2), sc_d: amo(3, 3),
  amoswap_w: amo(1, 2), amoadd_w: amo(0, 2), amoxor_w: amo(4, 2), amoand_w: amo(12, 2), amoor_w: amo(8, 2), amomin_w: amo(16, 2), amomax_w: amo(20, 2), amominu_w: amo(24, 2), amomaxu_w: amo(28, 2),
  amoswap_d: amo(1, 3), amoadd_d: amo(0, 3), amoxor_d: amo(4, 3), amoand_d: amo(12, 3), amoor_d: amo(8, 3), amomin_d: amo(16, 3), amomax_d: amo(20, 3), amominu_d: amo(24, 3), amomaxu_d: amo(28, 3),
  flw: i(2, 7), fld: i(3, 7), fsw: s(2, 0x27), fsd: s(3, 0x27),
  fmadd_s: fused(0x43, 0), fmsub_s: fused(0x47, 0), fnmsub_s: fused(0x4b, 0), fnmadd_s: fused(0x4f, 0), fmadd_d: fused(0x43, 1), fmsub_d: fused(0x47, 1), fnmsub_d: fused(0x4b, 1), fnmadd_d: fused(0x4f, 1),
  fadd_s: fr(0), fsub_s: fr(4), fmul_s: fr(8), fdiv_s: fr(12), fadd_d: fr(1), fsub_d: fr(5), fmul_d: fr(9), fdiv_d: fr(13),
  fsqrt_s: f1(0x2c, 0), fsqrt_d: f1(0x2d, 0), fcvt_s_d: f1(0x20, 1), fcvt_d_s: f1(0x21, 0),
  fsgnj_s: r(16, 0, 0x53), fsgnjn_s: r(16, 1, 0x53), fsgnjx_s: r(16, 2, 0x53), fsgnj_d: r(17, 0, 0x53), fsgnjn_d: r(17, 1, 0x53), fsgnjx_d: r(17, 2, 0x53),
  fmin_s: r(20, 0, 0x53), fmax_s: r(20, 1, 0x53), fmin_d: r(21, 0, 0x53), fmax_d: r(21, 1, 0x53),
  feq_s: r(0x50, 2, 0x53), flt_s: r(0x50, 1, 0x53), fle_s: r(0x50, 0, 0x53), feq_d: r(0x51, 2, 0x53), flt_d: r(0x51, 1, 0x53), fle_d: r(0x51, 0, 0x53),
  fcvt_w_s: f1(0x60, 0), fcvt_wu_s: f1(0x60, 1), fcvt_l_s: f1(0x60, 2), fcvt_lu_s: f1(0x60, 3), fcvt_w_d: f1(0x61, 0), fcvt_wu_d: f1(0x61, 1), fcvt_l_d: f1(0x61, 2), fcvt_lu_d: f1(0x61, 3),
  fcvt_s_w: f1(0x68, 0), fcvt_s_wu: f1(0x68, 1), fcvt_s_l: f1(0x68, 2), fcvt_s_lu: f1(0x68, 3), fcvt_d_w: f1(0x69, 0), fcvt_d_wu: f1(0x69, 1), fcvt_d_l: f1(0x69, 2), fcvt_d_lu: f1(0x69, 3),
  fmv_x_w: fx(0x70, 0, 0), fmv_x_d: fx(0x71, 0, 0), fclass_s: fx(0x70, 0, 1), fclass_d: fx(0x71, 0, 1), fmv_w_x: fx(0x78, 0, 0), fmv_d_x: fx(0x79, 0, 0),
  /** The register number comes last. */
  csrrw: i(1, 0x73), csrrs: i(2, 0x73), csrrc: i(3, 0x73), csrrwi: i(5, 0x73), csrrsi: i(6, 0x73), csrrci: i(7, 0x73),
  add_uw: r(4, 0, 0x3b), sh1add: r(16, 2, 0x33), sh2add: r(16, 4, 0x33), sh3add: r(16, 6, 0x33), sh1add_uw: r(16, 2, 0x3b), sh2add_uw: r(16, 4, 0x3b), sh3add_uw: r(16, 6, 0x3b), slli_uw: sh(2, 1, 0x1b),
  andn: r(32, 7, 0x33), orn: r(32, 6, 0x33), xnor: r(32, 4, 0x33), max: r(5, 6, 0x33), maxu: r(5, 7, 0x33), min: r(5, 4, 0x33), minu: r(5, 5, 0x33),
  rol: r(0x30, 1, 0x33), ror: r(0x30, 5, 0x33), rolw: r(0x30, 1, 0x3b), rorw: r(0x30, 5, 0x3b), rori: sh(0x18, 5, 0x13), roriw: sh(0x18, 5, 0x1b),
  clz: (d: number, a: number): number => i(1, 0x13)(d, a, 0x600), ctz: (d: number, a: number): number => i(1, 0x13)(d, a, 0x601), cpop: (d: number, a: number): number => i(1, 0x13)(d, a, 0x602),
  clzw: (d: number, a: number): number => i(1, 0x1b)(d, a, 0x600), ctzw: (d: number, a: number): number => i(1, 0x1b)(d, a, 0x601), cpopw: (d: number, a: number): number => i(1, 0x1b)(d, a, 0x602),
  sext_b: (d: number, a: number): number => i(1, 0x13)(d, a, 0x604), sext_h: (d: number, a: number): number => i(1, 0x13)(d, a, 0x605), zext_h: (d: number, a: number): number => r(4, 4, 0x3b)(d, a, 0),
  orc_b: (d: number, a: number): number => i(5, 0x13)(d, a, 0x287), rev8: (d: number, a: number): number => i(5, 0x13)(d, a, 0x6b8),
  bclr: r(0x24, 1, 0x33), bext: r(0x24, 5, 0x33), binv: r(0x34, 1, 0x33), bset: r(0x14, 1, 0x33), bclri: sh(0x12, 1, 0x13), bexti: sh(0x12, 5, 0x13), binvi: sh(0x1a, 1, 0x13), bseti: sh(0x0a, 1, 0x13),
  czero_eqz: r(7, 5, 0x33), czero_nez: r(7, 7, 0x33),
} satisfies Record<OpName, (...args: never[]) => number>;

/** Instructions that load any 64-bit constant. Clobbers nothing but `d`. */
export function li(d: number, value: bigint | number): number[] {
  const v = BigInt.asIntN(64, BigInt(value));
  const low = BigInt.asIntN(12, v);
  if (v === low) return [asm.addi(d, 0, Number(v))];
  if (v >= -0x80000000n && v < 0x7ffff800n) return [asm.lui(d, Number((v - low) & 0xffffffffn)), asm.addiw(d, d, Number(low))];
  return [...li(d, (v - low) >> 12n), asm.slli(d, d, 12), asm.addi(d, d, Number(low))];
}

export const ZERO = 0, RA = 1, SP = 2, GP = 3, TP = 4, T0 = 5, T1 = 6, T2 = 7, S0 = 8, S1 = 9;
export const A0 = 10, A1 = 11, A2 = 12, A3 = 13, A4 = 14, A5 = 15, A6 = 16, A7 = 17;
