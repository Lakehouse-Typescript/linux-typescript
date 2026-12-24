/**
 * The instructions the processor knows, one row each.
 *
 * `regs` names the register files of rd, rs1, rs2 and rs3: x for integer,
 * f for floating point, - for unused. `imm` marks instructions with an
 * immediate. `kind` groups instructions that the interpreter and the compiler
 * have to treat alike.
 */

export type Kind =
  /** Computes rd from its operands and nothing else. */
  | 'alu'
  | 'load'
  | 'store'
  | 'branch'
  | 'jump'
  | 'atomic'
  /** Floating point whose result does not depend on rounding or flags. */
  | 'fmove'
  /** Floating point that rounds or raises flags. */
  | 'farith'
  | 'csr'
  /** ecall, ebreak, fence.i and illegal instructions. */
  | 'system'
  | 'nop';

interface Row {
  readonly name: string;
  readonly kind: Kind;
  readonly regs: string;
  readonly imm?: true;
  /** Has a rounding mode field. */
  readonly rm?: true;
}

const rows = <const N extends string>(names: readonly N[], kind: Kind, regs: string, extra: { imm?: true; rm?: true } = {}): (Row & { name: N })[] => names.map((name) => ({ name, kind, regs, ...extra }));
const imm = { imm: true } as const;
const rm = { rm: true } as const;

const TABLE = [
  ...rows(['illegal', 'ecall', 'ebreak', 'fence_i'], 'system', '----'),
  ...rows(['fence'], 'nop', '----'),
  ...rows(['lui', 'auipc'], 'alu', 'x---', imm),
  ...rows(['jal'], 'jump', 'x---', imm),
  ...rows(['jalr'], 'jump', 'xx--', imm),
  ...rows(['beq', 'bne', 'blt', 'bge', 'bltu', 'bgeu'], 'branch', '-xx-', imm),
  ...rows(['lb', 'lh', 'lw', 'ld', 'lbu', 'lhu', 'lwu'], 'load', 'xx--', imm),
  ...rows(['sb', 'sh', 'sw', 'sd'], 'store', '-xx-', imm),
  ...rows(['addi', 'slti', 'sltiu', 'xori', 'ori', 'andi', 'slli', 'srli', 'srai', 'addiw', 'slliw', 'srliw', 'sraiw'], 'alu', 'xx--', imm),
  ...rows(['add', 'sub', 'sll', 'slt', 'sltu', 'xor', 'srl', 'sra', 'or', 'and', 'addw', 'subw', 'sllw', 'srlw', 'sraw'], 'alu', 'xxx-'),
  // M
  ...rows(['mul', 'mulh', 'mulhsu', 'mulhu', 'div', 'divu', 'rem', 'remu', 'mulw', 'divw', 'divuw', 'remw', 'remuw'], 'alu', 'xxx-'),
  // A
  ...rows(['lr_w', 'lr_d'], 'atomic', 'xx--'),
  ...rows(['sc_w', 'sc_d'], 'atomic', 'xxx-'),
  ...rows(['amoswap_w', 'amoadd_w', 'amoxor_w', 'amoand_w', 'amoor_w', 'amomin_w', 'amomax_w', 'amominu_w', 'amomaxu_w'], 'atomic', 'xxx-'),
  ...rows(['amoswap_d', 'amoadd_d', 'amoxor_d', 'amoand_d', 'amoor_d', 'amomin_d', 'amomax_d', 'amominu_d', 'amomaxu_d'], 'atomic', 'xxx-'),
  // F and D
  ...rows(['flw', 'fld'], 'load', 'fx--', imm),
  ...rows(['fsw', 'fsd'], 'store', '-xf-', imm),
  ...rows(['fmadd_s', 'fmsub_s', 'fnmsub_s', 'fnmadd_s', 'fmadd_d', 'fmsub_d', 'fnmsub_d', 'fnmadd_d'], 'farith', 'ffff', rm),
  ...rows(['fadd_s', 'fsub_s', 'fmul_s', 'fdiv_s', 'fadd_d', 'fsub_d', 'fmul_d', 'fdiv_d'], 'farith', 'fff-', rm),
  ...rows(['fsqrt_s', 'fsqrt_d', 'fcvt_s_d', 'fcvt_d_s'], 'farith', 'ff--', rm),
  ...rows(['fsgnj_s', 'fsgnjn_s', 'fsgnjx_s', 'fsgnj_d', 'fsgnjn_d', 'fsgnjx_d'], 'fmove', 'fff-'),
  ...rows(['fmin_s', 'fmax_s', 'fmin_d', 'fmax_d'], 'farith', 'fff-'),
  ...rows(['feq_s', 'flt_s', 'fle_s', 'feq_d', 'flt_d', 'fle_d'], 'farith', 'xff-'),
  ...rows(['fcvt_w_s', 'fcvt_wu_s', 'fcvt_l_s', 'fcvt_lu_s', 'fcvt_w_d', 'fcvt_wu_d', 'fcvt_l_d', 'fcvt_lu_d'], 'farith', 'xf--', rm),
  ...rows(['fcvt_s_w', 'fcvt_s_wu', 'fcvt_s_l', 'fcvt_s_lu', 'fcvt_d_w', 'fcvt_d_wu', 'fcvt_d_l', 'fcvt_d_lu'], 'farith', 'fx--', rm),
  ...rows(['fmv_x_w', 'fmv_x_d', 'fclass_s', 'fclass_d'], 'fmove', 'xf--'),
  ...rows(['fmv_w_x', 'fmv_d_x'], 'fmove', 'fx--'),
  // Zicsr. The immediate is the register number, rs1 of the i forms is a value.
  ...rows(['csrrw', 'csrrs', 'csrrc'], 'csr', 'xx--', imm),
  ...rows(['csrrwi', 'csrrsi', 'csrrci'], 'csr', 'x---', imm),
  // Zba
  ...rows(['add_uw', 'sh1add', 'sh2add', 'sh3add', 'sh1add_uw', 'sh2add_uw', 'sh3add_uw'], 'alu', 'xxx-'),
  ...rows(['slli_uw'], 'alu', 'xx--', imm),
  // Zbb
  ...rows(['andn', 'orn', 'xnor', 'max', 'maxu', 'min', 'minu', 'rol', 'ror', 'rolw', 'rorw'], 'alu', 'xxx-'),
  ...rows(['clz', 'ctz', 'cpop', 'clzw', 'ctzw', 'cpopw', 'sext_b', 'sext_h', 'zext_h', 'orc_b', 'rev8'], 'alu', 'xx--'),
  ...rows(['rori', 'roriw'], 'alu', 'xx--', imm),
  // Zbs
  ...rows(['bclr', 'bext', 'binv', 'bset'], 'alu', 'xxx-'),
  ...rows(['bclri', 'bexti', 'binvi', 'bseti'], 'alu', 'xx--', imm),
  // Zicond
  ...rows(['czero_eqz', 'czero_nez'], 'alu', 'xxx-'),
];

export type OpName = (typeof TABLE)[number]['name'];
export const OP_COUNT = TABLE.length;
export const OP_INFO: readonly (Row & { name: OpName })[] = TABLE;
/** Opcode numbers by name. */
export const Op = Object.fromEntries(TABLE.map((row, i) => [row.name, i])) as Readonly<Record<OpName, number>>;

export const CSR_FFLAGS = 0x001;
export const CSR_FRM = 0x002;
export const CSR_FCSR = 0x003;
export const CSR_CYCLE = 0xc00;
export const CSR_TIME = 0xc01;
export const CSR_INSTRET = 0xc02;

export const RM_NEAREST = 0;
export const RM_ZERO = 1;
export const RM_DOWN = 2;
export const RM_UP = 3;
/** To nearest, ties away from zero. */
export const RM_AWAY = 4;
/** Use the frm register. */
export const RM_DYNAMIC = 7;

export const FLAG_INEXACT = 1;
export const FLAG_UNDERFLOW = 2;
export const FLAG_OVERFLOW = 4;
export const FLAG_DIVZERO = 8;
export const FLAG_INVALID = 16;
