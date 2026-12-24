/** Decoder for RV64GC with Zba, Zbb, Zbs, Zicond, Zicsr and Zifencei. */
import { CSR_CYCLE, CSR_FCSR, CSR_FFLAGS, CSR_FRM, CSR_INSTRET, CSR_TIME, Op, OP_INFO, type OpName, RM_DYNAMIC } from './ops.ts';

export interface Insn {
  /** Index into OP_INFO. */
  op: number;
  rd: number;
  /** For the immediate CSR forms this is the 5-bit value. */
  rs1: number;
  rs2: number;
  rs3: number;
  /** Sign extended. For lui and auipc already shifted. For CSR instructions the register number. */
  imm: number;
  rm: number;
  length: 2 | 4;
}

const insn = (name: OpName, length: 2 | 4, rd: number, rs1: number, rs2: number, imm: number, rm = 0, rs3 = 0): Insn => ({ op: Op[name], rd, rs1, rs2, rs3, imm, rm, length });
const illegal = (length: 2 | 4): Insn => insn('illegal', length, 0, 0, 0, 0);

const LOADS: (OpName | undefined)[] = ['lb', 'lh', 'lw', 'ld', 'lbu', 'lhu', 'lwu', undefined];
const STORES: (OpName | undefined)[] = ['sb', 'sh', 'sw', 'sd'];
const BRANCHES: (OpName | undefined)[] = ['beq', 'bne', undefined, undefined, 'blt', 'bge', 'bltu', 'bgeu'];
const CSRS: (OpName | undefined)[] = [undefined, 'csrrw', 'csrrs', 'csrrc', undefined, 'csrrwi', 'csrrsi', 'csrrci'];
const AMOS: Partial<Record<number, string>> = { 0: 'amoadd', 1: 'amoswap', 2: 'lr', 3: 'sc', 4: 'amoxor', 8: 'amoor', 12: 'amoand', 16: 'amomin', 20: 'amomax', 24: 'amominu', 28: 'amomaxu' };

/** Register-register instructions by funct7 << 3 | funct3. */
const OP: Partial<Record<number, OpName>> = {};
const OP_32: Partial<Record<number, OpName>> = {};
const group = (table: Partial<Record<number, OpName>>, funct7: number, names: (OpName | undefined)[]): void => {
  names.forEach((name, funct3) => {
    if (name) table[(funct7 << 3) | funct3] = name;
  });
};
group(OP, 0x00, ['add', 'sll', 'slt', 'sltu', 'xor', 'srl', 'or', 'and']);
group(OP, 0x20, ['sub', undefined, undefined, undefined, 'xnor', 'sra', 'orn', 'andn']);
group(OP, 0x01, ['mul', 'mulh', 'mulhsu', 'mulhu', 'div', 'divu', 'rem', 'remu']);
group(OP, 0x10, [undefined, undefined, 'sh1add', undefined, 'sh2add', undefined, 'sh3add']);
group(OP, 0x05, [undefined, undefined, undefined, undefined, 'min', 'minu', 'max', 'maxu']);
group(OP, 0x30, [undefined, 'rol', undefined, undefined, undefined, 'ror']);
group(OP, 0x24, [undefined, 'bclr', undefined, undefined, undefined, 'bext']);
group(OP, 0x34, [undefined, 'binv']);
group(OP, 0x14, [undefined, 'bset']);
group(OP, 0x07, [undefined, undefined, undefined, undefined, undefined, 'czero_eqz', undefined, 'czero_nez']);
group(OP_32, 0x00, ['addw', 'sllw', undefined, undefined, undefined, 'srlw']);
group(OP_32, 0x20, ['subw', undefined, undefined, undefined, undefined, 'sraw']);
group(OP_32, 0x01, ['mulw', undefined, undefined, undefined, 'divw', 'divuw', 'remw', 'remuw']);
group(OP_32, 0x04, ['add_uw']);
group(OP_32, 0x10, [undefined, undefined, 'sh1add_uw', undefined, 'sh2add_uw', undefined, 'sh3add_uw']);
group(OP_32, 0x30, [undefined, 'rolw', undefined, undefined, undefined, 'rorw']);

/** Decodes the instruction in the low bits of `w`. Compressed ones only look at the low 16. */
export function decode(w: number): Insn {
  return (w & 3) === 3 ? decode32(w) : decode16(w & 0xffff);
}

function decode32(w: number): Insn {
  const rd = (w >>> 7) & 31;
  const rs1 = (w >>> 15) & 31;
  const rs2 = (w >>> 20) & 31;
  const funct3 = (w >>> 12) & 7;
  const funct7 = w >>> 25;
  const immI = w >> 20;
  const known = (name: OpName | undefined, imm = 0, r2 = rs2): Insn => (name ? insn(name, 4, rd, rs1, r2, imm) : illegal(4));
  switch (w & 0x7f) {
    case 0x37:
      return insn('lui', 4, rd, 0, 0, w & ~0xfff);
    case 0x17:
      return insn('auipc', 4, rd, 0, 0, w & ~0xfff);
    case 0x6f:
      return insn('jal', 4, rd, 0, 0, ((w >> 31) << 20) | (w & 0xff000) | (((w >>> 20) & 1) << 11) | (((w >>> 21) & 0x3ff) << 1));
    case 0x67:
      return funct3 === 0 ? insn('jalr', 4, rd, rs1, 0, immI) : illegal(4);
    case 0x63: {
      const name = BRANCHES[funct3];
      return name ? insn(name, 4, 0, rs1, rs2, ((w >> 31) << 12) | (((w >>> 7) & 1) << 11) | (((w >>> 25) & 0x3f) << 5) | (((w >>> 8) & 15) << 1)) : illegal(4);
    }
    case 0x03:
      return known(LOADS[funct3], immI, 0);
    case 0x23: {
      const name = STORES[funct3];
      return name ? insn(name, 4, 0, rs1, rs2, ((w >> 25) << 5) | rd) : illegal(4);
    }
    case 0x13:
      return known(decodeImmediate(w, funct3), funct3 === 1 || funct3 === 5 ? (w >>> 20) & 63 : immI, 0);
    case 0x1b:
      return known(decodeImmediate32(w, funct3), funct3 === 0 ? immI : (w >>> 20) & 63, 0);
    case 0x33:
      return known(OP[(funct7 << 3) | funct3]);
    case 0x3b:
      if (funct7 === 4 && funct3 === 4) return rs2 === 0 ? known('zext_h') : illegal(4);
      return known(OP_32[(funct7 << 3) | funct3]);
    case 0x0f:
      return funct3 === 0 ? insn('fence', 4, 0, 0, 0, 0) : funct3 === 1 ? insn('fence_i', 4, 0, 0, 0, 0) : illegal(4);
    case 0x73:
      return decodeSystem(w, funct3, rd, rs1);
    case 0x2f: {
      const name = AMOS[funct7 >>> 2];
      if (!name || (funct3 !== 2 && funct3 !== 3) || (name === 'lr' && rs2 !== 0)) return illegal(4);
      return known(`${name}_${funct3 === 2 ? 'w' : 'd'}` as OpName);
    }
    case 0x07:
      return funct3 === 2 ? known('flw', immI, 0) : funct3 === 3 ? known('fld', immI, 0) : illegal(4);
    case 0x27: {
      const imm = ((w >> 25) << 5) | rd;
      return funct3 === 2 ? insn('fsw', 4, 0, rs1, rs2, imm) : funct3 === 3 ? insn('fsd', 4, 0, rs1, rs2, imm) : illegal(4);
    }
    case 0x43:
      return fused(w, 'fmadd', rd, rs1, rs2, funct3);
    case 0x47:
      return fused(w, 'fmsub', rd, rs1, rs2, funct3);
    case 0x4b:
      return fused(w, 'fnmsub', rd, rs1, rs2, funct3);
    case 0x4f:
      return fused(w, 'fnmadd', rd, rs1, rs2, funct3);
    case 0x53:
      return decodeFloat(funct7, funct3, rd, rs1, rs2);
  }
  return illegal(4);
}

function decodeImmediate(w: number, funct3: number): OpName | undefined {
  switch (funct3) {
    case 0:
      return 'addi';
    case 2:
      return 'slti';
    case 3:
      return 'sltiu';
    case 4:
      return 'xori';
    case 6:
      return 'ori';
    case 7:
      return 'andi';
  }
  const imm12 = w >>> 20;
  const funct6 = w >>> 26;
  if (funct3 === 1) {
    switch (funct6) {
      case 0x00:
        return 'slli';
      case 0x12:
        return 'bclri';
      case 0x1a:
        return 'binvi';
      case 0x0a:
        return 'bseti';
      case 0x18:
        return ({ 0x600: 'clz', 0x601: 'ctz', 0x602: 'cpop', 0x604: 'sext_b', 0x605: 'sext_h' } as Partial<Record<number, OpName>>)[imm12];
    }
    return undefined;
  }
  switch (funct6) {
    case 0x00:
      return 'srli';
    case 0x10:
      return 'srai';
    case 0x12:
      return 'bexti';
    case 0x18:
      return 'rori';
  }
  return imm12 === 0x287 ? 'orc_b' : imm12 === 0x6b8 ? 'rev8' : undefined;
}

function decodeImmediate32(w: number, funct3: number): OpName | undefined {
  const funct7 = w >>> 25;
  if (funct3 === 0) return 'addiw';
  if (funct3 === 1) {
    if (funct7 === 0) return 'slliw';
    if (funct7 >>> 1 === 2) return 'slli_uw';
    return ({ 0x600: 'clzw', 0x601: 'ctzw', 0x602: 'cpopw' } as Partial<Record<number, OpName>>)[w >>> 20];
  }
  if (funct3 === 5) return funct7 === 0 ? 'srliw' : funct7 === 0x20 ? 'sraiw' : funct7 === 0x30 ? 'roriw' : undefined;
  return undefined;
}

function decodeSystem(w: number, funct3: number, rd: number, rs1: number): Insn {
  if (w === 0x73) return insn('ecall', 4, 0, 0, 0, 0);
  if (w === 0x100073) return insn('ebreak', 4, 0, 0, 0, 0);
  const name = CSRS[funct3];
  const csr = w >>> 20;
  if (!name) return illegal(4);
  if (csr === CSR_FFLAGS || csr === CSR_FRM || csr === CSR_FCSR) return insn(name, 4, rd, rs1, 0, csr);
  if (csr === CSR_CYCLE || csr === CSR_TIME || csr === CSR_INSTRET) {
    // Read-only: only the set and clear forms with nothing to change are allowed.
    const writes = (funct3 & 3) === 1 || rs1 !== 0;
    return writes ? illegal(4) : insn(name, 4, rd, rs1, 0, csr);
  }
  return illegal(4);
}

const validRm = (rm: number): boolean => rm <= 4 || rm === RM_DYNAMIC;

function fused(w: number, name: string, rd: number, rs1: number, rs2: number, rm: number): Insn {
  const fmt = (w >>> 25) & 3;
  if (fmt > 1 || !validRm(rm)) return illegal(4);
  return insn(`${name}_${fmt ? 'd' : 's'}` as OpName, 4, rd, rs1, rs2, 0, rm, w >>> 27);
}

const FLOAT_ROUNDED: Partial<Record<number, string>> = { 0: 'fadd', 1: 'fsub', 2: 'fmul', 3: 'fdiv' };
const INT_FORMATS = ['w', 'wu', 'l', 'lu'];

function decodeFloat(funct7: number, funct3: number, rd: number, rs1: number, rs2: number): Insn {
  const fmt = funct7 & 3;
  if (fmt > 1) return illegal(4);
  const s = fmt ? 'd' : 's';
  const rounded = (name: string, r2 = rs2): Insn => (validRm(funct3) ? insn(name as OpName, 4, rd, rs1, r2, 0, funct3) : illegal(4));
  const exact = (names: readonly string[], r2 = rs2): Insn => (names[funct3] ? insn(`${names[funct3]}_${s}` as OpName, 4, rd, rs1, r2, 0) : illegal(4));
  const group = funct7 >>> 2;
  if (FLOAT_ROUNDED[group]) return rounded(`${FLOAT_ROUNDED[group]}_${s}`);
  switch (group) {
    case 0x0b:
      return rs2 === 0 ? rounded(`fsqrt_${s}`, 0) : illegal(4);
    case 0x04:
      return exact(['fsgnj', 'fsgnjn', 'fsgnjx']);
    case 0x05:
      return exact(['fmin', 'fmax']);
    case 0x14:
      return exact(['fle', 'flt', 'feq']);
    case 0x08:
      if (rs2 > 1 || rs2 === fmt) return illegal(4);
      return rounded(fmt ? 'fcvt_d_s' : 'fcvt_s_d', 0);
    case 0x18:
      return rs2 < 4 ? rounded(`fcvt_${INT_FORMATS[rs2]}_${s}`, 0) : illegal(4);
    case 0x1a:
      return rs2 < 4 ? rounded(`fcvt_${s}_${INT_FORMATS[rs2]}`, 0) : illegal(4);
    case 0x1c:
      if (rs2 !== 0) return illegal(4);
      if (funct3 === 0) return insn(fmt ? 'fmv_x_d' : 'fmv_x_w', 4, rd, rs1, 0, 0);
      if (funct3 === 1) return insn(fmt ? 'fclass_d' : 'fclass_s', 4, rd, rs1, 0, 0);
      return illegal(4);
    case 0x1e:
      if (rs2 !== 0 || funct3 !== 0) return illegal(4);
      return insn(fmt ? 'fmv_d_x' : 'fmv_w_x', 4, rd, rs1, 0, 0);
  }
  return illegal(4);
}

/** `count` bits of `w` starting at `from`, moved to bit `to`. */
const bits = (w: number, from: number, count: number, to: number): number => ((w >>> from) & ((1 << count) - 1)) << to;
const signed = (v: number, width: number): number => (v << (32 - width)) >> (32 - width);

function decode16(w: number): Insn {
  const funct3 = w >>> 13;
  const rd = (w >>> 7) & 31;
  const rs2 = (w >>> 2) & 31;
  /** The 3-bit register fields reach x8..x15. */
  const low = 8 + ((w >>> 2) & 7);
  const high = 8 + ((w >>> 7) & 7);
  const imm6 = signed(bits(w, 12, 1, 5) | bits(w, 2, 5, 0), 6);
  const shamt = imm6 & 63;
  const make = (name: OpName, d: number, r1: number, r2: number, imm: number): Insn => insn(name, 2, d, r1, r2, imm);

  switch (((w & 3) << 3) | funct3) {
    case 0: {
      const imm = bits(w, 11, 2, 4) | bits(w, 7, 4, 6) | bits(w, 6, 1, 2) | bits(w, 5, 1, 3);
      return imm ? make('addi', low, 2, 0, imm) : illegal(2);
    }
    case 1:
    case 3: {
      const imm = bits(w, 10, 3, 3) | bits(w, 5, 2, 6);
      return make(funct3 === 1 ? 'fld' : 'ld', low, high, 0, imm);
    }
    case 2:
      return make('lw', low, high, 0, bits(w, 10, 3, 3) | bits(w, 6, 1, 2) | bits(w, 5, 1, 6));
    case 5:
    case 7:
      return make(funct3 === 5 ? 'fsd' : 'sd', 0, high, low, bits(w, 10, 3, 3) | bits(w, 5, 2, 6));
    case 6:
      return make('sw', 0, high, low, bits(w, 10, 3, 3) | bits(w, 6, 1, 2) | bits(w, 5, 1, 6));
    case 8:
      return make('addi', rd, rd, 0, imm6);
    case 9:
      return rd ? make('addiw', rd, rd, 0, imm6) : illegal(2);
    case 10:
      return make('addi', rd, 0, 0, imm6);
    case 11: {
      if (rd === 2) {
        const imm = signed(bits(w, 12, 1, 9) | bits(w, 6, 1, 4) | bits(w, 5, 1, 6) | bits(w, 3, 2, 7) | bits(w, 2, 1, 5), 10);
        return imm ? make('addi', 2, 2, 0, imm) : illegal(2);
      }
      return imm6 ? make('lui', rd, 0, 0, imm6 << 12) : illegal(2);
    }
    case 12:
      switch ((w >>> 10) & 3) {
        case 0:
          return make('srli', high, high, 0, shamt);
        case 1:
          return make('srai', high, high, 0, shamt);
        case 2:
          return make('andi', high, high, 0, imm6);
      }
      {
        const name = (['sub', 'xor', 'or', 'and', 'subw', 'addw'] as const)[bits(w, 12, 1, 2) | bits(w, 5, 2, 0)];
        return name ? make(name, high, high, low, 0) : illegal(2);
      }
    case 13:
      return make('jal', 0, 0, 0, signed(bits(w, 12, 1, 11) | bits(w, 11, 1, 4) | bits(w, 9, 2, 8) | bits(w, 8, 1, 10) | bits(w, 7, 1, 6) | bits(w, 6, 1, 7) | bits(w, 3, 3, 1) | bits(w, 2, 1, 5), 12));
    case 14:
    case 15: {
      const imm = signed(bits(w, 12, 1, 8) | bits(w, 10, 2, 3) | bits(w, 5, 2, 6) | bits(w, 3, 2, 1) | bits(w, 2, 1, 5), 9);
      return make(funct3 === 6 ? 'beq' : 'bne', 0, high, 0, imm);
    }
    case 16:
      return make('slli', rd, rd, 0, shamt);
    case 17:
      return make('fld', rd, 2, 0, bits(w, 12, 1, 5) | bits(w, 5, 2, 3) | bits(w, 2, 3, 6));
    case 18:
      return rd ? make('lw', rd, 2, 0, bits(w, 12, 1, 5) | bits(w, 4, 3, 2) | bits(w, 2, 2, 6)) : illegal(2);
    case 19:
      return rd ? make('ld', rd, 2, 0, bits(w, 12, 1, 5) | bits(w, 5, 2, 3) | bits(w, 2, 3, 6)) : illegal(2);
    case 20:
      if (w & 0x1000) {
        if (rs2) return make('add', rd, rd, rs2, 0);
        return rd ? make('jalr', 1, rd, 0, 0) : make('ebreak', 0, 0, 0, 0);
      }
      if (rs2) return make('add', rd, 0, rs2, 0);
      return rd ? make('jalr', 0, rd, 0, 0) : illegal(2);
    case 21:
      return make('fsd', 0, 2, rs2, bits(w, 10, 3, 3) | bits(w, 7, 3, 6));
    case 22:
      return make('sw', 0, 2, rs2, bits(w, 9, 4, 2) | bits(w, 7, 2, 6));
    case 23:
      return make('sd', 0, 2, rs2, bits(w, 10, 3, 3) | bits(w, 7, 3, 6));
  }
  return illegal(2);
}

const X_NAMES = 'zero ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 a6 a7 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 t3 t4 t5 t6'.split(' ');
const F_NAMES = 'ft0 ft1 ft2 ft3 ft4 ft5 ft6 ft7 fs0 fs1 fa0 fa1 fa2 fa3 fa4 fa5 fa6 fa7 fs2 fs3 fs4 fs5 fs6 fs7 fs8 fs9 fs10 fs11 ft8 ft9 ft10 ft11'.split(' ');
const RM_NAMES = ['rne', 'rtz', 'rdn', 'rup', 'rmm', '', '', ''];
const CSR_NAMES: Partial<Record<number, string>> = { [CSR_FFLAGS]: 'fflags', [CSR_FRM]: 'frm', [CSR_FCSR]: 'fcsr', [CSR_CYCLE]: 'cycle', [CSR_TIME]: 'time', [CSR_INSTRET]: 'instret' };

/** Text of an instruction in the usual assembler syntax, without aliases. `pc` turns offsets into addresses. */
export function disassemble(i: Insn, pc?: number): string {
  const info = OP_INFO[i.op]!;
  const name = info.name.replaceAll('_', '.');
  const reg = (file: string | undefined, n: number): string => (file === 'f' ? F_NAMES : X_NAMES)[n]!;
  const target = pc === undefined ? `${i.imm}` : `0x${(pc + i.imm).toString(16)}`;
  const parts: string[] = [];
  const base = `${i.imm}(${X_NAMES[i.rs1]})`;
  switch (info.kind) {
    case 'load':
      return `${name} ${reg(info.regs[0], i.rd)}, ${base}`;
    case 'store':
      return `${name} ${reg(info.regs[2], i.rs2)}, ${base}`;
    case 'jump':
      return info.name === 'jal' ? `jal ${X_NAMES[i.rd]}, ${target}` : `jalr ${X_NAMES[i.rd]}, ${base}`;
    case 'branch':
      return `${name} ${X_NAMES[i.rs1]}, ${X_NAMES[i.rs2]}, ${target}`;
    case 'atomic':
      return `${name} ${X_NAMES[i.rd]}, ${info.regs[2] === 'x' ? `${X_NAMES[i.rs2]}, ` : ''}(${X_NAMES[i.rs1]})`;
    case 'csr':
      return `${name} ${X_NAMES[i.rd]}, ${CSR_NAMES[i.imm]}, ${info.regs[1] === 'x' ? X_NAMES[i.rs1] : i.rs1}`;
  }
  [i.rd, i.rs1, i.rs2, i.rs3].forEach((n, at) => {
    if (info.regs[at] !== '-') parts.push(reg(info.regs[at], n));
  });
  if (info.imm) parts.push(info.name === 'lui' || info.name === 'auipc' ? `0x${(i.imm >>> 12).toString(16)}` : `${i.imm}`);
  if (info.rm && RM_NAMES[i.rm]) parts.push(RM_NAMES[i.rm]!);
  return parts.length ? `${name} ${parts.join(', ')}` : name;
}
