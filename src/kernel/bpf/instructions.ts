/**
 * The BPF instruction set, from "BPF Instruction Set Architecture" (RFC 9669).
 * Decoding, arithmetic for the checker and the runner, and text for the log.
 */
import { EINVAL } from '../errno.ts';

// Classes, the low three bits of the opcode.
export const LD = 0;
export const LDX = 1;
export const ST = 2;
export const STX = 3;
export const ALU = 4;
export const JMP = 5;
export const JMP32 = 6;
export const ALU64 = 7;

/** The second operand is a register instead of the constant. */
export const FROM_REG = 8;

// Arithmetic, the high four bits.
export const ADD = 0;
export const SUB = 1;
export const MUL = 2;
export const DIV = 3;
export const OR = 4;
export const AND = 5;
export const LSH = 6;
export const RSH = 7;
export const NEG = 8;
export const MOD = 9;
export const XOR = 10;
export const MOV = 11;
export const ARSH = 12;
export const END = 13;

// Jumps, the high four bits.
export const JA = 0;
export const JEQ = 1;
export const JGT = 2;
export const JGE = 3;
export const JSET = 4;
export const JNE = 5;
export const JSGT = 6;
export const JSGE = 7;
export const CALL = 8;
export const EXIT = 9;
export const JLT = 10;
export const JLE = 11;
export const JSLT = 12;
export const JSLE = 13;

// Modes of loads and stores, bits 5 to 7.
export const IMM = 0;
export const ABS = 1;
export const IND = 2;
export const MEM = 3;
export const MEMSX = 4;
export const ATOMIC = 6;

export const LD_IMM64 = 0x18;

// The source register of LD_IMM64 says what the constant means.
export const MAP_FD = 1;
export const MAP_VALUE = 2;
export const FUNCTION = 4;
export const MAP_IDX = 5;
export const MAP_IDX_VALUE = 6;

// The source register of CALL.
export const CALL_HELPER = 0;
export const CALL_LOCAL = 1;

// Atomic operations, in the constant.
export const FETCH = 1;
export const XCHG = 0xe1;
export const CMPXCHG = 0xf1;
export const LOAD_ACQ = 0x100;
export const STORE_REL = 0x110;

export const FRAME = 10;
export const STACK_SIZE = 512;

/** Bytes that a load or store moves. */
export const sizeOf = (op: number): number => [4, 2, 1, 8][(op >> 3) & 3]!;

export class Code {
  readonly raw: Uint8Array;
  readonly length: number;
  readonly op: Uint8Array;
  readonly dst: Uint8Array;
  readonly src: Uint8Array;
  readonly off: Int16Array;
  readonly imm: Int32Array;

  constructor(raw: Uint8Array) {
    const n = raw.length >>> 3;
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    this.raw = raw;
    this.length = n;
    this.op = new Uint8Array(n);
    this.dst = new Uint8Array(n);
    this.src = new Uint8Array(n);
    this.off = new Int16Array(n);
    this.imm = new Int32Array(n);
    for (let i = 0; i < n; i++) {
      this.op[i] = raw[i * 8]!;
      this.dst[i] = raw[i * 8 + 1]! & 15;
      this.src[i] = raw[i * 8 + 1]! >> 4;
      this.off[i] = dv.getInt16(i * 8 + 2, true);
      this.imm[i] = dv.getInt32(i * 8 + 4, true);
    }
  }
  /** Loads of 64-bit constants take two places. */
  width(i: number): number {
    return this.op[i] === LD_IMM64 ? 2 : 1;
  }
  /** Where a jump goes. */
  target(i: number): number {
    return i + 1 + (this.op[i] === (JMP32 | (JA << 4)) ? this.imm[i]! : this.off[i]!);
  }
  constant(i: number): bigint {
    return (BigInt(this.imm[i + 1]! >>> 0) << 32n) | BigInt(this.imm[i]! >>> 0);
  }
  isLocalCall(i: number): boolean {
    return this.op[i] === (JMP | (CALL << 4)) && this.src[i] === CALL_LOCAL;
  }
}

const cut = (v: bigint, bits: number): bigint => BigInt.asUintN(bits, v);
const signed = (v: bigint, bits: number): bigint => BigInt.asIntN(bits, v);

/** One step of arithmetic on operands without a sign that are `bits` wide. `off` is the offset field. */
export function compute(op: number, a: bigint, b: bigint, bits: 32 | 64, off: number): bigint {
  const by = b & BigInt(bits - 1);
  switch (op) {
    case ADD:
      return cut(a + b, bits);
    case SUB:
      return cut(a - b, bits);
    case MUL:
      return cut(a * b, bits);
    case DIV:
      if (b === 0n) return 0n;
      return off === 1 ? cut(signed(a, bits) / signed(b, bits), bits) : a / b;
    case MOD:
      if (b === 0n) return a;
      return off === 1 ? cut(signed(a, bits) % signed(b, bits), bits) : a % b;
    case OR:
      return a | b;
    case AND:
      return a & b;
    case XOR:
      return a ^ b;
    case LSH:
      return cut(a << by, bits);
    case RSH:
      return a >> by;
    case ARSH:
      return cut(signed(a, bits) >> by, bits);
    case NEG:
      return cut(-a, bits);
    case MOV:
      return off === 0 ? b : cut(signed(b, off), bits);
    default:
      throw new Error(`no arithmetic ${op}`);
  }
}

/** Byte swaps. Registers are little-endian, so "to little-endian" only cuts off. */
export function swap(a: bigint, bits: number, reverse: boolean): bigint {
  if (!reverse) return cut(a, bits);
  let out = 0n;
  for (let i = 0; i < bits; i += 8) out = (out << 8n) | ((a >> BigInt(i)) & 255n);
  return out;
}
export const reverses = (op: number): boolean => (op & 7) === ALU64 || (op & FROM_REG) !== 0;

export function compare(op: number, a: bigint, b: bigint, bits: 32 | 64): boolean {
  switch (op) {
    case JEQ:
      return a === b;
    case JNE:
      return a !== b;
    case JGT:
      return a > b;
    case JGE:
      return a >= b;
    case JLT:
      return a < b;
    case JLE:
      return a <= b;
    case JSET:
      return (a & b) !== 0n;
    case JSGT:
      return signed(a, bits) > signed(b, bits);
    case JSGE:
      return signed(a, bits) >= signed(b, bits);
    case JSLT:
      return signed(a, bits) < signed(b, bits);
    case JSLE:
      return signed(a, bits) <= signed(b, bits);
    default:
      throw new Error(`no comparison ${op}`);
  }
}

// ---- rules for single instructions

/** Says what is wrong with an instruction by itself, or null. The first word is part of the message. */
export function malformed(code: Code, i: number): string | null {
  const op = code.op[i]!;
  const [dst, src, off, imm] = [code.dst[i]!, code.src[i]!, code.off[i]!, code.imm[i]!];
  const high = op >> 4;
  const mode = op >> 5;
  const unknown = `unknown opcode ${op.toString(16).padStart(2, '0')}`;
  const reserved = (name: string): string => `BPF_${name} uses reserved fields`;
  if (dst > FRAME) return `R${dst} is invalid`;
  if (src > FRAME) return `R${src} is invalid`;
  switch (op & 7) {
    case ALU:
    case ALU64: {
      const byReg = (op & FROM_REG) !== 0;
      if (high > END) return unknown;
      if (high === END) return src !== 0 || off !== 0 || ![16, 32, 64].includes(imm) || ((op & 7) === ALU64 && byReg) ? reserved('END') : null;
      if (high === NEG) return byReg || src !== 0 || off !== 0 || imm !== 0 ? reserved('NEG') : null;
      if (high === MOV) {
        const widths = (op & 7) === ALU64 ? [0, 8, 16, 32] : [0, 8, 16];
        return byReg ? (imm !== 0 || !widths.includes(off) ? reserved('MOV') : null) : src !== 0 || off !== 0 ? reserved('MOV') : null;
      }
      const signs = high === DIV || high === MOD ? 1 : 0;
      if (byReg ? imm !== 0 : src !== 0) return reserved('ALU');
      if (off < 0 || off > signs) return reserved('ALU');
      if (!byReg && signs && imm === 0) return 'div by zero';
      if (!byReg && (high === LSH || high === RSH || high === ARSH)) {
        if (imm < 0 || imm >= ((op & 7) === ALU64 ? 64 : 32)) return `invalid shift ${imm}`;
      }
      return null;
    }
    case JMP:
    case JMP32: {
      const wide = (op & 7) === JMP;
      if (high === JA) {
        if (op & FROM_REG) return unknown;
        return dst !== 0 || src !== 0 || (wide ? imm !== 0 : off !== 0) ? reserved('JA') : null;
      }
      if (high === CALL) {
        if (!wide || op & FROM_REG) return unknown;
        return dst !== 0 || src > 2 || (src !== 2 && off !== 0) ? reserved('CALL') : null;
      }
      if (high === EXIT) {
        if (!wide || op & FROM_REG) return unknown;
        return dst !== 0 || src !== 0 || off !== 0 || imm !== 0 ? reserved('EXIT') : null;
      }
      if (high > JSLE) return unknown;
      return (op & FROM_REG ? imm !== 0 : src !== 0) ? 'BPF_JMP/JMP32 uses reserved fields' : null;
    }
    case LD:
      if (op === LD_IMM64) {
        if (i + 1 >= code.length || code.op[i + 1] !== 0 || code.dst[i + 1] !== 0 || code.src[i + 1] !== 0 || code.off[i + 1] !== 0) return 'invalid bpf_ld_imm64 insn';
        if (off !== 0) return reserved('LD_IMM64');
        const second = src === MAP_FD || src === MAP_IDX ? code.imm[i + 1] !== 0 : false;
        return src > MAP_IDX_VALUE || second ? 'unrecognized bpf_ld_imm64 insn' : null;
      }
      if (mode !== ABS && mode !== IND) return unknown;
      if (sizeOf(op) === 8) return unknown;
      return dst !== 0 || off !== 0 || (mode === ABS && src !== 0) ? 'BPF_LD_[ABS|IND] uses reserved fields' : null;
    case LDX:
      if (mode !== MEM && !(mode === MEMSX && sizeOf(op) < 8)) return unknown;
      return imm !== 0 ? reserved('LDX') : null;
    case ST:
      if (mode !== MEM) return unknown;
      return src !== 0 ? reserved('ST') : null;
    default: {
      if (mode === MEM) return imm !== 0 ? reserved('STX') : null;
      if (mode !== ATOMIC) return unknown;
      const size = sizeOf(op);
      if (imm === LOAD_ACQ || imm === STORE_REL) return null;
      const known = [ADD << 4, OR << 4, AND << 4, XOR << 4].includes(imm & ~FETCH) || imm === XCHG || imm === CMPXCHG;
      if (!known) return `BPF_ATOMIC uses invalid atomic opcode ${(imm >>> 0).toString(16).padStart(2, '0')}`;
      return size < 4 ? 'invalid atomic operand size' : null;
    }
  }
}
export const MALFORMED = EINVAL;

// ---- text

const SIGNS = ['+=', '-=', '*=', '/=', '|=', '&=', '<<=', '>>=', '', '%=', '^=', '=', 's>>='];
const TESTS = ['', '==', '>', '>=', '&', '!=', 's>', 's>=', '', '', '<', '<=', 's<', 's<='];
const hex = (v: number): string => `0x${(v >>> 0).toString(16)}`;
const by = (n: number): string => `${n < 0 ? '' : '+'}${n}`;

export const signOf = (op: number): string => SIGNS[op]!;

/** The instruction as the log and bpftool(8) show it. `callee` names helpers. */
export function describe(code: Code, i: number, callee: (id: number) => string): string {
  const op = code.op[i]!;
  const [dst, src, off, imm] = [code.dst[i]!, code.src[i]!, code.off[i]!, code.imm[i]!];
  const high = op >> 4;
  const kind = op & 7;
  const head = `(${op.toString(16).padStart(2, '0')}) `;
  const size = sizeOf(op) * 8;
  switch (kind) {
    case ALU:
    case ALU64: {
      const r = kind === ALU ? 'w' : 'r';
      if (high === END) {
        const name = kind === ALU64 ? 'bswap' : op & FROM_REG ? 'be' : 'le';
        return `${head}r${dst} = ${name}${imm} r${dst}`;
      }
      if (high === NEG) return `${head}${r}${dst} = -${r}${dst}`;
      const cast = high === MOV && off !== 0 ? `(s${off})` : '';
      const sign = off === 1 && (high === DIV || high === MOD) ? `s${SIGNS[high]}` : SIGNS[high];
      return `${head}${r}${dst} ${sign} ${cast}${op & FROM_REG ? `${r}${src}` : imm}`;
    }
    case JMP:
    case JMP32: {
      const r = kind === JMP32 ? 'w' : 'r';
      if (high === JA) return `${head}${kind === JMP32 ? `gotol pc${by(imm)}` : `goto pc${by(off)}`}`;
      if (high === EXIT) return `${head}exit`;
      if (high === CALL) return `${head}call ${src === CALL_LOCAL ? `pc${by(imm)}` : `${callee(imm)}#${imm}`}`;
      return `${head}if ${r}${dst} ${TESTS[high]} ${op & FROM_REG ? `${r}${src}` : hex(imm)} goto pc${by(off)}`;
    }
    case LD:
      if (op === LD_IMM64) return `${head}r${dst} = 0x${code.constant(i).toString(16)}`;
      return `${head}r0 = *(u${size} *)skb[${op >> 5 === IND ? `r${src} + ` : ''}${imm}]`;
    case LDX:
      return `${head}r${dst} = *(${op >> 5 === MEMSX ? 's' : 'u'}${size} *)(r${src} ${by(off)})`;
    case ST:
      return `${head}*(u${size} *)(r${dst} ${by(off)}) = ${imm}`;
    default: {
      const place = `*(u${size} *)(r${dst} ${by(off)})`;
      const w = size === 64 ? 'r' : 'w';
      if (op >> 5 === MEM) return `${head}${place} = r${src}`;
      if (imm === LOAD_ACQ) return `${head}r${dst} = load_acquire((u${size} *)(r${src} ${by(off)}))`;
      if (imm === STORE_REL) return `${head}store_release((u${size} *)(r${dst} ${by(off)}), r${src})`;
      const at = `(u${size} *)(r${dst} ${by(off)})`;
      const wide = size === 64 ? '64' : '';
      if (imm === CMPXCHG) return `${head}r0 = atomic${wide}_cmpxchg(${at}, r0, r${src})`;
      if (imm === XCHG) return `${head}r${src} = atomic${wide}_xchg(${at}, r${src})`;
      const name = { [ADD]: 'add', [OR]: 'or', [AND]: 'and', [XOR]: 'xor' }[(imm & ~FETCH) >> 4];
      if (imm & FETCH) return `${head}r${src} = atomic${wide}_fetch_${name}(${at}, r${src})`;
      return `${head}lock ${place} ${SIGNS[(imm & ~FETCH) >> 4]} ${w}${src}`;
    }
  }
}
