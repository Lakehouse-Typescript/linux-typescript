/**
 * Random programs that always end. They wander through a random graph of
 * blocks, read and write a few data pages around pointers that they move, and
 * go through everything the processor has: calls, computed jumps, atomics,
 * floating point, control registers and code that changes itself.
 */
import { OP_INFO, type OpName } from '../../../src/cpu/ops.ts';
import { asm, li, RA } from './asm.ts';
import type { Random } from './random.ts';

export const DATA_PAGES = 8;

/** Registers with a fixed job. The rest of x5..x15 holds data. */
export const POINTERS = [2, 3, 4];
/** Start of the data, never changed. */
export const DATA = 28;
/** Counts down in inner loops. Functions have one of their own for each level. */
const LOOP = 29;
/** Where functions of each level keep their return address, and their loop counters. */
const SAVED = [16, 17, 18, 19];
const LEVEL_LOOP = [20, 21, 22, 23];
const SCRATCH = 30;
/** Addresses within the code. */
const PLACE = 27;
/** What is left of the way the program may go. */
export const BUDGET = 31;
const ALL_VALUES = [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

export interface Program {
  /** The code, to be placed at the start of a page. */
  readonly code: Uint8Array;
  /** Offsets of instructions where a run can start. */
  readonly starts: number[];
  /** Offset of the ecall that ends it. */
  readonly end: number;
  /** Offsets of plain integer instructions, which can be exchanged for others. */
  readonly plain: number[];
}
export interface ProgramOptions {
  readonly blocks: number;
  readonly float: boolean;
  /** Sets rounding modes, or reads and writes flags as well. */
  readonly modes: 'none' | 'rounding' | 'all';
  readonly patches: boolean;
}

interface Item {
  size: number;
  readonly emit: (at: number) => number;
  /** Where the item ended up. */
  at: number;
}

const encode = asm as unknown as Record<OpName, (...args: number[]) => number>;
const ALU = OP_INFO.filter((row) => row.kind === 'alu');
const LOADS = OP_INFO.filter((row) => row.kind === 'load');
const STORES = OP_INFO.filter((row) => row.kind === 'store');
const ATOMICS = OP_INFO.filter((row) => row.kind === 'atomic');
const FLOAT = OP_INFO.filter((row) => row.kind === 'farith' || row.kind === 'fmove');
const BRANCHES = ['beq', 'bne', 'blt', 'bge', 'bltu', 'bgeu'] as const;

function randomAlu(r: Random, value: () => number, result: () => number): number {
  const { name, regs, imm } = r.pick(ALU);
  if (name === 'lui' || name === 'auipc') return encode[name](result(), r.int32() & ~0xfff);
  if (!imm) return regs[2] === '-' ? encode[name](result(), value()) : encode[name](result(), value(), value());
  const isShift = /^(sll|srl|sra|b|ror)/.test(name);
  return encode[name](result(), value(), isShift ? r.range(0, /w$/.test(name) ? 32 : 64) : r.range(-2048, 2048));
}

/** The same program with some instructions exchanged. All jumps stay where they are. */
export function variant(r: Random, program: Program): Program {
  const code = program.code.slice();
  const any = (): number => r.pick(ALL_VALUES);
  for (const at of program.plain) if (r.chance(0.3)) new DataView(code.buffer).setUint32(at, randomAlu(r, any, any), true);
  return { ...program, code };
}

export function randomProgram(r: Random, options: ProgramOptions): Program {
  /** With few registers, values are overwritten more often than used. */
  const VALUES = ALL_VALUES.slice(r.range(0, 8));
  const items: Item[] = [];
  const labels: Item[] = [];
  const add = (size: number, emit: (at: number) => number): Item => {
    const item = { size, emit, at: 0 };
    items.push(item);
    return item;
  };
  const put = (...words: number[]): void => words.forEach((w) => add((w & 3) === 3 ? 4 : 2, () => w));
  const label = (): Item => add(0, () => 0);
  const end = label();
  items.pop();
  /** Places in the code that patches may overwrite. */
  const patchable: Item[] = [];

  const value = (): number => (r.chance(0.08) ? 0 : r.chance(0.08) ? r.pick(POINTERS) : r.pick(VALUES));
  const result = (): number => (r.chance(0.04) ? 0 : r.pick(VALUES));
  const freg = (): number => r.range(0, r.chance(0.8) ? 6 : 32);

  const alu = (): number => randomAlu(r, value, result);
  const plain: Item[] = [];
  /** Compressed instructions, written out by hand: c.addi, c.li, c.mv, c.add, c.sub, c.addiw, c.andi. */
  const compressed = (): number => {
    const [d, s, n] = [r.pick(VALUES), r.pick(VALUES), r.range(0, 32)];
    const small = (reg: number): number => reg & 7;
    const imm = ((n >> 5) & 1) << 12 | (n & 31) << 2;
    return r.pick([1 | (d << 7) | imm, 0x4001 | (d << 7) | imm, 0x8002 | (d << 7) | (s << 2), 0x9002 | (d << 7) | (s << 2), 0x8c01 | (small(d) << 7) | (small(s) << 2), 0x2001 | (d << 7) | imm, 0x8801 | (small(d) << 7) | imm, 1]);
  };
  const offset = (): number => (r.chance(0.7) ? r.range(-8, 16) * 8 : r.chance(0.8) ? r.range(-64, 64) : r.range(-2048, 2048));
  const memory = (): void => {
    const first = r.pick(POINTERS);
    const second = r.pick(POINTERS);
    let p = first;
    // Several accesses from one or two registers in a row are what real code does.
    for (let n = r.chance(0.5) ? 1 : r.range(2, 9); n > 0; n--) {
      p = r.chance(0.6) ? first : second;
      const isLoad = r.chance(0.55);
      const { name, regs } = r.pick(isLoad ? LOADS : STORES);
      const isFloat = regs.includes('f');
      if (isFloat && !options.float) put(isLoad ? asm.ld(result(), p, offset()) : asm.sd(value(), p, offset()));
      else put(encode[name](isFloat ? freg() : isLoad ? result() : value(), p, offset()));
      if (r.chance(0.15)) put(alu());
    }
    // A pointer that is overwritten by what it points to.
    if (r.chance(0.05)) put(asm.ld(p, p, 0), asm.andi(p, p, 0x7f8), asm.add(p, p, DATA));
  };
  const move = (): void => {
    const p = r.pick(POINTERS);
    if (r.chance(0.5)) put(asm.addi(p, p, r.range(-32, 33) * r.pick([1, 8, 8])));
    // Anywhere in the data, and a little beyond it on both sides.
    else put(...li(SCRATCH, DATA_PAGES * 4096 - 1), asm.and(SCRATCH, SCRATCH, r.pick(VALUES)), ...(r.chance(0.7) ? [asm.andi(SCRATCH, SCRATCH, -8)] : []), asm.add(p, DATA, SCRATCH));
  };
  const atomic = (): void => {
    const p = r.pick(POINTERS);
    if (r.chance(0.9)) put(asm.andi(p, p, -8));
    if (r.chance(0.3)) {
      const wide = r.chance(0.5);
      put(wide ? asm.lr_d(result(), p) : asm.lr_w(result(), p));
      if (r.chance(0.3)) put(asm.sd(value(), r.pick(POINTERS), 0));
      put(wide === r.chance(0.9) ? asm.sc_d(result(), p, value()) : asm.sc_w(result(), p, value()));
      return;
    }
    const { name, regs } = r.pick(ATOMICS);
    put(regs[2] === '-' ? encode[name](result(), p) : encode[name](result(), p, value()));
  };
  const float = (): void => {
    const { name, regs, rm } = r.pick(FLOAT);
    const operands = [...regs].flatMap((file, i) => (file === '-' ? [] : [file === 'f' ? freg() : i ? value() : result()]));
    const mode = !rm ? [] : [r.chance(0.8) ? 7 : r.chance(0.02) ? 5 : r.range(0, 5)];
    put(encode[name](...operands, ...mode));
  };
  const csr = (): void => {
    if (options.modes === 'rounding') return put(asm.csrrwi(result(), r.pick([0, 0, 0, 1, 2, 3, 4]), 2));
    const name = r.pick(['csrrw', 'csrrs', 'csrrc', 'csrrwi', 'csrrsi', 'csrrci'] as const);
    const source = name.endsWith('i') ? r.range(0, 32) : r.chance(0.4) ? 0 : value();
    put(encode[name](result(), source, r.pick([1, 2, 3])));
    // Most modes above 4 do not exist, and would end in one illegal instruction after the other.
    if (r.chance(0.8)) put(asm.csrrwi(0, r.pick([0, 0, 1, 2, 3, 4]), 2));
  };
  const patch = (): void => {
    if (!patchable.length) return;
    const target = r.pick(patchable);
    put(...li(SCRATCH, BigInt.asIntN(32, BigInt(alu()))));
    const auipc = add(4, (at) => asm.auipc(PLACE, (target.at - at + 0x800) & ~0xfff));
    add(4, () => asm.sw(SCRATCH, PLACE, ((target.at - auipc.at) << 20) >> 20));
    put(asm.fence_i());
  };
  /** Functions by level. Each calls only those of higher levels, and always returns. */
  const functions = SAVED.map(() => Array.from({ length: r.range(1, 4) }, () => ({ size: 0, emit: () => 0, at: 0 }) as Item));
  let level = -1;
  const branches: { branch: Item; to: Item; far: Item }[] = [];
  const callSome = (): void => {
    if (level + 1 >= SAVED.length) return put(alu());
    const to = r.pick(functions[r.range(level + 1, SAVED.length)]!);
    if (r.chance(0.7)) add(4, (at) => asm.jal(RA, to.at - at));
    else {
      const auipc = add(4, (at) => asm.auipc(PLACE, (to.at - at + 0x800) & ~0xfff));
      add(4, () => asm.jalr(RA, PLACE, ((to.at - auipc.at) << 20) >> 20));
    }
  };
  const something = (): void => {
    if (r.chance(0.07)) return callSome();
    if (options.patches && r.chance(0.15)) {
      if (r.chance(0.3)) patch();
      else patchable.push(add(4, () => asm.addi(5, 5, 1)));
      return;
    }
    if (options.modes !== 'none' && r.chance(0.06)) return csr();
    const pick = r.range(0, 100);
    if (pick < 40) {
      const word = alu();
      plain.push(add(4, () => word));
    } else if (pick < 50) put(compressed());
    else if (pick < 72) memory();
    else if (pick < 78) move();
    else if (pick < 84) atomic();
    else if (pick < 98) options.float ? float() : put(alu());
    else if (pick < 99) put(asm.csrrs(result(), 0, 2));
    else put(asm.fence());
  };

  const innerLoop = (counter: number, rounds: number): void => {
    put(asm.addi(counter, 0, rounds));
    const head = label();
    for (let n = r.range(1, 6); n > 0; n--) something();
    put(asm.addi(counter, counter, -1));
    const branch = add(4, (at) => (far.size ? asm.bge(0, counter, 8) : asm.blt(0, counter, head.at - at)));
    const far = add(0, (at) => asm.jal(0, head.at - at));
    branches.push({ branch, to: head, far });
  };

  const jump = (to: Item): void => void add(4, (at) => asm.jal(0, to.at - at));
  /** Stops programs that go round in circles. */
  const check = (): void => {
    put(asm.addi(BUDGET, BUDGET, -1), asm.bge(BUDGET, 0, 8));
    jump(end);
  };
  const blocks = Array.from({ length: options.blocks }, () => ({ size: 0, emit: () => 0, at: 0 }) as Item);
  const target = (i: number): Item => {
    const near = Math.max(0, Math.min(blocks.length - 1, i + r.range(-4, 5)));
    return blocks[r.chance(0.7) ? near : r.range(0, blocks.length)]!;
  };
  blocks.forEach((block, i) => {
    items.push(block);
    labels.push(block);
    for (let n = r.range(0, 9); n > 0; n--) something();
    if (r.chance(0.25)) innerLoop(LOOP, r.range(1, 40));
    const pick = r.range(0, 100);
    if (pick < 7) {
      check();
      // A switch statement. The offsets are words between the instructions.
      const targets = Array.from({ length: r.pick([2, 4, 8]) }, () => target(i));
      put(asm.andi(SCRATCH, value(), targets.length - 1), asm.slli(SCRATCH, SCRATCH, 2));
      const auipc = add(4, () => asm.auipc(PLACE, 0));
      put(asm.add(SCRATCH, SCRATCH, PLACE));
      add(4, () => asm.lw(SCRATCH, SCRATCH, table.at - auipc.at));
      put(asm.add(PLACE, PLACE, SCRATCH), asm.jalr(0, PLACE, 0));
      const table = label();
      for (const to of targets) add(4, () => to.at - auipc.at);
    } else if (pick < 60) {
      check();
      const to = target(i);
      const name = r.pick(BRANCHES);
      const [a, b] = [value(), value()];
      // The jump gets a size when the target turns out to be out of the reach of a branch.
      const branch = add(4, (at) => encode[name](a, b, far.size ? 8 : to.at - at));
      const far = add(0, (at) => asm.jal(0, to.at - at));
      branches.push({ branch, to, far });
    } else if (pick < 72) {
      check();
      jump(target(i));
    } else if (pick < 80) {
      check();
      const to = target(i);
      add(4, (at) => asm.jal(RA, to.at - at));
    } else if (pick < 85) {
      check();
      const to = target(i);
      const auipc = add(4, (at) => asm.auipc(PLACE, (to.at - at + 0x800) & ~0xfff));
      const link = r.pick([0, RA, 5]);
      add(4, () => asm.jalr(link, PLACE, ((to.at - auipc.at) << 20) >> 20));
    } else if (pick < 92) {
      check();
      // Back to the last call.
      put(asm.jalr(0, RA, 0));
    } else if (pick < 96) put(asm.ecall());
    else if (pick < 97) put(r.pick([asm.ebreak(), asm.illegal(), 0x9002]));
    if (r.chance(0.15)) {
      // A hole, to get across page boundaries.
      const next = label();
      items.pop();
      jump(next);
      add(r.range(0, 700) * 2, () => 0);
      items.push(next);
    }
  });
  items.push(end);
  put(asm.ecall());
  for (level = 0; level < SAVED.length; level++) {
    for (const start of functions[level]!) {
      items.push(start);
      put(asm.addi(SAVED[level]!, RA, 0));
      for (let n = r.range(0, 5); n > 0; n--) something();
      // Around some of it.
      const skip = label();
      items.pop();
      const [name, a, b] = [r.pick(BRANCHES), value(), value()];
      add(4, (at) => encode[name](a, b, skip.at - at));
      put(alu(), alu());
      if (r.chance(0.5)) put(asm.addi(POINTERS[0]!, POINTERS[0]!, -48), asm.sd(value(), POINTERS[0]!, 8), asm.sd(value(), POINTERS[0]!, 40), asm.addi(POINTERS[0]!, POINTERS[0]!, 48));
      items.push(skip);
      if (r.chance(0.4)) innerLoop(LEVEL_LOOP[level]!, r.range(1, 5));
      put(asm.addi(RA, SAVED[level]!, 0), asm.jalr(0, RA, 0));
    }
  }

  const start = r.range(0, 3) * 2;
  let size: number;
  for (let changed = true; changed; ) {
    size = start;
    for (const item of items) {
      item.at = size;
      size += item.size;
    }
    changed = false;
    for (const { branch, to, far } of branches) {
      if (far.size || Math.abs(to.at - branch.at) < 4000) continue;
      far.size = 4;
      changed = true;
    }
  }
  const code = new Uint8Array(size! + 4);
  for (const { at, size: bytes, emit } of items) if (bytes === 2 || bytes === 4) for (let w = emit(at), i = 0; i < bytes; i++) code[at + i] = w >>> (8 * i);
  return { code, starts: labels.map((l) => l.at), end: end.at, plain: plain.map((item) => item.at) };
}
