import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decode, disassemble } from '../../src/cpu/decode.ts';
import { EXIT_ECALL, EXIT_ILLEGAL, EXIT_STEP } from '../../src/cpu/layout.ts';
import type { CpuOptions } from '../../src/cpu/types.ts';
import { OP_INFO, type OpName } from '../../src/cpu/ops.ts';
import { asm } from './support/asm.ts';
import { Machine, R, X } from './support/machine.ts';
import { Random } from './support/random.ts';
import { reference } from './support/reference.ts';
import { boxedSingle, double, integer, product } from './support/values.ts';

const FUZZ = Number(process.env['CPU_FUZZ'] ?? 1);
const CODE = 0x100000;

/** Puts single instructions through every way the processor has to run them. */
class Bench {
  readonly random: Random;
  private readonly engines: Machine[];
  private next = CODE;

  constructor(seed: number, options: CpuOptions = {}) {
    this.random = new Random(seed);
    this.engines = [new Machine({ interpretOnly: true, ...options }), new Machine({ interpretOnly: true, ...options }), new Machine({ compileEagerly: true, ...options })];
  }

  check(name: OpName, word: number, rounds: number, precise: boolean, frm = 0): void {
    const insn = decode(word);
    assert.equal(OP_INFO[insn.op]!.name, name, `decoding ${word.toString(16)}`);
    const { regs } = OP_INFO[insn.op]!;
    const at = this.next;
    this.next += 8;
    for (const m of this.engines) {
      if (at % 4096 === 0) m.map(at, R | X);
      m.code(at, [word]);
      m.code(at + 4, [asm.ecall()]);
    }
    const r = this.random;
    for (let round = 0; round < rounds; round++) {
      const x = Array.from({ length: 32 }, (_, i) => (i ? integer(r) : 0n));
      const f = Array.from({ length: 32 }, () => (/_s$/.test(name) ? boxedSingle(r) : double(r)));
      if (/^f(div|sqrt)/.test(name) && r.chance(0.4)) {
        const { whole, part } = product(r, /_s$/.test(name), /sqrt/.test(name));
        f[insn.rs2] = part;
        f[insn.rs1] = whole;
      }
      const input = { x1: x[insn.rs1]!, x2: x[insn.rs2]!, f1: f[insn.rs1]!, f2: f[insn.rs2]!, f3: f[insn.rs3]!, imm: insn.imm, pc: BigInt(at), rm: insn.rm === 7 ? frm : insn.rm };
      const expected = reference(name, input);
      const flags = r.range(0, 32) & r.range(0, 32);
      this.engines.forEach((m, engine) => {
        x.forEach((v, i) => m.setX(i, v));
        f.forEach((v, i) => m.setF(i, v));
        m.precise = precise ? 1 : 0;
        m.fflags = flags;
        m.view.setInt32(0x1214, frm, true);
        m.pc = at;
        if (engine === 0) assert.equal(m.cpu.step(), EXIT_STEP);
        else assert.equal(m.cpu.run(100), EXIT_ECALL);
        const where = `${disassemble(insn)} (${['step', 'interpreter', 'compiler'][engine]}, ${precise ? 'precise' : 'fast'}, frm ${frm}) of ${JSON.stringify(input, (_, v) => (typeof v === 'bigint' ? `0x${v.toString(16)}` : v))}`;
        assert.equal(m.pc, at + 4, where);
        const got = regs[0] === 'x' ? BigInt.asUintN(64, m.x(insn.rd)) : m.f(insn.rd);
        const wanted = regs[0] === 'x' && insn.rd === 0 ? 0n : expected.value;
        if (got !== wanted) assert.fail(`${where}: got 0x${got.toString(16)}, wanted 0x${wanted.toString(16)}`);
        if (precise) assert.equal(m.fflags, flags | expected.flags, `flags of ${where}`);
        // Nothing else changed.
        for (let i = 0; i < 32; i++) {
          if (regs[0] !== 'x' || i !== insn.rd) assert.equal(BigInt.asUintN(64, m.x(i)), x[i], `x${i} after ${where}`);
          if (regs[0] !== 'f' || i !== insn.rd) assert.equal(m.f(i), f[i], `f${i} after ${where}`);
        }
      });
    }
  }
}

const encode = asm as unknown as Record<OpName, (...args: number[]) => number>;
const PATTERNS = [[10, 11, 12, 13], [10, 10, 11, 10], [10, 11, 10, 11], [10, 11, 11, 11], [15, 15, 15, 15], [0, 11, 12, 13], [31, 0, 5, 0]] as const;

test('integer instructions agree with the reference', () => {
  const bench = new Bench(2);
  for (const { name, kind, regs, imm } of OP_INFO) {
    if (kind !== 'alu') continue;
    for (const [d, a, b] of PATTERNS) {
      const third = !imm ? b : name === 'lui' || name === 'auipc' ? bench.random.int32() & ~0xfff : /^(s[lr]|b|ror)/.test(name) && !/^slti/.test(name) ? bench.random.range(0, /w$/.test(name) ? 32 : 64) : bench.random.range(-2048, 2048);
      const word = regs[1] === '-' ? encode[name](d, third) : regs[2] === '-' && !imm ? encode[name](d, a) : encode[name](d, a, third);
      bench.check(name, word, 12 * FUZZ, false);
    }
  }
});

const isRounded = (name: OpName): boolean => !!OP_INFO.find((row) => row.name === name)!.rm;
function encodeFloat(name: OpName, regs: string, [d, a, b, c]: readonly number[], rm: number): number {
  const operands = [d!, a!, b!, c!].filter((_, i) => regs[i] !== '-');
  return encode[name](...operands, ...(isRounded(name) ? [rm] : []));
}

test('fast floating point agrees with the reference', () => {
  const bench = new Bench(3);
  for (const { name, kind, regs } of OP_INFO) {
    if (kind !== 'farith' && kind !== 'fmove') continue;
    for (const pattern of PATTERNS) for (const rm of isRounded(name) ? [7, bench.random.range(0, 5)] : [0]) bench.check(name, encodeFloat(name, regs, pattern, rm), 12 * FUZZ, false);
  }
});

test('precise floating point agrees with the reference, flags included', () => {
  const bench = new Bench(4);
  for (const { name, kind, regs } of OP_INFO) {
    if (kind !== 'farith' && kind !== 'fmove') continue;
    for (const rm of isRounded(name) ? [0, 1, 2, 3, 4] : [0]) {
      // Alternately from the instruction and from the register.
      bench.check(name, encodeFloat(name, regs, PATTERNS[0], rm), 20 * FUZZ, true, bench.random.range(0, 5));
      bench.check(name, encodeFloat(name, regs, bench.random.pick(PATTERNS), 7), 20 * FUZZ, true, isRounded(name) ? rm : 0);
    }
  }
});

test('multiply-add without help from the host', () => {
  const bench = new Bench(5, { softwareFma: true });
  for (const { name, regs } of OP_INFO) if (/^fn?m(add|sub)/.test(name)) for (const pattern of PATTERNS) bench.check(name, encodeFloat(name, regs, pattern, 7), 60 * FUZZ, false);
});

test('a rounding mode that does not exist is an illegal instruction', () => {
  for (const options of [{ interpretOnly: true }, { compileEagerly: true }]) {
    const m = new Machine(options);
    m.map(CODE, R | X);
    m.code(CODE, [asm.csrrwi(0, 5, 2), asm.fadd_d(1, 2, 3, 0), asm.fsgnj_d(1, 2, 3), asm.fadd_d(1, 2, 3, 7)]);
    m.pc = CODE;
    assert.equal(m.cpu.run(100), EXIT_ILLEGAL);
    assert.equal(m.pc, CODE + 12);
    m.code(CODE + 0x100, [asm.fadd_d(1, 2, 3, 5)]);
    m.pc = CODE + 0x100;
    assert.equal(m.cpu.run(100), EXIT_ILLEGAL);
  }
});
