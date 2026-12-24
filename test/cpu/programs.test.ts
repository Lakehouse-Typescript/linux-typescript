import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decode, disassemble } from '../../src/cpu/decode.ts';
import {
  EXIT_BREAK, EXIT_ECALL, EXIT_FAULT, EXIT_FUEL, EXIT_ILLEGAL, EXIT_STEP, PTE_DIRTY, STATE_FAULT_ACCESS, STATE_FAULT_ADDR, STATE_FAULT_MISALIGNED, STATE_INSTRET, STATE_SAVE_BYTES, STATE_RES_ADDR,
} from '../../src/cpu/layout.ts';
import { HOT_LIMIT } from '../../src/cpu/private.ts';
import type { CpuOptions } from '../../src/cpu/types.ts';
import { asm } from './support/asm.ts';
import { Machine, R, W, X } from './support/machine.ts';
import { BUDGET, DATA, DATA_PAGES, POINTERS, type Program, type ProgramOptions, randomProgram, variant } from './support/program.ts';
import { Random } from './support/random.ts';
import { double, integer } from './support/values.ts';

const FUZZ = Number(process.env['CPU_FUZZ'] ?? 1);
/** Repeats one failing seed. */
const ONLY = process.env['CPU_SEED'];

/** One thread in its own address space. */
interface Thread {
  readonly root: number;
  readonly program: Program;
  readonly codeFrames: number[];
  readonly codeAt: number;
  readonly dataAt: number;
  readonly dataFrames: number[];
  /** Pages that the kernel took away for a while. */
  readonly gone: Set<number>;
  readonly state: Uint8Array;
  /** Everything that can be seen from outside, in order. */
  readonly events: string[];
  done: boolean;
}

const DATA_AT = [0x7ff000, 0x2100000000];
const CODE_AT = [0x3ff000, 0x15fffe000];
/** What happens to a data page when it is touched first: there from the start, on demand, read-only until written, read-only for good, never there. */
type PageKind = 'ready' | 'lazy' | 'copy' | 'readonly' | 'absent';

interface Setup {
  /** One for each thread. The same program is only loaded once. */
  readonly programs: Program[];
  /** Both threads have their code at the same address. */
  readonly sameAddress: boolean;
  readonly pages: PageKind[];
  readonly x: bigint[][];
  readonly f: bigint[];
  readonly starts: number[];
  /** Tracks flags from the start, so that they can be compared. */
  readonly precise: boolean;
  readonly lazyCode: boolean;
}

class Engine {
  readonly name: string;
  readonly m: Machine;
  /** Decides about time slices and needless flushes. These must not change anything. */
  private readonly noise: Random;
  /** Used again for every program, as a kernel does with its frames. */
  private readonly codeFrames: number[][];
  private readonly dataFrames: number[];
  private spare: number;
  constructor(name: string, options: CpuOptions, seed: number, hotLimit?: number) {
    this.name = name;
    this.m = new Machine(options, 24);
    this.noise = new Random(seed);
    this.codeFrames = [0, 1].map(() => Array.from({ length: 16 }, () => this.m.frame()));
    this.dataFrames = Array.from({ length: 2 * DATA_PAGES }, () => this.m.frame());
    this.spare = this.m.frame();
    if (hotLimit !== undefined) this.m.i32[HOT_LIMIT >> 2] = hotLimit;
  }

  run(setup: Setup): Thread[] {
    const { m, noise } = this;
    const { programs, pages } = setup;
    const loaded = programs.map(({ code }, n) => {
      const frames = this.codeFrames[programs.indexOf(programs[n]!)]!.slice(0, Math.ceil(code.length / 4096));
      // Half of the time the way the kernel does it, half of the time like a program that writes code.
      const kernel = noise.chance(0.5);
      frames.forEach((frame, i) => {
        const bytes = code.subarray(i * 4096, (i + 1) * 4096);
        if (!kernel) return m.store(frame, bytes);
        if (m.cpu.codeFrames[frame]) m.cpu.dropCode(frame);
        m.u8.fill(0, frame * 4096, frame * 4096 + 4096);
        m.u8.set(bytes, frame * 4096);
      });
      if (!kernel) m.cpu.syncInstructionCache();
      return frames;
    });
    const threads = setup.starts.map((start, n): Thread => {
      const root = m.newRoot();
      const program = programs[n]!;
      const codeFrames = loaded[n]!;
      const thread: Thread = {
        root, program, codeFrames, codeAt: CODE_AT[setup.sameAddress ? 0 : n]!, dataAt: DATA_AT[n]!, dataFrames: pages.map((_, i) => this.dataFrames[n * DATA_PAGES + i]!), gone: new Set(), state: new Uint8Array(STATE_SAVE_BYTES), events: [], done: false,
      };
      thread.dataFrames.forEach((frame, i) => {
        for (let at = 0; at < 1024; at++) m.i32[frame * 1024 + at] = Math.imul(at + i * 1024 + n * 8192 + 1, 0x9e3779b1) ^ (at << 9);
      });
      if (!setup.lazyCode) codeFrames.forEach((frame, i) => m.map(thread.codeAt + i * 4096, R | W | X, frame, root));
      pages.forEach((kind, i) => {
        if (kind === 'ready') m.map(thread.dataAt + i * 4096, R | W, thread.dataFrames[i], root);
        if (kind === 'copy' || kind === 'readonly') m.map(thread.dataAt + i * 4096, R, thread.dataFrames[i], root);
      });
      m.reset();
      setup.x[n]!.forEach((v, i) => m.setX(i, v));
      setup.f.forEach((v, i) => m.setF(i, v));
      m.setX(DATA, thread.dataAt);
      POINTERS.forEach((p, i) => m.setX(p, thread.dataAt + (((i * 11) % 8) * 4096 + 64 * i)));
      m.setX(1, thread.codeAt + program.end);
      m.setX(BUDGET, 60);
      m.precise = setup.precise ? 1 : 0;
      m.pc = thread.codeAt + start;
      m.cpu.saveState(thread.state);
      return thread;
    });

    let current: Thread = threads[0]!;
    m.onFault = (va, access) => {
      const code = current.codeFrames[Math.floor((va - current.codeAt) / 4096)];
      if (code !== undefined && setup.lazyCode) {
        m.map(va, R | W | X, code, current.root);
        return true;
      }
      const i = Math.floor((va - current.dataAt) / 4096);
      const kind = pages[i];
      current.events.push(`fault ${va.toString(16)} ${access} ${kind}`);
      const page = (n: number): number => m.pte(current.dataAt + n * 4096) >> 2;
      const isGone = current.gone.has(i);
      if (!isGone && kind !== 'lazy' && !(kind === 'copy' && access === 2)) return false;
      if (isGone) {
        current.gone.delete(i);
        m.map(va, kind === 'readonly' || kind === 'copy' ? R : R | W, current.dataFrames[i], current.root);
      } else {
        if (kind === 'copy') this.move(current, i);
        m.map(va, R | W, current.dataFrames[i], current.root);
      }
      // A kernel may do anything to other pages meanwhile.
      const count = current.events.length;
      for (const [other, isMoved] of [[(count * 5) % DATA_PAGES, true], [(count * 3 + 1) % DATA_PAGES, false]] as const) {
        const entry = m.i32[page(other)]!;
        if (other === i || !(entry & 1)) continue;
        if (isMoved) {
          this.move(current, other);
          m.map(current.dataAt + other * 4096, entry & 0xe, current.dataFrames[other], current.root);
        } else {
          current.gone.add(other);
          m.unmap(current.dataAt + other * 4096);
        }
      }
      return true;
    };

    for (let slices = 0; threads.some((t) => !t.done); slices++) {
      assert(slices < 200000, 'the program does not end');
      for (const thread of threads) {
        if (thread.done) continue;
        current = thread;
        m.root = thread.root;
        if (threads.length > 1) m.cpu.setPageTable(thread.root);
        else if (slices === 0) m.cpu.setPageTable(thread.root);
        m.cpu.loadState(thread.state);
        this.slice(thread, setup.precise);
        m.cpu.saveState(thread.state);
      }
    }
    return threads;
  }

  /** Gives a page another frame, and puts something else into the old one. */
  private move(thread: Thread, i: number): void {
    const { m } = this;
    const from = thread.dataFrames[i]!;
    const to = this.spare;
    m.u8.copyWithin(to * 4096, from * 4096, from * 4096 + 4096);
    m.u8.fill(0xee, from * 4096, from * 4096 + 4096);
    thread.dataFrames[i] = to;
    this.dataFrames[this.dataFrames.indexOf(from)] = to;
    this.spare = from;
  }

  private slice(thread: Thread, precise: boolean): void {
    const { m, noise } = this;
    const { program } = thread;
    const reason = noise.chance(0.02) ? m.cpu.step() : m.cpu.run(noise.chance(0.3) ? noise.range(1, 60) : 100000);
    if (noise.chance(0.02)) m.cpu.dropCode(noise.pick(thread.codeFrames));
    if (noise.chance(0.02)) m.cpu.flushAll();
    if (reason === EXIT_FUEL || reason === EXIT_STEP) return;
    const state = Array.from({ length: 32 }, (_, i) => `${BigInt.asUintN(64, m.x(i)).toString(16)} ${m.f(i).toString(16)}`).join(' ');
    const offset = m.pc - thread.codeAt;
    let event = `exit ${reason} at ${offset.toString(16)}, registers ${state}, frm ${m.frm}`;
    if (precise) event += `, flags ${m.fflags}`;
    if (reason === EXIT_FAULT) event += `, fault ${m.view.getBigUint64(STATE_FAULT_ADDR, true).toString(16)} ${m.i32[STATE_FAULT_ACCESS >> 2]} ${m.i32[STATE_FAULT_MISALIGNED >> 2]}`;
    let hash = 0;
    for (const frame of thread.dataFrames) for (let at = 0; at < 1024; at++) hash = Math.imul(hash ^ m.i32[frame * 1024 + at]!, 0x9e3779b1) + (hash >>> 15);
    thread.events.push(`${event}, data ${(hash >>> 0).toString(16)}`);
    if (offset === program.end) {
      const dirty = thread.dataFrames.map((_, i) => (m.i32[m.pte(thread.dataAt + i * 4096, thread.root) >> 2]! & PTE_DIRTY ? 1 : 0));
      thread.events.push(`dirty ${dirty.join('')}`);
      thread.done = true;
      return;
    }
    assert([EXIT_ECALL, EXIT_BREAK, EXIT_ILLEGAL, EXIT_FAULT].includes(reason));
    // Goes on behind the instruction. What a system call would do to the registers.
    m.setX(10, BigInt(offset));
    if (thread.events.length % 3 === 0) m.view.setBigInt64(STATE_RES_ADDR, -1n, true);
    // Too many faults: get out of loops that only fault.
    if (thread.events.length > 400) m.setX(BUDGET, 0);
    const low = m.view.getUint16(m.phys(m.pc), true);
    m.pc += (low & 3) === 3 ? 4 : 2;
  }
}

function setUp(r: Random, options: ProgramOptions, threads: number): Setup {
  const first = randomProgram(r, options);
  const programs = threads === 1 ? [first] : [first, r.chance(0.3) ? first : variant(r, first)];
  return {
    programs,
    sameAddress: r.chance(0.5),
    pages: Array.from({ length: DATA_PAGES }, () => r.pick<PageKind>(['ready', 'ready', 'ready', 'ready', 'lazy', 'copy', 'readonly', 'absent'])),
    x: Array.from({ length: threads }, () => Array.from({ length: 32 }, () => integer(r))),
    f: Array.from({ length: 32 }, () => (r.chance(0.3) ? 0xffffffff00000000n | (r.u64() & 0xffffffffn) : double(r))),
    starts: programs.map((p) => r.pick(p.starts)),
    precise: options.modes === 'all',
    lazyCode: r.chance(0.3),
  };
}

function listing({ code }: Program): string {
  const lines: string[] = [];
  const view = new DataView(code.buffer);
  for (let at = 0; at + 4 <= code.length; ) {
    const low = view.getUint16(at, true);
    const insn = decode((low & 3) === 3 ? view.getUint32(at, true) : low);
    if (low) lines.push(`${at.toString(16)}: ${disassemble(insn, at)}`);
    at += insn.length;
  }
  return lines.join('\n');
}

/** Runs the same programs on differently built processors and compares all they did. */
function compare(seed: number, programs: number, options: (r: Random) => ProgramOptions, threads: number): void {
  const r = new Random(seed);
  const engines = [
    new Engine('interpreter', { interpretOnly: true }, seed + 1),
    new Engine('compiler', { compileEagerly: true }, seed + 2),
    new Engine('mixed', {}, seed + 3, 3),
  ];
  for (let n = 0; n < programs; n++) {
    const chosen = options(r);
    const setup = setUp(r, chosen, threads);
    const [expected, ...others] = engines.map((engine) => engine.run(setup));
    others.forEach((got, i) =>
      got.forEach(({ events }, t) => {
        const wanted = expected![t]!.events;
        const at = events.findIndex((event, k) => event !== wanted[k]);
        if (at < 0 && events.length === wanted.length) return;
        if (process.env['CPU_LIST']) console.log(listing(setup.programs[t]!));
        assert.fail(`seed ${seed}, program ${n}, thread ${t}, ${JSON.stringify(chosen)}: ${engines[i + 1]!.name} differs at event ${at}\n got ${events[at]}\nwant ${wanted[at]}\nafter ${wanted[at - 1]}`);
      }),
    );
  }
}

const suites: [string, (r: Random) => ProgramOptions, number][] = [
  ['integer programs', (r) => ({ blocks: r.range(1, 30), float: false, modes: 'none', patches: false }), 1],
  ['fast floating point programs', (r) => ({ blocks: r.range(1, 30), float: true, modes: 'none', patches: false }), 1],
  ['programs that use flags and rounding modes', (r) => ({ blocks: r.range(1, 30), float: true, modes: 'all', patches: false }), 1],
  ['programs that use rounding modes', (r) => ({ blocks: r.range(1, 30), float: true, modes: 'rounding', patches: false }), 1],
  ['programs that change themselves', (r) => ({ blocks: r.range(5, 30), float: r.chance(0.3), modes: 'none', patches: true }), 1],
  ['large programs in two address spaces', (r) => ({ blocks: r.range(41, 150), float: r.chance(0.3), modes: 'none', patches: false }), 2],
];
suites.forEach(([name, options, threads], suite) => {
  test(`${name} do the same compiled and interpreted`, () => {
    if (ONLY !== undefined) {
      if (Math.floor(Number(ONLY) / 1e6) === suite) compare(Number(ONLY), 8, options, threads);
      return;
    }
    const base = suite * 1e6 + Number(process.env['CPU_FROM'] ?? 0);
    for (let i = 0; i < 4 * FUZZ; i++) compare(base + i, 8, options, threads);
  });
});

test('a time slice ends between two instructions with everything in place', () => {
  const r = new Random(77 + Number(process.env['CPU_FROM'] ?? 0));
  const compiled = new Machine({ compileEagerly: true });
  const stepped = new Machine({ interpretOnly: true });
  const machines = [compiled, stepped];
  for (const m of machines) {
    m.mapRange(CODE_AT[0]!, CODE_AT[0]! + 0x10000);
    // Pointers may move a little outside of the data. Here that is mapped as well.
    m.mapRange(DATA_AT[1]! - 0x100000, DATA_AT[1]! + 0x100000, R | W);
  }
  for (let n = 0; n < 6 * FUZZ; n++) {
    const program = randomProgram(r, { blocks: r.range(1, 30), float: r.chance(0.5), modes: 'none', patches: false });
    const x = Array.from({ length: 32 }, () => integer(r));
    const start = r.pick(program.starts);
    for (const m of machines) {
      m.reset();
      m.write(CODE_AT[0]!, program.code);
      x.forEach((v, i) => m.setX(i, v));
      m.setX(DATA, DATA_AT[1]!);
      for (const p of POINTERS) m.setX(p, DATA_AT[1]! + 256);
      m.setX(1, CODE_AT[0]! + program.end);
      m.setX(BUDGET, 60);
      m.pc = CODE_AT[0]! + start;
    }
    const check = (when: string): void => {
      const where = `program ${n}, ${when}`;
      assert.equal(compiled.pc, stepped.pc, where);
      for (let i = 0; i < 32; i++) {
        assert.equal(compiled.x(i), stepped.x(i), `x${i} in ${where}`);
        assert.equal(compiled.f(i), stepped.f(i), `f${i} in ${where}`);
      }
    };
    for (let events = 0; events < 300; ) {
      const before = compiled.view.getFloat64(STATE_INSTRET, true);
      const reason = compiled.cpu.run(r.range(1, 150));
      if (reason === EXIT_FUEL) {
        for (let left = compiled.view.getFloat64(STATE_INSTRET, true) - before; left > 0; left--) assert.equal(stepped.cpu.step(), EXIT_STEP);
        check('end of a slice');
        continue;
      }
      let other;
      while ((other = stepped.cpu.step()) === EXIT_STEP);
      assert.equal(reason, other);
      check(`exit ${reason}`);
      if (compiled.pc === CODE_AT[0]! + program.end) break;
      events++;
      const low = compiled.view.getUint16(compiled.phys(compiled.pc), true);
      for (const m of machines) m.pc += (low & 3) === 3 ? 4 : 2;
    }
  }
});

test('programs that never end on their own give up the processor', () => {
  const r = new Random(5 + Number(process.env['CPU_FROM'] ?? 0));
  const STATES = 8;
  const [COUNT, MIX, NEXT, BASE] = [10, 11, 12, 13];
  for (let n = 0; n < 40 * FUZZ; n++) {
    const machines = [new Machine({ compileEagerly: true }), new Machine({ interpretOnly: true })];
    // Every state is 64 bytes long and chooses the next one, mostly through a register.
    const words = Array.from({ length: STATES }, (_, state) => {
      const to = (at: number): number => (r.range(0, STATES) - state) * 64 - at * 4;
      const code = [asm.addi(COUNT, COUNT, 1), asm.addi(MIX, MIX, r.range(1, 2000)), asm.srli(NEXT, MIX, r.range(1, 5)), asm.xor(MIX, MIX, NEXT)];
      for (let k = r.range(0, 3); k > 0; k--) {
        code.push(asm.andi(NEXT, MIX, 1 << r.range(0, 8)));
        code.push(r.chance(0.5) ? asm.bne(NEXT, 0, to(code.length)) : asm.beq(NEXT, 0, to(code.length)));
      }
      code.push(asm.andi(NEXT, MIX, (STATES - 1) * 64), asm.add(NEXT, NEXT, BASE), asm.jalr(0, NEXT, 0));
      return [...code, ...Array.from({ length: 16 - code.length }, () => asm.illegal())];
    }).flat();
    for (const m of machines) {
      m.map(CODE_AT[0]!, R | X);
      m.code(CODE_AT[0]!, words);
      m.pc = CODE_AT[0]!;
      m.setX(BASE, CODE_AT[0]!);
    }
    const [compiled, stepped] = machines as [Machine, Machine];
    for (let slice = 0; slice < 60; slice++) {
      const before = compiled.view.getFloat64(STATE_INSTRET, true);
      assert.equal(compiled.cpu.run(100), EXIT_FUEL);
      const count = compiled.view.getFloat64(STATE_INSTRET, true) - before;
      assert.ok(count >= 100 && count < 100 + STATES * 16, `program ${n} ran ${count} instructions`);
      for (let left = count; left > 0; left--) assert.equal(stepped.cpu.step(), EXIT_STEP);
      assert.equal(compiled.pc, stepped.pc, `program ${n}, slice ${slice}`);
      for (const reg of [COUNT, MIX, NEXT]) assert.equal(compiled.x(reg), stepped.x(reg), `x${reg} in program ${n}, slice ${slice}`);
    }
  }
});
