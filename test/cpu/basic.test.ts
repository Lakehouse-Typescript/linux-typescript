import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decode, disassemble } from '../../src/cpu/decode.ts';
import {
  ACCESS_EXEC, ACCESS_READ, ACCESS_WRITE, EXIT_BREAK, EXIT_ECALL, EXIT_FAULT, EXIT_FUEL, EXIT_ILLEGAL, EXIT_STEP, PTE_ACCESSED, PTE_DIRTY, STATE_FAULT_ACCESS, STATE_FAULT_ADDR,
  STATE_FAULT_MISALIGNED, STATE_FUEL, STATE_INSTRET, STATE_SAVE_BYTES, TASK_SIZE,
} from '../../src/cpu/layout.ts';
import { SPACE_PROBES, SPACE_ROWS } from '../../src/cpu/private.ts';
import type { CpuOptions } from '../../src/cpu/types.ts';
import { A0, A1, A2, A3, asm, li, RA, S0, SP, T0 } from './support/asm.ts';
import { Machine, R, W, X } from './support/machine.ts';

const CODE = 0x10000;
const DATA = 0x20000;

/** Every test runs with the interpreter and with compiled code. */
function both(name: string, body: (options: CpuOptions) => void): void {
  test(`${name} (interpreted)`, () => body({ interpretOnly: true }));
  test(`${name} (compiled)`, () => body({ compileEagerly: true }));
}
function start(options: CpuOptions, code: number[]): Machine {
  const m = new Machine(options);
  m.map(CODE, R | X);
  m.map(DATA, R | W);
  m.code(CODE, code);
  m.pc = CODE;
  return m;
}
const faultOf = (m: Machine): [number, number, number] => [Number(m.view.getBigInt64(STATE_FAULT_ADDR, true)), m.i32[STATE_FAULT_ACCESS >> 2]!, m.i32[STATE_FAULT_MISALIGNED >> 2]!];

test('a loop that is too long for one region is compiled as a whole', () => {
  // Two places to come back to, each of which would end its region somewhere else.
  const adds = (n: number): number[] => Array<number>(n).fill(asm.addi(A1, A1, 1));
  const helper = 7504 * 4;
  const code = [...adds(1500), asm.jal(RA, helper - 1500 * 4), ...adds(1500), asm.jal(RA, helper - 3001 * 4), ...adds(4500)];
  const m = new Machine();
  m.mapRange(CODE, CODE + helper, R | X);
  m.code(CODE, [...code, asm.addi(A0, A0, 1), asm.jal(0, -(code.length + 1) * 4), asm.addi(A2, A2, 1), asm.jalr(0, RA, 0)]);
  m.pc = CODE;
  const round = 7500 + 2 + 2 * 2 + 2;
  // It is hot after 8000 rounds, and waits for others 4000 more.
  assert.equal(m.cpu.run(12_010 * round), EXIT_FUEL);
  const { compiledRegions } = m.cpu.stats;
  assert.ok(compiledRegions >= 4);
  assert.equal(m.cpu.run(30_000 * round), EXIT_FUEL);
  assert.equal(m.cpu.stats.compiledRegions, compiledRegions);
  const rounds = m.x(A0);
  assert.ok(rounds >= 42_009n);
  assert.ok(m.x(A1) >= rounds * 7500n && m.x(A1) <= (rounds + 1n) * 7500n);
  assert.ok(m.x(A2) >= rounds * 2n && m.x(A2) <= (rounds + 1n) * 2n);
});

both('a loop, a store, a load and an ecall', (options) => {
  // Sums 1..100 through memory.
  const m = start(options, [
    ...li(A0, 100), ...li(A1, DATA), asm.sd(0, A1, 8), // counter, base, sum
    asm.ld(A2, A1, 8), asm.add(A2, A2, A0), asm.sd(A2, A1, 8), asm.addi(A0, A0, -1), asm.bne(A0, 0, -16),
    asm.ecall(),
  ]);
  assert.equal(m.cpu.run(10_000), EXIT_ECALL);
  assert.equal(m.x(A2), 5050n);
  assert.equal(m.view.getBigInt64(m.phys(DATA + 8), true), 5050n);
  assert.equal(disassemble(decode(m.view.getUint32(m.phys(m.pc), true))), 'ecall');
  assert.equal(m.view.getFloat64(STATE_INSTRET, true), 4 + 500 + 1);
  assert.equal(m.i32[STATE_FUEL >> 2], 10_000 - 505);
});

both('page faults are resolved by the host or stop the program', (options) => {
  const m = start(options, [asm.sd(A1, A0, 0), asm.ld(A2, A0, 0), asm.addi(A3, 0, 1), asm.ecall()]);
  m.setX(A0, 0x40000);
  m.setX(A1, 77);
  m.pc = CODE;
  assert.equal(m.cpu.run(1000), EXIT_FAULT);
  assert.equal(m.pc, CODE);
  assert.deepEqual(faultOf(m), [0x40000, ACCESS_WRITE, 0]);
  assert.deepEqual(m.faults, [{ va: 0x40000, access: ACCESS_WRITE }]);
  m.onFault = (va) => {
    m.map(va, R | W);
    return true;
  };
  assert.equal(m.cpu.run(1000), EXIT_ECALL);
  assert.equal(m.x(A2), 77n);
  assert.equal(m.faults.length, 2);
});

test('compiled faults save exactly the registers changed before each load', () => {
  const m = start({ compileEagerly: true }, [
    asm.ld(A1, A0, 0), asm.fld(31, A0, 8), asm.ld(A1, A0, 16), asm.ld(31, A0, 24), asm.fld(2, A0, 32), asm.ecall(),
  ]);
  for (let done = 0; done < 5; done++) {
    const from = DATA + 4096 - done * 8;
    for (let i = 0; i < done; i++) m.view.setBigInt64(m.phys(from + i * 8), BigInt(i + 1), true);
    m.reset();
    m.pc = CODE;
    m.setX(A0, from);
    m.setX(A1, 10);
    m.setF(31, 11n);
    m.setX(31, 12);
    m.setF(2, 13n);
    assert.equal(m.cpu.run(100), EXIT_FAULT);
    assert.equal(m.pc, CODE + done * 4);
    assert.deepEqual(faultOf(m), [DATA + 4096, ACCESS_READ, 0]);
    assert.equal(m.x(A1), done >= 3 ? 3n : done >= 1 ? 1n : 10n);
    assert.equal(m.f(31), done >= 2 ? 2n : 11n);
    assert.equal(m.x(31), done >= 4 ? 4n : 12n);
    assert.equal(m.f(2), 13n);
  }
});

both('faults name the kind of access', (options) => {
  const m = start(options, [asm.lw(A2, A0, 4), asm.ecall()]);
  m.setX(A0, 0x50000);
  assert.equal(m.cpu.run(1000), EXIT_FAULT);
  assert.deepEqual(faultOf(m), [0x50004, ACCESS_READ, 0]);
  // Read-only pages.
  m.map(0x50000, R);
  m.code(CODE + 0x100, [asm.lw(A2, A0, 4), asm.sw(A2, A0, 4), asm.ecall()]);
  m.pc = CODE + 0x100;
  assert.equal(m.cpu.run(1000), EXIT_FAULT);
  assert.equal(m.pc, CODE + 0x104);
  assert.deepEqual(faultOf(m), [0x50004, ACCESS_WRITE, 0]);
  // Pages without execute permission.
  m.pc = DATA;
  assert.equal(m.cpu.run(1000), EXIT_FAULT);
  assert.equal(m.pc, DATA);
  assert.deepEqual(faultOf(m), [DATA, ACCESS_EXEC, 0]);
});

both('addresses outside the address space are refused without asking the host', (options) => {
  const m = start(options, [asm.ld(A2, A0, 0), asm.ecall()]);
  m.onFault = () => true;
  for (const va of [BigInt(TASK_SIZE), -8n, 1n << 63n, 1n << 45n]) {
    m.setX(A0, va);
    m.pc = CODE;
    assert.equal(m.cpu.run(1000), EXIT_FAULT);
    assert.equal(m.view.getBigInt64(STATE_FAULT_ADDR, true), BigInt.asIntN(64, va));
  }
  m.pc = TASK_SIZE;
  assert.equal(m.cpu.run(1000), EXIT_FAULT);
  assert.equal(m.pc, TASK_SIZE);
  assert.deepEqual(m.faults, []);
});

both('the walker sets accessed and dirty bits', (options) => {
  const m = start(options, [asm.lw(A2, A0, 0), asm.ecall(), asm.sw(A2, A0, 0), asm.ecall()]);
  m.setX(A0, DATA);
  const bits = (): number => m.i32[m.pte(DATA) >> 2]! & (PTE_ACCESSED | PTE_DIRTY);
  assert.equal(bits(), 0);
  m.cpu.run(100);
  assert.equal(bits(), PTE_ACCESSED);
  m.pc += 4;
  m.cpu.run(100);
  assert.equal(bits(), PTE_ACCESSED | PTE_DIRTY);
  assert.equal(m.i32[m.pte(CODE) >> 2]! & (PTE_ACCESSED | PTE_DIRTY), PTE_ACCESSED);
});

both('misaligned accesses across two pages', (options) => {
  const m = start(options, [asm.sd(A1, A0, 0), asm.ld(A2, A0, 0), asm.lw(A3, A0, 3), asm.ecall()]);
  m.setX(A0, DATA + 4096 - 5);
  m.setX(A1, 0x1122334455667788n);
  assert.equal(m.cpu.run(1000), EXIT_FAULT);
  assert.deepEqual(faultOf(m), [DATA + 4096, ACCESS_WRITE, 0]);
  // Nothing was written to the first page.
  assert.deepEqual([...m.read(DATA + 4096 - 5, 5)], [0, 0, 0, 0, 0]);
  m.map(DATA + 4096, R | W);
  assert.equal(m.cpu.run(1000), EXIT_ECALL);
  assert.equal(m.x(A2), 0x1122334455667788n);
  assert.equal(m.x(A3), 0x22334455n);
});

both('a store into two pages keeps both when the second fault takes the first page away', (options) => {
  const m = start(options, [asm.sd(A1, A0, 0), asm.ecall()]);
  const second = DATA + 4096;
  m.setX(A0, second - 4);
  m.setX(A1, -1);
  const frame = m.frame();
  let stolen = false;
  m.onFault = (va) => {
    if (va === second && !stolen) {
      stolen = true;
      m.unmap(DATA);
    }
    m.map(va, R | W, va < second ? frame : undefined);
    return true;
  };
  assert.equal(m.cpu.run(1000), EXIT_ECALL);
  assert.equal(m.view.getUint32(frame * 4096 + 4092, true), 0xffffffff);
  assert.equal(m.view.getUint32(m.phys(second), true), 0xffffffff);
});

both('ebreak, illegal instructions and all zeros stop at their own address', (options) => {
  for (const [word, reason] of [[asm.ebreak(), EXIT_BREAK], [0x9002, EXIT_BREAK], [0xffffffff, EXIT_ILLEGAL], [0, EXIT_ILLEGAL]] as const) {
    const m = start(options, [asm.addi(A0, A0, 1), word]);
    assert.equal(m.cpu.run(1000), reason);
    assert.equal(m.pc, CODE + 4);
    assert.equal(m.x(A0), 1n);
  }
});

both('the time slice ends at a precise pc and can go on', (options) => {
  const m = start(options, [asm.addi(A0, A0, 1), asm.addi(A1, A1, 2), asm.jal(0, -8)]);
  for (let i = 0; i < 100; i++) assert.equal(m.cpu.run(1000), EXIT_FUEL);
  const count = m.x(A0);
  // Each slice may run over by one block.
  assert.ok(count >= 33_000n && count <= 34_000n, `${count}`);
  const done = (m.pc - CODE) / 4;
  assert.equal(m.x(A1), 2n * count - (done === 1 ? 2n : 0n));
});

both('step runs one instruction', (options) => {
  const m = start(options, [asm.addi(A0, 0, 5), asm.beq(0, 0, 8), asm.addi(A0, 0, 6), asm.jal(RA, 8), asm.ecall(), asm.jalr(0, RA, 0)]);
  const seen: number[] = [];
  let reason: number;
  do {
    seen.push(m.pc - CODE);
    reason = m.cpu.step();
  } while (reason === EXIT_STEP);
  assert.equal(reason, EXIT_ECALL);
  assert.deepEqual(seen, [0, 4, 12, 20, 16]);
  assert.equal(m.x(A0), 5n);
});

test('paired instructions still step and restart separately', () => {
  const m = start({ interpretOnly: true }, [asm.addi(A0, A0, 1), asm.addi(A1, A0, 2), asm.ld(A2, A2, 0), asm.ld(A3, A2, 0), asm.ecall()]);
  m.setX(A2, DATA);
  m.view.setBigInt64(m.phys(DATA), BigInt(DATA + 4096), true);
  assert.equal(m.cpu.step(), EXIT_STEP);
  assert.equal(m.pc, CODE + 4);
  assert.equal(m.x(A1), 0n);
  // Warm the first load, so the fast interpreter gets as far as the second.
  assert.equal(m.cpu.run(100), EXIT_FAULT);
  m.setX(A2, DATA);
  m.pc = CODE;
  assert.equal(m.cpu.run(100), EXIT_FAULT);
  assert.equal(m.pc, CODE + 12);
  assert.equal(m.x(A1), 4n);
  assert.equal(m.x(A2), BigInt(DATA + 4096));
  assert.deepEqual(faultOf(m), [DATA + 4096, ACCESS_READ, 0]);
  assert.equal(m.i32[STATE_FUEL >> 2], 96);
  m.map(DATA + 4096, R);
  m.view.setBigInt64(m.phys(DATA + 4096), 42n, true);
  assert.equal(m.cpu.run(100), EXIT_ECALL);
  assert.equal(m.x(A3), 42n);
});

both('a double overwriting a boxed single restores the boxing check', (options) => {
  const m = start(options, [asm.fmv_w_x(31, A0), asm.fadd_s(1, 31, 31), asm.fmv_d_x(31, A0), asm.fadd_s(2, 31, 31), asm.ecall()]);
  m.setX(A0, 0x3f800000);
  assert.equal(m.cpu.run(100), EXIT_ECALL);
  assert.equal(m.f(1), 0xffffffff40000000n);
  assert.equal(m.f(2), 0xffffffff7fc00000n);
});

both('an instruction that lies on two pages', (options) => {
  const m = start(options, [asm.jal(0, 4094)]);
  const next = CODE + 4096;
  const word = asm.addi(A0, A0, 42);
  m.write(next - 2, [word & 255, (word >>> 8) & 255]);
  m.pc = next - 2;
  assert.equal(m.cpu.run(100), EXIT_FAULT);
  assert.deepEqual(faultOf(m), [next, ACCESS_EXEC, 0]);
  assert.equal(m.pc, next - 2);
  m.map(next, R | X);
  m.write(next, [(word >>> 16) & 255, word >>> 24]);
  m.code(next + 2, [asm.ecall()]);
  assert.equal(m.cpu.run(100), EXIT_ECALL);
  assert.equal(m.x(A0), 42n);
  assert.equal(m.pc, next + 2);
});

both('code running from one page into the next', (options) => {
  const m = start(options, []);
  m.map(CODE + 4096, R | X);
  m.code(CODE + 4096 - 400, [...Array.from({ length: 200 }, () => asm.addi(A0, A0, 1)), asm.ecall()]);
  m.pc = CODE + 4096 - 400;
  assert.equal(m.cpu.run(1000), EXIT_ECALL);
  assert.equal(m.x(A0), 200n);
});

both('atomics', (options) => {
  const m = start(options, [
    asm.lr_w(A2, A0), asm.sc_w(A3, A0, A1), asm.ecall(),
    asm.lr_d(A2, A0), asm.sd(A1, A0, 0), asm.sc_d(A3, A0, 0), asm.ecall(),
    asm.sc_d(A3, A0, 0), asm.ecall(),
    asm.amoadd_w(A2, A0, A1), asm.ecall(),
    asm.amomaxu_d(A0, A0, A1), asm.ecall(),
  ]);
  const word = m.phys(DATA);
  m.view.setInt32(word, -5, true);
  m.setX(A0, DATA);
  m.setX(A1, 9);
  const go = (): void => {
    assert.equal(m.cpu.run(100), EXIT_ECALL);
    m.pc += 4;
  };
  go();
  assert.deepEqual([m.x(A2), m.x(A3), m.view.getInt32(word, true)], [-5n, 0n, 9]);
  // Memory changed between the two.
  m.view.setInt32(word, 1, true);
  go();
  assert.deepEqual([m.x(A2), m.x(A3), m.view.getInt32(word, true)], [1n, 1n, 9]);
  // No reservation left.
  go();
  assert.equal(m.x(A3), 1n);
  m.view.setInt32(word, 0x7fffffff, true);
  go();
  assert.deepEqual([m.x(A2), m.view.getInt32(word, true)], [0x7fffffffn, 0x7fffffff + 9 - 2 ** 32]);
  m.view.setBigInt64(word, -3n, true);
  go();
  assert.deepEqual([m.x(A0), m.view.getBigInt64(word, true)], [-3n, -3n]);
});

both('misaligned atomics are faults of their own kind', (options) => {
  for (const [word, access] of [[asm.lr_w(A2, A0), ACCESS_READ], [asm.sc_d(A2, A0, A1), ACCESS_WRITE], [asm.amoadd_w(A2, A0, A1), ACCESS_WRITE]] as const) {
    const m = start(options, [word]);
    m.setX(A0, DATA + 2);
    assert.equal(m.cpu.run(100), EXIT_FAULT);
    assert.deepEqual(faultOf(m), [DATA + 2, access, 1]);
    assert.deepEqual(m.faults, []);
    // The next ordinary fault is not marked.
    m.code(CODE, [asm.lb(A2, 0, 0)]);
    assert.equal(m.cpu.run(100), EXIT_FAULT);
    assert.deepEqual(faultOf(m), [0, ACCESS_READ, 0]);
  }
});

both('changed code is seen after fence.i, dropCode and syncInstructionCache', (options) => {
  const m = start(options, [asm.sw(A1, A0, 0), asm.fence_i(), asm.addi(A2, 0, 1), asm.ecall()]);
  m.map(CODE, R | W | X, m.phys(CODE) / 4096);
  const frame = m.phys(CODE) / 4096;
  m.setX(A0, CODE + 0x200);
  assert.equal(m.cpu.codeFrames[frame], 0);
  assert.equal(m.cpu.run(100), EXIT_ECALL);
  assert.equal(m.x(A2), 1n);
  assert.equal(m.cpu.codeFrames[frame], 1);
  m.setX(A0, CODE + 8);
  m.setX(A1, asm.addi(A2, 0, 2));
  m.pc = CODE;
  assert.equal(m.cpu.run(100), EXIT_ECALL);
  assert.equal(m.x(A2), 2n);
  m.view.setUint32(m.phys(CODE + 8), asm.addi(A2, 0, 3), true);
  m.cpu.dropCode(frame);
  assert.equal(m.cpu.codeFrames[frame], 0);
  m.pc = CODE + 8;
  assert.equal(m.cpu.run(100), EXIT_ECALL);
  assert.equal(m.x(A2), 3n);
  // Twice, since stores to a page have to be noticed again after each time.
  for (const value of [4, 5]) {
    const page = m.u8.slice(frame * 4096, frame * 4096 + 4096);
    new DataView(page.buffer).setUint32(8, asm.addi(A2, 0, value), true);
    m.store(frame, page);
    m.cpu.syncInstructionCache();
    m.pc = CODE + 8;
    assert.equal(m.cpu.run(100), EXIT_ECALL);
    assert.equal(m.x(A2), BigInt(value));
  }
});

both('the same frame at two addresses, and two address spaces', (options) => {
  // Returns the address of the next instruction, so position matters.
  const m = start(options, [asm.auipc(A0, 0), asm.ld(A1, A2, 0), asm.ecall()]);
  const frame = m.phys(CODE) / 4096;
  m.map(0x70000, R | X, frame);
  m.setX(A2, DATA);
  m.view.setBigInt64(m.phys(DATA), 1n, true);
  for (const pc of [CODE, 0x70000, CODE]) {
    m.pc = pc;
    assert.equal(m.cpu.run(100), EXIT_ECALL);
    assert.equal(m.x(A0), BigInt(pc));
    assert.equal(m.x(A1), 1n);
  }
  const other = m.newRoot();
  m.map(CODE, R | X, frame, other);
  const data = m.map(DATA, R | W, undefined, other);
  m.view.setBigInt64(data * 4096, 2n, true);
  for (let i = 0; i < 3; i++) {
    for (const [root, value] of [[other, 2n], [m.root, 1n]] as const) {
      m.cpu.setPageTable(root);
      m.pc = CODE;
      assert.equal(m.cpu.run(100), EXIT_ECALL);
      assert.equal(m.x(A1), value);
    }
  }
});

both('machines keep their own host and code at the same address', (options) => {
  const machine = (by: number): Machine => start(options, [asm.csrrs(A0, 0, 0xc01), asm.addi(A1, A1, by), asm.ecall()]);
  const a = machine(1);
  const b = machine(3);
  for (let i = 1; i <= 3; i++) {
    a.time = BigInt(i);
    b.time = BigInt(10 * i);
    for (const m of [a, b]) {
      m.pc = CODE;
      assert.equal(m.cpu.run(100), EXIT_ECALL);
      assert.equal(m.x(A0), m.time);
    }
    assert.equal(a.x(A1), BigInt(i));
    assert.equal(b.x(A1), BigInt(3 * i));
  }
});

both('counters', (options) => {
  const m = start(options, [asm.csrrs(A0, 0, 0xc01), asm.csrrs(A1, 0, 0xc02), asm.addi(0, 0, 0), asm.csrrs(A2, 0, 0xc02), asm.ecall()]);
  m.time = 123456789n;
  assert.equal(m.cpu.run(1000), EXIT_ECALL);
  assert.equal(m.x(A0), 123456789n);
  assert.ok(m.x(A2) >= m.x(A1));
});

both('state can be taken out and put back', (options) => {
  const m = start(options, [asm.addi(A0, A0, 1), asm.jal(0, -4)]);
  m.setX(S0, 5);
  m.cpu.run(100);
  const saved = new Uint8Array(0x230);
  m.cpu.saveState(saved);
  const [a0, pc] = [m.x(A0), m.pc];
  m.cpu.run(100);
  m.setX(T0, 1);
  assert.notEqual(m.x(A0), a0);
  m.cpu.loadState(saved);
  assert.deepEqual([m.x(A0), m.pc, m.x(S0), m.x(T0)], [a0, pc, 5n, 0n]);
});

test('code gets compiled when two address spaces take short turns', () => {
  const m = new Machine();
  const code = m.frame();
  m.map(CODE, R | W | X, code);
  m.code(CODE, [asm.addi(A0, A0, 1), asm.jal(0, -4)]);
  const threads = [m.root, m.newRoot()].map((root) => {
    m.map(CODE, R | X, code, root);
    m.reset();
    m.pc = CODE;
    const state = new Uint8Array(STATE_SAVE_BYTES);
    m.cpu.saveState(state);
    return { root, state };
  });
  // Far fewer rounds per turn than it takes to get hot.
  for (let turn = 0; turn < 3000; turn++) {
    const { root, state } = threads[turn % 2]!;
    m.cpu.setPageTable(root);
    m.cpu.loadState(state);
    assert.equal(m.cpu.run(20), EXIT_FUEL);
    m.cpu.saveState(state);
  }
  assert.equal(m.cpu.stats.compiledRegions, 1);
  assert.equal(m.x(A0), 15000n);
});

both('changes to a page table that is not in use are seen when it comes back', (options) => {
  const m = new Machine(options);
  const [one, two] = [m.root, m.newRoot()];
  const frames = [1, 2].map((value) => {
    m.map(0x90000, R | W);
    m.code(0x90000, [asm.addi(A0, 0, value), asm.ecall()]);
    return m.phys(0x90000) / 4096;
  });
  m.map(CODE, R | X, frames[0], one);
  m.map(CODE, R | X, frames[1], two);
  const run = (root: number): bigint => {
    m.cpu.setPageTable(root);
    m.pc = CODE;
    assert.equal(m.cpu.run(100), EXIT_ECALL);
    return m.x(A0);
  };
  assert.equal(run(one), 1n);
  assert.equal(run(two), 2n);
  assert.equal(run(one), 1n);
  // Written straight into the table, and nobody tells the CPU.
  m.i32[m.pte(CODE, two) >> 2] = m.i32[m.pte(CODE, one) >> 2]!;
  assert.equal(run(two), 1n);
  m.i32[m.pte(CODE, one) >> 2] = 0;
  m.cpu.setPageTable(one);
  m.pc = CODE;
  assert.equal(m.cpu.run(100), EXIT_FAULT);
  assert.equal(m.pc, CODE);
});

test('code page checks cover collisions across the end of the table and probe overflow', () => {
  for (const count of [SPACE_PROBES, SPACE_PROBES + 1]) {
    const m = start({ compileEagerly: true }, [asm.addi(A0, 0, 7), asm.ecall()]);
    const frame = m.phys(CODE) / 4096;
    // The first alias lands in the last row. The rest probe from there and wrap.
    const aliases = Array.from({ length: count }, (_, i) => ((i + 1) * SPACE_ROWS - 2) * 4096);
    for (const va of aliases) m.map(va, R | X, frame);
    for (const va of [...aliases, CODE]) {
      m.pc = va;
      assert.equal(m.cpu.run(100), EXIT_ECALL);
      assert.equal(m.x(A0), 7n);
    }
    // Change the oldest dependency, or the page that did not fit, while away.
    const changed = count === SPACE_PROBES ? aliases[0]! : aliases.at(-1)!;
    m.cpu.setPageTable(m.newRoot());
    m.i32[m.pte(changed) >>> 2] = 0;
    m.cpu.setPageTable(m.root);
    m.pc = changed;
    assert.equal(m.cpu.run(100), EXIT_FAULT);
    assert.deepEqual(faultOf(m), [changed, ACCESS_EXEC, 0]);
    m.pc = CODE;
    assert.equal(m.cpu.run(100), EXIT_ECALL);
  }
});

both('calls may go deeper than the host could follow', (options) => {
  const m = new Machine(options);
  const stack = 0x1000000;
  m.mapRange(stack - 0x200000, stack, R | W);
  m.map(CODE, R | X);
  // f(n) = n === 0 ? 0 : f(n - 1) + 1
  m.code(CODE, [
    asm.jal(RA, 8), asm.ecall(),
    asm.bne(A0, 0, 8), asm.jalr(0, RA, 0),
    asm.addi(SP, SP, -16), asm.sd(RA, SP, 8), asm.addi(A0, A0, -1), asm.jal(RA, -20), asm.addi(A0, A0, 1), asm.ld(RA, SP, 8), asm.addi(SP, SP, 16), asm.jalr(0, RA, 0),
  ]);
  for (let round = 0; round < 3; round++) {
    m.pc = CODE;
    m.setX(SP, stack);
    m.setX(A0, 100_000);
    assert.equal(m.cpu.run(10_000_000), EXIT_ECALL);
    assert.equal(m.pc, CODE + 4);
    assert.equal(m.x(A0), 100_000n);
    assert.equal(m.x(SP), BigInt(stack));
  }
});

both('code that is unmapped or replaced does not run any more', (options) => {
  const m = new Machine(options);
  const other = 0x30000;
  m.map(CODE, R | X);
  m.map(other, R | X);
  // Calls a function on another page, which touches a page that is not there.
  m.code(CODE, [asm.lui(T0, other), asm.jalr(RA, T0, 0), asm.lui(T0, other), asm.jalr(RA, T0, 0x100), asm.ecall()]);
  m.code(other, [asm.ld(A1, A2, 0), asm.jalr(0, RA, 0)]);
  m.code(other + 0x100, [asm.addi(A0, 0, 1), asm.jalr(0, RA, 0)]);
  m.map(0x40000, R | W);
  const run = (): number => {
    m.pc = CODE;
    m.setX(A2, 0x40000);
    return m.cpu.run(1000);
  };
  for (let i = 0; i < 3; i++) assert.equal(run(), EXIT_ECALL);
  assert.equal(m.x(A0), 1n);
  // The kernel puts another page in place of the function while the program waits for a fault.
  m.unmap(0x40000);
  m.map(0x90000, R | W);
  m.code(0x90000, [asm.ld(A1, A2, 0), asm.jalr(0, RA, 0)]);
  m.code(0x90100, [asm.addi(A0, 0, 2), asm.jalr(0, RA, 0)]);
  m.onFault = (va) => {
    if (va !== 0x40000) return false;
    m.map(va, R | W);
    m.map(other, R | X, m.phys(0x90000) / 4096);
    return true;
  };
  assert.equal(run(), EXIT_ECALL);
  assert.equal(m.x(A0), 2n);
  m.unmap(other);
  assert.equal(run(), EXIT_FAULT);
  assert.equal(m.pc, other);
});

test('switch cases that get hot later join the compiled loop', () => {
  // The head runs twice as often as either case. Each case jumps directly back to it.
  const m = start({}, [asm.addi(A0, A0, -1), asm.beq(A0, 0, 12), asm.xori(A1, A1, 16), asm.jalr(0, A1, 0), asm.ecall()]);
  for (const [at, by] of [[64, 1], [80, 3]] as const) m.code(CODE + at, [asm.addi(A2, A2, by), asm.jal(0, -at - 4)]);
  m.setX(A0, 100_001);
  m.setX(A1, CODE + 64);
  assert.equal(m.cpu.run(1_000_000), EXIT_ECALL);
  assert.equal(m.x(A2), 200_000n);
  assert.equal(m.view.getFloat64(STATE_INSTRET, true), 600_003);
  // One compilation for the head, then one for both cases together.
  assert.equal(m.cpu.stats.compiledRegions, 2);
});

both('a loop that only consists of jumps through a register', (options) => {
  const m = new Machine(options);
  m.map(CODE, R | X);
  m.code(CODE, [asm.addi(A0, A0, 1), asm.jalr(0, A1, 0)]);
  m.pc = CODE;
  m.setX(A1, CODE);
  for (let round = 0; round < 5; round++) {
    const before = m.view.getFloat64(STATE_INSTRET, true);
    assert.equal(m.cpu.run(1000), EXIT_FUEL);
    const count = m.view.getFloat64(STATE_INSTRET, true);
    assert.ok(count >= before + 1000 && count < before + 1010, `${count - before} instructions`);
    assert.equal(m.x(A0), BigInt(Math.ceil(count / 2)));
  }
  // The same place 4 GB further on is not the same place.
  const far = CODE + 2 ** 32;
  m.setX(A1, far);
  assert.equal(m.cpu.run(1000), EXIT_FAULT);
  assert.equal(m.pc, far);
  m.map(far, R | X);
  m.code(far, [asm.addi(A0, 0, 7), asm.ecall()]);
  assert.equal(m.cpu.run(1000), EXIT_ECALL);
  assert.equal(m.x(A0), 7n);
});

both('more address spaces than there is room for', (options) => {
  const m = new Machine(options);
  const COUNT = 40;
  const roots = [m.root, ...Array.from({ length: COUNT - 1 }, () => m.newRoot())];
  const frames = roots.map((_, i) => {
    m.map(DATA, R | W);
    m.code(DATA, [asm.addi(A0, 0, i), asm.ecall()]);
    return m.phys(DATA) / 4096;
  });
  for (let round = 0; round < 4; round++) {
    // Every process finds another program at the same address than the last time.
    roots.forEach((root, i) => m.map(CODE, R | X, frames[(i * 7 + round) % COUNT], root));
    for (const i of [...roots.keys(), 0, 1, 0]) {
      m.cpu.setPageTable(roots[i]!);
      m.pc = CODE;
      assert.equal(m.cpu.run(100), EXIT_ECALL);
      assert.equal(m.x(A0), BigInt((i * 7 + round) % COUNT));
    }
  }
});

both('more code than there is room for', (options) => {
  const m = new Machine(options);
  // Just above 512 pages for one address space, and 4096 pieces of compiled code.
  const [PAGES, STEP] = [520, 512];
  const functions = 0x1000000;
  const other = m.newRoot();
  m.map(CODE, R | X);
  // Calls one function after the other.
  m.code(CODE, [asm.jalr(RA, S0, 0), asm.addi(S0, S0, STEP), asm.bne(S0, A1, -8), asm.ecall()]);
  for (let page = 0; page < PAGES; page++) {
    const va = functions + page * 4096;
    m.map(va, R | X);
    for (let at = 0; at < 4096; at += STEP) m.code(va + at, [asm.slli(A0, A0, 1), asm.xori(A0, A0, (page * 8 + at / STEP) % 2000), asm.addi(A0, A0, 3), asm.jalr(0, RA, 0)]);
  }
  /** What all functions make of zero, with the pages in this order. */
  const expected = (order: (page: number) => number): bigint => {
    let x = 0n;
    for (let page = 0; page < PAGES; page++) for (let i = 0; i < 4096 / STEP; i++) x = BigInt.asUintN(64, ((x << 1n) ^ BigInt((order(page) * 8 + i) % 2000)) + 3n);
    return x;
  };
  const run = (): bigint => {
    m.pc = CODE;
    m.setX(A0, 0);
    m.setX(S0, functions);
    m.setX(A1, functions + PAGES * 4096);
    assert.equal(m.cpu.run(1_000_000), EXIT_ECALL);
    return BigInt.asUintN(64, m.x(A0));
  };
  assert.equal(run(), expected((page) => page));
  if (options.compileEagerly) assert.ok(m.cpu.stats.compiledRegions > 4096);
  // Two pages change places while another process runs.
  m.cpu.setPageTable(other);
  const [a, b] = [m.pte(functions + 510 * 4096) >> 2, m.pte(functions + 3 * 4096) >> 2];
  [m.i32[a], m.i32[b]] = [m.i32[b]!, m.i32[a]!];
  m.cpu.setPageTable(m.root);
  const swapped = (page: number): number => (page === 3 ? 510 : page === 510 ? 3 : page);
  assert.equal(run(), expected(swapped));
});

test('code that jumps back and forth over more than 4 GB', () => {
  const m = new Machine();
  const near = CODE + 0x100;
  const far = CODE + 0x14_0000_2000;
  m.map(CODE, R | X);
  m.map(far, R | X);
  m.setX(S0, CODE);
  m.code(CODE, [asm.addi(A1, A1, 1), asm.jalr(0, A2, 0)]);
  for (const at of [near, far]) m.code(at, [asm.addi(A0, 0, 2), asm.addi(A0, A0, -1), asm.bne(A0, 0, -4), asm.ecall(), asm.jalr(0, S0, 0)]);
  m.pc = CODE;
  // The first jumps give the code before them a lead, so that it is compiled first and asks what belongs to it.
  for (let i = 1; i <= 20000; i++) {
    const to = i < 2000 ? near : far;
    m.setX(A2, to);
    assert.equal(m.cpu.run(1000), EXIT_ECALL);
    assert.equal(m.pc, to + 12);
    m.pc += 4;
  }
  assert.equal(m.x(A1), 20000n);
  assert.ok(m.cpu.stats.compiledRegions >= 2);
});

both('memory above 2 GiB', (options) => {
  const m = new Machine(options, 2100, 2 ** 31 / 4096 + 16);
  m.map(CODE, R | X);
  m.map(CODE + 4096, R | X);
  m.map(DATA, R | W);
  m.map(DATA + 4096, R | W);
  // Halfwords first, so that one instruction lies on two pages, and data that does, too.
  const at = CODE + 4096 - 12;
  m.code(at, [0x0001, asm.ld(A2, A1, 0), asm.add(A2, A2, A0), asm.sd(A2, A1, 0), asm.addi(A0, A0, -1), asm.bne(A0, 0, -16), asm.ecall()]);
  m.pc = at;
  m.setX(A0, 100);
  m.setX(A1, DATA + 4092);
  assert.equal(m.cpu.run(10_000), EXIT_ECALL);
  assert.equal(m.x(A2), 5050n);
  assert.deepEqual([...m.read(DATA + 4092, 8)], [0xba, 0x13, 0, 0, 0, 0, 0, 0]);
});

test('code that gets hot while its page is away comes back', () => {
  const m = start({}, [asm.ecall()]);
  const run = (): number => {
    m.pc = CODE;
    return m.cpu.run(100);
  };
  // As often as it takes to be compiled, less one.
  for (let i = 0; i < 8000; i++) assert.equal(run(), EXIT_ECALL);
  const frame = Math.floor(m.phys(CODE) / 4096);
  m.unmap(CODE);
  m.onFault = (va) => {
    m.map(va, R | X, frame);
    return true;
  };
  assert.equal(run(), EXIT_ECALL);
  assert.deepEqual(m.faults, [{ va: CODE, access: ACCESS_EXEC }]);
});

test('a code budget changes resident code and preserves compilation totals', () => {
  for (const maxCodeBytes of [0, 1, 1 << 20]) {
    const m = start({ compileEagerly: true, maxCodeBytes }, [asm.addi(A0, 0, 7), asm.ecall()]);
    assert.equal(m.cpu.run(100), EXIT_ECALL);
    assert.equal(m.x(A0), 7n);
    const stats = m.cpu.stats;
    assert.equal(stats.compiledBytesTotal > 0, maxCodeBytes > 0);
    assert.equal(stats.activeRegions > 0, maxCodeBytes > 1);
    assert.equal(stats.evictedRegions > 0, maxCodeBytes === 1);
    assert.ok(stats.activeWasmBytes <= maxCodeBytes);
  }
});

test('shared modules use each processor’s memory and compare every byte', () => {
  const run = (value: number, delta: number) => {
    const m = start({ compileEagerly: true, reuseModules: true }, [asm.lw(A1, A0, 0), asm.addi(A1, A1, delta), asm.ecall()]);
    m.setX(A0, DATA);
    m.i32[m.phys(DATA) >> 2] = value;
    assert.equal(m.cpu.run(100), EXIT_ECALL);
    assert.equal(m.x(A1), BigInt(value + delta));
    return m.cpu.stats;
  };
  run(40, 2);
  assert.ok(run(10, 2).reusedModules > 0);
  assert.ok(run(10, 3).builtModules > 0);
});
