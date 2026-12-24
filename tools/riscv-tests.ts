/**
 * Builds the user-level part of https://github.com/riscv-software-src/riscv-tests
 * and runs it. The sources are not part of this repository:
 *
 *   node tools/riscv-tests.ts <path to a riscv-tests checkout> [filter]
 *
 * Needs clang and ld.lld with a riscv64 target.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EXIT_ECALL, EXIT_FUEL } from '../src/cpu/layout.ts';
import type { CpuOptions } from '../src/cpu/types.ts';
import { loadElf } from '../test/cpu/support/elf.ts';
import { Machine } from '../test/cpu/support/machine.ts';

const SUITES = ['rv64ui', 'rv64um', 'rv64ua', 'rv64uf', 'rv64ud', 'rv64uc', 'rv64uzba', 'rv64uzbb', 'rv64uzbs', 'rv64uzicond'];

/**
 * The environment the tests expect, for a machine that only has user mode: gp
 * holds the test number, an ecall ends it. Clearing fcsr first is what the
 * original environment does too, and what makes the CPU track flags.
 */
const HEADER = `
#define RVTEST_RV64U .macro init; .endm
#define RVTEST_RV64UF .macro init; csrwi fcsr, 0; .endm
#define TESTNUM gp
#define RVTEST_CODE_BEGIN .text; .globl _start; _start: init; li TESTNUM, 0
#define RVTEST_CODE_END ebreak
#define RVTEST_PASS li a7, 93; li a0, 0; ecall
#define RVTEST_FAIL li a7, 93; mv a0, TESTNUM; ecall
#define EXTRA_DATA
#define RVTEST_DATA_BEGIN EXTRA_DATA .align 4; .globl begin_signature; begin_signature:
#define RVTEST_DATA_END .align 4; .globl end_signature; end_signature:
`;

const MODES: [string, CpuOptions][] = [
  ['interpret', { interpretOnly: true }],
  ['compile', { compileEagerly: true }],
  ['mixed', {}],
];

const [root, filter = ''] = process.argv.slice(2);
if (!root || !existsSync(join(root, 'isa', 'macros'))) {
  console.error('usage: node tools/riscv-tests.ts <path to a riscv-tests checkout> [filter]');
  process.exit(2);
}

const work = mkdtempSync(join(tmpdir(), 'riscv-tests-'));
let failed = 0;
let passed = 0;
try {
  mkdirSync(join(work, 'env'));
  writeFileSync(join(work, 'env', 'riscv_test.h'), HEADER);
  // Code is writable for fence_i, which modifies itself.
  writeFileSync(join(work, 'link.ld'), 'OUTPUT_ARCH(riscv) ENTRY(_start) PHDRS { all PT_LOAD FLAGS(7); } SECTIONS { . = 0x10000; .text : { *(.text*) } :all . = ALIGN(4096); .data : { *(.data*) *(.sdata*) *(.rodata*) *(.bss*) } :all }');
  for (const suite of SUITES) {
    const dir = join(root, 'isa', suite);
    if (!existsSync(dir)) continue;
    for (const file of readdirSync(dir).filter((name) => name.endsWith('.S'))) {
      const name = `${suite}/${file.slice(0, -2)}`;
      if (!name.includes(filter)) continue;
      const elf = join(work, name.replace('/', '-'));
      execFileSync('clang', [
        '--target=riscv64-unknown-elf', '-march=rv64gc_zba_zbb_zbs_zicond1p0', '-menable-experimental-extensions', '-mabi=lp64d', '-static', '-nostdlib', '-fuse-ld=lld', '-Wno-unused-command-line-argument',
        `-I${join(work, 'env')}`, `-I${join(root, 'isa', 'macros', 'scalar')}`, `-T${join(work, 'link.ld')}`, '-o', elf, join(dir, file),
      ]);
      const program = readFileSync(elf);
      for (const [mode, options] of MODES) {
        const result = runTest(program, options);
        if (result === '') passed++;
        else {
          failed++;
          console.log(`FAIL ${name} (${mode}): ${result}`);
        }
      }
    }
  }
} finally {
  rmSync(work, { recursive: true });
}
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

function runTest(program: Uint8Array, options: CpuOptions): string {
  const machine = new Machine(options);
  machine.pc = loadElf(machine, program);
  const reason = machine.cpu.run(20_000_000);
  if (reason === EXIT_FUEL) return `does not end, pc 0x${machine.pc.toString(16)}, test ${machine.x(3)}`;
  if (reason !== EXIT_ECALL) return `exit reason ${reason} at 0x${machine.pc.toString(16)}, test ${machine.x(3)}`;
  return machine.x(17) === 93n && machine.x(10) === 0n ? '' : `test ${machine.x(10)}`;
}
