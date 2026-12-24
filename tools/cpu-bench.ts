/**
 * Speed of the processor on a few small C programs, in million instructions per second.
 *
 *   node tools/cpu-bench.ts [filter]
 *
 * Needs clang and ld.lld with a riscv64 target.
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EXIT_ECALL, EXIT_FUEL, STATE_INSTRET, STATE_SAVE_BYTES } from '../src/cpu/layout.ts';
import type { CpuOptions } from '../src/cpu/types.ts';
import { loadElf } from '../test/cpu/support/elf.ts';
import { Machine, R, W } from '../test/cpu/support/machine.ts';

const SOURCE = `
typedef unsigned long u64; typedef unsigned int u32; typedef unsigned char u8;
#define NOINLINE __attribute__((noinline))
static u8 heap[1 << 20];

NOINLINE u64 integer(u64 n) { u64 x = 88172645463325252ul, s = 0; while (n--) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; s += x & 0xff; if (x & 1) s ^= x; } return s; }
NOINLINE u64 word32(u64 n) { u32 a = 1, b = 2, c = 3; while (n--) { a = a * 1664525 + 1013904223; b = (b << 5) + b + (a >> 16); c ^= a + b; } return c; }
NOINLINE u64 divide(u64 n) { u64 s = 0; for (u64 i = 1; i < n; i++) s += (i * 0x9e3779b97f4a7c15ul) / 10 + (n * i) % (i | 1); return s; }
NOINLINE u64 memory(u64 n) { u32 *a = (u32 *)heap; u64 s = 0; while (n--) { for (int i = 0; i < 4096; i++) { a[i] += i ^ (u32)s; s += a[i]; } } return s; }
NOINLINE u64 bytes(u64 n) { u64 h = 0; while (n--) { for (u8 *p = heap; p < heap + 16384; p++) { h = h * 31 + *p; *p = h; } } return h; }
NOINLINE u64 sieve(u64 n) { u64 count = 0; while (n--) { for (int i = 0; i < 65536; i++) heap[i] = 1; count = 0; for (int i = 2; i < 65536; i++) if (heap[i]) { count++; for (int j = i * 2; j < 65536; j += i) heap[j] = 0; } } return count; }
struct node { struct node *next; u64 value; };
NOINLINE u64 chase(u64 n) { struct node *a = (struct node *)heap; for (int i = 0; i < 1000; i++) { a[i].next = &a[(i * 7 + 1) % 1000]; a[i].value = i; } u64 s = 0; struct node *p = a; while (n--) { s += p->value; p = p->next; } return s; }

NOINLINE u64 fib(u64 n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
static u64 add(u64 a, u64 b) { return a + b; } static u64 sub(u64 a, u64 b) { return a - b; } static u64 xor(u64 a, u64 b) { return a ^ b; } static u64 mul(u64 a, u64 b) { return a * b; }
static u64 (*volatile table[4])(u64, u64) = { add, sub, xor, mul };
NOINLINE u64 pointers(u64 n) { u64 s = 1; for (u64 i = 0; i < n; i++) s = table[i & 3](s, i); return s; }
static int compare(const void *a, const void *b) { u32 x = *(u32 *)a, y = *(u32 *)b; return x < y ? -1 : x > y; }
NOINLINE void sort(u32 *a, int n, int (*cmp)(const void *, const void *)) { if (n < 2) return; u32 p = a[n / 2]; int i = 0, j = n - 1; for (;;) { while (cmp(&a[i], &p) < 0) i++; while (cmp(&a[j], &p) > 0) j--; if (i >= j) break; u32 t = a[i]; a[i] = a[j]; a[j] = t; i++; j--; } sort(a, i, cmp); sort(a + i, n - i, cmp); }
NOINLINE u64 quicksort(u64 n) { u32 *a = (u32 *)heap; u64 x = 1; while (n--) { for (int i = 0; i < 20000; i++) { x = x * 6364136223846793005ul + 1; a[i] = x >> 40; } sort(a, 20000, compare); } return a[0] + a[19999]; }
NOINLINE u64 machine(u64 n) { static const u8 code[] = { 0, 1, 2, 3, 1, 4, 0, 5, 2, 1, 6 }; u64 a = 0, b = 1; int pc = 0; while (n--) { switch (code[pc++]) { case 0: a += b; break; case 1: b ^= a; break; case 2: a <<= 1; break; case 3: b++; break; case 4: a -= 3; break; case 5: b = a >> 3; break; case 6: pc = 0; break; } } return a ^ b; }

NOINLINE u64 nbody(u64 n) { double x[4] = {0, 1, 2, 3}, y[4] = {1, 0, 3, 2}, vx[4] = {0}, vy[4] = {0}; while (n--) { for (int i = 0; i < 4; i++) for (int j = 0; j < 4; j++) if (i != j) { double dx = x[j] - x[i], dy = y[j] - y[i], d = dx * dx + dy * dy + 0.01; double f = 0.001 / (d * __builtin_sqrt(d)); vx[i] += dx * f; vy[i] += dy * f; } for (int i = 0; i < 4; i++) { x[i] += vx[i]; y[i] += vy[i]; } } return (u64)(x[0] * 1e6) ^ (u64)(y[1] * 1e6); }
NOINLINE u64 mandelbrot(u64 n) { u64 s = 0; for (u64 k = 0; k < n; k++) { double cx = (double)(k % 100) / 50 - 1.5, cy = (double)(k / 100 % 100) / 50 - 1, a = 0, b = 0; int i = 0; for (; i < 200 && a * a + b * b < 4; i++) { double t = a * a - b * b + cx; b = 2 * a * b + cy; a = t; } s += i; } return s; }
NOINLINE u64 dot(u64 n) { double *a = (double *)heap; for (int i = 0; i < 2048; i++) a[i] = i * 0.5; double s = 0; while (n--) for (int i = 0; i < 1024; i++) s += a[i] * a[i + 1024]; return (u64)s; }
NOINLINE u64 floats(u64 n) { float *a = (float *)heap; for (int i = 0; i < 1024; i++) a[i] = i; float s = 0; while (n--) for (int i = 0; i < 1023; i++) { a[i] = a[i] * 0.5f + a[i + 1] * 0.499f; s += a[i]; } return (u64)s; }

void _start(u64 which, u64 n) {
  static u64 (*const all[])(u64) = { integer, word32, divide, memory, bytes, sieve, chase, fib, pointers, quicksort, machine, nbody, mandelbrot, dot, floats };
  __asm__ volatile(".option push; .option norelax; la gp, __global_pointer$; .option pop");
  register u64 a0 __asm__("a0") = all[which](n);
  __asm__ volatile("ecall" :: "r"(a0));
}
`;
/** Name, amount of work for the compiler, and by how much less the interpreter gets. */
const PROGRAMS: [string, number][] = [
  ['integer', 60e6], ['word32', 80e6], ['divide', 20e6], ['memory', 15e3], ['bytes', 5e3], ['sieve', 400], ['chase', 150e6], ['fib', 36], ['pointers', 30e6], ['quicksort', 40], ['machine', 50e6],
  ['nbody', 2e6], ['mandelbrot', 300e3], ['dot', 100e3], ['floats', 50e3],
];

const filter = process.argv[2] ?? '';
const work = mkdtempSync(join(tmpdir(), 'cpu-bench-'));
let program: Uint8Array;
try {
  writeFileSync(join(work, 'bench.c'), SOURCE);
  execFileSync('clang', [
    '--target=riscv64-unknown-elf', '-march=rv64gc', '-mabi=lp64d', '-mcmodel=medany', '-O2', '-ffreestanding', '-fno-math-errno', '-fno-vectorize', '-fno-unroll-loops', '-static', '-nostdlib', '-fuse-ld=lld', '-Wl,-Ttext=0x10000', '-o',
    join(work, 'bench'), join(work, 'bench.c'),
  ]);
  program = readFileSync(join(work, 'bench'));
} finally {
  if (!process.env['KEEP']) rmSync(work, { recursive: true });
  else console.log(work);
}

console.log(`${'million instructions/s'.padEnd(24)}${'interpreter'.padStart(12)}${'compiler'.padStart(12)}`);
PROGRAMS.forEach(([name, n], which) => {
  if (!name.includes(filter)) return;
  const slow = measure(which, name === 'fib' ? n - 7 : Math.ceil(n / 12), { interpretOnly: true });
  const fast = measure(which, n, {});
  console.log(`${name.padEnd(24)}${slow.toFixed(0).padStart(12)}${fast.toFixed(0).padStart(12)}`);
});

/** CPU time of this thread where the system tells, so that other programs disturb less. */
function now(): number {
  try {
    return Number(readFileSync('/proc/thread-self/schedstat', 'utf8').split(' ')[0]) / 1e6;
  } catch {
    return performance.now();
  }
}

/** Programs in address spaces of their own that take turns, like the two ends of a pipe. */
if ('switching'.includes(filter)) {
  console.log(`\n${'two programs take turns'.padEnd(24)}${'interpreter'.padStart(12)}${'compiler'.padStart(12)}${'per switch'.padStart(12)}`);
  // What a switch costs can only be told from the noise when there are many.
  for (const slice of [2_000, 20_000, 200_000]) {
    const slow = takeTurns(slice, 20e6, { interpretOnly: true });
    const fast = takeTurns(slice, 200e6, {});
    console.log(`${`every ${slice} instructions`.padEnd(24)}${slow.speed.toFixed(0).padStart(12)}${fast.speed.toFixed(0).padStart(12)}${(slice < 10_000 ? `${fast.switchCost.toFixed(2)} us` : '').padStart(12)}`);
  }
}

function takeTurns(slice: number, total: number, options: CpuOptions): { speed: number; switchCost: number } {
  const m = new Machine(options);
  const threads = ['fib', 'quicksort'].map((name) => {
    m.root = m.newRoot();
    m.cpu.setPageTable(m.root);
    m.reset();
    m.pc = loadElf(m, program);
    m.mapRange(0x7f000000, 0x7f010000, R | W);
    m.setX(2, 0x7f010000);
    m.setX(10, PROGRAMS.findIndex(([n]) => n === name));
    m.setX(11, 100);
    const state = new Uint8Array(STATE_SAVE_BYTES);
    m.cpu.saveState(state);
    return { root: m.root, state };
  });
  const run = (turns: number, instructions: number, isSwitching: boolean): number => {
    const start = now();
    for (let turn = 0; turn < turns; turn++) {
      const t = threads[isSwitching ? turn % 2 : (turn * 2 / turns) | 0]!;
      if (isSwitching || turn % (turns / 2) === 0) m.cpu.setPageTable(t.root);
      m.cpu.loadState(t.state);
      m.cpu.run(instructions);
      m.cpu.saveState(t.state);
    }
    return now() - start;
  };
  // Rounded so that both halves are the same.
  const turns = Math.ceil(total / slice / 2) * 2;
  const ms = run(turns, slice, true);
  const alone = run(turns, slice, false);
  return { speed: (turns * slice) / ms / 1000, switchCost: ((ms - alone) * 1000) / turns };
}

function measure(which: number, n: number, options: CpuOptions): number {
  const m = new Machine(options);
  m.pc = loadElf(m, program);
  m.mapRange(0x7f000000, 0x7f010000, R | W);
  m.setX(2, 0x7f010000);
  m.setX(10, which);
  m.setX(11, n);
  const start = now();
  let reason;
  // Time slices of the size a kernel would use.
  while ((reason = m.cpu.run(2_000_000)) === EXIT_FUEL);
  const ms = now() - start;
  if (reason !== EXIT_ECALL) throw new Error(`stopped with reason ${reason} at 0x${m.pc.toString(16)}`);
  return m.view.getFloat64(STATE_INSTRET, true) / ms / 1000;
}
