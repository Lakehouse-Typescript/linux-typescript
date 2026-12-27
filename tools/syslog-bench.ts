/** Run with node tools/syslog-bench.ts. Exercise a full kernel log through guest system calls. */
import { nodeHost } from '../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';
import { NR } from '../src/kernel/nr.ts';
import { PROT_READ, PROT_WRITE } from '../src/mm/vma.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const task = startInit(kernel, memoryRoot(kernel), { mounts: false });
const addr = 0x10000;
task.space!.map({ start: addr, length: 1 << 20, prot: PROT_READ | PROT_WRITE });

function syslog(type: number, length: number): number {
  const call = kernel.syscalls[NR.syslog]!(task, type, addr, length, 0, 0, 0);
  const n = typeof call === 'number' ? call : call.next().value;
  if (n === undefined || n < 0) throw new Error('syslog failed');
  return n;
}

function cpuMs(): number {
  const { user, system } = process.threadCpuUsage?.() ?? process.cpuUsage();
  return (user + system) / 1000;
}

function measure(label: string, op: () => void): void {
  let count = 1;
  const run = () => {
    const start = cpuMs();
    for (let i = 0; i < count; i++) op();
    return cpuMs() - start;
  };
  while (run() < 15) count *= 2;
  const times = Array.from({ length: 9 }, run).sort((a, b) => a - b);
  console.log(`${label}: median CPU ${(times[4]! * 1000 / count).toFixed(3)} us per call`);
}

const append = () => kernel.log(6, 'running a guest process');
for (let i = 0; i < 4096; i++) append();
measure('append', append);
const total = syslog(3, 1 << 20);
measure('unread size', () => {
  if (syslog(9, 0) !== total) throw new Error('wrong size');
});
for (const length of [256, 1 << 20]) {
  const expected = syslog(3, length);
  if (expected === 0 || expected > length) throw new Error('bad snapshot');
  measure(`snapshot, ${length} bytes`, () => {
    if (syslog(3, length) !== expected) throw new Error('wrong snapshot size');
  });
}
if (syslog(2, total) !== total) throw new Error('short read');
measure('append and read one line', () => {
  append();
  if (syslog(2, 256) !== total / 4096) throw new Error('wrong line size');
});
