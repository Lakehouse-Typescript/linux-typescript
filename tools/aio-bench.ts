/** Submit semaphore reads, then collect the completions. Run with node tools/aio-bench.ts. */
import { O_RDWR } from '../src/fs/vfs.ts';
import { nodeHost } from '../src/host/node.ts';
import { aioCalls } from '../src/kernel/aio.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';
import { EventFile } from '../src/kernel/eventfd.ts';
import { settle } from '../src/kernel/wait.ts';
import { StructWriter } from '../src/lib/struct.ts';
import { PROT_READ, PROT_WRITE } from '../src/mm/vma.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const task = startInit(kernel, memoryRoot(kernel), { mounts: false });
const file = new EventFile(kernel, 0, true, O_RDWR);
const fd = task.files.install(file, false);
const base = 0x10000;
const list = base + 4096;
const limit = 65536;
const out = list + limit * 8;
task.space!.map({ start: base, length: out + 32 * limit - base, prot: PROT_READ | PROT_WRITE });
task.mem.write(base + 64, new StructWriter(64).at(20).u32(fd).u64(base + 32).u64(8).bytes);
for (let i = 0; i < limit; i++) task.mem.writeU64(list + 8 * i, base + 64);

function cpuMs(): number {
  const { user, system } = process.threadCpuUsage?.() ?? process.cpuUsage();
  return (user + system) / 1000;
}

function burst(count: number, batch: number, rounds = 1): number {
  task.mem.writeU64(base, 0);
  aioCalls.io_setup!(task, count, base, 0, 0, 0, 0);
  const id = task.mem.readU64(base);
  file.signal(count * rounds);
  const start = cpuMs();
  for (let i = 0; i < rounds; i++) {
    if (settle(aioCalls.io_submit!(task, id, count, list, 0, 0, 0)).next().value !== count) throw new Error('short submission');
    for (let j = 0; j < count; j += batch) {
      const got = settle(aioCalls.io_getevents!(task, id, 0, batch, out, 0, 0)).next().value;
      if (got !== batch || task.mem.readI64(out + (batch - 1) * 32 + 16) !== 8) throw new Error('wrong completion');
    }
  }
  const elapsed = cpuMs() - start;
  aioCalls.io_destroy!(task, id, 0, 0, 0, 0, 0);
  return elapsed;
}

for (let i = 0; i < 8; i++) burst(1024, 64);
for (const [count, batch, rounds] of [[1, 1, 8192], [1024, 64, 8], [16384, 1, 1], [limit, 128, 1]] as const) {
  const times = Array.from({ length: 7 }, () => burst(count, batch, rounds)).sort((a, b) => a - b);
  console.log(`${rounds} x ${count} reads, batches of ${batch}: median ${times[3]!.toFixed(3)} ms CPU`);
}
