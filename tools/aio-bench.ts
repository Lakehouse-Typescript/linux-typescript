/** Run with node tools/aio-bench.ts. Time io_getevents separately from submission. */
import { PAGE_SIZE } from '../src/cpu/layout.ts';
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
const fd = task.files.install(new EventFile(kernel, 0, false, O_RDWR), false);
const count = 32768;
const addr = 0x10000;
const list = addr + PAGE_SIZE;
const controls = list + count * 8;
const out = controls + count * 64;
task.space!.map({ start: addr, length: out + count * 32 - addr, prot: PROT_READ | PROT_WRITE });
task.mem.writeU64(addr + 8, 1);
for (let i = 0; i < count; i++) {
  const at = controls + i * 64;
  task.mem.writeU64(list + i * 8, at);
  // PWRITE of one to an eventfd completes immediately.
  task.mem.write(at, new StructWriter(64).u64(i).at(16).u16(1).at(20).u32(fd).u64(addr + 8).u64(8).bytes);
}
aioCalls.io_setup!(task, count, addr, 0, 0, 0, 0);
const id = task.mem.readU64(addr);

function run(n: number, batch: number): number {
  if (settle(aioCalls.io_submit!(task, id, n, list, 0, 0, 0)).next().value !== n) throw new Error('short submission');
  task.mem.zero(out, n * 32);
  const start = performance.now();
  for (let i = 0; i < n; i += batch) {
    const r = aioCalls.io_getevents!(task, id, 0, batch, out + i * 32, 0, 0);
    if (settle(r).next().value !== batch) throw new Error('short read');
  }
  const time = performance.now() - start;
  for (let i = 0; i < n; i++) {
    const at = out + i * 32;
    if (task.mem.readU64(at) !== i || task.mem.readU64(at + 8) !== controls + i * 64 || task.mem.readU64(at + 16) !== 8) {
      throw new Error('wrong completion');
    }
  }
  return time;
}

for (let i = 0; i < 6; i++) run(1024, i % 2 ? 1 : 128);
for (const [n, batch] of [[4096, 1], [4096, 128], [count, 1], [count, 128]] as const) {
  const times = Array.from({ length: 7 }, () => run(n, batch)).sort((a, b) => a - b);
  console.log(`${n} events in batches of ${batch}: median ${times[3]!.toFixed(3)} ms`);
}
aioCalls.io_destroy!(task, id, 0, 0, 0, 0, 0);
task.files.close(fd);
