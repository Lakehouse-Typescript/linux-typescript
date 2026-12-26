/** Run with node tools/epoll-bench.ts. Check event order as waits are timed. */
import { PAGE_SIZE } from '../src/cpu/layout.ts';
import { O_RDWR } from '../src/fs/vfs.ts';
import { nodeHost } from '../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';
import { EpollFile, EPOLL_CTL_ADD, EPOLL_CTL_DEL } from '../src/kernel/epoll.ts';
import { EventFile } from '../src/kernel/eventfd.ts';
import { POLLIN } from '../src/kernel/wait.ts';
import { PROT_READ, PROT_WRITE } from '../src/mm/vma.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const task = startInit(kernel, memoryRoot(kernel), { mounts: false });
const addr = 0x10000;
task.space!.map({ start: addr, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });

function run(count: number, batch: number, total: number): number {
  const ep = new EpollFile(kernel, O_RDWR);
  const files = Array.from({ length: count }, () => new EventFile(kernel, 1, false, O_RDWR));
  files.forEach((file, fd) => ep.control(task, EPOLL_CTL_ADD, fd, file, { events: POLLIN, data: BigInt(fd) }));
  const start = performance.now();
  for (let offset = 0; offset < total; offset += batch) {
    const result = ep.wait(task, addr, batch, 0).next();
    if (result.value !== batch) throw new Error('short wait');
    for (let i = 0; i < batch; i++) {
      if (task.mem.readU64(addr + 16 * i + 8) !== (offset + i) % count) throw new Error('out of order');
    }
  }
  if (total === 0) ep.drop();
  const elapsed = performance.now() - start;
  if (total > 0) ep.drop();
  for (const file of files) file.drop();
  return elapsed;
}

for (let i = 0; i < 5; i++) run(64, 1, 4096);
for (const [count, batch, total] of [
  [1, 1, 16384],
  [4096, 1, 4096],
  [4096, 64, 4096],
  [4096, 256, 4096],
  [4096, 0, 0],
] as const) {
  const times = Array.from({ length: 7 }, () => run(count, batch, total)).sort((a, b) => a - b);
  const operation = total ? `${total} events in batches of ${batch}` : 'close';
  console.log(`${count} ready, ${operation}: median ${times[3]!.toFixed(3)} ms`);
}

// Checking the depth of a new link should only visit other epoll files.
for (const count of [0, 4096]) {
  const outer = new EpollFile(kernel, O_RDWR);
  const inner = new EpollFile(kernel, O_RDWR);
  const event = { events: POLLIN, data: 0n };
  const files = Array.from({ length: count }, () => new EventFile(kernel, 0, false, O_RDWR));
  files.forEach((file, fd) => inner.control(task, EPOLL_CTL_ADD, fd, file, event));
  const times = [];
  for (let s = 0; s < 8; s++) {
    const start = performance.now();
    for (let i = 0; i < 1000; i++) {
      outer.control(task, EPOLL_CTL_ADD, 1, inner, event);
      outer.control(task, EPOLL_CTL_DEL, 1, inner, null);
    }
    if (s > 0) times.push(performance.now() - start);
  }
  console.log(`${count} idle counters, 1000 nested add/remove pairs: median ${times.sort((a, b) => a - b)[3]!.toFixed(3)} ms`);
  outer.drop();
  inner.drop();
  for (const file of files) file.drop();
}
