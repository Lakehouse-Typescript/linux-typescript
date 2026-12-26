/** Run with node tools/mqueue-bench.ts. Fill and drain POSIX queues through the syscall handlers. */
import { PAGE_SIZE } from '../src/cpu/layout.ts';
import { O_CREAT, O_NONBLOCK, O_RDWR } from '../src/fs/vfs.ts';
import { nodeHost } from '../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';
import { mqCalls } from '../src/kernel/ipc/mqueue.ts';
import { RLIMIT_MSGQUEUE } from '../src/kernel/limits.ts';
import { PROT_READ, PROT_WRITE } from '../src/mm/vma.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const t = startInit(kernel, memoryRoot(kernel), { mounts: false });
t.process.limits[RLIMIT_MSGQUEUE] = { soft: Infinity, hard: Infinity };
const at = 0x10000;
t.space!.map({ start: at, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
const attr = at + 64;
const priority = at + 8;

function bench(size: number, kind: 'same' | 'mixed' | 'rising'): void {
  t.mem.write(at, new TextEncoder().encode('bench\0'));
  t.mem.writeU64(attr + 8, size);
  t.mem.writeU64(attr + 16, 4);
  const fd = mqCalls.mq_open!(t, at, O_CREAT | O_RDWR | O_NONBLOCK, 0o600, attr, 0, 0) as number;
  mqCalls.mq_unlink!(t, at, 0, 0, 0, 0, 0);
  const priorities = Array.from({ length: size }, (_, i) => kind === 'same' ? 0 : kind === 'mixed' ? i * 73 % 127 : i);
  const order = priorities.map((_, i) => i).sort((a, b) => priorities[b]! - priorities[a]!);
  const runs = Math.ceil(16384 / size);
  function run(): number {
    const start = performance.now();
    for (let n = 0; n < runs; n++) {
      for (let i = 0; i < size; i++) {
        t.mem.writeU32(at, i);
        if (mqCalls.mq_timedsend!(t, fd, at, 4, priorities[i]!, 0, 0) !== 0) throw new Error('send failed');
      }
      for (const i of order) {
        if (mqCalls.mq_timedreceive!(t, fd, at, 4, priority, 0, 0) !== 4) throw new Error('receive failed');
        if (t.mem.readU32(at) !== i || t.mem.readU32(priority) !== priorities[i]) throw new Error('out of order');
      }
    }
    return performance.now() - start;
  }
  run();
  const times = Array.from({ length: 7 }, run).sort((a, b) => a - b);
  console.log(`${runs} x ${size} messages, ${kind} priorities: median ${times[3]!.toFixed(3)} ms`);
  t.files.close(fd);
}

for (const size of [10, 4096, 32768]) {
  bench(size, 'same');
  bench(size, 'mixed');
  bench(size, 'rising');
}
