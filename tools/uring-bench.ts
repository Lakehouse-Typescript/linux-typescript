/** Run with node tools/uring-bench.ts. Time only the drain, after a burst fills the queue. */
import { nodeHost } from '../src/host/node.ts';
import { createKernel } from '../src/kernel/boot.ts';
import { ringMemory, shapeOf } from '../src/kernel/uring/calls.ts';
import { Ring } from '../src/kernel/uring/ring.ts';
import { StructReader } from '../src/lib/struct.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const rings = ringMemory(kernel, shapeOf(32, 0, 0));
const ring = new Ring(kernel, 0, rings);
const head = new StructReader(rings.offsets()).at(40).u32();

function overflow(count: number): number {
  const before = rings.posted;
  const batch = rings.shape.cqEntries;
  for (let i = 0; i < count + batch; i++) ring.post(BigInt(i), i);
  const start = performance.now();
  for (let i = 0; i < count; i += batch) {
    rings.head.set(head, rings.posted);
    ring.flush();
  }
  const elapsed = performance.now() - start;
  if (rings.posted - before !== count + batch || ring.overflow.length) throw new Error('missing completions');
  rings.head.set(head, rings.posted);
  return elapsed;
}

function callbacks(count: number): number {
  let done = 0;
  let start = 0;
  ring.later(() => {
    for (let i = 0; i < count; i++) {
      ring.later(() => {
        if (done++ !== i) throw new Error('out of order');
      });
    }
    start = performance.now();
  });
  const elapsed = performance.now() - start;
  if (done !== count) throw new Error('missing callbacks');
  return elapsed;
}

for (const run of [overflow, callbacks]) {
  for (let i = 0; i < 6; i++) run(1024);
  for (const count of [1024, 16384, 65536]) {
    const times = Array.from({ length: 7 }, () => run(count)).sort((a, b) => a - b);
    console.log(`${count} ${run.name}: median ${times[3]!.toFixed(3)} ms`);
  }
}
