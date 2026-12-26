/** Run with node tools/work-bench.ts. Time bursts and callbacks that schedule themselves. */
import { nodeHost } from '../src/host/node.ts';
import { Kernel } from '../src/kernel/kernel.ts';

const turns: (() => void)[] = [];
const host = { ...nodeHost(), soon: (fn: () => void) => turns.push(fn) };
const kernel = new Kernel({ host, memoryMB: 64, interpretOnly: true });

function run(kind: 'post' | 'defer', count: number): number {
  let done = 0;
  for (let i = 0; i < count; i++) {
    kernel[kind](() => {
      if (done++ !== i) throw new Error('out of order');
    });
  }
  const start = performance.now();
  while (turns.length) turns.pop()!();
  const time = performance.now() - start;
  if (done !== count) throw new Error('missing work');
  return time;
}

function chain(kind: 'post' | 'defer', count: number): number {
  let done = 0;
  function next(): void {
    if (++done < count) kernel[kind](next);
  }
  kernel[kind](next);
  const start = performance.now();
  while (turns.length) turns.pop()!();
  const time = performance.now() - start;
  if (done !== count) throw new Error('incomplete chain');
  return time;
}

for (const kind of ['post', 'defer'] as const) {
  for (let i = 0; i < 10; i++) run(kind, 1024);
  const times = Array.from({ length: 7 }, () => chain(kind, 200000)).sort((a, b) => a - b);
  console.log(`200000 chained ${kind} callbacks: median ${times[3]!.toFixed(3)} ms`);
  for (const count of [1024, 16384, 65536]) {
    const times = Array.from({ length: 7 }, () => run(kind, count)).sort((a, b) => a - b);
    console.log(`${count} ${kind} callbacks: median ${times[3]!.toFixed(3)} ms`);
  }
}
