/** Run with node tools/signals-bench.ts. Measure enqueue and signalfd delivery together. */
import { O_RDWR } from '../src/fs/vfs.ts';
import { nodeHost } from '../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';
import { SignalFile } from '../src/kernel/eventfd.ts';
import { KernelBuf } from '../src/kernel/iobuf.ts';
import { ALL_SIGNALS, SI_QUEUE, SIGMAX, SIGRTMIN } from '../src/kernel/signals.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const task = startInit(kernel, memoryRoot(kernel), { mounts: false });
const file = new SignalFile(kernel, ALL_SIGNALS, O_RDWR);

function cpuMs(): number {
  const { user, system } = process.threadCpuUsage?.() ?? process.cpuUsage();
  return (user + system) / 1000;
}

function bench(size: number, mixed: boolean): void {
  const input = Array.from({ length: size }, (_, i) => ({
    signo: mixed ? SIGMAX - i % (SIGMAX - SIGRTMIN + 1) : SIGRTMIN, code: SI_QUEUE, value: BigInt(i),
  }));
  const expected = [...input].sort((a, b) => a.signo - b.signo);
  const buf = new KernelBuf(new Uint8Array(size * 128));
  const view = new DataView(buf.bytes.buffer);
  const runs = 16384 / size;
  function run(): number {
    const start = cpuMs();
    for (let n = 0; n < runs; n++) {
      for (const item of input) task.pending.add(item);
      buf.pos = 0;
      if (file.read(task, buf, 0, true) !== buf.bytes.length || task.pending.count) throw new Error('short read');
    }
    const ms = cpuMs() - start;
    for (const [i, item] of expected.entries()) {
      if (view.getUint32(i * 128, true) !== item.signo || view.getBigUint64(i * 128 + 48, true) !== item.value) throw new Error('out of order');
    }
    return ms;
  }
  run();
  const times = Array.from({ length: 7 }, run).sort((a, b) => a - b);
  console.log(`${runs} x ${size} signals, ${mixed ? 'mixed' : 'one number'}: median CPU ${times[3]!.toFixed(3)} ms`);
}

for (const size of [8, 4096]) {
  bench(size, false);
  bench(size, true);
}
file.drop();
