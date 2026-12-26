/** Queue and read file creation events. Run with node tools/inotify-bench.ts. */
import { InotifyFile, IN_CREATE } from '../src/fs/inotify.ts';
import { FIONREAD } from '../src/fs/pipe.ts';
import { nodeHost } from '../src/host/node.ts';
import { createKernel } from '../src/kernel/boot.ts';
import { KernelBuf } from '../src/kernel/iobuf.ts';
import { FakeKernel, FakeTask } from '../test/support/fake.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const task = new FakeTask(new FakeKernel());
const names = Array.from({ length: 16384 }, (_, i) => 'file-' + i);

// Measure CPU time so that unrelated work on the host does not dominate short bursts.
function cpuMs(): number {
  const { user, system } = process.threadCpuUsage?.() ?? process.cpuUsage();
  return (user + system) / 1000;
}

function burst(count: number, room: number, inquire: boolean, repeats = 1): number {
  const file = new InotifyFile(kernel, 0, 0);
  const buf = new KernelBuf(new Uint8Array(room));
  const start = cpuMs();
  for (let round = 0; round < repeats; round++) {
    for (let i = 0; i < count; i++) file.queue(1, IN_CREATE, 0, names[i]!);
    let left = count * 32;
    while (left > 0) {
      if (inquire) {
        file.ioctl(task, FIONREAD, 8);
        if (task.mem.readU32(8) !== left) throw new Error('wrong byte count');
      }
      buf.pos = 0;
      if (file.read(task, buf, 0, true) !== Math.min(room, left)) throw new Error('short read');
      left -= buf.pos;
    }
    if (file.poll()) throw new Error('extra events');
  }
  const ms = cpuMs() - start;
  file.drop();
  return ms;
}

for (let i = 0; i < 6; i++) burst(1024, 4096, true);
for (const [count, room, inquire, repeats] of [
  [1, 4096, false, 16384],
  [16384, 4096, false, 1],
  [16384, 4096, true, 1],
  [16384, 32, true, 1],
] as const) {
  const times = Array.from({ length: 7 }, () => burst(count, room, inquire, repeats)).sort((a, b) => a - b);
  console.log(`${repeats} x ${count} events, ${room} bytes${inquire ? ', FIONREAD' : ''}: median ${times[3]!.toFixed(3)} ms CPU`);
}
