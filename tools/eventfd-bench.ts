/** Run with node tools/eventfd-bench.ts. Measure counter I/O without booting a guest image. */
import { O_RDWR } from '../src/fs/vfs.ts';
import { nodeHost } from '../src/host/node.ts';
import { createKernel } from '../src/kernel/boot.ts';
import { EventFile } from '../src/kernel/eventfd.ts';
import { KernelBuf, UserBuf } from '../src/kernel/iobuf.ts';
import { FakeKernel, FakeTask } from '../test/support/fake.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const task = new FakeTask(new FakeKernel());
const file = new EventFile(kernel, 0, false, O_RDWR);
const value = 0x123456789abcdefn;
const input = new KernelBuf(new Uint8Array(8));
const output = new KernelBuf(new Uint8Array(8));
new DataView(input.bytes.buffer).setBigUint64(0, value, true);
task.mem.writeU64(8, value);

function round(user: boolean, pairs: number): number {
  let bytes = 0;
  const start = performance.now();
  for (let i = 0; i < pairs; i++) {
    input.pos = output.pos = 0;
    const wrote = file.write(task, user ? UserBuf.of(task.mem, 8, 8) : input, 0, true);
    const read = file.read(task, user ? UserBuf.of(task.mem, 24, 8) : output, 0, true);
    if (wrote !== 8 || read !== 8) throw new Error('short eventfd transfer');
    bytes += wrote + read;
  }
  const elapsed = performance.now() - start;
  const last = user ? task.mem.readBig(24) : new DataView(output.bytes.buffer).getBigUint64(0, true);
  if (last !== value || bytes !== pairs * 16) throw new Error('wrong counter or byte count');
  return elapsed;
}

try {
  const pairs = 50_000;
  for (const user of [true, false]) {
    for (let i = 0; i < 2; i++) round(user, pairs);
    const times = Array.from({ length: 9 }, () => round(user, pairs)).sort((a, b) => a - b);
    console.log(`${user ? 'UserBuf' : 'KernelBuf'}: ${pairs} write/read pairs, median ${times[4]!.toFixed(2)} ms`);
  }
} finally {
  file.drop();
}
