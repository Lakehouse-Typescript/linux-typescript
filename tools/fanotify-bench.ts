/** Read bursts of named events. Run with node tools/fanotify-bench.ts. */
import { FanotifyGroup, FAN_CREATE, FAN_REPORT_DIR_FID, FAN_REPORT_NAME, FAN_UNLIMITED_QUEUE } from '../src/fs/fanotify.ts';
import { MemFs, TmpFsType } from '../src/fs/tmpfs.ts';
import { nodeHost } from '../src/host/node.ts';
import { createKernel } from '../src/kernel/boot.ts';
import { KernelBuf } from '../src/kernel/iobuf.ts';
import { FakeKernel, FakeTask } from '../test/support/fake.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const fake = new FakeKernel();
const task = new FakeTask(fake);
const dir = new MemFs(new TmpFsType(fake), fake).root;
const inode = dir.create('file', 0o100644, { uid: 0, gid: 0 }, 0);
const flags = FAN_REPORT_DIR_FID | FAN_REPORT_NAME | FAN_UNLIMITED_QUEUE;
// 24 bytes of metadata, a 32-byte directory ID and a padded name.
const size = 64;
const names = Array.from({ length: 32768 }, (_, i) => String(i).padStart(5, '0'));

function cpuMs(): number {
  const { user, system } = process.threadCpuUsage?.() ?? process.cpuUsage();
  return (user + system) / 1000;
}

function burst(count: number, room: number): [number, number] {
  const group = new FanotifyGroup(kernel, 0, flags, 0, false);
  const buf = new KernelBuf(new Uint8Array(room));
  const start = cpuMs();
  for (let i = 0; i < count; i++) group.add({ inode, dir, name: names[i]!, path: null, mask: FAN_CREATE }, FAN_CREATE, 0, null);
  const queued = cpuMs();
  for (let left = count * size; left > 0; left -= buf.pos) {
    buf.pos = 0;
    if (group.read(task, buf, 0, true) !== Math.min(room, left)) throw new Error('short read');
  }
  const end = cpuMs();
  if (group.poll()) throw new Error('extra events');
  group.drop();
  return [queued - start, end - queued];
}

for (let i = 0; i < 6; i++) burst(1024, 4096);
for (const [count, room] of [[4096, 4096], [16384, 4096], [16384, 64], [32768, 4096]] as const) {
  const times = Array.from({ length: 7 }, () => burst(count, room));
  const median = (i: number) => times.map(t => t[i]!).sort((a, b) => a - b)[3]!.toFixed(3);
  console.log(`${count} events, ${room} bytes: median CPU ${median(0)} ms queue, ${median(1)} ms read`);
}
