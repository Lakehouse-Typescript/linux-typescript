/** Run with node tools/pipe-bench.ts. Check byte counts and order while draining borrowed pages. */
import { PAGE_SIZE } from '../src/cpu/layout.ts';
import { FIONREAD, makePipe } from '../src/fs/pipe.ts';
import { nodeHost } from '../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';
import { KernelBuf } from '../src/kernel/iobuf.ts';
import { fdCalls } from '../src/kernel/sys/fd.ts';
import { rwCalls } from '../src/kernel/sys/rw.ts';
import { settle } from '../src/kernel/wait.ts';
import { PROT_READ, PROT_WRITE } from '../src/mm/vma.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const t = startInit(kernel, memoryRoot(kernel), { mounts: false });
const at = 0x10000;
t.space!.map({ start: at, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
const { phys, filesystems } = kernel;
const frame = phys.alloc();
const page = phys.page(frame);
for (let i = 0; i < page.length; i++) page[i] = i & 255;

function cpuMs(): number {
  const { user, system } = process.threadCpuUsage?.() ?? process.cpuUsage();
  return (user + system) / 1000;
}

function bench(slots: number, mode: 'read' | 'FIONREAD + read' | 'splice'): void {
  const [reader, writer] = makePipe(t, filesystems.pipeFs, filesystems.pipes, 0);
  const fd = t.files.install(reader, false);
  const dest = fdCalls.memfd_create!(t, at + 8, 0, 0, 0, 0, 0) as number;
  const { pipe } = reader;
  if (pipe.resize(t, slots * PAGE_SIZE) !== slots * PAGE_SIZE) throw new Error('unexpected pipe capacity');
  const buf = new KernelBuf(new Uint8Array(1));
  const splice = mode === 'splice';
  const runs = (slots > 256 ? 32768 : splice ? 65536 : 131072) / slots;

  function run(): number {
    const start = cpuMs();
    for (let r = 0; r < runs; r++) {
      for (let i = 0; i < slots; i++) {
        // Share a frame so even the largest case needs little physical memory.
        phys.get(frame);
        const offset = splice ? 0 : i % PAGE_SIZE;
        pipe.lend(phys, frame, offset, splice ? PAGE_SIZE : offset + 1);
      }
      if (splice) {
        const n = slots * PAGE_SIZE;
        t.files.get(dest).pos = 0;
        const result = settle(rwCalls.splice!(t, fd, 0, dest, 0, n, 0)).next();
        if (!result.done || result.value !== n || t.files.get(dest).pos !== n) throw new Error('short splice');
      } else {
        for (let i = 0; i < slots; i++) {
          if (mode === 'FIONREAD + read') {
            reader.ioctl(t, FIONREAD, at);
            if (t.mem.readU32(at) !== slots - i) throw new Error('wrong byte count');
          }
          buf.pos = 0;
          if (reader.read(t, buf, 0, true) !== 1 || buf.bytes[0] !== (i & 255)) throw new Error('out of order');
        }
      }
      if (!pipe.empty || phys.uses[frame] !== 1) throw new Error('page still held');
    }
    return cpuMs() - start;
  }

  for (let i = 0; i < 3; i++) run();
  const times = Array.from({ length: 7 }, run).sort((a, b) => a - b);
  console.log(`${runs} x ${slots} slots, ${mode}: median CPU ${times[3]!.toFixed(3)} ms`);
  t.files.close(dest);
  t.files.close(fd);
  writer.drop();
}

for (const slots of [16, 256, 16384]) {
  bench(slots, 'read');
  bench(slots, 'FIONREAD + read');
  if (slots <= 256) bench(slots, 'splice');
}
phys.put(frame);
