/** Run with node tools/getdents-bench.ts. Time full getdents64 scans, including the final empty read. */
import { nodeHost } from '../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';
import { NR } from '../src/kernel/nr.ts';
import { PROT_READ, PROT_WRITE } from '../src/mm/vma.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const fs = memoryRoot(kernel);
const task = startInit(kernel, fs, { mounts: false });
const addr = 0x10000;
task.space!.map({ start: addr, length: 1 << 20, prot: PROT_READ | PROT_WRITE });
task.mem.write(addr, Uint8Array.of(47, 0));
const fd = kernel.syscalls[NR.openat]!(task, -100, addr, 0, 0, 0, 0);
if (typeof fd !== 'number' || fd < 0) throw new Error('open failed');
const file = task.files.get(fd);
const getdents = kernel.syscalls[NR.getdents64]!;

function cpuMs(): number {
  const { user, system } = process.threadCpuUsage?.() ?? process.cpuUsage();
  return (user + system) / 1000;
}

const inode = fs.root.create('file-0', 0o100644, { uid: 0, gid: 0 }, 0);
let count = 1;
for (const [names, room] of [
  [8, 32768], [8, 1 << 20], [20_000, 1024], [20_000, 32768], [20_000, 1 << 20],
] as const) {
  while (count < names) fs.root.link('file-' + count++, inode);
  let scans = names === 8 ? 100 : 1;
  const run = () => {
    const start = cpuMs();
    for (let i = 0; i < scans; i++) {
      file.pos = 0;
      let total = 0;
      for (;;) {
        const n = getdents(task, fd, addr, room, 0, 0, 0);
        if (typeof n !== 'number' || n < 0) throw new Error('read failed');
        if (n === 0) break;
        total += n;
      }
      if (total !== 48 + 32 * names) throw new Error('wrong byte count');
    }
    return cpuMs() - start;
  };
  // Stay above the CPU timer resolution even for small directories.
  for (let i = 0; i < 3; i++) run();
  while (run() < 10) scans *= 2;
  const times = Array.from({ length: 9 }, run).sort((a, b) => a - b);
  console.log(`${names} names, ${room} bytes: median CPU ${(times[4]! * 1000 / scans).toFixed(3)} us per scan`);
}
task.files.close(fd);
