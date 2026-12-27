/** Directory reads and sparse file seeks. Run: node tools/tmpfs-bench.ts */
import { PAGE_SIZE } from '../src/cpu/layout.ts';
import { DirectoryFile, writePages } from '../src/fs/regular.ts';
import { MemFs, TmpFsType } from '../src/fs/tmpfs.ts';
import { KernelBuf } from '../src/kernel/iobuf.ts';
import { FakeKernel } from '../test/support/fake.ts';

const owner = { uid: 0, gid: 0 };
const kernel = new FakeKernel();

// Walk a new file each time so the first seek pays for any indexing.
function seek(count: number, spacing: number): number {
  const fs = new MemFs(new TmpFsType(kernel), kernel);
  const file = fs.root.create('sparse', 0o100644, owner, 0);
  const page = new Uint8Array(PAGE_SIZE).fill(1);
  for (let i = count; i > 0; i--) writePages(file, new KernelBuf(page), i * spacing);
  let at = 0;
  const start = performance.now();
  for (let i = 1; i <= count; i++) {
    const data = file.seekHole(at, false);
    if (data !== i * spacing) throw new Error('wrong data offset');
    at = file.seekHole(data, true);
    if (at !== data + PAGE_SIZE) throw new Error('wrong hole offset');
  }
  const ms = performance.now() - start;
  fs.shutdown();
  return ms;
}

for (let i = 0; i < 5; i++) seek(256, 32 * PAGE_SIZE);
for (const spacing of [2 * PAGE_SIZE, 1 << 20, 1 << 24]) {
  const times = Array.from({ length: 7 }, () => seek(1024, spacing)).sort((a, b) => a - b);
  console.log(`1024 data and hole pairs, ${spacing / 1024} KiB apart: median ${times[3]!.toFixed(3)} ms`);
}

function scan(count: number, room: number, change: boolean): number {
  const fs = new MemFs(new TmpFsType(kernel), kernel);
  const dir = fs.root;
  const file = dir.create('file-0', 0o100644, owner, 0);
  for (let i = 1; i < count; i++) dir.link('file-' + i, file);
  const reader = new DirectoryFile(dir, null, 0);
  reader.pos = 2;
  let left = count;
  let reads = 0;
  const start = performance.now();
  for (;;) {
    let bytes = 0;
    reader.list(fs.root.ino, (name, ino, _type, next) => {
      bytes += Math.ceil((20 + name.length) / 8) * 8;
      if (bytes > room) return false;
      if (name !== 'file-' + --left || ino !== file.ino || next <= reader.pos) throw new Error('bad entry');
      return true;
    });
    if (bytes <= room) break;
    if (change) {
      dir.unlink('file-' + left, file);
      dir.link('new-' + reads, file);
    }
    reads++;
  }
  const ms = performance.now() - start;
  if (left !== 0) throw new Error('missing entries');
  reader.drop();
  fs.shutdown();
  return ms;
}

for (let i = 0; i < 5; i++) scan(1000, 4096, true);
for (const [count, room, change] of [
  [100, 4096, false], [20_000, 1 << 20, false], [20_000, 32768, false],
  [20_000, 4096, false], [20_000, 4096, true], [20_000, 1024, false],
] as const) {
  const times = Array.from({ length: 7 }, () => scan(count, room, change)).sort((a, b) => a - b);
  console.log(`${count} names, ${room} bytes${change ? ', unlink and link between reads' : ''}: median ${times[3]!.toFixed(3)} ms`);
}
