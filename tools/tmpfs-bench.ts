/** Directory reads with the record sizes of getdents64. Run: node tools/tmpfs-bench.ts */
import { DirectoryFile } from '../src/fs/regular.ts';
import { MemFs, TmpFsType } from '../src/fs/tmpfs.ts';
import { FakeKernel } from '../test/support/fake.ts';

const owner = { uid: 0, gid: 0 };
const kernel = new FakeKernel();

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
