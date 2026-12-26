/** Speed of the ext4 filesystem on a disk in memory. Run: node tools/ext4-bench.ts */
import { MemoryDisk } from '../src/fs/block.ts';
import { ext4FileSystem, formatExt4 } from '../src/fs/ext4/index.ts';
import type { Inode, SuperBlock } from '../src/fs/vfs.ts';
import { FakeKernel, FakeTask } from '../test/support/fake.ts';

const GB = 2 ** 30;
const PAGE = 4096;
const root = { uid: 0, gid: 0 };

const time = <T>(what: string, count: number, unit: string, fn: () => T): T => {
  const start = performance.now();
  const result = fn();
  const ms = performance.now() - start;
  console.log(`${what.padEnd(44)} ${ms.toFixed(0).padStart(7)} ms ${(count / (ms / 1000)).toFixed(0).padStart(9)} ${unit}/s`);
  return result;
};

const disk = new MemoryDisk('bench', 4 * GB);
time('format 4 GiB', 4096, 'MiB', () => formatExt4(disk));
const kernel = new FakeKernel(256);
kernel.phys.reclaim = () => {
  let freed = 0;
  for (const c of [...kernel.phys.caches]) if ((freed += c.shrink(4096)) >= 4096) return true;
  if (freed > 0) return true;
  for (const c of [...kernel.phys.caches]) c.writeOut();
  for (const c of [...kernel.phys.caches]) freed += c.shrink(4096);
  return freed > 0;
};
const mount = (): SuperBlock =>
  ext4FileSystem(kernel).mount({ task: new FakeTask(kernel), typeName: 'ext4', source: 'bench', readOnly: false, options: '', settings: null, blockDevice: () => disk });
let fs = mount();

const files = 50_000;
let dir = fs.root.mkdir('many', 0o755, root);
time('create 50,000 files in a directory', files, 'files', () => {
  for (let i = 0; i < files; i++) {
    const inode = dir.create(`file-number-${i}`, 0o100644, root, 0);
    inode.pin();
    inode.unpin();
  }
  fs.sync();
});
time('look up 50,000 names', files, 'names', () => {
  for (let i = 0; i < files; i++) if (!dir.lookup(`file-number-${i}`)) throw new Error('missing');
});
time('list 50,000 names', files, 'names', () => {
  let n = 0;
  let from = 2;
  for (let more = true; more; ) {
    more = false;
    let room = 500;
    dir.iterate(from, (_name, _ino, _type, next) => {
      if (room-- === 0) return !(more = true);
      from = next;
      n++;
      return true;
    });
  }
  if (n !== files) throw new Error(`${n} names`);
});
fs.shutdown();
fs = time('unmount and mount', 1, 'mounts', mount);
dir = fs.root.lookup('many')!;
time('look up 50,000 names, cold', files, 'names', () => {
  for (let i = 0; i < files; i++) if (!dir.lookup(`file-number-${i}`)) throw new Error('missing');
});
time('delete 50,000 files', files, 'files', () => {
  for (let i = 0; i < files; i++) {
    const name = `file-number-${i}`;
    const inode = dir.lookup(name)!;
    inode.pin();
    dir.unlink(name, inode);
    inode.unpin();
  }
  fs.sync();
});

const pages = GB / PAGE;
const data = new Uint8Array(PAGE).fill(0x5a);
const file = fs.root.create('large', 0o100644, root, 0);
file.pin();
const fill = (inode: Inode): void => {
  const cache = inode.pages!;
  for (let i = 0; i < pages; i++) {
    inode.prepareWrite(i * PAGE, PAGE);
    kernel.phys.page(cache.fresh(i)).set(data);
    cache.markDirty(i);
    if (inode.size < (i + 1) * PAGE) inode.size = (i + 1) * PAGE;
    // The kernel writes back now and then.
    if (i % 8192 === 8191) cache.writeOut();
  }
  inode.markDirty();
  cache.writeOut();
  inode.sync(false);
};
time('write 1 GiB', 1024, 'MiB', () => fill(file));
file.pages!.drop();
time('read 1 GiB', 1024, 'MiB', () => {
  for (let i = 0; i < pages; i++) kernel.phys.page(file.pages!.load(i));
});
time('overwrite 1 GiB', 1024, 'MiB', () => fill(file));
time('delete 1 GiB', 1024, 'MiB', () => {
  fs.root.unlink('large', file);
  file.unpin();
  fs.sync();
});
// Sliding windows over one dirty file, as with sync_file_range and POSIX_FADV_DONTNEED.
const windowFile = fs.root.create('windows', 0o100644, root, 0);
windowFile.pin();
const cache = windowFile.pages!;
const count = (64 << 20) / PAGE;
windowFile.prepareWrite(0, count * PAGE);
windowFile.size = count * PAGE;
for (let i = 0; i < count; i++) {
  kernel.phys.page(cache.fresh(i)).set(data);
  cache.markDirty(i);
}
time('map 64 MiB in 64 KiB ranges', count / 16, 'ranges', () => {
  for (let i = 0; i < count; i += 16) {
    const runs = windowFile.extents!(i * PAGE, (i + 16) * PAGE);
    if (runs.reduce((n, run) => n + run.length, 0) !== 16 * PAGE) throw new Error('missing extent');
  }
});
time('write back 64 MiB one page at a time', count, 'pages', () => {
  for (let i = 0; i < count; i++) cache.writeOut(i, i + 1);
  if (cache.dirtyCount !== 0) throw new Error('still dirty');
});
time('evict 64 MiB in 64 KiB ranges', count / 16, 'ranges', () => {
  for (let i = 0; i < count; i += 16) cache.shrink(Infinity, i, i + 16);
  if (cache.count !== 0) throw new Error('still cached');
});
windowFile.unpin();
fs.sync();

const small = 10_000;
time('write and sync 1,000 small files', 1000, 'files', () => {
  for (let i = 0; i < 1000; i++) {
    const inode = fs.root.create(`small${i}`, 0o100644, root, 0);
    inode.pin();
    inode.prepareWrite(0, PAGE);
    kernel.phys.page(inode.pages!.fresh(0)).set(data);
    inode.pages!.markDirty(0);
    inode.size = PAGE;
    inode.pages!.writeOut();
    inode.sync(false);
    inode.unpin();
  }
});
time('make 10,000 directories', small, 'dirs', () => {
  const base = fs.root.mkdir('dirs', 0o755, root);
  for (let i = 0; i < small; i++) base.mkdir(`d${i}`, 0o755, root);
  fs.sync();
});
fs.shutdown();
