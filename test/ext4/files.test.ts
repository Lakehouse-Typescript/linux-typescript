import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MemoryDisk } from '../../src/fs/block.ts';
import { formatExt4 } from '../../src/fs/ext4/index.ts';
import { writePages } from '../../src/fs/regular.ts';
import { EIO, fail } from '../../src/kernel/errno.ts';
import { KernelBuf, UserBuf } from '../../src/kernel/iobuf.ts';
import { FakeMemory } from '../support/fake.ts';
import type { Ext4Inode } from '../../src/fs/ext4/inode.ts';
import type { Ext4Super } from '../../src/fs/ext4/filesystem.ts';
import { MB, ROOT, check, debugfs, dump, fallocate, fsync, get, makeImage, messages, mount, noTools, pattern, read, truncate, write } from './support.ts';

const open = (fs: Ext4Super, name = 'file'): Ext4Inode => {
  const inode = fs.root.create(name, 0o100644, ROOT, 0) as Ext4Inode;
  inode.pin();
  return inode;
};
/** Depth of the extent tree. */
const depth = (inode: Ext4Inode): number => inode.view.getUint16(0x28 + 6, true);

test('a short overwrite of an uncached page keeps both the new prefix and the old tail', () => {
  const disk = new MemoryDisk('short write', 16 * MB);
  formatExt4(disk, { blockSize: 1024 });
  const fs = mount(disk);
  const file = open(fs);
  const expected = pattern(4096 + 2300, 1);
  write(file, 0, expected);
  fsync(file);
  const mem = new FakeMemory(8193);
  mem.bytes.fill(0x5a);
  // Fail on the first page, then after one complete page, partway into the final page.
  for (const prefix of [1000, 4096 + 1200]) {
    file.pages!.drop();
    const buf = new UserBuf(mem, [{ addr: 1, length: prefix }, { addr: 0, length: 8192 - prefix }]);
    assert.equal(writePages(file, buf, 0), prefix);
    assert.equal(buf.left, 8192 - prefix);
    assert.equal(file.size, expected.length);
    expected.fill(0x5a, 0, prefix);
    assert.deepEqual(read(file), expected);
    fsync(file);
    file.pages!.drop();
    assert.deepEqual(read(file), expected);
  }
  file.unpin();
  fs.shutdown();
});

test('a failed tail read drops the incomplete page and a full overwrite needs no read', () => {
  const disk = new MemoryDisk('tail read', 16 * MB);
  formatExt4(disk);
  const fs = mount(disk);
  const file = open(fs);
  const original = pattern(4096, 2);
  write(file, 0, original);
  fsync(file);
  const pages = file.pages!;
  pages.drop();
  const free = pages.phys.free;
  const load = file.readPage;
  file.readPage = () => fail(EIO);
  assert.throws(() => writePages(file, UserBuf.of(new FakeMemory(4096), 1, 4096), 0), /EIO/);
  assert.equal(pages.count, 0);
  assert.equal(pages.dirtyCount, 0);
  assert.equal(pages.phys.free, free);
  file.readPage = load;
  assert.deepEqual(read(file), original);
  pages.drop();
  file.readPage = () => assert.fail('full overwrite read from disk');
  assert.equal(writePages(file, new KernelBuf(new Uint8Array(4096)), 0), 4096);
  file.readPage = load;
  file.unpin();
  fs.shutdown();
});

test('what we write can be read by debugfs', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  const fs = mount(disk);
  const file = open(fs);
  const data = pattern(1_234_567, 1);
  write(file, 0, data);
  file.unpin();
  fs.shutdown();
  assert.deepEqual(new Uint8Array(dump(disk, '/file')), data);
  assert.match(debugfs(disk, 'ex /file'), /0\/ +0\s+1\/ +1\s+0 -\s+301/, 'the file is in one piece');
});

for (const [title, args, size] of [
  ['extents', ['-t', 'ext4'], 2 ** 44 - 4096],
  ['extents, 1K', ['-t', 'ext4', '-b', '1024'], 2 ** 42 - 1024],
  ['block map', ['-t', 'ext3', '-b', '4096'], 2 ** 41 - 4096],
  ['block map, 1K', ['-t', 'ext3', '-b', '1024'], (12 + 256 + 256 ** 2 + 256 ** 3) * 1024],
] as const) {
  test(`the largest files: ${title}`, { skip: noTools }, () => {
    const disk = makeImage(32 * MB, args);
    const fs = mount(disk);
    const { free } = fs.statfs();
    const file = open(fs);
    const most = file.maxSize;
    assert.equal(most, size);
    const places = [0, 100_000, 5 * MB, 300 * MB, 5 * 2 ** 30, most - 5000].filter((p) => p + 5000 <= most);
    places.forEach((p, i) => write(file, p, pattern(5000, i)));
    assert.throws(() => write(file, most, new Uint8Array(1)), /EFBIG/);
    assert.throws(() => truncate(file, most + 1), /EFBIG/);
    fsync(file);
    file.pages!.drop();
    places.forEach((p, i) => assert.deepEqual(read(file, p, 5000), pattern(5000, i), `at ${p}`));
    assert.ok(read(file, 2 * MB, 10_000).every((b) => b === 0));
    // Data and holes alternate.
    const found: number[] = [];
    for (let at = 0; ; ) {
      const data = file.seekHole(at, false);
      if (data < 0) break;
      found.push(data);
      at = file.seekHole(data, true);
      if (at >= file.size) break;
    }
    assert.deepEqual(found, places.map((p) => Math.floor(p / fs.blockSize) * fs.blockSize));
    file.unpin();
    fs.shutdown();
    check(disk);
    const again = mount(disk);
    const old = get(again, 'file');
    places.forEach((p, i) => assert.deepEqual(read(old, p, 5000), pattern(5000, i), `at ${p} after a new mount`));
    old.pin();
    again.root.unlink('file', old);
    old.unpin();
    assert.equal(again.statfs().free, free, 'everything was given back');
    again.shutdown();
    check(disk);
  });
}

test('thousands of fragments', { skip: noTools }, () => {
  const disk = makeImage(64 * MB, ['-t', 'ext4', '-b', '1024']);
  const fs = mount(disk);
  const file = open(fs);
  const pages = 3000;
  for (let i = 0; i < pages; i++) write(file, i * 8192, pattern(1000, i));
  fs.sync();
  assert.equal(depth(file), 2);
  const copy = new MemoryDisk('copy', disk.size, disk.toBytes());
  mount(copy).shutdown();
  check(copy);
  for (let i = 0; i < pages; i += 100) assert.deepEqual(read(file, i * 8192, 1000), pattern(1000, i));
  // Fill the gaps from the back, then take everything apart again in odd ways.
  for (let i = pages - 1; i >= 0; i--) write(file, i * 8192 + 4096, pattern(4096, i));
  fs.sync();
  for (let i = 0; i < pages; i += 3) fallocate(file, 3, i * 8192 + 1024, 5000);
  fs.sync();
  fallocate(file, 8, 1000 * 8192, 500 * 8192);
  assert.deepEqual(read(file, 1000 * 8192, 1000), pattern(1000, 1500));
  fallocate(file, 0x20, 1000 * 8192, 500 * 8192);
  assert.deepEqual(read(file, 1501 * 8192, 1000), pattern(1000, 1501));
  assert.ok(read(file, 1200 * 8192, 8192).every((b) => b === 0));
  truncate(file, 20 * 8192);
  assert.ok(depth(file) <= 1);
  file.unpin();
  fs.shutdown();
  check(disk);
});

test('preallocated space reads as zeros and survives', { skip: noTools }, () => {
  const disk = makeImage(64 * MB);
  const fs = mount(disk);
  // Leave rubbish on the disk first.
  const old = open(fs, 'old');
  write(old, 0, new Uint8Array(20 * MB).fill(0xaa));
  fs.sync();
  fs.root.unlink('old', old);
  old.unpin();
  fs.sync();
  const file = open(fs);
  fallocate(file, 0, 0, 30 * MB);
  assert.equal(file.size, 30 * MB);
  assert.equal(file.blocks * 512, 30 * MB);
  assert.ok(read(file, 0, 5 * MB).every((b) => b === 0));
  assert.equal(file.seekHole(0, false), -1);
  write(file, 10 * MB, pattern(4096, 1));
  fallocate(file, 1, 30 * MB, MB);
  assert.equal(file.size, 30 * MB);
  assert.equal(file.blocks * 512, 31 * MB);
  file.unpin();
  fs.shutdown();
  check(disk);
  const again = mount(disk);
  const same = get(again, 'file');
  assert.deepEqual(read(same, 10 * MB, 4096), pattern(4096, 1));
  assert.equal(same.seekHole(0, false), 10 * MB);
  assert.equal(same.seekHole(10 * MB, true), 10 * MB + 4096);
  assert.ok(read(same, 15 * MB, 5 * MB).every((b) => b === 0));
});

test('growing a file never shows what was behind its end', { skip: noTools }, () => {
  for (const args of [['-t', 'ext4'], ['-t', 'ext2', '-b', '1024']]) {
    const disk = makeImage(16 * MB, args);
    const fs = mount(disk);
    const file = open(fs);
    write(file, 0, new Uint8Array(4096).fill(0xaa));
    fs.sync();
    truncate(file, 100);
    truncate(file, 4096);
    assert.ok(read(file, 100).every((b) => b === 0));
    // Rubbish from a mapping, or from another system.
    file.pages!.phys.page(file.pages!.load(0)).fill(0xbb, 100);
    truncate(file, 100);
    file.pages!.phys.page(file.pages!.load(0)).fill(0xbb, 100);
    write(file, 5000, new Uint8Array(10).fill(1));
    assert.ok(read(file, 100, 4900).every((b) => b === 0));
    fs.shutdown();
    check(disk);
  }
});

test('programs with a mapping ask for space again when the end moves', { skip: noTools }, () => {
  const fs = mount(makeImage(8 * MB, ['-t', 'ext4', '-b', '1024']));
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  const revoked: number[] = [];
  file.pages!.users.add({ unmapPage: (index, onlyWrite) => void (onlyWrite && revoked.push(index)) });
  write(file, 0, pattern(5000, 1));
  file.resize(6000);
  assert.deepEqual(revoked, [1]);
  // A write behind the end leaves blocks without space, too.
  write(file, 8000, pattern(10, 2));
  assert.deepEqual(revoked, [1, 1]);
  // Whole pages were prepared completely.
  file.resize(8192);
  revoked.length = 0;
  file.resize(20000);
  assert.deepEqual(revoked, []);
  fs.shutdown();
});

test('the places of content that is not on the disk yet', { skip: noTools }, () => {
  const fs = mount(makeImage(16 * MB));
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  const shown = (from = 0, to = Infinity, most?: number): string[] =>
    file.extents!(from, to, most).map((e) => `${e.logical}+${e.length} ${e.flags.toString(16)}${e.physical === 0 ? ' nowhere' : ''}`);
  assert.deepEqual(shown(), []);
  file.allocate(0, 0, 100_000);
  assert.deepEqual(shown(), ['0+102400 801']);
  write(file, 8192, pattern(5000, 1));
  assert.deepEqual(shown(), ['0+8192 800', '8192+8192 6 nowhere', '16384+86016 801']);
  // On the disk, although the mark is only taken off with the next commit.
  file.pages!.writeOut();
  assert.deepEqual(shown(), ['0+8192 800', '8192+8192 0', '16384+86016 801']);
  fs.sync();
  assert.deepEqual(shown(), ['0+8192 800', '8192+8192 0', '16384+86016 801']);
  assert.deepEqual(shown(0, Infinity, 2), ['0+8192 800', '8192+8192 0']);
  assert.deepEqual(shown(0, Infinity, 0), []);
  assert.deepEqual(shown(10_000, 10_001), ['8192+4096 1']);
  assert.deepEqual(shown(200_000, 300_000), []);
  file.pin();
  fs.root.unlink('file', file);
  file.unpin();
  fs.shutdown();
});

test('large files of ext3 with a full disk', { skip: noTools }, () => {
  const disk = makeImage(16 * MB, ['-t', 'ext3', '-b', '1024']);
  const fs = mount(disk);
  const file = open(fs);
  assert.throws(() => {
    for (let at = 0; ; at += 65536) if (write(file, at, new Uint8Array(65536).fill(1)) < 65536) throw new Error('ENOSPC');
  }, /ENOSPC/);
  const { free, available } = fs.statfs();
  assert.equal(available, 0);
  assert.ok(free > 0, 'some space is kept back');
  fs.sync();
  truncate(file, 0);
  // The space is there again, right away.
  assert.equal(write(file, 0, new Uint8Array(5 * MB).fill(2)), 5 * MB);
  file.unpin();
  fs.shutdown();
  check(disk);
});

test('writing into preallocated space works on a full disk', { skip: noTools }, () => {
  const disk = makeImage(8 * MB, ['-t', 'ext4', '-b', '1024', '-O', '^has_journal', '-N', '64']);
  const fs = mount(disk);
  const file = open(fs);
  fallocate(file, 0, 0, 6 * MB);
  const rest = open(fs, 'rest');
  try {
    for (let at = 0; ; at += 65536) if (write(rest, at, new Uint8Array(65536)) < 65536) break;
  } catch (e) {
    assert.match(String(e), /ENOSPC/);
  }
  // Use up what is kept for emergencies as well.
  const { groups } = fs;
  fs.atomic(() => {
    while (groups.available(true, true) > 0) groups.allocate(0, 1000, { urgent: true });
  });
  // Every write into the middle would need two more entries in the tree. There is no room for the tree to grow.
  for (let i = 0; i < 700; i++) write(file, i * 8192, pattern(4096, i));
  fs.sync();
  assert.deepEqual(messages(fs).filter((m) => m.includes('commit failed')), []);
  file.pages!.drop();
  for (let i = 0; i < 700; i++) {
    assert.deepEqual(read(file, i * 8192, 4096), pattern(4096, i));
    assert.ok(read(file, i * 8192 + 4096, 4096).every((b) => b === 0));
  }
});

test('fdatasync does not commit when only data changed', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  const fs = mount(disk);
  const file = open(fs);
  const start = fs.transaction;
  fsync(file, true);
  assert.equal(fs.transaction, start + 1, 'a new file');
  write(file, 0, pattern(8192, 1));
  fsync(file);
  const before = fs.transaction;
  write(file, 0, pattern(8192, 2));
  fsync(file, true);
  assert.equal(fs.transaction, before);
  write(file, 8192, pattern(100, 2));
  fsync(file, true);
  assert.equal(fs.transaction, before + 1);
});

test('retrying fsync after a failed overwrite persists the new data across remount', () => {
  const disk = new MemoryDisk('retry', 16 * MB);
  formatExt4(disk);
  const fs = mount(disk);
  const file = open(fs);
  write(file, 0, pattern(4096, 1));
  fsync(file);
  const expected = pattern(4096, 2);
  write(file, 0, expected);
  const real = disk.write;
  disk.write = () => fail(EIO);
  assert.throws(() => fsync(file), { errno: EIO });
  disk.write = real;
  file.pages!.shrink(Infinity);
  fsync(file);
  file.unpin();
  fs.shutdown();
  const again = mount(disk);
  assert.deepEqual(read(get(again, 'file')), expected);
  again.shutdown();
});

test('a page of which only the first part could be written', { skip: noTools }, () => {
  const disk = makeImage(16 * MB, ['-t', 'ext4', '-b', '1024']);
  const fs = mount(disk);
  const file = open(fs);
  // The space for the page is in two pieces.
  fallocate(file, 1, 33 * 1024, 1024);
  assert.equal(write(file, 32 * 1024, pattern(4096, 1)), 4096);
  // Still waiting when the commit comes, so the size cannot simply be taken from the inode.
  write(file, 200 * 1024, pattern(1000, 2));
  const real = disk.write.bind(disk);
  let writes = 0;
  disk.write = (at, data) => (++writes === 2 ? fail(EIO) : real(at, data));
  assert.throws(() => fsync(file), /EIO/);
  disk.write = real;
  fs.commit();
  // Here the power goes off.
  const after = mount(new MemoryDisk('after', disk.size, disk.toBytes()));
  const again = get(after, 'file');
  assert.equal(again.size, 33 * 1024);
  assert.deepEqual(read(again, 32 * 1024, 1024), pattern(4096, 1).slice(0, 1024));
  after.shutdown();
  check(after.device);
});

test('FIEMAP includes both partial pages of a short range without flushing them', () => {
  const disk = new MemoryDisk('ranges', 16 * MB);
  formatExt4(disk, { blockSize: 1024 });
  const fs = mount(disk);
  const file = open(fs);
  write(file, 0, pattern(8 * 4096, 1));
  const pages = file.pages!;
  const start = 3 * 4096;
  assert.deepEqual(file.extents(start - 1, start + 1), [
    { logical: start - 1024, physical: 0, length: 2048, flags: 7 },
  ]);
  assert.equal(pages.dirtyCount, 8);
  pages.writeOut(2, 3);
  const found = file.extents(start - 1, start + 1);
  assert.ok(found[0]!.physical > 0);
  assert.deepEqual(found.map((e) => [e.logical, e.length, e.flags]), [[start - 1024, 1024, 0], [start, 1024, 7]]);
  assert.equal(pages.dirtyCount, 7);
  file.unpin();
  fs.shutdown();
});
