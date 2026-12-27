import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { MemoryDisk } from '../../src/fs/block.ts';
import { DirectoryFile, readPages, RegularFile, writePages } from '../../src/fs/regular.ts';
import { FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE, MemFs, TmpFsType } from '../../src/fs/tmpfs.ts';
import type { Inode } from '../../src/fs/vfs.ts';
import { KernelBuf, UserBuf } from '../../src/kernel/iobuf.ts';
import { FakeKernel, FakeMemory } from '../support/fake.ts';

const owner = { uid: 0, gid: 0 };

function directory(count: number) {
  const kernel = new FakeKernel();
  const dir = new MemFs(new TmpFsType(kernel), kernel).root;
  for (let i = 0; i < count; i++) dir.create(String(i), 0o100644, owner, 0);
  return dir;
}

function names(dir: Inode, cookie = 2): string[] {
  const out: string[] = [];
  dir.iterate(cookie, (name) => out.push(name) > 0);
  return out;
}

test('a short write into a tmpfs hole stores the accessible bytes and keeps the tail zero', () => {
  const file = directory(0).create('sparse', 0o100644, owner, 0);
  file.resize(PAGE_SIZE);
  const mem = new FakeMemory(PAGE_SIZE);
  mem.bytes.fill(7);
  const buf = UserBuf.of(mem, PAGE_SIZE - 597, PAGE_SIZE);
  assert.equal(writePages(file, buf, 0), 597);
  assert.equal(buf.left, PAGE_SIZE - 597);
  assert.equal(file.size, PAGE_SIZE);
  const out = new KernelBuf(new Uint8Array(PAGE_SIZE).fill(1));
  assert.equal(readPages(file, out, 0), PAGE_SIZE);
  assert.deepEqual(out.bytes, new Uint8Array(PAGE_SIZE).fill(7, 0, 597));
});

test('tmpfs seeks skip large gaps and follow writes, preallocation, punched holes and truncation', () => {
  const file = directory(0).create('sparse', 0o100644, owner, 0);
  const pages = file.pages!;
  const far = 2 ** 45;
  const near = 2 ** 32;
  const put = (at: number) => writePages(file, new KernelBuf(Uint8Array.of(0)), at);
  put(far + 17);
  file.allocate(0, near, PAGE_SIZE);
  // A linear walk to the last page would need more than 8 billion probes.
  const has = pages.has.bind(pages);
  let probes = 0;
  pages.has = (i) => {
    assert.ok(++probes < 1024, 'walked the gap page by page');
    return has(i);
  };
  assert.equal(file.seekHole(1, false), far);
  assert.equal(file.seekHole(near + 1, true), near + 1);
  assert.equal(file.seekHole(far + 1, false), far + 1);
  assert.equal(file.seekHole(far, true), file.size);
  put(near + 7);
  assert.equal(file.seekHole(1, false), near);
  assert.equal(file.seekHole(near + 1, true), near + PAGE_SIZE);
  put(near / 2);
  assert.equal(file.seekHole(1, false), near / 2);
  file.allocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, near / 2, PAGE_SIZE);
  assert.equal(file.seekHole(1, false), near);
  pages.truncate(near);
  file.resize(near);
  file.resize(far + 1);
  assert.equal(file.seekHole(0, false), -1);
});

test('tmpfs seeks find swapped pages without reading them and forget discarded swap slots', () => {
  const dir = directory(0);
  const file = dir.create('sparse', 0o100644, owner, 0);
  const pages = file.pages!;
  const swap = pages.phys.swap;
  const device = new MemoryDisk('swap', 8 * PAGE_SIZE);
  const backing = new RegularFile(dir.create('swap', 0o100600, owner, 0), null, 0);
  swap.add({
    file: backing, device, runs: [{ logical: 0, physical: 0, length: device.size }],
    last: 7, bad: [], priority: null, discards: false,
  });
  const at = 512 * PAGE_SIZE;
  writePages(file, new KernelBuf(Uint8Array.of(1)), at);
  assert.equal(pages.swapOut(1), 1);
  writePages(file, new KernelBuf(Uint8Array.of(2)), at * 2);
  assert.equal(file.seekHole(0, false), at);
  assert.equal(file.seekHole(at, true), at + PAGE_SIZE);
  assert.equal(swap.pagesIn, 0);
  file.allocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, at, PAGE_SIZE);
  assert.equal(file.seekHole(0, false), at * 2);
  assert.equal(pages.swappedCount, 0);
  assert.equal(pages.swapOut(1), 1);
  const out = new KernelBuf(new Uint8Array(PAGE_SIZE + 1).fill(3));
  assert.equal(readPages(file, out, at * 2 - PAGE_SIZE), PAGE_SIZE + 1);
  assert.deepEqual(out.bytes, new Uint8Array(PAGE_SIZE + 1).fill(2, PAGE_SIZE));
  assert.equal(swap.pagesIn, 1);
  assert.equal(pages.count, 1, 'the hole stayed unallocated');
  assert.equal(file.seekHole(0, false), at * 2);
  backing.drop();
});

test('tmpfs readers resume independently across deletions, new names and a rewind', () => {
  const dir = directory(12);
  const a = new DirectoryFile(dir, null, 0);
  const b = new DirectoryFile(dir, null, 0);
  const read = (reader: DirectoryFile, count: number): string[] => {
    const out: string[] = [];
    reader.list(dir.ino, (name, ino, type, next) => {
      if (out.length === count) return false;
      assert.ok(next > reader.pos);
      if (reader.pos >= 2) {
        assert.equal(type, 8);
        assert.equal(ino, dir.lookup(name)!.ino);
      }
      return out.push(name) > 0;
    });
    return out;
  };
  assert.deepEqual(read(a, 4), ['.', '..', '11', '10']);
  assert.deepEqual(read(b, 7), ['.', '..', '11', '10', '9', '8', '7']);
  const saved = a.pos;
  assert.equal(saved, 2 ** 48 - 11);
  for (const name of ['10', '9', '6']) dir.unlink(name, dir.lookup(name)!);
  dir.link('10', dir.lookup('0')!);
  assert.deepEqual(read(a, 1), ['8']);
  assert.deepEqual(read(b, 1), ['5']);
  for (const name of ['11', '8', '7', '2', '1']) dir.unlink(name, dir.lookup(name)!);
  assert.deepEqual(read(a, 10), ['5', '4', '3', '0']);
  assert.deepEqual(read(b, 10), ['4', '3', '0']);
  dir.link('later', dir.lookup('0')!);
  assert.deepEqual(read(a, 1), []);
  assert.deepEqual(names(dir, saved), ['5', '4', '3', '0']);
  b.pos = 0;
  assert.deepEqual(read(b, 10), ['.', '..', 'later', '10', '5', '4', '3', '0']);
  a.drop();
  b.drop();
});

test('tmpfs rename, replacement and exchange update both directory listings', () => {
  const a = directory(5);
  const b = a.mkdir('sub', 0o755, owner);
  const other = b.create('other', 0o100644, owner, 0);
  const first = a.lookup('1')!;
  const second = a.lookup('2')!;
  assert.deepEqual(names(a), ['sub', '4', '3', '2', '1', '0']);
  assert.deepEqual(names(b), ['other']);
  a.rename('1', first, b, 'other', other, true);
  a.rename('2', second, a, '3', a.lookup('3'), false);
  assert.equal(b.lookup('other'), first);
  assert.equal(a.lookup('1'), other);
  assert.equal(a.lookup('3'), second);
  assert.deepEqual(names(a), ['3', '1', 'sub', '4', '0']);
  assert.deepEqual(names(b), ['other']);
  assert.deepEqual([...a.entries()].map(([name]) => name), ['0', '4', 'sub', '1', '3']);
});

test('a tmpfs read keeps its snapshot when the callback changes the directory', () => {
  const dir = directory(5);
  const seen: string[] = [];
  dir.iterate(2, (name) => {
    seen.push(name);
    if (name === '4') {
      dir.link('new', dir.lookup('0')!);
      dir.unlink('2', dir.lookup('2')!);
      assert.deepEqual(names(dir), ['new', '4', '3', '1', '0']);
    }
    return true;
  });
  assert.deepEqual(seen, ['4', '3', '2', '1', '0']);
  assert.deepEqual(names(dir, Number.MAX_SAFE_INTEGER), []);
});
