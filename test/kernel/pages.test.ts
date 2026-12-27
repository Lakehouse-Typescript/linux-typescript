import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PageCache } from '../../src/fs/pagecache.ts';
import type { Inode } from '../../src/fs/vfs.ts';
import { PhysMem } from '../../src/mm/phys.ts';

test('pages above 2 GiB are cleared, and nothing else is', () => {
  const phys = new PhysMem(2100);
  const half = 2 ** 31 / 4096;
  while (phys.alloc(false) < half - 1);
  // Counted from the wrong end these would be hit.
  const others = [half - 1, half - 2, half + 100, half + 101].map((f) => phys.page(f).fill(1));
  phys.page(half).fill(2);
  phys.page(half + 1).fill(2);
  const files = new PageCache(phys, { size: 100, readPage: (_: number, to: Uint8Array) => void to.fill(3) } as unknown as Inode);
  const [zeroed, read] = [phys.alloc(), files.load(0)];
  assert.deepEqual([zeroed, read], [half, half + 1]);
  assert.ok(phys.page(zeroed).every((b) => b === 0));
  files.truncate(50);
  assert.deepEqual([phys.page(read)[49], phys.page(read)[50], phys.page(read)[4095]], [3, 0, 0]);
  assert.ok(others.every((page) => page.every((b) => b === 1)));
});

test('range writeback takes a snapshot in file order and leaves new changes dirty', () => {
  const writes: number[] = [];
  const unmapped: number[] = [];
  const cache = new PageCache(new PhysMem(1), {
    size: 12 * 4096,
    writePage(index: number) {
      writes.push(index);
      if (index === 2) {
        cache.markDirty(2);
        cache.markDirty(3);
      }
    },
  } as unknown as Inode);
  cache.users.add({ unmapPage(index, onlyWrite) {
    assert.ok(onlyWrite);
    unmapped.push(index);
  } });
  for (let i = 11; i >= 0; i--) {
    cache.fresh(i);
    if (i !== 3) cache.markDirty(i);
  }
  cache.writeOut(2, 6);
  assert.deepEqual(writes, [2, 4, 5]);
  assert.deepEqual(unmapped, writes);
  assert.deepEqual(cache.dirtyIn(0, Infinity), [0, 1, 2, 3, 6, 7, 8, 9, 10, 11]);
  cache.writeOut(6, Infinity);
  assert.deepEqual(writes, [2, 4, 5, 6, 7, 8, 9, 10, 11]);
  assert.equal(cache.dirtyCount, 4);
});

test('failed writeback retries only unfinished pages without charging for them twice', () => {
  const phys = new PhysMem(1);
  const free = phys.free;
  const charges: number[] = [];
  phys.onDirty = (n) => charges.push(n);
  const writes: number[] = [];
  const failure = new Error('write failed');
  const cache = new PageCache(phys, {
    size: 3 * 4096,
    writePage(index: number) {
      writes.push(index);
      if (writes.length === 2) throw failure;
    },
  } as unknown as Inode);
  for (let i = 0; i < 3; i++) {
    cache.fresh(i);
    cache.markDirty(i);
  }
  assert.throws(() => cache.writeOut(), (e) => e === failure);
  assert.deepEqual(cache.dirtyIn(0, Infinity), [1, 2]);
  assert.equal(cache.shrink(Infinity), 1);
  cache.writeOut();
  assert.deepEqual(writes, [0, 1, 1, 2]);
  assert.deepEqual(charges, [1, 1, 1]);
  assert.equal(cache.shrink(Infinity), 2);
  assert.equal(phys.free, free);
});

test('writeback holds its source frame and never marks a replacement dirty on failure', () => {
  const phys = new PhysMem(1);
  const free = phys.free;
  const cache = new PageCache(phys, {
    size: 4096,
    writePage(index: number, src: Uint8Array) {
      assert.equal(cache.shrink(Infinity), 0);
      cache.drop();
      cache.fresh(index);
      assert.equal(src[0], 42);
      throw new Error('write failed');
    },
  } as unknown as Inode);
  phys.page(cache.fresh(0))[0] = 42;
  cache.markDirty(0);
  assert.throws(() => cache.writeOut(), /write failed/);
  assert.equal(cache.dirtyCount, 0);
  assert.equal(cache.shrink(Infinity), 1);
  assert.equal(phys.free, free);
});

test('discarding a short range keeps mapped and dirty pages and skips holes', () => {
  const phys = new PhysMem(1);
  const cache = new PageCache(phys, {} as Inode);
  const start = 2 ** 32;
  for (let i = 0; i < 12; i++) if (i !== 4) cache.fresh(start + i);
  const mapped = cache.peek(start + 2)!;
  phys.get(mapped);
  cache.markDirty(start + 3);
  const free = phys.free;
  assert.equal(cache.shrink(Infinity, start + 1, start + 6), 2);
  assert.equal(phys.free, free + 2);
  assert.deepEqual([...cache.indexes()].map((i) => i - start), [0, 2, 3, 6, 7, 8, 9, 10, 11]);
  phys.put(mapped);
  assert.equal(cache.shrink(Infinity, start + 1, start + 6), 1);
  assert.equal(cache.shrink(1), 1);
  assert.equal(cache.count, 7);
});
