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
