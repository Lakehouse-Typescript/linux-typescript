import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MemoryDisk } from '../../src/fs/block.ts';
import { formatExt4 } from '../../src/fs/ext4/index.ts';
import { MB, ROOT, check, get, list, mount, noTools, onImage, pattern, read, write } from './support.ts';

for (const blockSize of [1024, 2048, 4096]) {
  test(`new filesystems with blocks of ${blockSize}`, { skip: noTools }, () => {
    for (const size of [256 * 1024, 1.5 * MB, 8 * MB + 12345, 130 * MB, 1025 * MB, 20 * 1024 * MB, 300 * 1024 * MB]) {
      // Hundreds of millions of blocks keep e2fsck busy for a while.
      if (size / blockSize > 1e8 && !process.env['EXT4_FUZZ']) continue;
      const disk = new MemoryDisk('new', size - (size % 512));
      formatExt4(disk, { blockSize });
      check(disk);
      const fs = mount(disk);
      const { free, filesFree } = fs.statfs();
      assert.ok(free * blockSize > size * 0.4 && filesFree > 5, `${size}: ${free} blocks and ${filesFree} inodes`);
      const file = fs.root.create('file', 0o100644, ROOT, 0);
      write(file, 0, pattern(20_000, 1));
      fs.shutdown();
      check(disk);
      assert.deepEqual(read(get(mount(disk), 'file')), pattern(20_000, 1));
    }
  });
}

test('options of the format', { skip: noTools }, () => {
  const disk = new MemoryDisk('new', 64 * MB);
  const uuid = Uint8Array.from({ length: 16 }, (_, i) => i * 16 + i);
  formatExt4(disk, {
    label: 'a label', uuid, inodes: 5000, journalBlocks: 0, reservedPercent: 1, owner: { uid: 70_000, gid: 5 }, time: 5_000_000_000n * 1_000_000_000n, size: 40 * MB,
  });
  check(disk);
  const shown = onImage(disk, 'dumpe2fs', ['-h', '{}']);
  assert.match(shown, /volume name:\s+a label\n/);
  assert.match(shown, /UUID:\s+00112233-4455-6677-8899-aabbccddeeff/);
  assert.match(shown, /Block count:\s+10240\n/);
  assert.match(shown, /Reserved block count:\s+102\n/);
  assert.ok(Number(/Inode count:\s+(\d+)/.exec(shown)![1]) >= 5000);
  assert.doesNotMatch(shown, /has_journal/);
  const fs = mount(disk);
  assert.deepEqual([fs.root.uid, fs.root.gid, fs.root.mtime], [70_000, 5, 5_000_000_000n * 1_000_000_000n]);
  assert.deepEqual(list(fs.root), ['lost+found']);
});

test('what cannot be formatted', () => {
  assert.throws(() => formatExt4(new MemoryDisk('tiny', 16 * 1024)), /ENOSPC|EINVAL/);
  assert.throws(() => formatExt4(new MemoryDisk('disk', 16 * MB), { blockSize: 512 }), /EINVAL/);
  assert.throws(() => formatExt4(new MemoryDisk('disk', 16 * MB), { label: 'x'.repeat(17) }), /EINVAL/);
});

test('equal options give equal images', () => {
  const [a, b] = [new MemoryDisk('a', 16 * MB), new MemoryDisk('b', 16 * MB)];
  const options = { uuid: new Uint8Array(16).fill(7), hashSeed: new Uint8Array(16).fill(8), time: 1n };
  formatExt4(a, options);
  formatExt4(b, options);
  assert.ok(Buffer.from(a.toBytes()).equals(b.toBytes()));
});
