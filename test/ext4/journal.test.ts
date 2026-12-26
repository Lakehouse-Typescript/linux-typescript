import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { test } from 'node:test';
import { EINVAL, EIO, EROFS, Errno } from '../../src/kernel/errno.ts';
import { MemoryDisk } from '../../src/fs/block.ts';
import { formatExt4 } from '../../src/fs/ext4/index.ts';
import { MB, ROOT, check, contents, get, loadDisk, makeImage, messages, mount, noTools, pattern, read, recovered, run, saveDisk, tempFile, write } from './support.ts';

/** Two blocks of data. The second starts with the magic number of the journal and has to be escaped there. */
function blocks(size: number): string {
  const path = tempFile();
  const data = pattern(2 * size, 5);
  new DataView(data.buffer).setUint32(size, 0xc03b3998);
  writeFileSync(path, data);
  return path;
}

const block = (disk: MemoryDisk, nr: number, size: number): Uint8Array => {
  const out = new Uint8Array(size);
  disk.read(nr * size, out);
  return out;
};

for (const [title, features, version] of [
  ['without checksums', '^metadata_csum', ''],
  ['without checksums, 32-bit', '^metadata_csum,^64bit', ''],
  ['checksums v2', '64bit', '-c -v 2'],
  ['checksums v2, 32-bit', '^64bit', '-c -v 2'],
  ['checksums v3', '64bit', '-c -v 3'],
  ['checksums v3, 32-bit', '^64bit', '-c -v 3'],
] as const) {
  for (const size of [1024, 4096]) {
    test(`journal ${title}, blocks of ${size}`, { skip: noTools }, () => {
      const path = tempFile();
      saveDisk(makeImage(32 * MB, ['-t', 'ext4', '-b', `${size}`, '-O', features]), path);
      const data = blocks(size);
      // Block 6001 is written, revoked, and written again. 6003 is written and revoked.
      run('debugfs', ['-w', '-f', '-', path], [0], `jo ${version}\njw -b 6000,6001 ${data}\njw -b 6002,6003 ${data}\njw -r 6001,6003\njw -b 6001,6004 ${data}\njc\n`);
      const disk = loadDisk(path);
      assert.ok(block(disk, 6000, size).every((b) => b === 0));
      const theirs = recovered(disk);
      const fs = mount(disk);
      assert.ok(messages(fs).some((m) => m.includes('recovered the journal, 4 transactions')), messages(fs).join());
      fs.shutdown();
      const [first, second] = [pattern(2 * size, 5).subarray(0, size), pattern(2 * size, 5).subarray(size)];
      new DataView(second.buffer, second.byteOffset).setUint32(0, 0xc03b3998);
      const zero = new Uint8Array(size);
      const want: [number, Uint8Array][] = [[6000, first], [6001, first], [6002, first], [6003, zero], [6004, second]];
      for (const [nr, content] of want) {
        assert.deepEqual(block(theirs, nr, size), content, `block ${nr} after e2fsck`);
        assert.deepEqual(block(disk, nr, size), content, `block ${nr}`);
      }
      check(disk);
    });
  }
}

test('a damaged transaction ends the recovery', { skip: noTools }, () => {
  const path = tempFile();
  saveDisk(makeImage(32 * MB), path);
  const data = blocks(4096);
  run('debugfs', ['-w', '-f', '-', path], [0], `jo -c -v 3\njw -b 6000 ${data}\njw -b 6001 ${data}\njw -b 6002 ${data}\njc\n`);
  const disk = loadDisk(path);
  // Each transaction has a descriptor, a copy of the block and a commit block. Hit the copy in the second one.
  const start = Number(/start:\s+(\d+)/.exec(run('dumpe2fs', ['-h', path]))?.[1] ?? 1);
  const first = Number(/\(0-\d+\):(\d+)/.exec(run('debugfs', ['-R', 'stat <8>', path]))![1]);
  const at = (first + start + 4) * 4096 + 100;
  const byte = new Uint8Array(1);
  disk.read(at, byte);
  disk.write(at, Uint8Array.of(byte[0]! ^ 1));
  const fs = mount(disk);
  assert.ok(messages(fs).some((m) => /transaction \d+ is damaged/.test(m)), messages(fs).join('\n'));
  assert.ok(block(disk, 6000, 4096).some((b) => b !== 0));
  assert.ok(block(disk, 6001, 4096).every((b) => b === 0));
  assert.ok(block(disk, 6002, 4096).every((b) => b === 0));
});

test('mounts that cannot recover the journal', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  const fs = mount(disk);
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  file.pin();
  write(file, 0, pattern(10_000, 1));
  fs.sync();
  const image = disk.toBytes();
  const locked = new MemoryDisk('locked', image.length, image, true);
  const fails = (errno: number) => (e: unknown): boolean => e instanceof Errno && e.errno === errno;
  assert.throws(() => mount(locked), fails(EROFS));
  assert.throws(() => mount(locked, { readOnly: true }), fails(EROFS));
  const old = mount(locked, { readOnly: true, options: 'noload' });
  assert.deepEqual(contents(old), { '/lost+found': '4 ' });
  assert.throws(() => mount(new MemoryDisk('open', image.length, image), { options: 'noload' }), fails(EINVAL));
  // Read-only for the user, but the journal is still recovered.
  const open = new MemoryDisk('open', image.length, image);
  const ro = mount(open, { readOnly: true });
  assert.deepEqual(read(get(ro, 'file')), pattern(10_000, 1));
  assert.throws(() => ro.root.create('no', 0o100644, ROOT, 0), fails(EROFS));
  ro.shutdown();
  check(open);
});

test('the journal is marked when the filesystem gives up', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  const fs = mount(disk, { options: 'errors=remount-ro' });
  fs.root.create('file', 0o100644, ROOT, 0);
  fs.commit();
  fs.report('made up');
  assert.equal(fs.readOnly, true);
  assert.throws(() => fs.root.create('other', 0o100644, ROOT, 0), /EROFS/);
  fs.shutdown();
  const again = mount(disk);
  assert.ok(messages(again).some((m) => m.includes('known errors')));
  assert.ok(again.root.lookup('file'));
  again.shutdown();
  // e2fsck sees the mark, too.
  const path = tempFile();
  saveDisk(disk, path);
  assert.match(run('dumpe2fs', ['-h', path]), /state:\s+clean with errors/);
});

test('metadata that looks like the journal is escaped', { skip: noTools }, () => {
  const target = `\xc0\x3b\x39\x98${'x'.repeat(100)}`;
  const disk = makeImage(32 * MB);
  mountAndLink(disk, target);
  const other = recovered(disk);
  for (const d of [disk, other]) {
    const fs = mount(d);
    assert.equal(get(fs, 'link').readlink(), target);
    fs.shutdown();
    check(d);
  }
});
function mountAndLink(disk: MemoryDisk, target: string): void {
  const fs = mount(disk);
  fs.root.symlink('link', target, ROOT);
  fs.commit();
}

test('recovery after journal writes grow and shrink again', () => {
  const disk = new MemoryDisk('test', 16 * MB);
  formatExt4(disk);
  const fs = mount(disk);
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  fs.commit();
  for (let i = 0; i < 150; i++) fs.root.mkdir(`dir${i}`, 0o755, ROOT);
  fs.commit();
  file.setAttributes({ mode: 0o600 });
  fs.commit();
  // Take the image before shutdown writes the journaled blocks to their places.
  const copy = new MemoryDisk('copy', disk.size, disk.toBytes());
  fs.shutdown();
  const again = mount(copy);
  assert.equal(get(again, 'file').mode & 0o777, 0o600);
  for (let i = 0; i < 150; i++) assert.ok(again.root.lookup(`dir${i}`));
  again.shutdown();
});

test('the disk can be mounted after every commit', { skip: noTools }, () => {
  const disk = makeImage(4 * MB, ['-t', 'ext4', '-b', '1024', '-J', 'size=1']);
  const fs = mount(disk);
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  // Commits that leave all counters alone, until the journal was emptied a few times.
  for (let i = 0; i < 150; i++) {
    file.setAttributes({ mode: 0o600 | (i % 2) });
    fs.sync();
    // Without recovery, which could hide what is wrong.
    mount(disk, { readOnly: true, options: 'noload' }).shutdown();
  }
  fs.shutdown();
  check(disk);
});

test('a disk that fails while it is unmounted or made read-only', { skip: noTools }, () => {
  const image = makeImage(4 * MB, ['-t', 'ext4', '-b', '1024', '-J', 'size=1']).toBytes();
  for (const readOnly of [true, false]) {
    for (let writes = 0; writes < 12; writes++) {
      const disk = new MemoryDisk('failing', image.length, image);
      const fs = mount(disk);
      fs.root.create('kept', 0o100644, ROOT, 0);
      fs.sync();
      fs.root.create('new', 0o100644, ROOT, 0);
      const { write } = disk;
      let left = writes;
      disk.write = (offset, data) => {
        if (left-- === 0) throw new Errno(EIO);
        write.call(disk, offset, data);
      };
      let failed = false;
      if (readOnly) {
        try {
          fs.remount(true, '');
        } catch (e) {
          failed = true;
          assert.equal((e as Errno).errno, EIO);
          // Nothing may go to a journal that was closed already.
          assert.throws(() => fs.root.create('late', 0o100644, ROOT, 0), { errno: EROFS });
          fs.sync();
        }
      } else {
        fs.shutdown();
        failed = left < 0;
        if (failed) assert.ok(messages(fs).some((m) => m.includes('EIO')), `${writes}: ${messages(fs)}`);
      }
      const after = new MemoryDisk('after', disk.size, disk.toBytes());
      if (readOnly) check(recovered(new MemoryDisk('copy', disk.size, disk.toBytes())));
      const again = mount(after);
      assert.ok(again.root.lookup('kept'));
      again.shutdown();
      check(after);
      if (!failed) break;
      assert.notEqual(writes, 11, 'too few rounds');
    }
  }
});
