import assert from 'node:assert/strict';
import { mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { MemoryDisk } from '../../src/fs/block.ts';
import { isDir } from '../../src/fs/vfs.ts';
import {
  MB, ROOT, check, contents, fallocate, get, list, loadDisk, makeImage, messages, mount, noTools, pattern, read, recovered, run,
  saveDisk, tempFile, write,
} from './support.ts';

/** Change an image with a command of e2fsprogs. */
function changed(disk: MemoryDisk, tool: string, args: readonly string[]): MemoryDisk {
  const path = tempFile();
  saveDisk(disk, path);
  run(tool, args.map((a) => (a === '{}' ? path : a)));
  return loadDisk(path);
}

for (const args of [['-t', 'ext4'], ['-t', 'ext4', '-b', '1024'], ['-t', 'ext4', '-b', '2048', '-O', 'inline_data'], ['-t', 'ext3'], ['-t', 'ext2', '-b', '1024']]) {
  test(`a tree made by mke2fs ${args.join(' ')}`, { skip: noTools }, () => {
    const dir = tempFile();
    mkdirSync(join(dir, 'a/b/c'), { recursive: true });
    mkdirSync(join(dir, 'many'));
    for (let i = 0; i < 500; i++) writeFileSync(join(dir, 'many', `file-${i}`), pattern(i, i));
    writeFileSync(join(dir, 'a/big'), pattern(3 * MB, 9));
    writeFileSync(join(dir, 'a/b/c/last'), 'last');
    symlinkSync('short', join(dir, 'fast'));
    symlinkSync('l'.repeat(300), join(dir, 'slow'));
    const disk = makeImage(32 * MB, args, dir);
    const fs = mount(disk);
    assert.equal(list(get(fs, 'many')).length, 500);
    for (let i = 0; i < 500; i += 7) assert.deepEqual(read(get(fs, `many/file-${i}`)), pattern(i, i));
    assert.deepEqual(read(get(fs, 'a/big')), pattern(3 * MB, 9));
    assert.equal(get(fs, 'fast').readlink(), 'short');
    assert.equal(get(fs, 'slow').readlink(), 'l'.repeat(300));
    assert.ok(isDir(get(fs, 'a/b/c').mode));
    get(fs, 'a').create('new', 0o100644, ROOT, 0);
    fs.shutdown();
    check(disk);
  });
}

test('sizes in statfs are those of the real system', { skip: noTools }, () => {
  // Seen with "stat -f" on Linux 6.18, for an image of 64 MiB.
  // Pin the layout because newer mke2fs defaults reserve 32 extra blocks for an orphan file.
  const disk = makeImage(64 * MB, [
    '-t', 'ext4', '-b', '4096', '-i', '4096', '-I', '256', '-m', '5', '-J', 'size=4',
    '-O', 'none,has_journal,extent,64bit,resize_inode,sparse_super,filetype',
  ]);
  const { blocks, free, available } = mount(disk).statfs();
  assert.deepEqual([blocks, free, available], [14325, 14319, 13173]);
});

test('features that nobody knows', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  const incompat = changed(disk, 'debugfs', ['-w', '-R', 'ssv feature_incompat 0x400002c2', '{}']);
  assert.throws(() => mount(incompat), /EINVAL/);
  assert.throws(() => mount(incompat, { readOnly: true }), /EINVAL/);
  // 0x46b is what mke2fs sets.
  const ro = changed(disk, 'debugfs', ['-w', '-R', 'ssv feature_ro_compat 0x4000046b', '{}']);
  const before = ro.toBytes();
  for (const readOnly of [false, true]) {
    const fs = mount(ro, { readOnly });
    assert.equal(fs.readOnly, true);
    assert.equal(messages(fs).some((m) => m.includes('unknown features (0x40000000)')), !readOnly);
    assert.deepEqual(list(fs.root), ['lost+found']);
    assert.throws(() => fs.remount(false, ''), /EROFS/);
    fs.shutdown();
  }
  assert.ok(Buffer.from(before.buffer).equals(ro.toBytes()), 'nothing was written');
});

test('other images and rubbish', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  disk.write(1024 + 0x38, new Uint8Array(2));
  assert.throws(() => mount(disk), /EINVAL/);
  const cut = makeImage(32 * MB);
  assert.throws(() => mount(new MemoryDisk('cut', 20 * MB, cut.toBytes().subarray(0, 20 * MB))), /EINVAL/);
});

test('ext2 and ext3 take only what is theirs', { skip: noTools }, () => {
  const types = ['ext2', 'ext3', 'ext4'] as const;
  const takes = (args: string[]): string[] =>
    types.filter((type) => {
      try {
        mount(makeImage(16 * MB, args), { type }).shutdown();
        return true;
      } catch (e) {
        assert.match(String(e), /EINVAL/);
        return false;
      }
    });
  assert.deepEqual(takes(['-t', 'ext2']), ['ext2', 'ext4']);
  assert.deepEqual(takes(['-t', 'ext3']), ['ext2', 'ext3', 'ext4']);
  assert.deepEqual(takes(['-t', 'ext4']), ['ext4']);
});

test('a copy of the superblock', { skip: noTools }, () => {
  const disk = makeImage(300 * MB);
  disk.write(1024, new Uint8Array(1024));
  assert.throws(() => mount(disk), /EINVAL/);
  const fs = mount(disk, { readOnly: true, options: 'sb=131072' });
  assert.deepEqual(list(fs.root), ['lost+found']);
});

test('options', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  const fs = mount(disk, { options: 'commit=30,errors=remount-ro,noacl,data=ordered,discard,nobarrier,delalloc,usrjquota=aquota.user' });
  assert.equal(fs.showOptions(), ',errors=remount-ro,noacl,nobarrier,commit=30,discard,data=ordered');
  fs.remount(false, 'acl,barrier,nodiscard');
  assert.equal(fs.showOptions(), ',errors=remount-ro,commit=30,data=ordered');
  for (const bad of ['commit=x', 'errors=maybe', 'data=none', 'whatever', 'sb=']) assert.throws(() => mount(disk, { options: bad }), /EINVAL/, bad);
  fs.shutdown();
});

test('from writable to read-only and back', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  const fs = mount(disk);
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  file.pin();
  write(file, 0, pattern(10_000, 1));
  fs.remount(true, '');
  assert.equal(fs.readOnly, true);
  check(disk);
  assert.throws(() => fs.root.create('b', 0o100644, ROOT, 0), /EROFS/);
  assert.throws(() => file.resize(0), /EROFS/);
  assert.throws(() => file.setXattr('user.a', new Uint8Array(1), 0), /EROFS/);
  fs.remount(false, '');
  fs.root.create('b', 0o100644, ROOT, 0);
  write(file, 10_000, pattern(10_000, 2));
  file.unpin();
  fs.shutdown();
  check(disk);
  assert.deepEqual(list(mount(disk).root).sort(), ['b', 'file', 'lost+found']);
});

for (const features of ['^orphan_file', 'orphan_file']) {
  test(`files that were deleted but open are freed after a crash (${features})`, { skip: noTools }, () => {
    const disk = makeImage(32 * MB, ['-t', 'ext4', '-O', features]);
    const fs = mount(disk);
    const { free, filesFree } = fs.statfs();
    for (let i = 0; i < 20; i++) {
      const file = fs.root.create(`f${i}`, 0o100644, ROOT, 0);
      file.pin();
      write(file, 0, pattern(100_000, i));
      fs.root.unlink(`f${i}`, file);
    }
    const nameless = fs.root.tmpfile(0o100600, ROOT);
    nameless.pin();
    write(nameless, 0, pattern(5000, 1));
    fs.sync();
    // Here the machine loses power.
    const again = mount(new MemoryDisk('after', disk.size, disk.toBytes()));
    assert.ok(messages(again).some((m) => /21 .*deleted|deleted.* 21/.test(m)), messages(again).join('\n'));
    assert.deepEqual([again.statfs().free, again.statfs().filesFree], [free, filesFree]);
    again.shutdown();
    check(again.device);
    const other = mount(recovered(disk));
    assert.deepEqual([other.statfs().free, other.statfs().filesFree], [free, filesFree]);
  });
}

test('files by number', { skip: noTools }, () => {
  const disk = makeImage(32 * MB, ['-t', 'ext4', '-O', 'orphan_file,ea_inode']);
  let fs = mount(disk);
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  const gone = fs.root.create('gone', 0o100644, ROOT, 0);
  file.setXattr('user.big', pattern(10_000, 1), 0);
  gone.pin();
  fs.root.unlink('gone', gone);
  assert.equal(fs.findInode(gone.ino), null);
  gone.unpin();
  fs.shutdown();
  fs = mount(disk);
  const same = fs.findInode(file.ino)!;
  assert.equal(same, fs.root.lookup('file'));
  assert.equal(same.generation, file.generation);
  assert.equal(fs.findInode(2), fs.root);
  // Programs can ask for anything.
  const { files } = fs.statfs();
  for (const ino of [0, -1, 0.5, 1, 3, 7, 8, 1e12, 2 ** 53, NaN, gone.ino, files, files + 1]) assert.equal(fs.findInode(ino), null, `${ino}`);
  for (let ino = 1; ino <= 40; ino++) if (ino !== 2 && ino !== 11 && ino !== file.ino) assert.equal(fs.findInode(ino), null, `${ino}`);
  assert.deepEqual(messages(fs).filter((m) => m.includes('error')), []);
  fs.shutdown();
  check(disk);
});

test('protection against a second system', { skip: noTools }, () => {
  const disk = makeImage(32 * MB, ['-t', 'ext4', '-O', 'mmp']);
  const fs = mount(disk);
  assert.throws(() => mount(disk), /EBUSY/);
  fs.root.create('file', 0o100644, ROOT, 0);
  fs.shutdown();
  check(disk);
  const again = mount(disk);
  // Someone else takes the disk by force.
  const other = mount(changed(disk, 'tune2fs', ['-f', '-E', 'clear_mmp', '{}']));
  const block = new Uint8Array(4096);
  const nr = new DataView(disk.toBytes().buffer).getUint32(1024 + 0x168, true);
  other.device.read(nr * 4096, block);
  block[4] = 77;
  disk.write(nr * 4096, block);
  again.root.create('other', 0o100644, ROOT, 0);
  const { now } = again.kernel;
  again.kernel.now = () => now.call(again.kernel) + 10e9;
  again.writeback();
  assert.ok(messages(again).some((m) => m.includes('used by another system')), messages(again).join('\n'));
  assert.throws(() => again.root.create('more', 0o100644, ROOT, 0), /EROFS/);
});

test('space that is kept for root', { skip: noTools }, () => {
  const disk = makeImage(16 * MB, ['-t', 'ext4', '-m', '20', '-O', '^has_journal']);
  const fs = mount(disk);
  let id = 1000;
  // A task of the user, as far as the filesystem looks at it.
  Object.assign(fs.kernel, { currentTask: () => ({ cred: { fsuid: id, fsgid: id, groups: [] }, capable: () => id === 0 }) });
  const fill = (name: string): number => {
    const file = fs.root.create(name, 0o100644, ROOT, 0);
    let size = 0;
    try {
      for (;;) {
        const n = write(file, size, new Uint8Array(65536));
        size += n;
        if (n < 65536) return size;
      }
    } catch (e) {
      assert.match(String(e), /ENOSPC/);
      return size;
    }
  };
  assert.ok(fill('user') > 10 * MB);
  fs.sync();
  assert.equal(fs.statfs().available, 0);
  id = 0;
  assert.ok(fill('root') > 2 * MB);
  assert.ok(fs.statfs().free < 200);
  fs.shutdown();
  check(disk);
});

test('no inodes left', { skip: noTools }, () => {
  const disk = makeImage(16 * MB, ['-t', 'ext4', '-N', '32']);
  const fs = mount(disk);
  const { filesFree } = fs.statfs();
  for (let i = 0; i < filesFree; i++) fs.root.create(`f${i}`, 0o100644, ROOT, 0);
  assert.throws(() => fs.root.create('more', 0o100644, ROOT, 0), /ENOSPC/);
  assert.throws(() => fs.root.mkdir('more', 0o755, ROOT), /ENOSPC/);
  assert.equal(fs.root.lookup('more'), null);
  assert.equal(fs.statfs().filesFree, 0);
  fs.shutdown();
  check(disk);
});

test('discard tells the disk what is free', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  let bytes = 0;
  Object.assign(disk, { discard: (_at: number, length: number) => void (bytes += length) });
  const fs = mount(disk, { options: 'discard' });
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  file.pin();
  fallocate(file, 0, 0, 5 * MB);
  fs.sync();
  fs.root.unlink('file', file);
  file.unpin();
  // Not before the change is safe.
  assert.equal(bytes, 0);
  fs.sync();
  assert.equal(bytes, 5 * MB);
  assert.deepEqual(contents(fs), { '/lost+found': contents(fs)['/lost+found']! });
});
