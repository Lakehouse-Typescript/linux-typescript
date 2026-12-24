/** What programs and the next mount learn about errors. The expectations come from a real kernel, by way of fanotify(7) and loop mounts. */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MemoryDisk } from '../../src/fs/block.ts';
import type { Ext4Super } from '../../src/fs/ext4/filesystem.ts';
import type { Keeper } from '../../src/fs/vfs.ts';
import { EBUSY, EIO, EROFS, ESHUTDOWN, EUCLEAN, Errno } from '../../src/kernel/errno.ts';
import { FakeKernel } from '../support/fake.ts';
import { MB, ROOT, check, fsync, get, loadDisk, makeImage, messages, mount, noTools, pattern, read, recovered, run, saveDisk, tempFile, write } from './support.ts';

/** Collects what the filesystem reports: number of the error, and of the file. */
function listen(fs: Ext4Super): string[] {
  const heard: string[] = [];
  const keeper: Partial<Keeper> = {
    damaged: (sb, errno, inode) => {
      assert.equal(sb, fs);
      heard.push(inode ? `${errno} ${inode.ino} ${inode.generation}` : `${errno}`);
    },
    unused: () => {},
  };
  fs.keeper = keeper as Keeper;
  return heard;
}

/** Change an image behind the back of the filesystem. */
function debugfsWrite(disk: MemoryDisk, commands: string[]): MemoryDisk {
  const path = tempFile();
  saveDisk(disk, path);
  for (const c of commands) run('debugfs', ['-w', '-R', c, path]);
  return loadDisk(path);
}

test('errors name the file they were found with', { skip: noTools }, () => {
  const disk = makeImage(16 * MB);
  let fs = mount(disk);
  const dir = fs.root.mkdir('dir', 0o755, ROOT);
  const [mode, gone, map] = ['mode', 'gone', 'map'].map((n) => dir.create(n, 0o100644, ROOT, 0)) as [ReturnType<typeof dir.create>, ReturnType<typeof dir.create>, ReturnType<typeof dir.create>];
  write(map, 0, pattern(9000, 1));
  const name = (inode: { ino: number; generation: number }): string => `${EUCLEAN} ${inode.ino} ${inode.generation}`;
  fs.shutdown();
  const damaged = debugfsWrite(disk, ['sif dir/mode mode 0xff', 'sif dir/gone links_count 0', 'sif dir/map block[5] 0x7777777']);

  for (const options of ['', 'errors=remount-ro']) {
    fs = mount(new MemoryDisk('copy', damaged.size, damaged.toBytes()), { options });
    const heard = listen(fs);
    const bad = get(fs, 'dir');
    for (const n of ['mode', 'mode', 'gone']) assert.throws(() => bad.lookup(n), { errno: EUCLEAN });
    assert.throws(() => read(bad.lookup('map')!), { errno: EUCLEAN });
    // The entry of a deleted file is an error of the directory. After giving up nothing more is told.
    assert.deepEqual(heard, options ? [name(mode)] : [name(mode), name(mode), name(dir), name(map)]);
    assert.notEqual(gone.ino, dir.ino);
    fs.shutdown();
  }
});

test('the option "abort"', { skip: noTools }, () => {
  const disk = makeImage(16 * MB);
  for (const readOnly of [true, false]) {
    // At the first mount it is only remembered.
    const fs = mount(disk, { options: readOnly ? '' : 'abort' });
    const heard = listen(fs);
    const file = fs.root.create('file', 0o100644, ROOT, 0);
    write(file, 0, pattern(5000, 1));
    fs.sync();
    write(file, 0, pattern(5000, 2));
    fs.root.create('unsynced', 0o100644, ROOT, 0);
    assert.deepEqual(heard, []);

    const { write: original } = disk;
    let writes = 0;
    fs.remount(readOnly, readOnly ? 'abort' : '');
    disk.write = (offset, data) => {
      writes++;
      original.call(disk, offset, data);
    };
    assert.deepEqual(heard, [`${ESHUTDOWN}`]);
    assert.equal(fs.readOnly, true);
    assert.match(fs.showOptions(), /,abort/);
    assert.throws(() => fs.root.create('late', 0o100644, ROOT, 0), { errno: EROFS });
    assert.throws(() => fsync(file), { errno: EROFS });
    // What the kernel does before an unmount must not fail.
    file.pages!.markDirty(0);
    file.pages!.writeOut();
    fs.sync();
    fs.remount(true, 'abort');
    assert.throws(() => fs.remount(false, ''), { errno: EROFS });
    assert.equal(writes, 0);
    disk.write = original;
    fs.shutdown();
    assert.equal(heard.length, 1);

    check(recovered(new MemoryDisk('copy', disk.size, disk.toBytes())));
    const again = mount(disk);
    assert.ok(messages(again).some((m) => m.includes('known errors')));
    assert.equal(again.root.lookup('unsynced'), null);
    assert.deepEqual(read(get(again, 'file')), pattern(5000, 1));
    again.root.unlink('file', get(again, 'file'));
    again.shutdown();
  }
  check(disk);
});

test('giving up lets the next system in', { skip: noTools }, () => {
  const disk = makeImage(16 * MB, ['-t', 'ext4', '-O', 'mmp']);
  const fs = mount(disk);
  assert.throws(() => mount(disk), { errno: EBUSY });
  fs.remount(true, 'abort');
  fs.shutdown();
  mount(disk).shutdown();
  check(disk);
});

test('trouble with the disk is told once', { skip: noTools }, () => {
  const disk = makeImage(16 * MB);
  const fs = mount(disk);
  const heard = listen(fs);
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  disk.write = () => {
    throw new Errno(EIO);
  };
  assert.throws(() => fsync(file), { errno: EIO });
  assert.throws(() => fsync(file), { errno: EROFS });
  assert.throws(() => fs.root.create('late', 0o100644, ROOT, 0), { errno: EROFS });
  fs.shutdown();
  assert.deepEqual(heard, [`${EIO}`]);
});

test('metadata that cannot be read', { skip: noTools }, () => {
  const disk = makeImage(16 * MB);
  let fs = mount(disk);
  const dir = fs.root.mkdir('dir', 0o755, ROOT);
  dir.create('file', 0o100644, ROOT, 0);
  fs.shutdown();
  fs = mount(disk);
  const heard = listen(fs);
  const { read: original } = disk;
  disk.read = () => {
    throw new Errno(EIO);
  };
  assert.throws(() => get(fs, 'dir').lookup('file'), { errno: EIO });
  disk.read = original;
  // It works again, and the superblock keeps a note.
  assert.ok(get(fs, 'dir').lookup('file'));
  assert.deepEqual(heard, [`${EIO}`]);
  fs.shutdown();
  assert.ok(messages(mount(disk)).some((m) => m.includes('known errors')));
});

test('damage that is found while mounting', { skip: noTools }, () => {
  const disk = makeImage(16 * MB, ['-t', 'ext4', '-O', '^metadata_csum']);
  const v = new DataView(new ArrayBuffer(4));
  const field = (at: number, change: (n: number) => number): void => {
    disk.read(1024 + at, new Uint8Array(v.buffer));
    v.setUint32(0, change(v.getUint32(0, true)), true);
    disk.write(1024 + at, new Uint8Array(v.buffer));
  };
  // The journal has to be recovered, but is nowhere to be found.
  field(0x60, (n) => n | 4);
  field(0xe0, () => 99_999);
  const kernel = new FakeKernel();
  assert.throws(() => mount(disk, { kernel }), { errno: EUCLEAN });
  assert.ok(kernel.messages.some((m) => m.includes('journal is missing')));
});
