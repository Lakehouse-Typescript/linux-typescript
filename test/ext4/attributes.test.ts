import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { test } from 'node:test';
import type { Ext4Inode } from '../../src/fs/ext4/inode.ts';
import { entryHash } from '../../src/fs/ext4/xattr.ts';
import { decodeTime, encodeTime } from '../../src/fs/ext4/times.ts';
import { EINVAL, EOPNOTSUPP } from '../../src/kernel/errno.ts';
import { toBytes } from '../../src/lib/bytes.ts';
import { StructWriter } from '../../src/lib/struct.ts';
import { MB, ROOT, check, debugfs, fallocate, get, list, loadDisk, makeImage, mount, noTools, pattern, read, run, saveDisk, tempFile, truncate, write } from './support.ts';

const text = (s: string): Uint8Array => toBytes(s);

test('hashes of attributes that a real system wrote', () => {
  // From an image made on Linux 6.18.
  assert.equal(entryHash('a', text('x'.repeat(100)), 0, 0), hashOf('a', 'x'.repeat(100)));
});
/** The rule in another form, for comparison. */
function hashOf(name: string, value: string): number {
  let h = 0n;
  const rotate = (n: bigint): void => void (h = ((h << n) | (h >> (32n - n))) & 0xffffffffn);
  for (const c of name) {
    rotate(5n);
    h ^= BigInt(c.charCodeAt(0));
  }
  for (let i = 0; i < value.length; i += 4) {
    rotate(16n);
    for (let k = 0; k < 4; k++) h ^= BigInt(value.charCodeAt(i + k) || 0) << BigInt(8 * k);
  }
  return Number(h);
}

test('attributes of debugfs and ours', { skip: noTools }, () => {
  for (const args of [['-t', 'ext4'], ['-t', 'ext4', '-I', '128'], ['-t', 'ext4', '-O', 'ea_inode']]) {
    const disk = makeImage(32 * MB, args);
    const fs = mount(disk);
    const file = fs.root.create('file', 0o100644, ROOT, 0);
    file.setXattr('user.small', text('value'), 0);
    file.setXattr('user.larger', pattern(900, 1), 0);
    file.setXattr('trusted.empty', text(''), 0);
    file.setXattr('security.selinux', text('label\0'), 0);
    assert.deepEqual(file.listXattr().sort(), ['security.selinux', 'trusted.empty', 'user.larger', 'user.small']);
    assert.throws(() => file.setXattr('user.small', text('x'), 1), /EEXIST/);
    assert.throws(() => file.setXattr('user.none', text('x'), 2), /ENODATA/);
    assert.throws(() => file.getXattr('user.none'), /ENODATA/);
    assert.throws(() => file.setXattr('strange.name', text('x'), 0), /EOPNOTSUPP/);
    assert.throws(() => file.setXattr(`user.${'n'.repeat(256)}`, text('x'), 0), /ERANGE/);
    fs.shutdown();
    check(disk);
    assert.match(debugfs(disk, 'ea_get /file user.small'), /value/);
    assert.match(debugfs(disk, 'ea_list /file'), /trusted\.empty \(0\)/);
    const again = mount(disk);
    assert.deepEqual(get(again, 'file').getXattr('user.larger'), pattern(900, 1));
    const same = get(again, 'file');
    same.pin();
    same.removeXattr('user.larger');
    again.root.unlink('file', same);
    same.unpin();
    again.shutdown();
    check(disk);
  }
});

test('files with equal attributes share a block', { skip: noTools }, () => {
  const disk = makeImage(32 * MB, ['-t', 'ext4', '-I', '128']);
  const fs = mount(disk);
  const free = fs.statfs().free;
  const files = Array.from({ length: 1100 }, (_, i) => fs.root.create(`f${i}`, 0o100644, ROOT, 0));
  const used = fs.statfs().free;
  for (const f of files) f.setXattr('user.same', pattern(500, 1), 0);
  // One block can be shared by 1024 files.
  assert.equal(used - fs.statfs().free, 2);
  files[5]!.setXattr('user.same', pattern(500, 2), 0);
  assert.equal(used - fs.statfs().free, 3);
  assert.deepEqual(files[6]!.getXattr('user.same'), pattern(500, 1));
  fs.sync();
  for (const [i, f] of files.entries()) {
    f.pin();
    fs.root.unlink(`f${i}`, f);
    f.unpin();
  }
  assert.ok(free - fs.statfs().free < 20);
  fs.shutdown();
  check(disk);
});

test('attributes seen after a mount are shared as well', { skip: noTools }, () => {
  for (const [args, size] of [[['-t', 'ext4', '-I', '128'], 500], [['-t', 'ext4', '-O', 'ea_inode'], 20_000]] as const) {
    const disk = makeImage(32 * MB, args);
    const fs = mount(disk);
    fs.root.create('a', 0o100644, ROOT, 0).setXattr('user.same', pattern(size, 1), 0);
    fs.shutdown();
    const again = mount(disk);
    assert.deepEqual(get(again, 'a').getXattr('user.same'), pattern(size, 1));
    const b = again.root.create('b', 0o100644, ROOT, 0);
    const { free } = again.statfs();
    b.setXattr('user.same', pattern(size, 1), 0);
    assert.equal(again.statfs().free, free);
    again.shutdown();
    check(disk);
  }
});

test('no room for an attribute', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  const fs = mount(disk);
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  file.setXattr('user.a', pattern(3000, 1), 0);
  assert.throws(() => file.setXattr('user.b', pattern(3000, 1), 0), /ENOSPC/);
  assert.deepEqual(file.listXattr(), ['user.a']);
  file.removeXattr('user.a');
  assert.throws(() => file.removeXattr('user.a'), /ENODATA/);
  fs.shutdown();
  check(disk);
});

test('large values have inodes of their own, which are shared', { skip: noTools }, () => {
  const disk = makeImage(32 * MB, ['-t', 'ext4', '-O', 'ea_inode']);
  const fs = mount(disk);
  const before = fs.statfs();
  const [a, b] = [fs.root.create('a', 0o100644, ROOT, 0), fs.root.create('b', 0o100644, ROOT, 0)];
  a.pin();
  b.pin();
  a.setXattr('user.big', pattern(60_000, 1), 0);
  b.setXattr('user.big', pattern(60_000, 1), 0);
  assert.equal(before.filesFree - fs.statfs().filesFree, 3);
  fs.root.unlink('a', a);
  a.unpin();
  assert.deepEqual(b.getXattr('user.big'), pattern(60_000, 1));
  fs.sync();
  b.setXattr('user.big', pattern(50_000, 2), 0);
  b.unpin();
  fs.shutdown();
  check(disk);
  const again = mount(disk);
  assert.deepEqual(get(again, 'b').getXattr('user.big'), pattern(50_000, 2));
  again.shutdown();
});

test('access control lists', { skip: noTools }, () => {
  const acl = (...entries: [number, number, number][]): Uint8Array => {
    const w = new StructWriter(4 + 8 * entries.length).u32(2);
    for (const [tag, perm, id] of entries) w.u16(tag).u16(perm).u32(id);
    return w.bytes;
  };
  const none = 0xffffffff;
  const disk = makeImage(32 * MB);
  const fs = mount(disk);
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  const good = acl([1, 6, none], [2, 7, 1000], [4, 4, none], [8, 5, 100_000], [0x10, 7, none], [0x20, 0, none]);
  file.setXattr('system.posix_acl_access', good, 0);
  assert.deepEqual(file.getXattr('system.posix_acl_access'), good);
  assert.throws(() => file.setXattr('system.posix_acl_default', good, 0), /EACCES/);
  // Without a mask.
  assert.throws(() => file.setXattr('system.posix_acl_access', acl([1, 6, none], [2, 7, 1000], [4, 4, none], [0x20, 0, none]), 0), /EINVAL/);
  const dir = fs.root.mkdir('dir', 0o755, ROOT);
  dir.setXattr('system.posix_acl_default', good, 0);
  assert.deepEqual(dir.listXattr(), ['system.posix_acl_default']);
  fs.shutdown();
  check(disk);
  assert.match(debugfs(disk, 'ea_list /file'), /system\.posix_acl_access/);
  const again = mount(disk, { options: 'noacl,nouser_xattr' });
  assert.throws(() => get(again, 'file').getXattr('system.posix_acl_access'), /EOPNOTSUPP/);
  assert.throws(() => get(again, 'file').getXattr('user.x'), /EOPNOTSUPP/);
  assert.deepEqual(get(again, 'dir').listXattr(), []);
});

test('times before 1970 and after 2038', { skip: noTools }, () => {
  for (const time of [-(2n ** 31n) * 1_000_000_000n, -1n, 0n, 1_800_000_000_123_456_789n, 2n ** 32n * 1_000_000_000n + 5n, 0x37fffffffn * 1_000_000_000n + 999_999_999n])
    assert.equal(decodeTime(...encodeTime(time)), time);
  const disk = makeImage(32 * MB);
  const fs = mount(disk);
  const file = fs.root.create('file', 0o100644, ROOT, 0);
  const late = 5_000_000_000_123_456_789n;
  file.setAttributes({ mtime: late, atime: -5_000_000_001n });
  const birth = file.btime;
  fs.shutdown();
  check(disk);
  assert.match(debugfs(disk, 'stat /file'), /mtime: 0x2a05f200:1d6f3455/);
  const again = get(mount(disk), 'file');
  assert.equal(again.mtime, late);
  assert.equal(again.atime, -5_000_000_001n);
  assert.equal(again.btime, birth);
  // Old inodes only have seconds, and end in 2038.
  const small = mount(makeImage(32 * MB, ['-t', 'ext4', '-I', '128']));
  const old = small.root.create('file', 0o100644, ROOT, 0);
  old.setAttributes({ mtime: late, atime: 7_900_000_000n });
  small.shutdown();
  const seen = get(mount(small.device), 'file');
  assert.equal(seen.mtime, 0x7fffffffn * 1_000_000_000n);
  assert.equal(seen.atime, 7_000_000_000n);
});

test('flags, and which of them new files take over', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  const fs = mount(disk);
  const [SYNC, IMMUTABLE, NODUMP, NOATIME, DIRSYNC, TOPDIR, EXTENTS] = [0x8, 0x10, 0x40, 0x80, 0x10000, 0x20000, 0x80000];
  const dir = fs.root.mkdir('dir', 0o755, ROOT);
  assert.equal(fs.statxAttributes, 0x100874);
  assert.equal(fs.birthTimes, true);
  dir.setFlags(dir.attributes | SYNC | IMMUTABLE | NODUMP | NOATIME | DIRSYNC | TOPDIR);
  const file = dir.create('file', 0o100644, ROOT, 0);
  assert.equal(file.attributes, SYNC | NODUMP | NOATIME | EXTENTS);
  assert.equal(dir.mkdir('sub', 0o755, ROOT).attributes, SYNC | NODUMP | NOATIME | DIRSYNC | EXTENTS);
  fs.shutdown();
  check(disk);
});

test('what FS_IOC_SETFLAGS says to every flag', { skip: noTools }, () => {
  // As on a real system. Flags for directories only are an error for files, those of the filesystem itself are ignored.
  const always = 0x2000 | 0x40000 | 0x200000 | 0x800000 | 0x1000000 | 0x4000000 | 0x8000000 | 0x40000000 | 0x80000000;
  const ignored = [0x100, 0x200, 0x400, 0x800, 0x1000, 0x100000, 0x10000000];
  for (const type of ['ext4', 'ext2']) {
    const disk = makeImage(16 * MB, ['-t', type]);
    const fs = mount(disk);
    const plain = type === 'ext4' ? 0x80000 : 0;
    for (const inode of [fs.root.create('file', 0o100644, ROOT, 0), fs.root.mkdir('dir', 0o755, ROOT)]) {
      const refused = always | (inode.pages ? 0x10000 | 0x20000 | 0x20000000 : 0);
      for (let bit = 0; bit < 32; bit++) {
        const flag = (1 << bit) >>> 0;
        const set = (): void => inode.setFlags((plain | flag) >>> 0);
        const what = `${type} 0x${flag.toString(16)}`;
        if (flag === 0x80000 && !plain) assert.throws(set, { errno: EINVAL }, what);
        else if (flag & refused) assert.throws(set, { errno: EOPNOTSUPP }, what);
        else set();
        assert.equal(inode.attributes, flag & refused || ignored.includes(flag) || flag === 0x80000 ? plain : plain | flag, what);
        inode.setFlags(plain);
      }
    }
    fs.shutdown();
    check(disk);
  }
});

test('numbers of projects', { skip: noTools }, () => {
  const disk = makeImage(16 * MB, ['-t', 'ext4', '-O', 'project']);
  let fs = mount(disk);
  const dir = fs.root.mkdir('dir', 0o755, ROOT) as Ext4Inode;
  dir.setProject(4_000_000_000);
  (dir.create('before', 0o100644, ROOT, 0) as Ext4Inode).setProject(7);
  dir.setFlags(dir.attributes | 0x20000000);
  dir.mkdir('sub', 0o755, ROOT).create('after', 0o100644, ROOT, 0);
  fs.shutdown();
  check(disk);
  // debugfs shows it as a signed number.
  assert.match(debugfs(disk, 'stat dir/sub/after'), /Project: -294967296 /);
  fs = mount(disk);
  assert.deepEqual(['dir', 'dir/before', 'dir/sub', 'dir/sub/after', 'lost+found'].map((p) => get(fs, p).project), [4_000_000_000, 7, 4_000_000_000, 4_000_000_000, 0]);
  fs.shutdown();

  const plain = mount(makeImage(16 * MB));
  assert.throws(() => (plain.root as Ext4Inode).setProject(1), { errno: EOPNOTSUPP });
  assert.equal(plain.root.project, 0);
  assert.equal(plain.sysfsPath, `ext4/${plain.device.name}`);
  assert.match(debugfs(plain.device, 'show_super_stats -h'), new RegExp(Buffer.from(plain.uuid!).toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-')));
});

test('flags about the storage are hidden, and stay', { skip: noTools }, () => {
  const disk = makeImage(16 * MB);
  let fs = mount(disk);
  fs.root.create('file', 0o100644, ROOT, 0);
  fs.shutdown();
  const path = tempFile();
  saveDisk(disk, path);
  run('debugfs', ['-w', '-R', 'sif file flags 0x82100', path]);
  const changed = loadDisk(path);
  fs = mount(changed);
  const file = get(fs, 'file');
  assert.equal(file.attributes, 0x80100);
  file.setFlags(0x80040);
  assert.equal(file.attributes, 0x80140);
  fs.shutdown();
  assert.match(debugfs(changed, 'stat file'), /Flags: 0x82140/);
});

test('chattr +e and -e change the kind of map', { skip: noTools }, () => {
  const EXTENTS = 0x80000;
  const path = tempFile();
  saveDisk(makeImage(64 * MB, ['-t', 'ext4', '-O', '^extent,^64bit', '-b', '1024']), path);
  let fs = mount(loadDisk(path));
  const content: Record<string, Uint8Array> = { empty: new Uint8Array(0), short: pattern(5000, 1), long: pattern(9 * MB, 2), sparse: pattern(20 * MB, 3) };
  content.sparse!.fill(0, 7000, 19 * MB);
  for (const [name, data] of Object.entries(content)) {
    const file = fs.root.create(name, 0o100644, ROOT, 0);
    if (name !== 'sparse') write(file, 0, data);
    else for (const [from, to] of [[0, 7000], [19 * MB, 20 * MB]] as const) write(file, from, data.subarray(from, to));
    assert.throws(() => file.setFlags(EXTENTS), { errno: EINVAL });
  }
  const dir = fs.root.mkdir('dir', 0o755, ROOT);
  for (let i = 0; i < 1000; i++) dir.create(`name${i}`, 0o100644, ROOT, 0);
  fs.shutdown();
  saveDisk(fs.device, path);
  run('tune2fs', ['-O', 'extent', path]);

  const disk = loadDisk(path);
  fs = mount(disk);
  for (const name of [...Object.keys(content), 'dir']) {
    const inode = get(fs, name);
    // Also with content that is still on its way.
    if (name === 'long') write(inode, 100, (content[name]!.fill(7, 100, 90_000)).subarray(100, 90_000));
    const { blocks } = inode;
    inode.setFlags(inode.attributes | EXTENTS);
    assert.ok(inode.attributes & EXTENTS && inode.blocks <= blocks, name);
  }
  const verify = (): void => {
    for (const [name, data] of Object.entries(content)) assert.deepEqual(read(get(fs, name)), data, name);
    assert.equal(list(get(fs, 'dir')).length, 1000);
  };
  verify();
  fs.shutdown();
  check(disk);
  fs = mount(disk);
  verify();
  // Only a single run within the first twelve blocks can go back.
  for (const name of ['empty', 'short']) get(fs, name).setFlags(0);
  for (const name of ['long', 'sparse', 'dir']) assert.throws(() => get(fs, name).setFlags(0), { errno: EOPNOTSUPP }, name);
  const reserved = fs.root.create('reserved', 0o100644, ROOT, 0);
  fallocate(reserved, 0, 0, 3000);
  assert.throws(() => reserved.setFlags(0), { errno: EOPNOTSUPP });
  verify();
  content.short = pattern(300_000, 4);
  write(get(fs, 'short'), 0, content.short);
  fs.shutdown();
  check(disk);
  fs = mount(disk);
  verify();
  assert.equal(get(fs, 'short').attributes & EXTENTS, 0);
});

test('small files and directories inside of their inodes', { skip: noTools }, () => {
  const disk = makeImage(32 * MB, ['-t', 'ext4', '-O', 'inline_data', '-I', '512']);
  // debugfs stores small files inline.
  const path = tempFile();
  saveDisk(disk, path);
  const [short, long] = [tempFile(), tempFile()];
  writeFileSync(short, pattern(50, 1));
  writeFileSync(long, pattern(300, 2));
  run('debugfs', ['-w', '-f', '-', path], [0], `write ${short} short\nwrite ${long} long\nmkdir dir\ncd dir\nwrite ${short} inside\n`);
  const mixed = loadDisk(path);
  assert.match(debugfs(mixed, 'stat /long'), /Flags: 0x10000000/);
  const fs = mount(mixed);
  assert.deepEqual(read(get(fs, 'short')), pattern(50, 1));
  assert.deepEqual(read(get(fs, 'long')), pattern(300, 2));
  assert.deepEqual(read(get(fs, 'dir/inside')), pattern(50, 1));
  truncate(get(fs, 'long'), 200);
  assert.deepEqual(read(get(fs, 'long')), pattern(300, 2).slice(0, 200));
  write(get(fs, 'short'), 40, pattern(5000, 3));
  const dir = get(fs, 'dir');
  for (let i = 0; i < 40; i++) dir.create(`name${i}`, 0o100644, ROOT, 0);
  assert.equal(list(dir).length, 41);
  assert.equal(get(fs, 'dir/inside').size, 50);
  fs.shutdown();
  check(mixed);
  const again = mount(mixed);
  assert.deepEqual(read(get(again, 'short'), 40), pattern(5000, 3));
  assert.deepEqual(read(get(again, 'long')), pattern(300, 2).slice(0, 200));
  assert.equal(list(get(again, 'dir')).length, 41);
  again.shutdown();
});
