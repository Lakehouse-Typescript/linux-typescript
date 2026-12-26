import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MemoryDisk } from '../../src/fs/block.ts';
import { formatExt4 } from '../../src/fs/ext4/index.ts';
import { HASH_HALF_MD4, HASH_TEA, HASH_UNSIGNED, nameHash } from '../../src/fs/ext4/namehash.ts';
import { MB, ROOT, Random, check, debugfs, get, list, loadDisk, makeImage, mount, noTools, onImage, run, saveDisk, tempFile } from './support.ts';
import type { Inode } from '../../src/fs/vfs.ts';

const noSeed = new Int32Array(4);

test('lookup distinguishes names with matching ends and short names', () => {
  const disk = new MemoryDisk('names', 8 * MB);
  formatExt4(disk);
  const fs = mount(disk);
  const names = ['a', 'aa', 'ab', 'aba', 'aca', 'a\xffa', 'x'.repeat(255)];
  const files = names.map((name) => fs.root.create(name, 0o100600, ROOT, 0));
  names.forEach((name, i) => assert.equal(fs.root.lookup(name)?.ino, files[i]!.ino));
  for (const name of ['b', 'ba', 'aaa', 'abb', 'x'.repeat(254) + 'y']) assert.equal(fs.root.lookup(name), null);
  fs.shutdown();
});

test('name hashes agree with debugfs', { skip: noTools }, () => {
  const names = ['a', 'ab', 'hello', 'a-name-with-more-than-32-characters-in-it', 'x'.repeat(255)];
  for (const [algorithm, version] of [['half_md4', HASH_HALF_MD4], ['tea', HASH_TEA]] as const) {
    for (const name of names) {
      const output = run('debugfs', ['-R', `dx_hash -h ${algorithm} ${name}`]);
      const [, major, minor] = /is 0x([0-9a-f]+) \(minor 0x([0-9a-f]+)\)/.exec(output)!;
      assert.deepEqual(nameHash(name, version, noSeed), { major: parseInt(major!, 16), minor: parseInt(minor!, 16) }, `${algorithm} of ${name}`);
    }
  }
});

test('signed and unsigned hashes differ only for characters above 127', () => {
  for (const version of [HASH_HALF_MD4, HASH_TEA]) {
    assert.deepEqual(nameHash('plain', version, noSeed), nameHash('plain', version + HASH_UNSIGNED, noSeed));
    assert.notDeepEqual(nameHash('l\xe4rm', version, noSeed), nameHash('l\xe4rm', version + HASH_UNSIGNED, noSeed));
  }
});

/** Read a directory in small pieces. `between` runs after each. */
function listSlowly(dir: Inode, step: number, between: () => void): string[] {
  const names: string[] = [];
  let from = 2;
  for (let more = true; more; ) {
    more = false;
    let room = step;
    dir.iterate(from, (name, _ino, _type, next) => {
      if (room-- === 0) return !(more = true);
      assert.ok(next > from && Number.isSafeInteger(next));
      from = next;
      return names.push(name) > 0;
    });
    between();
  }
  return names;
}

for (const [title, args] of [
  ['indexed', ['-t', 'ext4', '-b', '1024']],
  ['inline', ['-t', 'ext4', '-O', 'inline_data']],
  ['a list', ['-t', 'ext4', '-b', '1024', '-O', '^dir_index']],
] as const) {
  test(`readers see every entry once while others come and go: ${title}`, { skip: noTools }, () => {
    const disk = makeImage(32 * MB, args);
    const fs = mount(disk);
    for (const [seed, before] of [[1, 3], [2, 10], [3, 60], [4, 400], [5, 1500]] as const) {
      const random = new Random(seed);
      const dir = fs.root.mkdir(`d${seed}`, 0o755, ROOT);
      dir.pin();
      const stay = new Set<string>();
      for (let i = 0; i < before; i++) {
        dir.create(`stay${i}`, 0o100600, ROOT, 0);
        stay.add(`stay${i}`);
      }
      const come: string[] = [];
      let serial = 0;
      const names = listSlowly(dir, 1 + random.below(20), () => {
        for (let i = random.below(30); i > 0 && serial < 3000; i--) {
          const name = `come${serial++}${'-'.repeat(random.below(30))}`;
          dir.create(name, 0o100600, ROOT, 0);
          come.push(name);
        }
        for (let i = random.below(15); i > 0 && come.length > 0; i--) {
          const name = come.splice(random.below(come.length), 1)[0]!;
          const inode = dir.lookup(name)!;
          inode.pin();
          dir.unlink(name, inode);
          inode.unpin();
        }
      });
      assert.equal(new Set(names).size, names.length, 'an entry came twice');
      const seen = new Set(names);
      for (const name of stay) assert.ok(seen.has(name), `${name} was left out`);
      dir.unpin();
    }
    fs.shutdown();
    check(disk);
  });
}

test('a directory that gets an index after it was forgotten', { skip: noTools }, () => {
  const disk = makeImage(32 * MB);
  const fs = mount(disk);
  fs.idleInodes = 10;
  const dir = fs.root.mkdir('dir', 0o755, ROOT);
  dir.create('first', 0o100600, ROOT, 0);
  fs.commit();
  for (let i = 0; i < 50; i++) {
    const file = fs.root.create(`file${i}`, 0o100600, ROOT, 0);
    file.pin();
    fs.commit();
    file.unpin();
  }
  const again = fs.root.lookup('dir')!;
  assert.ok(again !== dir);
  for (let i = 0; i < 300; i++) again.create(`a-longer-name-${i}`, 0o100600, ROOT, 0);
  fs.shutdown();
  check(disk);
  assert.equal(list(get(mount(disk), 'dir')).length, 301);
});

test('names with equal hashes', { skip: noTools }, () => {
  // Without a seed, TEA gives these two the highest hash values there are.
  const disk = makeImage(32 * MB, ['-t', 'ext4', '-b', '1024', '-E', 'hash_seed=00000000-0000-0000-0000-000000000000']);
  const path = tempFile();
  saveDisk(disk, path);
  run('tune2fs', ['-E', 'hash_alg=tea', path]);
  const tea = loadDisk(path);
  const fs = mount(tea);
  const names = ['n5gmq43', 'n58w7xr', ...Array.from({ length: 2000 }, (_, i) => `file${i}`)];
  for (const name of names) fs.root.create(name, 0o100600, ROOT, 0);
  assert.deepEqual(list(fs.root).sort(), [...names, 'lost+found'].sort());
  for (const name of names) assert.ok(fs.root.lookup(name), name);
  fs.shutdown();
  check(tea);
});

test('a deep index', { skip: noTools }, () => {
  // Long names and small blocks fill an index quickly: here it needs three levels.
  const disk = makeImage(128 * MB, ['-t', 'ext4', '-b', '1024', '-N', '60000', '-O', 'large_dir']);
  const fs = mount(disk);
  const dir = fs.root.mkdir('dir', 0o755, ROOT);
  dir.pin();
  const target = fs.root.create('file', 0o100600, ROOT, 0);
  const name = (i: number): string => `${i}`.padEnd(230, '-');
  const count = 36_000;
  // A file has at most 65000 links, enough for this.
  for (let i = 0; i < count; i++) dir.link(name(i), target);
  for (let i = 0; i < count; i += 97) assert.equal(dir.lookup(name(i)), target);
  assert.equal(list(dir).length, count);
  fs.sync();
  assert.match(debugfs(disk, 'htree_dump /dir'), /Indirect levels: 2/);
  for (let i = 0; i < count; i++) if (i % 5 !== 0) dir.unlink(name(i), target);
  assert.equal(list(dir).length, count / 5);
  dir.unpin();
  fs.shutdown();
  check(disk);
});

test('an index that cannot grow gives ENOSPC and stays intact', { skip: noTools }, () => {
  const disk = makeImage(128 * MB, ['-t', 'ext4', '-b', '1024', '-N', '60000']);
  const fs = mount(disk);
  const dir = fs.root.mkdir('dir', 0o755, ROOT);
  const target = fs.root.create('file', 0o100600, ROOT, 0);
  const name = (i: number): string => `${i}`.padEnd(250, '-');
  let made = 0;
  assert.throws(() => {
    for (; made < 64_000; made++) dir.link(name(made), target);
  }, /ENOSPC/);
  assert.ok(made > 20_000, `${made}`);
  assert.equal(target.nlink, made + 1);
  assert.equal(dir.lookup(name(made)), null);
  assert.equal(list(dir).length, made);
  fs.shutdown();
  check(disk);
});

test('directories with an unknown hash are read as lists and lose their index when they change', { skip: noTools }, () => {
  const source = mount(makeImage(32 * MB, ['-t', 'ext4', '-b', '1024']));
  source.shutdown();
  const path = tempFile();
  saveDisk(makeImage(32 * MB, ['-t', 'ext4', '-b', '1024']), path);
  run('tune2fs', ['-E', 'hash_alg=legacy', path]);
  // debugfs does not make indexes, but e2fsck -D does.
  const lines = ['mkdir dir', 'cd dir', ...Array.from({ length: 300 }, (_, i) => `mknod name-number-${i} p`)];
  run('debugfs', ['-w', '-f', '-', path], [0], `${lines.join('\n')}\n`);
  run('e2fsck', ['-fyD', path], [0, 1]);
  const disk = loadDisk(path);
  assert.match(onImage(disk, 'debugfs', ['-R', 'htree_dump /dir', '{}']), /Hash Version: 0/);
  const fs = mount(disk);
  const dir = get(fs, 'dir');
  assert.equal(list(dir).length, 300);
  assert.ok(dir.lookup('name-number-299'));
  for (let i = 0; i < 300; i++) dir.create(`new${i}`, 0o100600, ROOT, 0);
  assert.equal(list(dir).length, 600);
  fs.shutdown();
  check(disk);
});

test('more than 65000 subdirectories', { skip: noTools || !process.env['EXT4_FUZZ'] }, () => {
  const disk = makeImage(600 * MB, ['-t', 'ext4', '-N', '70000']);
  const fs = mount(disk);
  const dir = fs.root.mkdir('dir', 0o755, ROOT);
  dir.pin();
  for (let i = 0; i < 65_100; i++) dir.mkdir(`${i}`, 0o755, ROOT);
  assert.equal(dir.nlink, 1);
  fs.sync();
  check(fs.device);
  for (let i = 0; i < 65_100; i++) {
    const child = dir.lookup(`${i}`)!;
    child.pin();
    dir.rmdir(`${i}`, child);
    child.unpin();
  }
  fs.root.rmdir('dir', dir);
  dir.unpin();
  fs.shutdown();
  check(disk);
});
