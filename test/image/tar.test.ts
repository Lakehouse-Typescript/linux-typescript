import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { packTar, TarReader, TarUnpacker, unpackTar } from '../../src/image/tar.ts';
import type { Inode } from '../../src/fs/vfs.ts';
import { bytes, emptyRoot, pack, random } from './support.ts';

const DIR = 0o040755;
const find = (root: Inode, path: string): Inode | null => path.split('/').reduce<Inode | null>((at, name) => at && at.lookup(name), root);
const hasTar = spawnSync('tar', ['--version']).stdout?.toString().includes('GNU tar');

function timestamps(archive: Uint8Array): bigint[] {
  const times: bigint[] = [];
  const reader = new TarReader({ entry: (e) => void times.push(e.mtime), data() {}, done() {} });
  for (let at = 0; at < archive.length; at += 127) reader.write(archive.subarray(at, at + 127));
  reader.end();
  return times;
}

test('pax preserves signed nanoseconds and times beyond the ustar field', () => {
  const limit = 8n ** 11n * 1_000_000_000n;
  const times = [-1_500_000_001n, -1_000_000_000n, -1n, 0n, 1n, limit - 1n, limit, limit + 1n];
  const archive = packTar(times.map((mtime, i) => ({ name: 'file-' + i, mtime })));
  assert.deepEqual(timestamps(archive), times);
});

test('GNU binary times before 1970 survive a pax round trip', { skip: !hasTar }, () => {
  const archive = execFileSync('tar', ['--format=gnu', '--mtime=@-123456789', '-C', import.meta.dirname, '-cf', '-', 'support.ts']);
  const times = timestamps(archive);
  assert.deepEqual(times, [-123456789000000000n]);
  const again = packTar([{ name: 'old', mtime: times[0] }]);
  const listing = execFileSync('tar', ['--full-time', '--utc', '-tvf', '-'], { input: again }).toString();
  assert.match(listing, /1966-02-02 02:26:51 old/);
});

test('archives of GNU tar survive being unpacked and packed again', { skip: !hasTar }, () => {
  const top = mkdtempSync(join(tmpdir(), 'linux-ts-test-'));
  try {
    const [from, to] = [join(top, 'from'), join(top, 'to')];
    const long = 'directory-with-a-long-name/'.repeat(9);
    mkdirSync(join(from, long), { recursive: true });
    mkdirSync(to);
    writeFileSync(join(from, long, 'x'.repeat(120)), 'long name');
    writeFileSync(join(from, 'ünïcode ☃'), 'text');
    writeFileSync(join(from, 'large'), Buffer.alloc(300001, 'abc'));
    writeFileSync(join(from, 'empty'), '');
    linkSync(join(from, 'large'), join(from, 'second name'));
    symlinkSync('y'.repeat(150), join(from, 'link'));
    writeFileSync(join(from, 'program'), '#!');
    chmodSync(join(from, 'program'), 0o4751);
    utimesSync(join(from, 'empty'), 1, 1.125);
    utimesSync(join(from, 'program'), 1, 1);
    // Which of two names for one file comes first is up to the filesystem.
    const list = (archive: Uint8Array): string[] => execFileSync('tar', ['--numeric-owner', '-tvf', '-', '--full-time'], { input: archive })
      .toString().split('\n').filter((l) => !/large|second name/.test(l))
      // GNU tar pads to the widest timestamp it has printed so far.
      .map((l) => l.replace(/ +(?=\.\/)/, ' ')).sort();
    for (const format of ['gnu', 'pax', 'ustar']) {
      // The old format has no room for the long names.
      const options = format === 'ustar' ? ['--exclude=directory*', '--exclude=link'] : [];
      const archive = execFileSync('tar', ['-C', from, `--format=${format}`, ...options, '-cf', '-', '.'], { maxBuffer: 2 ** 26 });
      const root = emptyRoot();
      const unpacker = new TarUnpacker(root);
      const reader = new TarReader(unpacker);
      const next = random(7);
      for (let at = 0; at < archive.length; ) {
        const n = 1 + next(next(5) === 0 ? 100000 : 700);
        reader.write(archive.subarray(at, at + n));
        at += n;
      }
      reader.end();
      unpacker.finish();
      const again = pack(root);
      if (format !== 'gnu') assert.deepEqual(list(again), list(archive), format);
      execFileSync('tar', ['-C', to, '-xf', '-'], { input: again });
      if (format !== 'ustar') assert.equal(spawnSync('diff', ['-rq', '--no-dereference', from, to]).stdout.toString(), '');
      assert.equal(readFileSync(join(to, 'second name')).length, 300001);
    }
  } finally {
    rmSync(top, { recursive: true });
  }
});

test('layers hide what lower layers brought', () => {
  const root = emptyRoot();
  const layer = (files: Parameters<typeof packTar>[0]): number => unpackTar(packTar(files), root, { whiteouts: true });
  layer([
    { name: 'a', mode: DIR }, { name: 'a/one', data: bytes('1') }, { name: 'a/two', data: bytes('2') }, { name: 'b', mode: DIR }, { name: 'b/deep', mode: DIR }, { name: 'b/deep/x', data: bytes('x') },
    { name: 'c', data: bytes('file') }, { name: 'd', mode: DIR }, { name: 'd/old', data: bytes('old') },
  ]);
  layer([
    { name: 'a/.wh.one' }, { name: '.wh.b' }, { name: 'c', mode: DIR }, { name: 'c/inside', data: bytes('now a directory') },
    // A new file and the marker for the old ones may come in any order.
    { name: 'd/new', data: bytes('new') }, { name: 'd/.wh..wh..opq' },
  ]);
  assert.equal(find(root, 'a/one'), null);
  assert.equal(find(root, 'a/two')!.size, 1);
  assert.equal(find(root, 'b'), null);
  assert.equal(find(root, 'c/inside')!.size, 15);
  assert.equal(find(root, 'd/old'), null);
  assert.equal(find(root, 'd/new')!.size, 3);
});

for (const marker of ['.wh..wh..opq', '.wh.assets']) {
  test(`${marker} hides only lower entries, even below a directory reused by the new layer`, () => {
    const root = emptyRoot();
    const layer = (files: Parameters<typeof packTar>[0]): number => unpackTar(packTar(files), root, { whiteouts: true });
    for (const explicit of [true, false]) for (const early of [true, false]) {
      const base = `case-${explicit}-${early}`;
      const path = `${base}/assets`;
      layer([
        { name: path, mode: 0o040700, uid: 12, mtime: 456n, xattrs: new Map([['user.old', bytes('old')]]) },
        { name: path + '/js/old' }, { name: path + '/obsolete/file' }, { name: base + '/sibling' },
      ]);
      const additions = [
        ...(explicit ? [{ name: path, mode: 0o040750, uid: 42, mtime: 123n, xattrs: new Map([['user.new', bytes('new')]]) }] : []),
        { name: path + '/js/new', data: bytes('new') }, { name: path + '/empty', mode: DIR },
      ];
      const whiteout = { name: base + '/' + marker };
      layer(early ? [whiteout, ...additions] : [...additions, whiteout]);
      assert.equal(find(root, path + '/js/new')?.size, 3, base);
      assert.ok(!find(root, path + '/js/old'), base);
      assert.ok(!find(root, path + '/obsolete'), base);
      assert.ok(find(root, path + '/empty'), base);
      assert.equal(!!find(root, base + '/sibling'), marker === '.wh.assets', base);
      assert.ok(!find(root, whiteout.name));
      const dir = find(root, path)!;
      assert.equal(dir.mode, explicit ? 0o040750 : DIR, base);
      assert.equal(dir.uid, explicit ? 42 : 0, base);
      assert.deepEqual(dir.listXattr(), explicit ? ['user.new'] : [], base);
      if (explicit) assert.equal(dir.mtime, 123n);
      else assert.notEqual(dir.mtime, 456n);
    }
  });
}

test('names cannot lead out of the directory', () => {
  const root = emptyRoot();
  const inside = root.mkdir('inside', 0o755, { uid: 0, gid: 0 });
  unpackTar(packTar([{ name: '../../evil', data: bytes('x') }, { name: '/absolute', data: bytes('x') }, { name: 'up', mode: 0o120777, link: '..' }, { name: 'up/through', data: bytes('x') }]), inside);
  assert.equal(root.lookup('evil'), null);
  assert.equal(root.lookup('through'), null);
  assert.ok(inside.lookup('evil') && inside.lookup('absolute'));
});

test('damaged archives are reported', () => {
  const archive = packTar([{ name: 'file', data: bytes('content') }]);
  const bad = archive.slice();
  bad[5]! ^= 1;
  assert.throws(() => unpackTar(bad, emptyRoot()));
  assert.throws(() => unpackTar(archive.subarray(0, 515), emptyRoot()));
  const negative = archive.slice();
  negative.fill(0xff, 124, 136);
  negative.fill(32, 148, 156);
  const sum = negative.subarray(0, 512).reduce((n, b) => n + b, 0);
  negative.set(bytes(sum.toString(8).padStart(6, '0') + '\0 '), 148);
  assert.throws(() => timestamps(negative), /invalid file size/);
});
