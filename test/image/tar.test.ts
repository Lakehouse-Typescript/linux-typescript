import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { packTar, TarReader, TarUnpacker, unpackTar } from '../../src/image/tar.ts';
import type { Inode } from '../../src/fs/vfs.ts';
import { bytes, emptyRoot, pack, random } from './support.ts';

const DIR = 0o040755;
const find = (root: Inode, path: string): Inode | null => path.split('/').reduce<Inode | null>((at, name) => at && at.lookup(name), root);
const hasTar = spawnSync('tar', ['--version']).stdout?.toString().includes('GNU tar');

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
    // Which of two names for one file comes first is up to the filesystem.
    const list = (archive: Uint8Array): string[] => execFileSync('tar', ['--numeric-owner', '-tvf', '-', '--full-time'], { input: archive }).toString().split('\n').filter((l) => !/large|second name/.test(l)).sort();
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
      if (format !== 'gnu') assert.deepEqual(list(again).map((l) => l.replace(/\.\d+/, '')), list(archive).map((l) => l.replace(/\.\d+/, '')), format);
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
});
