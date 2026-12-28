import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { after, test } from 'node:test';
import { claimDisk } from '../../src/host/images-node.ts';
import { packTar } from '../../src/image/tar.ts';
import { boot } from '../../src/node.ts';

const dir = mkdtempSync(join(tmpdir(), 'linux-disk-locks-'));
after(() => rmSync(dir, { recursive: true, force: true }));

test('a disk has one writer through relative paths, hard links and symbolic links', () => {
  const disk = join(dir, 'work.img');
  const lock = disk + '.lock';
  const { release } = claimDisk(disk);
  try {
    writeFileSync(disk, 'created after the claim');
    const hard = join(dir, 'hard.img');
    linkSync(disk, hard);
    const aliases = [relative(process.cwd(), disk), hard];
    if (process.platform !== 'win32') {
      const link = join(dir, 'alias.img');
      symlinkSync('work.img', link);
      aliases.push(link);
    }
    for (const alias of aliases) {
      assert.throws(() => claimDisk(alias), { code: 'EBUSY' });
      assert.equal(readFileSync(lock, 'utf8'), `${process.pid}\n`);
    }
  } finally {
    release();
  }
  const next = claimDisk(disk);
  release();
  assert.ok(existsSync(lock));
  next.release();
  assert.ok(!existsSync(lock));
});

test('same-PID claims and empty locks protect a live writer', () => {
  const disk = join(dir, 'worker.img');
  const lock = disk + '.lock';
  for (const contents of [`${process.pid}\n`, '']) {
    writeFileSync(lock, contents);
    assert.throws(() => claimDisk(disk), { code: 'EBUSY' });
    assert.equal(readFileSync(lock, 'utf8'), contents);
  }
  utimesSync(lock, 1, 1);
  claimDisk(disk).release();
  assert.ok(!existsSync(lock));
});

test('a lock from a process that exited can be claimed again', () => {
  const disk = join(dir, 'abandoned.img');
  const stale = spawnSync(process.execPath, ['-e', '']);
  assert.equal(stale.status, 0);
  writeFileSync(disk + '.lock', `${stale.pid}\n`);
  writeFileSync(disk + '.lock.recover', `${stale.pid}\n`);
  const { release } = claimDisk(disk);
  assert.equal(readFileSync(disk + '.lock', 'utf8'), `${process.pid}\n`);
  release();
  assert.deepEqual(readdirSync(dir).filter((n) => n.startsWith('abandoned.img')), []);
});

test('first boot creates a disk at the target of a relative symlink', { skip: process.platform === 'win32' }, async () => {
  const disk = join(dir, 'storage', 'target.img');
  const alias = join(dir, 'new.img');
  mkdirSync(join(dir, 'storage', 'child'), { recursive: true });
  symlinkSync('storage/child', join(dir, 'folder'));
  symlinkSync('folder/../target.img', alias);
  const image = packTar([{ name: 'etc', mode: 0o040755 }]);
  const linux = await boot({ disk: alias, image, diskSize: 64 << 20, memory: 64, network: false });
  try {
    assert.ok(lstatSync(alias).isSymbolicLink());
    assert.ok(existsSync(disk + '.lock'));
    await assert.rejects(boot({ disk, image, memory: 64, network: false }), { code: 'EBUSY' });
    await linux.files.write('/saved', 'kept');
  } finally {
    await linux.shutdown();
  }
  assert.ok(!existsSync(disk + '.lock'));
  const reopened = await boot({ disk, memory: 64, network: false });
  try {
    assert.equal(await reopened.files.readText('/saved'), 'kept');
    await assert.rejects(boot({ disk: alias, memory: 64, network: false }), { code: 'EBUSY' });
  } finally {
    await reopened.shutdown();
  }
});
