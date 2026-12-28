import assert from 'node:assert/strict';
import { linkSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { exportFiles } from '../../src/cli/images.ts';
import { NodeFile } from '../../src/host/disk-node.ts';
import { SparseDisk } from '../../src/fs/sparse-disk.ts';
import { claimDisk } from '../../src/host/images-node.ts';
import { nodeHost } from '../../src/host/node.ts';
import { DiskBuilder } from '../../src/image/build.ts';
import { packTar } from '../../src/image/tar.ts';

const dir = mkdtempSync(join(tmpdir(), 'linux-export-'));
after(() => rmSync(dir, { recursive: true }));

test('export keeps the input intact through direct paths, symlinks and hard links', async () => {
  const input = join(dir, 'source.img');
  const raw = new Uint8Array(65536);
  raw.set([0x53, 0xef], 1080);
  writeFileSync(input, raw);
  const hard = join(dir, 'alias.disk');
  linkSync(input, hard);
  const targets = [input, hard];
  if (process.platform !== 'win32') {
    const symlink = join(dir, 'alias.tar');
    symlinkSync(input, symlink);
    targets.push(symlink);
  }
  for (const target of targets) {
    await assert.rejects(exportFiles([input, '-o', target]), { code: 'EINVAL', message: /same file/ });
    assert.deepEqual(new Uint8Array(readFileSync(target)), raw);
  }
  const archive = join(dir, 'source.tar');
  const tar = packTar([{ name: 'keep' }]);
  writeFileSync(archive, tar);
  await assert.rejects(exportFiles(['-o', archive, archive]), { code: 'EINVAL', message: /same file/ });
  assert.deepEqual(new Uint8Array(readFileSync(archive)), tar);
});

test('a failed export preserves the previous archive and removes its draft', async () => {
  const broken = join(dir, 'broken.img');
  const raw = new Uint8Array(4096);
  raw.set([0x53, 0xef], 1080);
  writeFileSync(broken, raw);
  const output = join(dir, 'previous.tar');
  writeFileSync(output, 'keep');
  const before = readdirSync(dir);
  await assert.rejects(exportFiles(['-o', output, broken]), { code: 'EUCLEAN' });
  assert.equal(readFileSync(output, 'utf8'), 'keep');
  assert.deepEqual(readdirSync(dir), before);
});

test('successful exports replace regular files, follow output links and preserve permissions', async () => {
  const input = join(dir, 'image.disk');
  const disk = SparseDisk.create('source', new NodeFile(input, 'w+'), 64 << 20);
  const builder = new DiskBuilder(nodeHost(), disk);
  await builder.addLayer((async function* () { yield packTar([{ name: 'greeting', data: new TextEncoder().encode('hello') }]); })(), { whiteouts: false });
  builder.finish(null);
  disk.close();

  const copy = join(dir, 'copy.disk');
  writeFileSync(copy, 'previous', { mode: 0o600 });
  const { release } = claimDisk(copy);
  try {
    await assert.rejects(exportFiles([input, '-o', copy]), { code: 'EBUSY' });
    assert.equal(readFileSync(copy, 'utf8'), 'previous');
  } finally {
    release();
  }
  await exportFiles([input, '-o', copy]);
  assert.deepEqual(readFileSync(copy), readFileSync(input));
  if (process.platform !== 'win32') assert.equal(statSync(copy).mode & 0o777, 0o600);
  const archive = join(dir, 'out.tar');
  const destination = join(dir, 'destination');
  if (process.platform !== 'win32') {
    symlinkSync('destination', archive);
  }
  await exportFiles(['-o', archive, copy]);
  if (process.platform !== 'win32') {
    assert.ok(lstatSync(archive).isSymbolicLink());
    assert.deepEqual(readFileSync(destination), readFileSync(archive));
  }
  assert.match(readFileSync(archive, 'utf8'), /greeting.*hello/s);
});
