import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { rmSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { MemoryFile, RawDisk, SparseDisk } from '../../src/fs/sparse-disk.ts';
import type { DiskFile } from '../../src/fs/sparse-disk.ts';
import { nodeHost } from '../../src/host/node.ts';
import { configOf, DiskBuilder, packDisk } from '../../src/image/build.ts';
import { CONFIG_ATTRIBUTE, emptyConfig } from '../../src/image/config.ts';
import { fillDisk } from '../../src/image/convert.ts';
import { packTar, TarReader } from '../../src/image/tar.ts';
import type { TarEntry } from '../../src/image/tar.ts';
import { concat } from '../../src/lib/bytes.ts';
import { bytes, memoryDisk, random } from './support.ts';

const SIZE = 1 << 22;
const CHUNK = 8192;

test('a failed flush still closes the disk file and its base', async () => {
  class Fault extends MemoryFile {
    closed = false;
    broken = false;
    override flush(): void {
      if (this.broken) throw new Error('flush failed');
    }
    override close(): void {
      this.closed = true;
      super.close();
    }
  }
  for (const sparse of [true, false]) {
    const file = new Fault();
    const base = new Fault();
    const disk = sparse ? SparseDisk.create('d', file, SIZE, { base: new RawDisk('base', base) }) : new RawDisk('d', file);
    disk.write(0, new Uint8Array(512).fill(1));
    file.broken = true;
    assert.throws(() => disk.close(), /flush failed/);
    assert.ok(file.closed);
    assert.equal(base.closed, sparse);
  }
  const draft = new Fault();
  draft.broken = true;
  await assert.rejects(fillDisk(nodeHost(), draft, { config: emptyConfig(), layers: (async function* () {})(), whiteouts: false }), /flush failed/);
  assert.ok(draft.closed);
});

test('a sparse disk can retry a failed header write or reopen with the previous header', () => {
  class Interrupted extends MemoryFile {
    interrupt = false;
    override write(at: number, bytes: Uint8Array): void {
      if (this.interrupt && at === 0) {
        this.interrupt = false;
        throw new Error('header write failed');
      }
      super.write(at, bytes);
    }
  }
  for (const retry of [false, true]) {
    const file = new Interrupted();
    const disk = SparseDisk.create('first', file, SIZE, { chunk: CHUNK });
    const first = new Uint8Array(CHUNK).fill(11);
    disk.write(0, first);
    file.interrupt = true;
    assert.throws(() => disk.flush(), /header write failed/);
    if (retry) {
      disk.flush();
      assert.equal(new DataView(file.toBytes().buffer).getUint32(24, true) * 4096, file.size);
    }
    const reopened = SparseDisk.open('second', file);
    const second = new Uint8Array(CHUNK).fill(22);
    reopened.write(CHUNK, second);
    reopened.flush();
    const all = new Uint8Array(2 * CHUNK);
    SparseDisk.open('third', file).read(0, all);
    assert.deepEqual(all, concat([first, second]));
  }
});

test('a sparse disk holds what was written, also after it was opened again', () => {
  for (const withBase of [false, true]) {
    const next = random(withBase ? 3 : 4);
    const base = withBase ? memoryDisk(SIZE) : undefined;
    const model = new Uint8Array(SIZE);
    if (base) {
      model.fill(9, 100 * 512, 3000 * 512);
      base.write(0, model);
    }
    const file = new MemoryFile();
    let disk = SparseDisk.create('d', file, SIZE, { base, chunk: CHUNK });
    for (let i = 0; i < 3000; i++) {
      const at = next(SIZE / 512) * 512;
      const length = Math.min(SIZE - at, (1 + next(40)) * 512);
      const what = next(10);
      if (what < 5) {
        const data = new Uint8Array(length).fill(what === 0 ? 0 : 1 + next(255));
        disk.write(at, data);
        model.set(data, at);
      } else if (what === 5) {
        disk.discard(at, length);
        // It may clear only a part of it. Take what it says.
        const now = new Uint8Array(length);
        disk.read(at, now);
        for (let k = 0; k < length; k++) assert.ok(now[k] === 0 || now[k] === model[at + k]);
        model.set(now, at);
      } else if (what === 6) disk.flush();
      else if (what === 7 && next(8) === 0) {
        disk.flush();
        disk = SparseDisk.open('d', file, { base });
      } else {
        const got = new Uint8Array(length);
        disk.read(at, got);
        assert.deepEqual(got, model.slice(at, at + length));
      }
    }
    const all = new Uint8Array(SIZE);
    disk.read(0, all);
    assert.deepEqual(all, model);
  }
});

/** Forgets some of what was written since the last flush, as computers do when the power fails. */
class Careless implements DiskFile {
  readonly safe = new MemoryFile();
  readonly now = new MemoryFile();
  private pending: { at: number; data: Uint8Array }[] = [];
  get size(): number {
    return this.now.size;
  }
  read(at: number, dst: Uint8Array): void {
    this.now.read(at, dst);
  }
  write(at: number, src: Uint8Array): void {
    this.now.write(at, src);
    this.pending.push({ at, data: src.slice() });
  }
  flush(): void {
    for (const { at, data } of this.pending.splice(0)) this.safe.write(at, data);
  }
  close(): void {}
  crash(next: (below: number) => number): MemoryFile {
    const left = new MemoryFile(this.safe.toBytes());
    for (const { at, data } of this.pending) if (next(2) === 0) left.write(at, data);
    return left;
  }
}

test('after a crash, a sparse disk has everything from before the last flush', () => {
  const next = random(11);
  const file = new Careless();
  const disk = SparseDisk.create('d', file, SIZE, { chunk: CHUNK });
  const chunks = SIZE / CHUNK;
  const flushed = new Uint8Array(chunks);
  const written = new Map<number, Set<number>>();
  disk.flush();
  for (let i = 0; i < 1500; i++) {
    const nr = next(chunks);
    const value = 1 + next(255);
    disk.write(nr * CHUNK, new Uint8Array(CHUNK).fill(value));
    if (!written.has(nr)) written.set(nr, new Set());
    written.get(nr)!.add(value);
    if (next(20) === 0) {
      disk.flush();
      const got = new Uint8Array(1);
      for (const k of written.keys()) {
        disk.read(k * CHUNK, got);
        flushed[k] = got[0]!;
      }
      written.clear();
    }
    if (next(25) !== 0) continue;
    const after = SparseDisk.open('d', file.crash(next), {});
    const got = new Uint8Array(CHUNK);
    for (let k = 0; k < chunks; k++) {
      after.read(k * CHUNK, got);
      // A sector is old or new. Chunks that were not touched have to be as they were.
      for (let s = 0; s < CHUNK; s += 512) assert.ok(got[s] === flushed[k] || written.get(k)?.has(got[s]!), `chunk ${k}: ${got[s]} instead of ${flushed[k]}`);
    }
  }
});

test('late whiteouts keep new nested files after reopening an ext4 image', async () => {
  const disk = memoryDisk(1 << 30);
  const builder = new DiskBuilder(nodeHost(), disk);
  const layer = (files: Parameters<typeof packTar>[0]): Promise<number> => builder.addLayer((async function* () {
    const tar = packTar(files);
    for (let i = 0; i < tar.length; i += 127) yield tar.subarray(i, i + 127);
  })(), { whiteouts: true });
  await layer([{ name: 'a/b/c/old' }, { name: 'd/e/old' }, { name: 'outside' }]);
  await layer([
    { name: 'a/b', mode: 0o040750, mtime: 123n }, { name: 'a/b/c/new', data: bytes('new') },
    { name: 'd/e/link', link: 'a/b/c/new', hard: true },
    { name: 'a/.wh..wh..opq' }, { name: '.wh.d' }, { name: 'd/e/later' },
  ]);
  builder.finish(null);
  const entries = new Map<string, TarEntry>();
  const content: Uint8Array[] = [];
  const reader = new TarReader({
    entry(e) { entries.set(e.name, e); },
    data(chunk) { content.push(chunk.slice()); },
    done() {},
  });
  for (const part of packDisk(nodeHost(), disk)) reader.write(part);
  reader.end();
  const paths = [...entries.values()].filter((e) => e.type !== '5').map((e) => e.name);
  assert.deepEqual(paths.sort(), ['./a/b/c/new', './d/e/later', './d/e/link', './outside']);
  assert.equal(entries.get('./a/b/')?.mode, 0o750);
  assert.equal(entries.get('./a/b/')?.mtime, 123n);
  const pair = [entries.get('./a/b/c/new')!, entries.get('./d/e/link')!];
  assert.deepEqual(pair.map((e) => e.type).sort(), ['0', '1']);
  assert.equal(pair.find((e) => e.type === '1')!.link, pair.find((e) => e.type === '0')!.name);
  assert.deepEqual(concat(content), bytes('new'));
});

for (const [size, variable] of [['', 'A=ü'], [' and a long config', `A=${'ü'.repeat(9000)}`]] as const) test(`a built disk${size} passes e2fsck and gives back its files`, () => {
  const disk = memoryDisk(1 << 30);
  const builder = new DiskBuilder(nodeHost(), disk, 'test');
  const files = [
    { name: '.', mode: 0o040755, xattrs: new Map([['user.root', bytes('kept')], [CONFIG_ATTRIBUTE, bytes('{}')]]) },
    { name: 'etc', mode: 0o040755, mtime: 5n },
    { name: 'etc/hosts', data: bytes('localhost'), uid: 3, gid: 4, xattrs: new Map([['user.a', bytes('b')]]) },
    { name: 'large', data: new Uint8Array(5e6).fill(7) },
  ];
  const config = { ...emptyConfig(), command: ['/bin/sh'], env: [variable] };
  return (async () => {
    await builder.addLayer((async function* () {
      yield packTar(files);
    })(), { whiteouts: false });
    builder.finish(config);
    assert.deepEqual(configOf(nodeHost(), disk), config);
    const archive = concat(Array.from(packDisk(nodeHost(), disk), (p) => p.slice()));
    const text = new TextDecoder('latin1').decode(archive);
    assert.match(text, /etc\/hosts/);
    assert.ok(text.includes('SCHILY.xattr.user.root=kept'));
    assert.match(text, /SCHILY\.xattr\.user\.a=b/);
    assert.doesNotMatch(text, /linux-ts\.config/);

    const path = join(tmpdir(), `linux-ts-test-${process.pid}.img`);
    try {
      writeFileSync(path, '');
      truncateSync(path, 1 << 30);
      const { NodeFile } = await import('../../src/host/disk-node.ts');
      const raw = new NodeFile(path, 'r+');
      for (const { offset, bytes: b } of disk.stored()) raw.write(offset, b);
      raw.close();
      const check = spawnSync('e2fsck', ['-fn', path]);
      if (!check.error) assert.equal(check.status, 0, check.stdout.toString());
    } finally {
      rmSync(path, { force: true });
    }
  })();
});
