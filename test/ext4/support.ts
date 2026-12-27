/** Helpers for the ext4 tests: images made by e2fsprogs, and files used the way the common code does. */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { closeSync, ftruncateSync, mkdtempSync, openSync, readFileSync, readSync, rmSync, statSync, writeFileSync, writeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MemoryDisk } from '../../src/fs/block.ts';
import type { BlockDevice } from '../../src/fs/block.ts';
import type { Ext4Super } from '../../src/fs/ext4/filesystem.ts';
import type { Ext4Inode } from '../../src/fs/ext4/inode.ts';
import { crc32c } from '../../src/fs/ext4/crc.ts';
import { ext4FileSystem } from '../../src/fs/ext4/index.ts';
import type { Journal } from '../../src/fs/ext4/journal.ts';
import { isDir } from '../../src/fs/vfs.ts';
import { Errno } from '../../src/kernel/errno.ts';
import type { Inode } from '../../src/fs/vfs.ts';
import { FakeKernel, FakeTask } from '../support/fake.ts';

const PAGE = 4096;
export const MB = 1 << 20;
export const ROOT = { uid: 0, gid: 0 };

process.env['MKE2FS_CONFIG'] ??= '/etc/mke2fs.conf';
process.env['PATH'] = `${process.env['PATH']}:/sbin:/usr/sbin`;

function has(tool: string): boolean {
  return spawnSync(tool, ['-V'], { stdio: 'ignore' }).error === undefined;
}
/** For the `skip` option of tests that need e2fsprogs. */
export const noTools: string | false = ['mke2fs', 'e2fsck', 'debugfs', 'dumpe2fs'].every(has) ? false : 'e2fsprogs is not installed';

const work = mkdtempSync(join(tmpdir(), 'ext4-'));
process.on('exit', () => rmSync(work, { recursive: true, force: true }));
let serial = 0;
export const tempFile = (): string => join(work, `f${serial++}`);

export function run(tool: string, args: readonly string[], good: readonly number[] = [0], input?: string): string {
  const r = spawnSync(tool, args, { encoding: 'latin1', maxBuffer: 1 << 28, input });
  if (r.error) throw r.error;
  if (!good.includes(r.status ?? -1)) throw new Error(`${tool} ${args.join(' ')} ended with ${r.status}\n${r.stdout.slice(0, 4000)}\n${r.stderr.slice(0, 2000)}`);
  return r.stdout + r.stderr;
}

/** Read a sparse file into a disk in memory. */
export function loadDisk(path: string): MemoryDisk {
  const { size } = statSync(path);
  const disk = new MemoryDisk('test', size);
  const fd = openSync(path, 'r');
  const buffer = new Uint8Array(65536);
  const words = new BigUint64Array(buffer.buffer);
  for (let at = 0; at < size; at += buffer.length) {
    const n = readSync(fd, buffer, 0, buffer.length, at);
    buffer.fill(0, n);
    if (words.some((w) => w !== 0n)) disk.write(at, buffer.subarray(0, n));
  }
  closeSync(fd);
  return disk;
}

export function saveDisk(disk: BlockDevice, path: string): void {
  const fd = openSync(path, 'w');
  ftruncateSync(fd, disk.size);
  if (disk instanceof MemoryDisk) {
    // Looking only at what was ever written makes large disks bearable.
    const { chunks } = disk as unknown as { chunks: Map<number, Uint8Array> };
    for (const [i, c] of chunks) writeSync(fd, c, 0, Math.min(c.length, disk.size - i * c.length), i * c.length);
    closeSync(fd);
    return;
  }
  const buffer = new Uint8Array(65536);
  const words = new BigUint64Array(buffer.buffer);
  for (let at = 0; at < disk.size; at += buffer.length) {
    const part = buffer.subarray(0, Math.min(buffer.length, disk.size - at));
    disk.read(at, part);
    if (words.some((w) => w !== 0n)) writeSync(fd, part, 0, part.length, at);
  }
  closeSync(fd);
}

/** An image made by mke2fs. */
export function makeImage(size: number, args: readonly string[] = ['-t', 'ext4'], files?: string): MemoryDisk {
  const path = tempFile();
  writeFileSync(path, '');
  const fd = openSync(path, 'r+');
  ftruncateSync(fd, size);
  closeSync(fd);
  // Some mke2fs.conf files switch small images to 1 KiB. The default cases expect 4 KiB.
  const blocks = args.includes('-b') ? [] : ['-b', '4096'];
  run('mke2fs', ['-q', '-F', ...blocks, ...args, ...(files ? ['-d', files] : []), path]);
  const disk = loadDisk(path);
  rmSync(path);
  return disk;
}

/** Run a command on a copy of the disk. `{}` stands for its name. Returns the output. */
export function onImage(disk: BlockDevice, tool: string, args: readonly string[], good: readonly number[] = [0], input?: string): string {
  const path = tempFile();
  saveDisk(disk, path);
  try {
    return run(tool, args.map((a) => (a === '{}' ? path : a)), good, input);
  } finally {
    rmSync(path, { force: true });
  }
}

/** e2fsck must not find anything, except for what matches `tolerate`. */
export function check(disk: BlockDevice, tolerate?: RegExp): void {
  const output = onImage(disk, 'e2fsck', ['-fn', '{}'], tolerate ? [0, 4] : [0]);
  if (!tolerate) return;
  // Our clock is ahead of the real one.
  const found = output.split(/\? no\n/).slice(0, -1).filter((part) => !/in the future/.test(part) && !tolerate.test(part));
  if (found.length > 0) throw new Error(`e2fsck found:\n${found.join('\n')}`);
}
/** Let e2fsck recover the journal, and nothing else. */
export function recovered(disk: BlockDevice): MemoryDisk {
  const path = tempFile();
  saveDisk(disk, path);
  run('e2fsck', ['-p', path], [0, 1]);
  const out = loadDisk(path);
  rmSync(path);
  return out;
}
export const debugfs = (disk: BlockDevice, command: string): string => onImage(disk, 'debugfs', ['-R', command, '{}']);

/** The content of a file as debugfs sees it. */
export function dump(disk: BlockDevice, path: string): Buffer {
  const out = tempFile();
  onImage(disk, 'debugfs', ['-R', `dump ${path} ${out}`, '{}']);
  const content = readFileSync(out);
  rmSync(out);
  return content;
}

/**
 * Whatever goes to its place must have been in the journal with exactly this
 * content. Otherwise a crash at the wrong time leaves what nothing can repair.
 */
function watchJournal(fs: Ext4Super): void {
  const { store } = fs;
  const { journal } = fs as unknown as { journal: Journal | null };
  if (!journal) return;
  // The mount itself may have cleaned up after a crash.
  const committed = new Map([...store.logged.values()].map((b) => [b.nr, crc32c(0, b.data)]));
  const { commit } = journal;
  journal.commit = (blocks, revoked, time) => {
    commit.call(journal, blocks, revoked, time);
    for (const nr of revoked) committed.delete(nr);
    for (const b of blocks) committed.set(b.nr, crc32c(0, b.data));
  };
  const { writeHome } = store;
  store.writeHome = (blocks) => {
    const list = [...blocks];
    for (const b of list) assert.equal(crc32c(0, b.data), committed.get(b.nr), `block ${b.nr} changed after its commit`);
    writeHome.call(store, list);
  };
}

export interface MountOptions {
  options?: string;
  readOnly?: boolean;
  type?: 'ext2' | 'ext3' | 'ext4';
  kernel?: FakeKernel;
}

export function mount(disk: BlockDevice, o: MountOptions = {}): Ext4Super {
  const kernel = o.kernel ?? new FakeKernel(64);
  const type = ext4FileSystem(kernel, o.type ?? 'ext4');
  const fs = type.mount({
    task: new FakeTask(kernel), typeName: 'ext4', source: '/dev/test', readOnly: o.readOnly ?? false, options: o.options ?? '', settings: null, blockDevice: () => disk,
  }) as Ext4Super;
  fs.root.pin();
  watchJournal(fs);
  // What the kernel does when memory runs out.
  kernel.phys.reclaim ??= () => {
    let freed = 0;
    for (const c of [...kernel.phys.caches]) freed += c.shrink(512);
    if (freed > 0) return true;
    for (const c of [...kernel.phys.caches]) c.writeOut();
    for (const c of [...kernel.phys.caches]) freed += c.shrink(512);
    return freed > 0;
  };
  return fs;
}

export const messages = (fs: Ext4Super): string[] => (fs.kernel as FakeKernel).messages;

// ---- files, the way the common code uses them

/** Returns how much was written. Fails only when that is nothing. */
export function write(inode: Inode, offset: number, data: Uint8Array): number {
  const cache = inode.pages!;
  let done = 0;
  while (done < data.length) {
    const pos = offset + done;
    const within = pos % PAGE;
    const n = Math.min(data.length - done, PAGE - within);
    const index = Math.floor(pos / PAGE);
    try {
      inode.prepareWrite(pos, n);
    } catch (e) {
      if (done > 0 && e instanceof Errno) break;
      throw e;
    }
    const whole = (within === 0 && (n === PAGE || pos + n >= inode.size)) || index * PAGE >= inode.size;
    const frame = whole ? cache.fresh(index) : cache.load(index);
    cache.phys.u8.set(data.subarray(done, done + n), frame * PAGE + within);
    cache.markDirty(index);
    done += n;
    if (pos + n > inode.size) inode.size = pos + n;
  }
  inode.mtime = inode.ctime = (inode as Ext4Inode).fs.kernel.realtime();
  inode.markDirty();
  return done;
}

export function read(inode: Inode, offset = 0, length = inode.size - offset): Uint8Array {
  length = Math.max(0, Math.min(length, inode.size - offset));
  const out = new Uint8Array(length);
  for (let done = 0; done < length; ) {
    const pos = offset + done;
    const within = pos % PAGE;
    const n = Math.min(length - done, PAGE - within);
    const frame = inode.pages!.load(Math.floor(pos / PAGE));
    out.set(inode.pages!.phys.page(frame).subarray(within, within + n), done);
    done += n;
  }
  return out;
}

export function truncate(inode: Inode, size: number): void {
  inode.pages?.truncate(size);
  inode.resize(size);
}

export function fallocate(inode: Inode, mode: number, offset: number, length: number): void {
  // Everything but plain preallocation changes content below the cache.
  if (mode & ~1) {
    inode.pages!.writeOut();
    const shifts = (mode & 0x28) !== 0;
    inode.pages!.drop(Math.floor(offset / PAGE), shifts ? Infinity : Math.ceil((offset + length) / PAGE));
  }
  inode.allocate(mode, offset, length);
}

export function fsync(inode: Inode, dataOnly = false): void {
  inode.pages?.writeOut();
  inode.sync(dataOnly);
}

/** The inode at a path without symbolic links, or null. */
export function find(fs: Ext4Super, path: string): Inode | null {
  let inode: Inode | null = fs.root;
  for (const name of path.split('/')) if (name !== '' && inode) inode = inode.lookup(name);
  return inode;
}
export function get(fs: Ext4Super, path: string): Inode {
  const inode = find(fs, path);
  if (!inode) throw new Error(`${path} does not exist`);
  return inode;
}

export function list(dir: Inode, from = 2): string[] {
  const names: string[] = [];
  dir.iterate(from, (name) => names.push(name) > 0);
  return names;
}

export interface Tree {
  [path: string]: string;
}
/** Everything below the root with its content, for comparison. */
export function contents(fs: Ext4Super): Tree {
  const out: Tree = {};
  const visit = (dir: Inode, path: string): void => {
    for (const name of list(dir)) {
      const inode = dir.lookup(name)!;
      const at = `${path}/${name}`;
      const kind = (inode.mode >> 12).toString(8);
      let content = '';
      if (inode.pages) content = Buffer.from(read(inode)).toString('latin1');
      else if (kind === '12') content = inode.readlink();
      out[at] = `${kind} ${content}`;
      if (isDir(inode.mode)) visit(inode, at);
    }
  };
  visit(fs.root, '');
  return out;
}

export function pattern(length: number, seed: number): Uint8Array {
  const out = new Uint8Array(length);
  let x = (seed * 2654435761 + 12345) >>> 0;
  for (let i = 0; i < length; i++) {
    x = (Math.imul(x, 1103515245) + 12345) >>> 0;
    out[i] = x >>> 16;
  }
  return out;
}

/** Repeatable random numbers. */
export class Random {
  private state: number;
  constructor(seed: number) {
    this.state = (seed ^ 0x9e3779b9) >>> 0;
  }
  next(): number {
    let t = (this.state += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  }
  below(n: number): number {
    return Math.floor(this.next() * n);
  }
  chance(p: number): boolean {
    return this.next() < p;
  }
  pick<T>(list: readonly T[]): T {
    return list[this.below(list.length)]!;
  }
}
