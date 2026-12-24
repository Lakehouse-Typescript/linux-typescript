/** Random operations on a filesystem and on a simple model of one, which must always agree. */
import assert from 'node:assert/strict';
import { MemoryDisk } from '../../src/fs/block.ts';
import type { BlockDevice } from '../../src/fs/block.ts';
import type { Ext4Super } from '../../src/fs/ext4/filesystem.ts';
import type { Ext4Inode } from '../../src/fs/ext4/inode.ts';
import { formatExt4 } from '../../src/fs/ext4/index.ts';
import { FL, VISIBLE_FLAGS } from '../../src/fs/ext4/layout.ts';
import { isDir } from '../../src/fs/vfs.ts';
import type { Inode } from '../../src/fs/vfs.ts';
import { EFBIG, EINVAL, EMLINK, ENOSPC, EOPNOTSUPP, Errno, isErrno } from '../../src/kernel/errno.ts';
import { FakeKernel } from '../support/fake.ts';
import { MB, ROOT, Random, check, fallocate, fsync, list, makeImage, mount, pattern, read, truncate, write } from './support.ts';

/** Feature sets that differ in how something is stored. */
export const FLAVOURS: Record<string, () => MemoryDisk> = {
  default: () => makeImage(24 * MB),
  own: () => {
    const disk = new MemoryDisk('own', 24 * MB);
    formatExt4(disk);
    return disk;
  },
  'own-1k': () => {
    const disk = new MemoryDisk('own', 20 * MB);
    formatExt4(disk, { blockSize: 1024 });
    return disk;
  },
  '1k': () => makeImage(20 * MB, ['-t', 'ext4', '-b', '1024']),
  '2k': () => makeImage(24 * MB, ['-t', 'ext4', '-b', '2048']),
  ext2: () => makeImage(16 * MB, ['-t', 'ext2', '-b', '1024']),
  'ext2-4k': () => makeImage(16 * MB, ['-t', 'ext2', '-b', '4096']),
  ext3: () => makeImage(24 * MB, ['-t', 'ext3', '-b', '1024']),
  'no-journal': () => makeImage(16 * MB, ['-t', 'ext4', '-O', '^has_journal']),
  'old-checksums': () => makeImage(24 * MB, ['-t', 'ext4', '-b', '1024', '-O', '^metadata_csum,uninit_bg']),
  'no-checksums': () => makeImage(24 * MB, ['-t', 'ext4', '-O', '^metadata_csum,^uninit_bg,^64bit']),
  bigalloc: () => makeImage(40 * MB, ['-t', 'ext4', '-O', 'bigalloc', '-C', '16384']),
  'bigalloc-1k': () => makeImage(40 * MB, ['-t', 'ext4', '-b', '1024', '-O', 'bigalloc', '-C', '8192']),
  inline: () => makeImage(24 * MB, ['-t', 'ext4', '-O', 'inline_data']),
  'inline-large-inodes': () => makeImage(24 * MB, ['-t', 'ext4', '-O', 'inline_data', '-I', '1024', '-b', '1024']),
  'ea-inode': () => makeImage(24 * MB, ['-t', 'ext4', '-O', 'ea_inode']),
  'orphan-file': () => makeImage(24 * MB, ['-t', 'ext4', '-O', 'orphan_file,metadata_csum_seed']),
  'meta-bg': () => makeImage(40 * MB, ['-t', 'ext4', '-b', '1024', '-O', 'meta_bg,^resize_inode']),
  'large-dir': () => makeImage(24 * MB, ['-t', 'ext4', '-b', '1024', '-O', 'large_dir']),
  'small-inodes': () => makeImage(24 * MB, ['-t', 'ext4', '-I', '128']),
  'no-index': () => makeImage(24 * MB, ['-t', 'ext4', '-O', '^dir_index,^flex_bg', '-b', '1024']),
  'no-extents': () => makeImage(24 * MB, ['-t', 'ext4', '-O', '^extent,^64bit', '-b', '2048']),
  'no-filetype': () => makeImage(24 * MB, ['-t', 'ext4', '-O', '^filetype']),
};

export interface Node {
  kind: 'file' | 'dir' | 'link' | 'device';
  data: Uint8Array;
  children: Map<string, Node>;
  parent: Node | null;
  target: string;
  xattrs: Map<string, Uint8Array>;
  mode: number;
  links: number;
  rdev: number;
  /** Open handle. */
  held: Inode | null;
  /** Goes up with every change, including those of the name. */
  version: number;
}

const node = (kind: Node['kind'], mode: number, parent: Node | null = null): Node => ({
  kind, mode, parent, data: new Uint8Array(0), children: new Map(), target: '', xattrs: new Map(), links: 1, rdev: 0, held: null, version: 0,
});

/** Errors that are an honest answer to what the fuzzer asks for. */
const expected = (e: unknown, ...more: number[]): boolean => isErrno(e, ENOSPC) || (e instanceof Errno && more.includes(e.errno));

export interface FuzzOptions {
  steps: number;
  /** Steps between complete checks. */
  every?: number;
  maxFile?: number;
  /** Directories get this many entries now and then. */
  burst?: number;
  mountOptions?: string;
  /** Megabytes for cached pages. */
  memory?: number;
  /** Keep as little in memory as possible. */
  forgetful?: boolean;
  /** Many small commits, some of them with next to nothing in them. */
  hasty?: boolean;
  /** Called after every step. */
  after?: (fuzzer: Fuzzer) => void;
}

export class Fuzzer {
  readonly disk: BlockDevice;
  readonly random: Random;
  readonly options: Required<Pick<FuzzOptions, 'every' | 'maxFile' | 'burst'>> & FuzzOptions;
  fs!: Ext4Super;
  root = node('dir', 0o755);
  /** Files that are open although their last name is gone. */
  unnamed: Node[] = [];
  log: string[] = [];
  /** What the last step brought to safety. */
  synced: string | 'all' | null = null;
  /** False when it was only the content: fdatasync(2) can leave out a new name. */
  syncedName = true;
  private serial = 0;

  constructor(disk: BlockDevice, seed: number, options: FuzzOptions) {
    this.disk = disk;
    this.random = new Random(seed);
    this.options = { every: 400, maxFile: 600_000, burst: 300, ...options };
    this.root.children.set('lost+found', node('dir', 0o700, this.root));
    this.open();
  }

  private open(): void {
    this.fs = mount(this.disk, { options: this.options.mountOptions ?? '', kernel: new FakeKernel(this.options.memory ?? 64) });
    if (!this.options.forgetful) return;
    this.fs.idleInodes = 40;
    this.fs.store.maxBlocks = 30;
  }

  // ---- finding things

  pathOf(n: Node): string {
    if (!n.parent) return '';
    const name = [...n.parent.children].find(([, c]) => c === n)![0];
    return `${this.pathOf(n.parent)}/${name}`;
  }
  inode(n: Node): Inode {
    if (n.held) return n.held;
    if (!n.parent) return this.fs.root;
    if (n.kind !== 'dir') throw new Error('files are found by name');
    const name = [...n.parent.children].find(([, c]) => c === n)![0];
    return this.inode(n.parent).lookup(name) ?? assert.fail(`${this.pathOf(n)} is missing`);
  }
  private child(dir: Node, name: string): Inode {
    return dir.children.get(name)!.held ?? this.inode(dir).lookup(name) ?? assert.fail(`${this.pathOf(dir)}/${name} is missing`);
  }
  private dirs(): Node[] {
    const out: Node[] = [];
    const visit = (n: Node): void => {
      out.push(n);
      for (const c of n.children.values()) if (c.kind === 'dir') visit(c);
    };
    visit(this.root);
    return out;
  }
  private anyDir(): Node {
    return this.random.pick(this.dirs());
  }
  /** A directory and one of its entries. */
  private anyEntry(want: (n: Node, dir: Node, name: string) => boolean): { dir: Node; name: string; node: Node } | null {
    for (let i = 0; i < 20; i++) {
      const dir = this.anyDir();
      const names = [...dir.children.keys()];
      if (names.length === 0) continue;
      const name = this.random.pick(names);
      const n = dir.children.get(name)!;
      if (name !== 'lost+found' && want(n, dir, name)) return { dir, name, node: n };
    }
    return null;
  }
  private freshName(dir: Node): string {
    for (;;) {
      const r = this.random.next();
      const name = r < 0.7 ? `n${this.serial++}` : r < 0.9 ? `name${this.random.below(1000)}` : `\xe4\xff${'long'.repeat(this.random.below(60))}${this.serial++}`;
      if (!dir.children.has(name)) return name;
    }
  }

  private pin(inode: Inode, n: Node): void {
    if (n.held) return;
    inode.pin();
    n.held = inode;
  }
  private letGo(n: Node): void {
    const inode = n.held;
    n.held = null;
    inode?.unpin();
  }

  // ---- operations

  private readonly operations: [number, string, () => void][] = [
    [10, 'create', () => this.create()],
    [3, 'mkdir', () => this.mkdir()],
    [2, 'symlink', () => this.symlink()],
    [2, 'link', () => this.link()],
    [6, 'unlink', () => this.unlink()],
    [2, 'rmdir', () => this.rmdir()],
    [5, 'rename', () => this.rename()],
    [16, 'write', () => this.write()],
    [4, 'truncate', () => this.truncate()],
    [6, 'fallocate', () => this.fallocate()],
    [4, 'xattr', () => this.xattr()],
    [6, 'read', () => this.read()],
    [3, 'hold', () => this.hold()],
    [3, 'letgo', () => this.release()],
    [1, 'tmpfile', () => this.tmpfile()],
    [2, 'fsync', () => this.fsync()],
    [1, 'sync', () => this.sync()],
    [1, 'commit', () => this.fs.commit()],
    [1, 'evict', () => this.evict()],
    [1, 'attributes', () => this.attributes()],
    [4, 'chattr', () => this.chattr()],
    [0.3, 'burst', () => this.burst()],
    [0.3, 'purge', () => this.purge()],
  ];

  private weight(weight: number, name: string): number {
    return this.options.hasty && ['fsync', 'commit', 'attributes'].includes(name) ? weight * 20 : weight;
  }

  step(): void {
    let r = this.random.next() * this.operations.reduce((n, [w, name]) => n + this.weight(w, name), 0);
    for (const [weight, name, run] of this.operations) {
      r -= this.weight(weight, name);
      if (r >= 0) continue;
      this.log.push(name);
      run();
      return;
    }
  }

  private note(text: string): void {
    this.log[this.log.length - 1] += ` ${text}`;
  }

  private create(): void {
    const dir = this.anyDir();
    const name = this.freshName(dir);
    const device = this.random.chance(0.1);
    const mode = device ? 0o020600 : 0o100000 | this.random.below(0o1000);
    const rdev = device ? this.random.pick([0x501, 0, 0x12345, 0x10082c, 0xffff]) : 0;
    this.note(`${this.pathOf(dir)}/${name}`);
    try {
      this.inode(dir).create(name, mode, ROOT, rdev);
    } catch (e) {
      if (expected(e)) return;
      throw e;
    }
    const n = node(device ? 'device' : 'file', mode, dir);
    n.rdev = rdev;
    dir.children.set(name, n);
  }

  private mkdir(): void {
    const dir = this.anyDir();
    const name = this.freshName(dir);
    this.note(`${this.pathOf(dir)}/${name}`);
    try {
      this.inode(dir).mkdir(name, 0o755, ROOT);
    } catch (e) {
      if (expected(e, EMLINK)) return;
      throw e;
    }
    dir.children.set(name, node('dir', 0o755, dir));
  }

  private symlink(): void {
    const dir = this.anyDir();
    const name = this.freshName(dir);
    const n = node('link', 0o777, dir);
    n.target = 't'.repeat(1 + this.random.below(this.random.chance(0.5) ? 70 : 1000));
    this.note(`${this.pathOf(dir)}/${name} ${n.target.length}`);
    try {
      this.inode(dir).symlink(name, n.target, ROOT);
    } catch (e) {
      if (expected(e)) return;
      throw e;
    }
    dir.children.set(name, n);
  }

  private link(): void {
    const from = this.anyEntry((n) => n.kind !== 'dir');
    if (!from) return;
    const dir = this.anyDir();
    const name = this.freshName(dir);
    this.note(`${this.pathOf(from.dir)}/${from.name} to ${this.pathOf(dir)}/${name}`);
    try {
      this.inode(dir).link(name, this.child(from.dir, from.name));
    } catch (e) {
      if (expected(e)) return;
      throw e;
    }
    from.node.links++;
    dir.children.set(name, from.node);
  }

  private gone(n: Node): void {
    n.version++;
    if (--n.links === 0 && n.held) this.unnamed.push(n);
  }

  private unlink(): void {
    const e = this.anyEntry((n) => n.kind !== 'dir');
    if (e) this.remove(e.dir, e.name);
  }
  private remove(dir: Node, name: string): void {
    this.note(`${this.pathOf(dir)}/${name}`);
    const n = dir.children.get(name)!;
    const inode = this.child(dir, name);
    inode.pin();
    if (n.kind === 'dir') this.inode(dir).rmdir(name, inode);
    else this.inode(dir).unlink(name, inode);
    dir.children.delete(name);
    this.gone(n);
    inode.unpin();
  }
  private rmdir(): void {
    const e = this.anyEntry((n) => n.kind === 'dir');
    if (!e) return;
    if (e.node.children.size === 0) return this.remove(e.dir, e.name);
    this.note(`${this.pathOf(e.node)} not empty`);
    assert.throws(() => this.inode(e.dir).rmdir(e.name, this.child(e.dir, e.name)), /ENOTEMPTY/);
  }

  private rename(): void {
    const from = this.anyEntry(() => true);
    if (!from) return;
    let dir = this.anyDir();
    for (let d: Node | null = dir; d; d = d.parent) if (d === from.node) dir = this.root;
    const names = [...dir.children.keys()].filter((n) => n !== 'lost+found');
    let name = names.length > 0 && this.random.chance(0.5) ? this.random.pick(names) : this.freshName(dir);
    let target = dir.children.get(name);
    if (target === from.node) return;
    let exchange = target !== undefined && this.random.chance(0.4);
    if (target && exchange && target.kind === 'dir') for (let d: Node | null = from.dir; d; d = d.parent) if (d === target) exchange = false;
    if (target && !exchange && ((target.kind === 'dir') !== (from.node.kind === 'dir') || target.children.size > 0)) {
      name = this.freshName(dir);
      target = undefined;
    }
    this.note(`${this.pathOf(from.dir)}/${from.name} to ${this.pathOf(dir)}/${name}${exchange ? ' exchange' : target ? ' replace' : ''}`);
    const source = this.child(from.dir, from.name);
    const replaced = target ? this.child(dir, name) : null;
    source.pin();
    replaced?.pin();
    try {
      this.inode(from.dir).rename(from.name, source, this.inode(dir), name, replaced, exchange);
    } catch (e) {
      if (expected(e, EMLINK)) return;
      throw e;
    } finally {
      source.unpin();
    }
    if (exchange) {
      from.dir.children.set(from.name, target!);
      if (target!.kind === 'dir') target!.parent = from.dir;
    } else {
      from.dir.children.delete(from.name);
      if (target) this.gone(target);
    }
    from.node.version++;
    if (target) target.version++;
    dir.children.set(name, from.node);
    if (from.node.kind === 'dir') from.node.parent = dir;
    replaced?.unpin();
  }

  private anyFile(): { inode: Inode; node: Node; path: string } | null {
    if (this.unnamed.length > 0 && this.random.chance(0.2)) {
      const n = this.random.pick(this.unnamed);
      if (n.kind === 'file' && n.links === 0) return { inode: n.held!, node: n, path: '(unnamed)' };
    }
    const e = this.anyEntry((n) => n.kind === 'file');
    return e && { inode: this.child(e.dir, e.name), node: e.node, path: `${this.pathOf(e.dir)}/${e.name}` };
  }

  private anyRange(n: Node): [number, number] {
    const { random } = this;
    const max = this.options.maxFile;
    const small = random.chance(0.5);
    let offset = random.chance(0.4) ? n.data.length : random.below(random.chance(0.5) ? n.data.length + 5000 : max);
    let length = 1 + random.below(small ? 5000 : random.chance(0.2) ? max / 2 : 60000);
    if (random.chance(0.4)) {
      offset -= offset % 4096;
      length += 4096 - (length % 4096);
    }
    offset = Math.min(offset, max);
    return [offset, Math.min(length, max * 1.5 - offset)];
  }

  private grow(n: Node, size: number): void {
    if (size <= n.data.length) return;
    const data = new Uint8Array(size);
    data.set(n.data);
    n.data = data;
  }

  private write(): void {
    const f = this.anyFile();
    if (!f) return;
    const [offset, length] = this.anyRange(f.node);
    this.note(`${f.path} ${offset} ${length}`);
    f.node.version++;
    const data = pattern(length, this.random.below(1e9));
    f.inode.pin();
    try {
      const done = write(f.inode, offset, data);
      this.grow(f.node, offset + done);
      f.node.data.set(data.subarray(0, done), offset);
    } catch (e) {
      if (!expected(e)) throw e;
    } finally {
      f.inode.unpin();
    }
  }

  private truncate(): void {
    const f = this.anyFile();
    if (!f) return;
    const { random } = this;
    const size = random.chance(0.3) ? 0 : random.below(random.chance(0.6) ? f.node.data.length + 1 : this.options.maxFile);
    this.note(`${f.path} ${f.node.data.length} to ${size}`);
    f.node.version++;
    truncate(f.inode, size);
    const data = new Uint8Array(size);
    data.set(f.node.data.subarray(0, size));
    f.node.data = data;
  }

  private fallocate(): void {
    const f = this.anyFile();
    if (!f) return;
    const { random } = this;
    const mode = random.pick([0, 1, 3, 3, 0x10, 0x11, 8, 0x20]);
    let [offset, length] = this.anyRange(f.node);
    if (mode & 0x28) {
      const unit = this.fs.clusterSize;
      offset -= offset % unit;
      length = Math.max(unit, length - (length % unit));
      if (mode === 0x20 && f.node.data.length + length > 2 * this.options.maxFile) return;
    }
    this.note(`${f.path} mode ${mode} ${offset} ${length} of ${f.node.data.length}`);
    f.node.version++;
    const { inode, node: n } = f;
    inode.pin();
    const size = n.data.length;
    try {
      fallocate(inode, mode, offset, length);
    } catch (e) {
      if (!expected(e, EINVAL, EOPNOTSUPP, EFBIG)) throw e;
      if (isErrno(e, EINVAL)) assert.ok(mode & 0x28 && (mode === 8 ? offset + length >= size : offset >= size), 'EINVAL without a reason');
      if (isErrno(e, ENOSPC)) {
        // Part of it may have happened. What is there must be the old content or zeros.
        inode.pages!.drop();
        const now = read(inode);
        for (let i = 0; i < now.length; i++) assert.ok(now[i] === 0 || now[i] === n.data[i], `byte ${i} after a failed fallocate`);
        n.data = now;
      }
      return;
    } finally {
      inode.unpin();
    }
    const end = offset + length;
    if (mode === 0 || mode === 0x10) this.grow(n, end);
    if (mode === 3 || mode & 0x10) n.data.fill(0, Math.min(offset, n.data.length), Math.min(end, n.data.length));
    if (mode === 8) {
      const data = new Uint8Array(size - length);
      data.set(n.data.subarray(0, offset));
      data.set(n.data.subarray(end), offset);
      n.data = data;
    }
    if (mode === 0x20) {
      const data = new Uint8Array(size + length);
      data.set(n.data.subarray(0, offset));
      data.set(n.data.subarray(offset), end);
      n.data = data;
    }
  }

  private xattr(): void {
    const e = this.anyEntry((n) => n.kind === 'file' || n.kind === 'dir');
    if (!e) return;
    const { random } = this;
    const inode = this.child(e.dir, e.name);
    const n = e.node;
    const name = random.pick(['user.a', 'user.b', 'user.another-name', 'trusted.x', 'security.selinux', 'user.big']);
    this.note(`${this.pathOf(e.dir)}/${e.name} ${name}`);
    if (n.xattrs.has(name) && random.chance(0.4)) {
      inode.removeXattr(name);
      n.xattrs.delete(name);
      return;
    }
    const size = name === 'user.big' ? random.below(random.pick([500, 3000, 20000, 65536])) : random.below(random.chance(0.8) ? 40 : 400);
    // Often equal values, so that blocks get shared.
    const value = pattern(size, random.below(3));
    this.note(`${size}`);
    try {
      inode.setXattr(name, value, 0);
    } catch (error) {
      if (expected(error)) return;
      throw error;
    }
    n.xattrs.set(name, value);
  }

  private read(): void {
    const f = this.anyFile();
    if (!f) return;
    this.note(f.path);
    this.compareFile(f.inode, f.node, f.path);
  }

  private hold(): void {
    const e = this.anyEntry((n) => n.held === null);
    if (e) this.pin(this.child(e.dir, e.name), e.node);
  }
  private release(): void {
    if (this.unnamed.length > 0 && this.random.chance(0.6)) {
      const n = this.random.pick(this.unnamed);
      this.unnamed.splice(this.unnamed.indexOf(n), 1);
      this.letGo(n);
      return;
    }
    const e = this.anyEntry((n) => n.held !== null);
    if (e) this.letGo(e.node);
  }

  private tmpfile(): void {
    const dir = this.anyDir();
    let inode: Inode;
    try {
      inode = this.inode(dir).tmpfile(0o100600, ROOT);
    } catch (e) {
      if (expected(e)) return;
      throw e;
    }
    const n = node('file', 0o100600);
    n.links = 0;
    this.pin(inode, n);
    this.unnamed.push(n);
    if (this.random.chance(0.5)) return;
    const name = this.freshName(dir);
    this.note(`linked as ${this.pathOf(dir)}/${name}`);
    try {
      this.inode(dir).link(name, inode);
    } catch (e) {
      if (expected(e)) return;
      throw e;
    }
    n.links = 1;
    n.parent = dir;
    dir.children.set(name, n);
    this.unnamed.pop();
  }

  private fsync(): void {
    const f = this.anyFile();
    if (!f) return;
    const dataOnly = this.random.chance(0.5);
    this.note(dataOnly ? `data of ${f.path}` : f.path);
    const before = this.fs.transaction;
    fsync(f.inode, dataOnly);
    if (f.node.links > 0) this.synced = f.path;
    this.syncedName = !dataOnly || this.fs.transaction > before;
  }
  private sync(): void {
    this.fs.sync();
    this.synced = 'all';
  }

  /** Give up memory. */
  private evict(): void {
    const { phys } = this.fs.kernel;
    for (const c of [...phys.caches]) c.shrink(Infinity);
    this.fs.store.clear();
  }

  private attributes(): void {
    const e = this.anyEntry(() => true);
    if (!e || e.node.kind === 'link') return;
    const mode = this.random.below(0o1000);
    this.child(e.dir, e.name).setAttributes({ mode });
    e.node.mode = (e.node.mode & ~0o777) | mode;
  }

  /** Extents instead of a block map, or the other way round. */
  private chattr(): void {
    // Those that were converted before and have grown since are the interesting ones.
    const back = this.random.chance(0.5);
    const e = this.anyEntry(
      (n, dir, name) => (n.kind === 'file' || n.kind === 'dir') && (!back || ((this.child(dir, name) as Ext4Inode).flags & FL.EXTENTS) === 0),
    );
    if (!e) return;
    const inode = this.child(e.dir, e.name) as Ext4Inode;
    const wanted = inode.flags ^ FL.EXTENTS;
    this.note(`${this.pathOf(e.dir)}/${e.name} ${wanted & FL.EXTENTS ? '+e' : '-e'}`);
    try {
      inode.setFlags(wanted & VISIBLE_FLAGS);
    } catch (error) {
      if (expected(error, EINVAL, EOPNOTSUPP)) return;
      throw error;
    }
    this.note('done');
    assert.equal(inode.flags & FL.EXTENTS, wanted & FL.EXTENTS);
  }

  private burst(): void {
    const dir = this.anyDir();
    const count = this.random.below(this.options.burst);
    this.note(`${this.pathOf(dir)} ${count}`);
    const inode = this.inode(dir);
    const length = this.random.below(3) * 40;
    for (let i = 0; i < count; i++) {
      const name = `burst${this.serial++}${'x'.repeat(length)}`;
      try {
        inode.create(name, 0o100600, ROOT, 0);
      } catch (e) {
        if (expected(e)) return;
        throw e;
      }
      dir.children.set(name, node('file', 0o100600, dir));
    }
  }

  private purge(): void {
    const dir = this.anyDir();
    this.note(this.pathOf(dir));
    for (const [name, n] of [...dir.children]) if (n.kind !== 'dir' && this.random.chance(0.7)) this.remove(dir, name);
  }

  // ---- checking

  private compareFile(inode: Inode, n: Node, path: string): void {
    assert.equal(inode.size, n.data.length, `size of ${path}`);
    const got = read(inode);
    if (Buffer.compare(got, n.data) === 0) return;
    const at = got.findIndex((b, i) => b !== n.data[i]);
    assert.fail(`content of ${path} differs at ${at}: ${got[at]} instead of ${n.data[at]}`);
  }

  compare(): void {
    const visit = (inode: Inode, n: Node, path: string): void => {
      assert.equal(inode.mode & 0o777, n.mode & 0o777, `mode of ${path}`);
      if (n.kind === 'file') this.compareFile(inode, n, path);
      if (n.kind === 'link') assert.equal(inode.readlink(), n.target, `target of ${path}`);
      if (n.kind === 'device') assert.equal(inode.rdev, n.rdev, `device number of ${path}`);
      if (n.kind !== 'dir') assert.equal(inode.nlink, n.links, `links of ${path}`);
      assert.deepEqual(inode.listXattr().sort(), [...n.xattrs.keys()].sort(), `attributes of ${path}`);
      for (const [name, value] of n.xattrs) assert.ok(Buffer.compare(inode.getXattr(name), value) === 0, `attribute ${name} of ${path}`);
      if (!isDir(inode.mode)) return;
      assert.deepEqual(list(inode).sort(), [...n.children.keys()].sort(), `entries of ${path}`);
      const dirs = [...n.children.values()].filter((c) => c.kind === 'dir').length;
      if (inode.nlink !== 1) assert.equal(inode.nlink, 2 + dirs, `links of ${path}`);
      for (const [name, c] of n.children) visit(inode.lookup(name) ?? assert.fail(`${path}/${name} is missing`), c, `${path}/${name}`);
    };
    visit(this.fs.root, this.root, '');
    for (const n of this.unnamed) if (n.kind === 'file') this.compareFile(n.held!, n, '(unnamed)');
  }

  /** Everything that has a name, with all nodes on the way to it. */
  forEachNode(fn: (n: Node, path: string, chain: readonly Node[]) => void): void {
    const visit = (n: Node, path: string, chain: readonly Node[]): void => {
      const now = [...chain, n];
      fn(n, path, now);
      for (const [name, c] of n.children) visit(c, `${path}/${name}`, now);
    };
    visit(this.root, '', []);
  }

  /** Close everything, unmount. */
  close(): void {
    this.forEachNode((n) => this.letGo(n));
    for (const n of this.unnamed.splice(0)) this.letGo(n);
    this.fs.shutdown();
    assert.equal(this.fs.kernel.phys.caches.size, 0, 'pages left after the unmount');
  }

  /** Unmount, let e2fsck look at it, mount again and compare everything. */
  verify(): void {
    this.compare();
    this.close();
    check(this.disk);
    this.open();
    this.compare();
  }

  run(): void {
    const { steps, every } = this.options;
    for (let i = 1; i <= steps; i++) {
      this.step();
      this.options.after?.(this);
      if (i % every === 0 || i === steps) this.verify();
    }
    this.close();
  }
}

/** Run a fuzzer. When it fails, the message says how to repeat it. */
export function fuzz(flavour: string, seed: number, options: FuzzOptions): void {
  const f = new Fuzzer(FLAVOURS[flavour]!(), seed, options);
  try {
    f.run();
    const errors = (f.fs as Ext4Super & { kernel: { messages: string[] } }).kernel.messages.filter((m) => m.includes('error'));
    assert.deepEqual(errors, []);
  } catch (e) {
    const said = (f.fs.kernel as unknown as { messages: string[] }).messages.slice(-5).join('\n  ');
    throw new Error(`${flavour}, seed ${seed}, step ${f.log.length}\nlast steps:\n  ${f.log.slice(-8).join('\n  ')}\nkernel:\n  ${said}\n${String((e as Error).stack)}`);
  }
}
export type { Ext4Inode };
