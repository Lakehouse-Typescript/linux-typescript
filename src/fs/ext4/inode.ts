import {
  EACCES, EFBIG, EINVAL, EIO, ENODATA, ENOSPC, ENOTDIR, EOPNOTSUPP, EPERM, fail, isErrno,
} from '../../kernel/errno.ts';
import { cString } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { PageCache } from '../pagecache.ts';
import { Inode, S_IFMT, isDir, isLink, isReg } from '../vfs.ts';
import type { AttrChange, DirEmit, Owner, StoredExtent } from '../vfs.ts';
import { aclFromDisk, aclFromUser, aclToDisk, aclToUser } from './acl.ts';
import { crc32c, crc32cU32, crc32cZeros } from './crc.ts';
import { convertMap } from './convert.ts';
import type { Directory } from './directory.ts';
import { ExtentTree, LOGICAL_LIMIT } from './extents.ts';
import type { BlockMap, MapRun } from './extents.ts';
import { attributeExtentsOf, extentsOf } from './fiemap.ts';
import type { Ext4Super } from './filesystem.ts';
import type { Window, WindowOwner } from './groups.ts';
import { IndirectMap } from './indirect.ts';
import { FIXED_FLAGS, FL, INO, MAP_BYTES, OLD_INODE_SIZE, RO_COMPAT, USER_DIRECTORY_FLAGS, USER_FLAGS, VISIBLE_FLAGS } from './layout.ts';
import { Ranges } from './ranges.ts';
import type { Block } from './store.ts';
import { clampTime, decodeTime, encodeTime } from './times.ts';
import { INLINE_INDEX, INLINE_NAME, Xattrs, splitName } from './xattr.ts';

const PAGE = 4096;
const KEEP_SIZE = 1;
const PUNCH_HOLE = 2;
const COLLAPSE_RANGE = 8;
const ZERO_RANGE = 0x10;
const INSERT_RANGE = 0x20;
/** The combinations of flags that mean something, see fallocate(2). */
const FALLOCATE_MODES = [0, KEEP_SIZE, PUNCH_HOLE | KEEP_SIZE, ZERO_RANGE, ZERO_RANGE | KEEP_SIZE, COLLAPSE_RANGE, INSERT_RANGE];

/** Most blocks that one operation allocates. */
const CHUNK = 32768;
/** Most space that is set aside for a growing file. */
const WINDOW_BYTES = 8 << 20;

const zeroPage = new Uint8Array(PAGE);
const partial = new Uint8Array(PAGE);

const isZero = (b: Uint8Array): boolean => {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
};

export class Ext4Inode extends Inode implements WindowOwner {
  readonly fs: Ext4Super;
  /** The record of the inode table. Attributes, the block map and unknown fields live only here, the rest is copied in by `encode`. */
  readonly raw: Uint8Array;
  readonly view: DataView;
  /** All flags. `attributes` has the ones for user space. */
  flags = 0;
  /** Block with extended attributes, or 0. */
  xattrBlock = 0;
  /** Checksums of blocks that belong to this inode start from here. */
  readonly seed: number;
  /** Size that the disk may show: covers no content that was not written yet. */
  storedSize = 0;
  window: Window | null = null;
  /** Null for files without blocks: devices, short symbolic links, inline content. */
  map: BlockMap | null = null;
  readonly xattrs: Xattrs;
  dir: Directory | null = null;
  /**
   * With extents, new blocks are marked as unwritten until their content is on
   * the disk. These are the blocks for which that happened, but the mark is
   * still there. Without extents there is no such mark, so these are the blocks
   * that must still be written before the next commit.
   */
  pending = new Ranges();
  /** What the last lookup found. */
  private last: MapRun | null = null;
  /** Operation that last saved this inode, and the record before it. */
  private savedBy = 0;
  private rawBefore: Uint8Array | null = null;
  /** Commit that has to be over before the content is safe, see fdatasync(2). */
  layoutChangedIn = 0;
  /** In the list of inodes to finish after a crash. */
  orphan = false;
  /** Size in the record of the inode table. */
  shownSize = 0;
  /** The number was given back. */
  erased = false;

  constructor(fs: Ext4Super, ino: number, raw: Uint8Array) {
    const view = new DataView(raw.buffer, raw.byteOffset, raw.length);
    super(fs, ino, view.getUint16(INO.mode, true));
    this.fs = fs;
    this.raw = raw;
    this.view = view;
    this.generation = view.getUint32(INO.generation, true);
    this.seed = crc32cU32(crc32cU32(fs.geo.seed, ino), this.generation);
    this.xattrs = new Xattrs(this);
    this.decode();
    if (isReg(this.mode) && !(this.flags & FL.EA_INODE)) this.pages = new PageCache(fs.kernel.phys, this);
  }

  // ---- the record in the inode table

  /** Bytes of the record that extend the original 128. */
  get extraSize(): number {
    return this.raw.length > OLD_INODE_SIZE ? this.view.getUint16(INO.extraSize, true) : 0;
  }
  /** Does the record reach over the 4-byte field at `at`? */
  private has(at: number): boolean {
    return OLD_INODE_SIZE + this.extraSize >= at + 4;
  }

  private checksumOfRecord(): number {
    let c = crc32c(this.seed, this.raw, 0, INO.checksumLo);
    c = crc32cZeros(c, 2);
    c = crc32c(c, this.raw, INO.checksumLo + 2, OLD_INODE_SIZE);
    if (this.raw.length === OLD_INODE_SIZE) return c;
    if (!this.has(INO.checksumHi - 2)) return crc32c(c, this.raw, OLD_INODE_SIZE);
    c = crc32c(c, this.raw, OLD_INODE_SIZE, INO.checksumHi);
    return crc32c(crc32cZeros(c, 2), this.raw, INO.checksumHi + 2);
  }

  /** Is the record what was written there? */
  checksumIsGood(): boolean {
    if (!this.fs.geo.checksums) return true;
    const c = this.checksumOfRecord();
    if (this.view.getUint16(INO.checksumLo, true) !== (c & 0xffff)) return false;
    return !this.has(INO.checksumHi - 2) || this.view.getUint16(INO.checksumHi, true) === c >>> 16;
  }

  private decode(): void {
    const v = this.view;
    const { fs } = this;
    this.uid = v.getUint16(INO.uidLo, true) + v.getUint16(INO.uidHi, true) * 65536;
    this.gid = v.getUint16(INO.gidLo, true) + v.getUint16(INO.gidHi, true) * 65536;
    this.nlink = v.getUint16(INO.links, true);
    this.setFlagBits(v.getUint32(INO.flags, true));
    this.size = v.getUint32(INO.sizeLo, true);
    if (isReg(this.mode) || isDir(this.mode)) this.size += v.getUint32(INO.sizeHi, true) * 2 ** 32;
    this.storedSize = this.shownSize = this.size;
    let blocks = v.getUint32(INO.blocksLo, true);
    if (fs.geo.roCompat & RO_COMPAT.HUGE_FILE) {
      blocks += v.getUint16(INO.blocksHi, true) * 2 ** 32;
      if (this.flags & FL.HUGE_FILE) blocks *= fs.geo.blockSize / 512;
    }
    this.blocks = blocks;
    this.xattrBlock = v.getUint32(INO.xattrBlockLo, true) + (fs.wide ? v.getUint16(INO.xattrBlockHi, true) * 2 ** 32 : 0);
    const time = (at: number, extra: number): bigint => decodeTime(v.getInt32(at, true), this.has(extra) ? v.getUint32(extra, true) : 0);
    this.atime = time(INO.atime, INO.atimeExtra);
    this.mtime = time(INO.mtime, INO.mtimeExtra);
    this.ctime = time(INO.ctime, INO.ctimeExtra);
    this.btime = this.has(INO.crtime) ? time(INO.crtime, INO.crtimeExtra) : 0n;
    const type = this.mode & S_IFMT;
    if (type === 0o020000 || type === 0o060000) {
      // Small numbers in the first word as 8 and 8 bits, others in the second word as stat(2) shows them.
      const old = v.getUint32(INO.map, true);
      this.rdev = old !== 0 ? old & 0xffff : v.getUint32(INO.map + 4, true);
    }
  }

  /** Set up the block map. Separate from the constructor, because it can fail on a damaged inode. */
  openMap(): void {
    this.map = null;
    this.last = null;
    if (this.flags & FL.INLINE_DATA) return;
    if (!isReg(this.mode) && !isDir(this.mode) && !(isLink(this.mode) && !this.isShortLink)) return;
    this.map = this.newMap();
  }
  private newMap(): BlockMap {
    return this.flags & FL.EXTENTS ? new ExtentTree(this) : new IndirectMap(this);
  }

  /** Is the target of this symbolic link in the inode itself? */
  get isShortLink(): boolean {
    return (this.flags & (FL.EXTENTS | FL.INLINE_DATA)) === 0 && this.size < MAP_BYTES;
  }

  /** Bring the record up to date and add its checksum. */
  encode(): void {
    const v = this.view;
    const { fs } = this;
    v.setUint16(INO.mode, this.mode, true);
    v.setUint16(INO.uidLo, this.uid, true);
    v.setUint16(INO.uidHi, this.uid >>> 16, true);
    v.setUint16(INO.gidLo, this.gid, true);
    v.setUint16(INO.gidHi, this.gid >>> 16, true);
    v.setUint16(INO.links, this.nlink, true);
    if (this.pages && this.pages.dirtyCount === 0) this.storedSize = this.size;
    const size = (this.shownSize = this.pages ? Math.min(this.size, this.storedSize) : this.size);
    v.setUint32(INO.sizeLo, size, true);
    v.setUint32(INO.sizeHi, isReg(this.mode) || isDir(this.mode) ? Math.floor(size / 2 ** 32) : 0, true);
    if (size >= 2 ** 31) fs.addRoCompat(RO_COMPAT.LARGE_FILE);
    let blocks = this.blocks;
    this.flags &= ~FL.HUGE_FILE;
    if (blocks >= 2 ** 48) {
      blocks /= fs.geo.blockSize / 512;
      this.flags |= FL.HUGE_FILE;
    }
    v.setUint32(INO.blocksLo, blocks, true);
    v.setUint16(INO.blocksHi, Math.floor(blocks / 2 ** 32), true);
    v.setUint32(INO.flags, this.flags, true);
    v.setUint32(INO.xattrBlockLo, this.xattrBlock, true);
    v.setUint16(INO.xattrBlockHi, Math.floor(this.xattrBlock / 2 ** 32), true);
    if (!(this.flags & FL.EA_INODE)) {
      this.encodeTimeAt(this.atime, INO.atime, INO.atimeExtra);
      this.encodeTimeAt(this.mtime, INO.mtime, INO.mtimeExtra);
      this.encodeTimeAt(this.ctime, INO.ctime, INO.ctimeExtra);
    }
    if (this.has(INO.crtime)) this.encodeTimeAt(this.btime, INO.crtime, INO.crtimeExtra);
    if (fs.geo.checksums) {
      const c = this.checksumOfRecord();
      v.setUint16(INO.checksumLo, c, true);
      if (this.has(INO.checksumHi - 2)) v.setUint16(INO.checksumHi, c >>> 16, true);
    }
  }

  private encodeTimeAt(time: bigint, at: number, extra: number): void {
    const wide = this.has(extra);
    const [seconds, rest] = encodeTime(clampTime(time, wide));
    this.view.setInt32(at, seconds, true);
    if (wide) this.view.setInt32(extra, rest, true);
  }

  // ---- changes

  /** The running operation is about to change this inode. */
  touch(): void {
    const { store } = this.fs;
    if (this.savedBy === store.operation) return;
    // An operation saves an inode once, so the copy can use the same memory every time.
    const raw = (this.rawBefore ??= new Uint8Array(this.raw.length));
    raw.set(this.raw);
    const { mode, uid, gid, nlink, size, blocks, atime, mtime, ctime, flags, xattrBlock, storedSize, orphan } = this;
    const pending = this.pending.empty ? null : this.pending.copy();
    store.onUndo(() => {
      this.raw.set(raw);
      Object.assign(this, { mode, uid, gid, nlink, size, blocks, atime, mtime, ctime, flags, attributes: flags & VISIBLE_FLAGS, xattrBlock, storedSize, orphan });
      this.pending = pending ?? new Ranges();
      this.xattrs.forget();
      this.dir?.forget();
      this.openMap();
    });
    this.savedBy = store.operation;
    this.markDirty();
  }

  override markDirty(): void {
    this.fs.inodeChanged(this);
  }

  addClusters(n: number): void {
    this.touch();
    this.blocks += (n * this.fs.clusterSize) / 512;
  }

  setFlagBits(flags: number): void {
    this.flags = flags >>> 0;
    this.attributes = this.flags & VISIBLE_FLAGS;
  }

  /** An empty map. Extents where possible, so that new blocks can be marked as unwritten. */
  startMap(extents = this.fs.useExtents): void {
    this.touch();
    this.setFlagBits(this.flags & ~(FL.INLINE_DATA | FL.EXTENTS) | (extents ? FL.EXTENTS : 0));
    if (extents) this.fs.emptyTree(this.view);
    else this.raw.fill(0, INO.map, INO.map + MAP_BYTES);
    this.last = null;
    this.map = this.newMap();
  }

  // ---- blocks

  /** A good place for metadata of this file. */
  goalNear(): number {
    if (this.last && this.last.physical !== 0) return this.last.physical + this.last.count;
    return this.fs.groupGoal(this);
  }

  allocateMeta(near: number): Block {
    const run = this.fs.groups.allocate(near, 1, { privileged: this.fs.privileged(), urgent: this.fs.committing });
    this.checkReach(run.start);
    this.addClusters(1);
    return this.fs.store.fresh(run.start);
  }

  releaseMeta(nr: number): void {
    const per = this.fs.blocksPerCluster;
    this.fs.store.drop(nr);
    this.fs.groups.release(nr - ((nr - this.fs.geo.firstBlock) % per), per);
    this.addClusters(-1);
  }

  /** Old block maps have 32-bit pointers. */
  private checkReach(end: number): void {
    if (end >= 2 ** 32 && !(this.flags & FL.EXTENTS)) fail(ENOSPC);
  }

  /** Runs were taken out of the map. Free their clusters, unless the file still uses another part of one. */
  releaseData(runs: readonly MapRun[]): void {
    const { fs } = this;
    const per = fs.blocksPerCluster;
    this.last = null;
    this.touch();
    this.layoutChangedIn = fs.transaction;
    const release = (start: number, count: number): void => {
      if (count <= 0) return;
      // Blocks of directories and long links are in the metadata cache.
      if (!this.pages) for (let i = 0; i < count; i++) fs.store.drop(start + i);
      fs.groups.release(start, count);
      this.addClusters(-count / per);
    };
    if (per === 1) {
      for (const r of runs) release(r.physical, r.count);
      return;
    }
    let lastFreed = -1;
    for (const r of runs) {
      const shift = r.physical - r.logical;
      let first = Math.floor(r.logical / per);
      let last = Math.floor((r.logical + r.count - 1) / per);
      const whole = (c: number): boolean => c * per >= r.logical && (c + 1) * per <= r.logical + r.count;
      const spare = (c: number): boolean => c !== lastFreed && (whole(c) || !this.usesCluster(c));
      const lastSpare = last > first ? spare(last) : true;
      if (!spare(first)) first++;
      if (!lastSpare) last--;
      if (first > last) continue;
      lastFreed = last;
      release(first * per + shift, (last - first + 1) * per);
    }
  }

  private usesCluster(cluster: number): boolean {
    const per = this.fs.blocksPerCluster;
    return this.mappedIn(cluster * per, (cluster + 1) * per) !== null;
  }

  /** The first mapped run in [from, to). */
  private mappedIn(from: number, to: number): MapRun | null {
    for (let at = from; at < to; ) {
      const run = this.map!.lookup(at);
      if (run.physical !== 0) return run;
      at += run.count;
    }
    return null;
  }

  /** What is at `logical`. The result may start earlier, and lives until the next call. */
  private at(logical: number): MapRun {
    const last = this.last;
    if (last && logical >= last.logical && logical < last.logical + last.count) return last;
    return (this.last = this.map!.lookup(logical));
  }

  /** Allocate the start of the hole [logical, logical + count). Returns how many blocks it got. */
  private fillHole(logical: number, count: number): number {
    const { fs } = this;
    const per = fs.blocksPerCluster;
    const map = this.map!;
    this.touch();
    let physical = 0;
    const within = logical % per;
    if (per > 1) {
      // Another part of the cluster may be in use already. The place is given then.
      const base = logical - within;
      const run = this.mappedIn(base, base + per);
      if (run) {
        physical = run.physical - run.logical + logical;
        count = Math.min(count, per - within);
      } else {
        // The same goes for the last cluster. It has its turn after the others.
        const end = logical + count;
        const last = end - (end % per);
        if (last > logical && last < end && this.mappedIn(end, last + per)) count = last - logical;
      }
    }
    if (physical === 0) {
      const before = logical > 0 ? map.lookup(logical - 1) : null;
      let goal = before && before.physical !== 0 ? before.physical + 1 : 0;
      const continues = goal !== 0;
      if (goal === 0) goal = logical === 0 ? fs.groupGoal(this) : this.goalNear();
      const appends = logical * fs.geo.blockSize >= this.size;
      const soFar = Math.floor((this.blocks * 512) / fs.clusterSize);
      const run = fs.groups.allocate(goal - ((goal - fs.geo.firstBlock) % per), Math.ceil((within + count) / per), {
        owner: this.pages ? this : null,
        continues,
        extra: appends ? Math.min(soFar, WINDOW_BYTES / fs.clusterSize) : 0,
        privileged: fs.privileged(),
        urgent: fs.committing,
      });
      this.checkReach(run.start + run.count);
      this.addClusters(run.count / per);
      physical = run.start + within;
      count = Math.min(count, run.count - within);
    }
    const extents = (this.flags & FL.EXTENTS) !== 0;
    map.insert(logical, physical, count, extents && this.pages !== null);
    if (!extents && this.pages) this.pending.add(logical, logical + count);
    this.last = { logical, physical, count, unwritten: extents && this.pages !== null };
    this.layoutChangedIn = fs.transaction;
    return count;
  }

  /** Does the content of `logical` on the disk count, and for how many blocks does that stay so? */
  private isWritten(run: MapRun, logical: number): { written: boolean; until: number } {
    const end = run.logical + run.count;
    if (this.pending.empty) return { written: !run.unwritten, until: end };
    const { inside, until } = this.pending.at(logical);
    if (this.flags & FL.EXTENTS) return run.unwritten ? { written: inside, until: Math.min(end, until) } : { written: true, until: end };
    return { written: !inside, until: Math.min(end, until) };
  }

  /** Take the unwritten mark off blocks whose content arrived. */
  settle(): void {
    if (!(this.flags & FL.EXTENTS)) return;
    while (!this.pending.empty) {
      try {
        this.settleSome();
      } catch (e) {
        if (!isErrno(e, ENOSPC)) throw e;
        this.settleWithoutSpace();
      }
    }
  }

  private settleSome(): void {
    const { fs } = this;
    const budget = fs.budgetNow;
    fs.atomic(() => {
      this.touch();
      this.last = null;
      while (!this.pending.empty && fs.store.touched < budget) {
        const [from, to] = this.pending.ranges[0]!;
        (this.map as ExtentTree).mark(from, to, false);
        this.pending.remove(from, to);
      }
      this.layoutChangedIn = fs.transaction;
    });
  }

  /** There is not even room for another node of the tree. Fill whole runs with zeros, so that none has to be split. */
  private settleWithoutSpace(): void {
    const { fs } = this;
    const tree = this.map as ExtentTree;
    const run = tree.whole(this.pending.ranges[0]![0]);
    const end = run.logical + run.count;
    for (let i = run.logical; i < end; i++)
      if (!this.pending.at(i).inside) fs.disk.write(run.physical + i - run.logical, zeroPage.subarray(0, fs.geo.blockSize));
    fs.atomic(() => {
      this.touch();
      this.last = null;
      tree.mark(run.logical, end, false);
      this.pending.remove(run.logical, end);
      this.layoutChangedIn = fs.transaction;
    });
  }

  /** Without extents: put something into new blocks that nobody wrote yet. */
  coverNewBlocks(): void {
    if (this.pending.empty || this.flags & FL.EXTENTS) return;
    const size = this.fs.geo.blockSize;
    this.pages?.writeOut();
    for (const [from, to] of this.pending.ranges)
      for (let i = from; i < to; i++) this.fs.disk.write(this.map!.lookup(i).physical, zeroPage.subarray(0, size));
    this.pending.clear();
  }

  /** Free blocks behind the end that a failed write left there. */
  trimExcess(): void {
    if (!this.map || !this.pages || this.flags & FL.EXTENTS || this.pending.empty) return;
    const end = Math.ceil(this.size / this.fs.geo.blockSize);
    const last = this.pending.ranges[this.pending.ranges.length - 1]![1];
    if (last > end) this.removeBlocks(end, LOGICAL_LIMIT);
  }

  // ---- directory and symbolic link blocks, which are metadata

  /** Block `logical` of a directory, from the metadata cache. */
  metaBlock(logical: number): Block {
    const run = this.at(logical);
    if (run.physical === 0) this.fs.corrupt(`inode ${this.ino} has a hole at block ${logical}`, this);
    return this.fs.store.read(run.physical + logical - run.logical);
  }

  /** Add a block at the end. */
  appendMeta(): { logical: number; block: Block } {
    const { fs } = this;
    const logical = Math.floor(this.size / fs.geo.blockSize);
    this.touch();
    this.fillHole(logical, 1);
    const run = this.last!;
    this.size += fs.geo.blockSize;
    this.storedSize = this.size;
    const block = fs.store.fresh(run.physical);
    return { logical, block };
  }

  /** Content of a file that is all metadata. */
  readMeta(size: number): Uint8Array {
    const out = new Uint8Array(size);
    const bs = this.fs.geo.blockSize;
    for (let i = 0; i * bs < size; i++) out.set(this.metaBlock(i).data.subarray(0, Math.min(bs, size - i * bs)), i * bs);
    return out;
  }
  writeMeta(content: Uint8Array): void {
    const bs = this.fs.geo.blockSize;
    for (let at = 0; at < content.length; at += bs) this.appendMeta().block.data.set(content.subarray(at, at + bs));
    this.size = this.storedSize = content.length;
  }

  // ---- inline content

  readInline(): Uint8Array {
    const rest = this.xattrs.get(INLINE_INDEX, INLINE_NAME) ?? new Uint8Array(0);
    const out = new Uint8Array(MAP_BYTES + rest.length);
    out.set(this.raw.subarray(INO.map, INO.map + MAP_BYTES));
    out.set(rest, MAP_BYTES);
    return out;
  }

  /** Move the content of a small file out of the inode. */
  private leaveInline(): void {
    const { fs } = this;
    const content = this.readInline();
    const size = Math.min(this.size, content.length);
    this.touch();
    if (this.xattrs.get(INLINE_INDEX, INLINE_NAME)) this.xattrs.remove(INLINE_INDEX, INLINE_NAME);
    this.startMap();
    if (size === 0) return;
    const padded = new Uint8Array(Math.ceil(size / fs.geo.blockSize) * fs.geo.blockSize);
    padded.set(content.subarray(0, size));
    for (let at = 0; at < padded.length / fs.geo.blockSize; ) {
      const n = this.fillHole(at, padded.length / fs.geo.blockSize - at);
      fs.disk.write(this.last!.physical, padded.subarray(at * fs.geo.blockSize, (at + n) * fs.geo.blockSize));
      if (this.flags & FL.EXTENTS) this.pending.add(at, at + n);
      else this.pending.remove(at, at + n);
      at += n;
    }
  }

  // ---- content of regular files

  /** Largest size this file can have. */
  get maxSize(): number {
    if (this.map instanceof IndirectMap) return Math.min(this.map.limit * this.fs.geo.blockSize, this.fs.maxFileSize);
    return this.fs.maxFileSize;
  }

  override readPage(index: number, dst: Uint8Array): void {
    const offset = index * PAGE;
    const length = Math.min(PAGE, this.size - offset);
    if (length <= 0) {
      dst.fill(0);
      return;
    }
    if (this.flags & FL.INLINE_DATA) {
      const content = this.readInline().subarray(offset, offset + length);
      dst.fill(0);
      dst.set(content);
      return;
    }
    const size = this.fs.geo.blockSize;
    const end = Math.ceil((offset + length) / size);
    for (let pos = offset / size; pos < end; ) {
      const run = this.at(pos);
      const { written, until } = this.isWritten(run, pos);
      const n = Math.min(until, end) - pos;
      const part = n * size === PAGE ? dst : dst.subarray(pos * size - offset, (pos + n) * size - offset);
      if (run.physical !== 0 && written) this.fs.disk.read(run.physical + pos - run.logical, part);
      else part.fill(0);
      pos += n;
    }
    if (length < PAGE) dst.fill(0, length);
  }

  override writePage(index: number, src: Uint8Array): void {
    const offset = index * PAGE;
    const length = Math.min(PAGE, this.size - offset);
    if (length <= 0) return;
    const { fs } = this;
    // The filesystem gave up. Whoever wants to know what became of the content hears it from fsync(2).
    if (fs.store.frozen) return;
    if (this.flags & FL.INLINE_DATA) fs.atomic(() => this.leaveInline());
    let data = src;
    if (length < PAGE) {
      // Nothing behind the end may reach the disk, a mapping could have put it there.
      partial.set(src.subarray(0, length));
      partial.fill(0, length);
      data = partial;
    }
    const size = fs.geo.blockSize;
    const end = Math.ceil((offset + length) / size);
    for (let pos = offset / size; pos < end; ) {
      const run = this.at(pos);
      const n = Math.min(run.logical + run.count, end) - pos;
      const part = n * size === PAGE ? data : data.subarray(pos * size - offset, (pos + n) * size - offset);
      if (run.physical === 0) {
        // Not prepared. Fine for zeros in a hole, anything else must not get lost.
        if (!isZero(part)) {
          fs.atomicRetry(() => this.fillHole(pos, n));
          continue;
        }
      } else {
        fs.disk.write(run.physical + pos - run.logical, part);
        if (!(this.flags & FL.EXTENTS)) this.pending.remove(pos, pos + n);
        else if (run.unwritten) this.pending.add(pos, pos + n);
      }
      pos += n;
      // With each part, because the next one may fail.
      this.storedSize = Math.max(this.storedSize, Math.min(this.size, pos * size));
    }
    this.markDirty();
    if (this.pending.ranges.length > 1000) this.settle();
  }

  override prepareWrite(offset: number, length: number): void {
    if (length <= 0) return;
    const { fs } = this;
    fs.mustBeWritable();
    if (offset + length > this.maxSize) fail(EFBIG);
    if (this.flags & FL.INLINE_DATA) fs.atomicRetry(() => this.leaveInline());
    if (!this.map) return fail(EINVAL);
    if (offset > this.size) this.clearTail();
    const size = fs.geo.blockSize;
    const end = Math.ceil((offset + length) / size);
    for (let pos = Math.floor(offset / size); pos < end; ) {
      const run = this.at(pos);
      const n = Math.min(run.logical + run.count, end) - pos;
      pos += run.physical !== 0 ? n : fs.atomicRetry(() => this.fillHole(pos, Math.min(n, CHUNK)));
    }
  }

  override resize(size: number): void {
    const { fs } = this;
    fs.mustBeWritable();
    if (size > this.maxSize) fail(EFBIG);
    if (this.flags & FL.INLINE_DATA) {
      if (size > this.size && size > this.readInline().length) {
        fs.atomicRetry(() => this.leaveInline());
      } else {
        fs.atomic(() => this.resizeInline(size));
        return;
      }
    }
    if (size <= this.size && this.blocks > 0) {
      fs.groups.dropWindow(this);
      const shrinks = size < this.size;
      const cut = Math.ceil(size / fs.geo.blockSize);
      this.removeBlocks(cut, LOGICAL_LIMIT, () => (this.size = this.storedSize = size));
      if (shrinks) this.zeroPart(size, cut * fs.geo.blockSize);
    } else {
      this.clearTail();
      fs.atomic(() => {
        this.touch();
        this.size = size;
        if (!this.pages || this.pages.dirtyCount === 0) this.storedSize = size;
        this.layoutChangedIn = fs.transaction;
      });
    }
  }

  private resizeInline(size: number): void {
    this.touch();
    const content = this.readInline();
    content.fill(0, Math.min(size, content.length));
    this.raw.set(content.subarray(0, MAP_BYTES), INO.map);
    if (content.length > MAP_BYTES) this.xattrs.set(INLINE_INDEX, INLINE_NAME, content.subarray(MAP_BYTES), 0);
    this.size = this.storedSize = size;
    this.layoutChangedIn = this.fs.transaction;
  }

  /** Free the blocks in [from, to). A long job is split up, and finished after a crash if it cuts off the end. `along` belongs to the first part. */
  removeBlocks(from: number, to: number, along?: () => void): void {
    if (!this.map) return;
    const { fs } = this;
    const budget = fs.budgetNow;
    for (let done = false; !done; along = undefined) {
      done = fs.atomic(() => {
        this.touch();
        along?.();
        this.pending.remove(from, to);
        this.last = null;
        const complete = this.map!.remove(from, to, budget);
        if (to >= LOGICAL_LIMIT && complete === this.orphan && this.nlink > 0) {
          if (complete) fs.orphans.remove(this);
          else fs.orphans.add(this);
        }
        return complete;
      });
    }
    this.last = null;
  }

  /** Overwrite [from, to), which lies in one block, with zeros on the disk. */
  private zeroPart(from: number, to: number): void {
    if (from >= to || !this.map) return;
    const size = this.fs.geo.blockSize;
    const logical = Math.floor(from / size);
    const run = this.at(logical);
    if (run.physical === 0 || !this.isWritten(run, logical).written) return;
    const block = new Uint8Array(size);
    const nr = run.physical + logical - run.logical;
    this.fs.disk.read(nr, block);
    if (isZero(block.subarray(from - logical * size, to - logical * size))) return;
    block.fill(0, from - logical * size, to - logical * size);
    this.fs.disk.write(nr, block);
  }

  /** The file is about to grow. What someone may have left behind its end must not become content. */
  private clearTail(): void {
    const size = this.fs.geo.blockSize;
    this.pages?.truncate(this.size);
    this.zeroPart(this.size, Math.ceil(this.size / size) * size);
    if (size === PAGE || this.size % PAGE === 0) return;
    // Programs that may write to this page got space for the blocks up to the
    // old end only. They have to ask again before they use the others.
    for (const user of this.pages?.users ?? []) user.unmapPage(Math.floor(this.size / PAGE), true);
  }

  override allocate(mode: number, offset: number, length: number): void {
    const { fs } = this;
    fs.mustBeWritable();
    if (!isReg(this.mode) || !this.pages) fail(EOPNOTSUPP);
    if (!FALLOCATE_MODES.includes(mode)) fail(EOPNOTSUPP);
    if (length <= 0 || offset < 0) fail(EINVAL);
    if (this.flags & FL.INLINE_DATA) fs.atomicRetry(() => this.leaveInline());
    if (mode & PUNCH_HOLE) {
      this.punch(offset, Math.min(offset + length, Math.max(offset, this.size)));
      // What is behind the end has no content to keep.
      if (offset + length > this.size) this.clearRange(Math.max(offset, this.size), offset + length);
      return;
    }
    if (!(this.flags & FL.EXTENTS)) fail(EOPNOTSUPP);
    if (mode & COLLAPSE_RANGE) return this.collapse(offset, length);
    if (mode & INSERT_RANGE) return this.insertGap(offset, length);
    const end = offset + length;
    if (end > this.maxSize) fail(EFBIG);
    if (mode & ZERO_RANGE) this.zeroRange(offset, end);
    this.reserve(offset, end, (mode & KEEP_SIZE) === 0);
  }

  /** Allocate all holes in [offset, end). */
  private reserve(offset: number, end: number, grow: boolean): void {
    const { fs } = this;
    const size = fs.geo.blockSize;
    const last = Math.ceil(end / size);
    for (let pos = Math.floor(offset / size); pos < last; ) {
      const run = this.at(pos);
      const n = Math.min(run.logical + run.count, last) - pos;
      const got = run.physical !== 0 ? n : fs.atomicRetry(() => this.fillHole(pos, Math.min(n, CHUNK - 1)));
      pos += got;
      const reached = Math.min(end, pos * size);
      if (grow && reached > this.size) fs.atomic(() => this.grow(reached));
    }
  }

  private grow(size: number): void {
    this.touch();
    this.size = size;
    if (this.pages!.dirtyCount === 0) this.storedSize = size;
    this.layoutChangedIn = this.fs.transaction;
  }

  /** Whole blocks in [offset, end), and zeros for the parts of blocks at both ends. */
  private zeroEdges(offset: number, end: number): [number, number] {
    const size = this.fs.geo.blockSize;
    const first = Math.ceil(offset / size);
    const last = Math.floor(end / size);
    if (first > last) {
      this.zeroPart(offset, end);
      return [0, 0];
    }
    this.zeroPart(offset, first * size);
    this.zeroPart(last * size, end);
    return [first, last];
  }

  private punch(offset: number, end: number): void {
    if (offset >= end) return;
    // A block that only the end of the file cuts off is a whole one here.
    const size = this.fs.geo.blockSize;
    if (end === this.size) end = Math.ceil(end / size) * size;
    const [first, last] = this.zeroEdges(offset, end);
    if (first < last) this.removeBlocks(first, last);
  }

  private clearRange(offset: number, end: number): void {
    const size = this.fs.geo.blockSize;
    const first = Math.ceil(offset / size);
    const last = Math.floor(end / size);
    if (first < last) this.removeBlocks(first, Math.min(last, LOGICAL_LIMIT - 1));
  }

  /** Turn [offset, end) into zeros, but keep the space. */
  private zeroRange(offset: number, end: number): void {
    const [first, last] = this.zeroEdges(offset, end);
    if (first >= last) return;
    const { fs } = this;
    this.settle();
    const tree = this.map as ExtentTree;
    for (let pos = first; pos < last; ) {
      pos = fs.atomicRetry(() => {
        this.touch();
        this.last = null;
        this.layoutChangedIn = fs.transaction;
        let at = pos;
        while (at < last && fs.store.touched < fs.budget) {
          const run = tree.lookup(at);
          const to = Math.min(last, at + run.count);
          if (run.physical !== 0 && !run.unwritten) tree.mark(at, to, true);
          at = to;
        }
        return at;
      });
    }
  }

  private alignment(offset: number, length: number): number {
    const unit = this.fs.clusterSize;
    if (offset % unit !== 0 || length % unit !== 0) fail(EINVAL);
    return this.fs.geo.blockSize;
  }

  private collapse(offset: number, length: number): void {
    const size = this.alignment(offset, length);
    if (offset + length >= this.size) fail(EINVAL);
    const from = (offset + length) / size;
    this.settle();
    this.fs.groups.dropWindow(this);
    this.together(() => {
      this.removeBlocks(offset / size, from);
      this.shift(from, -length / size);
      this.fs.atomic(() => {
        this.touch();
        this.last = null;
        (this.map as ExtentTree).joinAt(offset / size);
        this.size -= length;
        this.storedSize = this.size;
      });
    });
  }

  /** Make one operation of moving the content of a file around, unless its tree is too large for that. */
  private together(fn: () => void): void {
    let nodes = 0;
    (this.map as ExtentTree).forEachNode(() => nodes++);
    if (nodes < this.fs.budget / 2) this.fs.atomicRetry(fn);
    else fn();
  }

  private insertGap(offset: number, length: number): void {
    const size = this.alignment(offset, length);
    if (offset >= this.size) fail(EINVAL);
    if (this.size + length > this.maxSize) fail(EFBIG);
    // Blocks may be allocated behind the end, too.
    const beyond = this.mappedIn(LOGICAL_LIMIT - 1 - length / size, LOGICAL_LIMIT - 1);
    if (beyond) fail(EFBIG);
    this.settle();
    this.fs.groups.dropWindow(this);
    this.together(() => {
      this.fs.atomic(() => {
        this.touch();
        this.size += length;
        this.storedSize = this.size;
      });
      this.shift(offset / size, length / size);
    });
  }

  private shift(start: number, delta: number): void {
    const { fs } = this;
    const budget = fs.budgetNow;
    let at: number | null = null;
    do {
      at = fs.atomicRetry(() => {
        this.touch();
        this.last = null;
        this.layoutChangedIn = fs.transaction;
        return (this.map as ExtentTree).shift(start, delta, at, budget);
      });
    } while (at !== null);
  }

  override seekHole(offset: number, hole: boolean): number {
    if (this.flags & FL.INLINE_DATA) return hole ? this.size : offset;
    this.pages?.writeOut();
    const size = this.fs.geo.blockSize;
    const end = Math.ceil(this.size / size);
    for (let pos = Math.floor(offset / size); pos < end; ) {
      const run = this.at(pos);
      const { written, until } = this.isWritten(run, pos);
      if ((run.physical !== 0 && written) !== hole) return Math.max(offset, pos * size);
      pos = Math.min(until, end);
    }
    return hole ? this.size : -1;
  }

  override extents(from: number, to: number, most = Infinity): StoredExtent[] {
    return extentsOf(this, from, to, most);
  }
  override attributeExtents(): StoredExtent[] {
    return attributeExtentsOf(this, this.xattrs.startInRecord);
  }

  override sync(dataOnly: boolean): void {
    this.fs.syncInode(this, dataOnly);
  }

  // ---- attributes

  override setAttributes(change: AttrChange): void {
    this.fs.mustBeWritable();
    this.fs.atomic(() => {
      this.touch();
      super.setAttributes(change);
    });
  }

  /** Index and rest of an attribute name. Fails for those that the mount options exclude. */
  private attributeName(name: ByteString): { index: number; name: ByteString } {
    const id = splitName(name);
    if (!this.fs.allowsXattr(id.index)) fail(EOPNOTSUPP);
    return id;
  }

  override getXattr(name: ByteString): Uint8Array {
    const id = this.attributeName(name);
    const value = this.xattrs.get(id.index, id.name) ?? fail(ENODATA);
    return id.index === 2 || id.index === 3 ? aclToUser(aclFromDisk(value)) : value.slice();
  }

  override setXattr(name: ByteString, value: Uint8Array, flags: number): void {
    const id = this.attributeName(name);
    this.fs.mustBeWritable();
    if (id.index === 2 || id.index === 3) {
      if (isLink(this.mode)) fail(EOPNOTSUPP);
      if (id.index === 3 && !isDir(this.mode)) fail(EACCES);
      value = aclToDisk(aclFromUser(value));
    }
    this.fs.atomicRetry(() => {
      this.touch();
      this.xattrs.set(id.index, id.name, value, flags);
    });
  }

  override removeXattr(name: ByteString): void {
    const id = this.attributeName(name);
    this.fs.mustBeWritable();
    this.fs.atomicRetry(() => {
      this.touch();
      this.xattrs.remove(id.index, id.name);
    });
  }

  override listXattr(): ByteString[] {
    return this.xattrs.list((index) => this.fs.allowsXattr(index));
  }

  override setFlags(flags: number): void {
    this.fs.mustBeWritable();
    const allowed = isDir(this.mode) ? USER_FLAGS | USER_DIRECTORY_FLAGS : USER_FLAGS;
    if (flags & ~(allowed | FIXED_FLAGS | FL.EXTENTS)) fail(EOPNOTSUPP);
    if ((flags ^ this.flags) & FL.JOURNAL_DATA && !this.fs.isAdministrator()) fail(EPERM);
    if ((flags ^ this.flags) & FL.EXTENTS) convertMap(this, (flags & FL.EXTENTS) !== 0);
    this.fs.atomic(() => {
      this.touch();
      this.setFlagBits((flags & allowed) | (this.flags & ~allowed));
    });
  }

  override get project(): number {
    return this.keepsProject ? this.view.getUint32(INO.project, true) : 0;
  }
  private get keepsProject(): boolean {
    return (this.fs.geo.roCompat & RO_COMPAT.PROJECT) !== 0 && this.has(INO.project);
  }
  /** Nobody counts what a project uses: images with quota files are never written to. */
  override setProject(project: number): void {
    this.fs.mustBeWritable();
    if (!this.keepsProject) fail(EOPNOTSUPP);
    this.fs.atomic(() => {
      this.touch();
      this.view.setUint32(INO.project, project, true);
    });
  }

  // ---- symbolic links

  override readlink(): ByteString {
    if (!isLink(this.mode)) fail(EINVAL);
    let target: ByteString;
    if (this.flags & FL.INLINE_DATA) target = cString(this.readInline(), 0, this.size);
    else if (this.isShortLink) target = cString(this.raw, INO.map, this.size);
    else if (this.size > PAGE) return fail(EIO);
    else target = cString(this.readMeta(this.size));
    if (target.length === 0) this.fs.corrupt(`symbolic link ${this.ino} is empty`, this);
    return target;
  }

  // ---- names, see directory.ts

  private get names(): Directory {
    return (this.dir ??= isDir(this.mode) ? this.fs.openDirectory(this) : fail(ENOTDIR));
  }
  override lookup(name: ByteString): Inode | null {
    const ino = this.names.lookup(name);
    return ino === null ? null : this.fs.inodeFromEntry(ino, this);
  }
  override iterate(cookie: number, emit: DirEmit): void {
    this.names.iterate(cookie, emit);
  }
  override create(name: ByteString, mode: number, owner: Owner, rdev: number): Inode {
    return this.fs.names.create(this, name, mode, owner, rdev);
  }
  override mkdir(name: ByteString, mode: number, owner: Owner): Inode {
    return this.fs.names.mkdir(this, name, mode, owner);
  }
  override symlink(name: ByteString, target: ByteString, owner: Owner): Inode {
    return this.fs.names.symlink(this, name, target, owner);
  }
  override link(name: ByteString, target: Inode): void {
    this.fs.names.link(this, name, target as Ext4Inode);
  }
  override unlink(name: ByteString, target: Inode): void {
    this.fs.names.unlink(this, name, target as Ext4Inode);
  }
  override rmdir(name: ByteString, target: Inode): void {
    this.fs.names.rmdir(this, name, target as Ext4Inode);
  }
  override rename(name: ByteString, source: Inode, newDir: Inode, newName: ByteString, replaced: Inode | null, exchange: boolean): void {
    this.fs.names.rename(this, name, source as Ext4Inode, newDir as Ext4Inode, newName, replaced as Ext4Inode | null, exchange);
  }
  override tmpfile(mode: number, owner: Owner): Inode {
    if (!isDir(this.mode)) fail(ENOTDIR);
    if (!isReg(mode)) fail(EPERM);
    return this.fs.names.tmpfile(this, mode, owner);
  }
}
