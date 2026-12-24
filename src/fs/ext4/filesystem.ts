import { EBUSY, EINVAL, EIO, ENOSPC, EROFS, ESHUTDOWN, EUCLEAN, Errno, fail, isErrno } from '../../kernel/errno.ts';
import { CAP_SYS_RESOURCE } from '../../kernel/cred.ts';
import type { KernelServices } from '../../kernel/services.ts';
import { LOG_ERR, LOG_INFO, LOG_WARNING } from '../../kernel/services.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { BlockDevice } from '../block.ts';
import { SuperBlock, isDir, isLink, isReg } from '../vfs.ts';
import type { FileSystemType, Inode, MountRequest, Owner, StatFs } from '../vfs.ts';
import { crc32c } from './crc.ts';
import { Disk } from './device.ts';
import { Directory } from './directory.ts';
import { LOGICAL_LIMIT, emptyTree } from './extents.ts';
import { descBlock, groupStart, readGeometry } from './geometry.ts';
import type { Geometry } from './geometry.ts';
import { Groups } from './groups.ts';
import { Ext4Inode } from './inode.ts';
import { Journal } from './journal.ts';
import {
  COMPAT, DIRECTORY_FLAGS, EXTRA_SIZE, FL, GD, INCOMPAT, INHERITED_FLAGS, INO, KNOWN_INCOMPAT, KNOWN_RO_COMPAT, OLD_INODE_SIZE, ROOT_INODE,
  RO_COMPAT, SB, STATE_CLEAN, STATE_ERRORS, SUPER_MAGIC, SUPER_OFFSET, SUPER_SIZE,
} from './layout.ts';
import { MountGuard } from './mmp.ts';
import { Names } from './names.ts';
import { defaultOptions, parseOptions, showOptions } from './options.ts';
import type { Options } from './options.ts';
import { Orphans } from './orphans.ts';
import { Store } from './store.ts';
import type { Block } from './store.ts';
import { ValueInodes } from './values.ts';
import type { Zones } from './zones.ts';

/** Memory for metadata blocks that are not in use right now. */
const CACHE_BYTES = 32 << 20;
/** Unused inodes to keep in memory. */
const IDLE_INODES = 20000;

/** What each of the older filesystem types may contain. */
const OLD_RO_COMPAT = RO_COMPAT.SPARSE_SUPER | RO_COMPAT.LARGE_FILE;
const TYPE_LIMITS: Record<string, { incompat: number; roCompat: number; compat: number }> = {
  ext2: { incompat: INCOMPAT.FILETYPE | INCOMPAT.META_BG, roCompat: OLD_RO_COMPAT, compat: 0 },
  ext3: { incompat: INCOMPAT.FILETYPE | INCOMPAT.META_BG | INCOMPAT.RECOVER, roCompat: OLD_RO_COMPAT, compat: COMPAT.HAS_JOURNAL },
};

/** STATX_ATTR_*: compressed, immutable, append, nodump, encrypted and verity. */
const STATX_ATTRIBUTES = 0x100874;

const seconds = (time: bigint): number => Number(time / 1_000_000_000n);

export class Ext4Super extends SuperBlock {
  override directoryEnd = 2 ** 53 - 1;
  readonly kernel: KernelServices;
  readonly device: BlockDevice;
  readonly disk: Disk;
  readonly geo: Geometry;
  readonly store: Store;
  readonly groups: Groups;
  readonly orphans: Orphans;
  readonly names = new Names(this);
  readonly values = new ValueInodes(this);
  /** The block with the superblock, and where in it. */
  readonly superBlock: Block;
  readonly superAt: number;
  readonly blocksPerCluster: number;
  readonly clusterSize: number;
  /** Block numbers have 48 bits. */
  readonly wide: boolean;
  readonly useExtents: boolean;
  /** Blocks of attributes by hash, to share them. Only hints. */
  readonly sharedXattrs = new Map<number, number>();
  readonly emptyTree = emptyTree;

  /** Number of the running transaction. */
  transaction = 1;
  committing = false;
  /** All new blocks that the running commit shows have their content. */
  private covered = false;
  /** Blocks an operation may touch before it has to be continued in another one. */
  budget = 512;
  private maxTransaction = 8192;

  private options: Options;
  private journal: Journal | null = null;
  private guard: MountGuard | null = null;
  /** Blocks that no file can have. Unknown until the descriptors are read. */
  private zones: Zones | null = null;
  private readonly inodes = new Map<number, Ext4Inode>();
  /** Unused inodes that stay in memory. */
  idleInodes = IDLE_INODES;
  private shrinkAt = 0;
  /** Inodes that differ from the inode table, by number. */
  private readonly dirty = new Map<number, Ext4Inode>();
  private readonly dirtyTables = new Set<number>();
  /** Deleted files that could not be freed, because the filesystem was read-only. */
  private readonly leftover: number[] = [];
  private compat: number;
  private roCompat: number;
  private lastCommit: number;
  private countedBytes = 0;
  private recovered = false;
  /** Errors that were passed on, to notice whether a failure is known already. */
  private told = 0;
  /** The last user of the disk noted an error in the journal. */
  private knownError = false;
  private readonly journalRuns: { from: number; start: number; count: number }[] = [];
  private generation: number;
  private errors: { count: number; first: string; last: string; time: bigint } | null = null;

  constructor(kernel: KernelServices, type: FileSystemType, request: MountRequest) {
    super(type);
    this.kernel = kernel;
    this.source = request.source;
    this.device = request.blockDevice(request.source);
    this.options = parseOptions(request.options, defaultOptions());
    this.lastCommit = kernel.now();
    this.generation = new DataView(kernel.random(4).buffer).getUint32(0);

    this.geo = this.readSuper();
    this.checkFeatures(this.geo);
    let readOnly = request.readOnly || this.device.readOnly || this.options.superBlock !== null;
    const unknown = this.geo.roCompat & ~KNOWN_RO_COMPAT;
    if (unknown !== 0 && !readOnly) {
      this.warn(`mounted read-only, because of unknown features (0x${unknown.toString(16)})`);
      readOnly = true;
    }
    this.wide = (this.geo.incompat & INCOMPAT.B64) !== 0;
    this.disk = new Disk(kernel, this.device, this.geo.blockSize, this.geo.blocks);
    this.disk.barrier = this.options.barrier;
    this.store = new Store(this.disk, CACHE_BYTES);
    this.store.onBadRead = (nr, e) => this.report(`cannot read block ${nr} (${e.name})`, EIO);
    if (this.geo.incompat & INCOMPAT.RECOVER) {
      if (this.options.noload && !readOnly) this.refuse(EINVAL, 'the journal must be recovered before writing');
      if (!this.options.noload) {
        this.recoverJournal();
        // Anything read so far may be outdated.
        this.store.clear();
        this.geo = this.readSuper();
      }
    }
    const { geo } = this;
    this.compat = geo.compat;
    this.roCompat = geo.roCompat;
    this.blockSize = geo.blockSize;
    this.blocksPerCluster = 2 ** geo.clusterBits;
    this.clusterSize = this.blocksPerCluster * geo.blockSize;
    this.useExtents = (geo.incompat & INCOMPAT.EXTENTS) !== 0;
    const sectors = geo.roCompat & RO_COMPAT.HUGE_FILE ? 2 ** 48 : 2 ** 32;
    this.birthTimes = geo.inodeSize > OLD_INODE_SIZE;
    this.statxAttributes = STATX_ATTRIBUTES;
    this.uuid = geo.uuid;
    this.sysfsPath = `ext4/${this.device.name}`;
    this.ignoresAttributes = true;
    this.maxFileSize = Math.min((2 ** 32 - 1) * geo.blockSize, sectors * 512 - geo.blockSize);

    const at = this.options.superBlock === null ? SUPER_OFFSET : this.options.superBlock * SUPER_SIZE;
    this.superAt = at % geo.blockSize;
    this.superBlock = this.store.read(Math.floor(at / geo.blockSize));
    this.superBlock.pinned = true;
    this.superBlock.order = 2;
    this.superBlock.seal = (b) => {
      if (geo.checksums) b.view.setInt32(this.superAt + SB.checksum, crc32c(-1, b.data, this.superAt, this.superAt + SB.checksum), true);
    };
    // Until everything is known to be fine.
    this.readOnly = true;
    this.groups = new Groups(geo, this.store, this);
    this.zones = this.groups.zones;
    this.groups.reserved = Math.floor((this.superPair(SB.reservedLo, SB.reservedHi)) / this.blocksPerCluster);
    this.orphans = new Orphans(this);
    this.findJournal();
    if (geo.compat & COMPAT.ORPHAN_FILE) this.orphans.openFile(this.superU32(SB.orphanFileInode));
    const root = this.getInode(ROOT_INODE);
    if (!isDir(root.mode)) this.corrupt('root is not a directory');
    this.root = root;
    if (!readOnly) this.startWriting();
  }

  // ---- messages

  private message(level: number, text: string): void {
    this.kernel.log(level, `EXT4-fs (${this.device.name}): ${text}`);
  }
  private refuse(errno: number, text: string): never {
    this.message(LOG_ERR, text);
    return fail(errno);
  }
  private warn(text: string): void {
    this.message(LOG_WARNING, text);
  }
  note(text: string): void {
    this.message(LOG_INFO, text);
  }

  /** Let programs know that watch for errors, see FAN_FS_ERROR in fanotify_mark(2). After giving up there is no more news. */
  private tell(errno: number, inode: Inode | null): void {
    if (this.store.frozen) return;
    this.told++;
    this.keeper?.damaged(this, errno, inode);
  }

  /** The disk is damaged. Remember it, and stop writing if that is wanted. `inode` is the file it was found with. */
  report(text: string, errno = EUCLEAN, inode: Inode | null = null): void {
    if (this.errors === null || this.errors.count < 100) this.message(LOG_ERR, `error: ${text}`);
    const time = this.kernel.realtime();
    if (this.errors) Object.assign(this.errors, { count: this.errors.count + 1, last: text, time });
    else this.errors = { count: 1, first: text, last: text, time };
    this.tell(errno, inode);
    // An error while mounting ends that anyway.
    if (!(this.superBlock as Block | undefined)) return;
    const policy = this.options.errors ?? { 2: 'remount-ro', 3: 'panic' }[this.superBlock.view.getUint16(this.superAt + SB.errors, true)] ?? 'continue';
    if (policy !== 'continue' && !this.readOnly) this.freeze('remounted read-only after an error');
  }

  corrupt(text: string, inode: Inode | null = null): never {
    this.report(text, EUCLEAN, inode);
    return fail(EUCLEAN);
  }

  /** Nothing is written any more, not even what is waiting. The journal brings back the last good state. */
  private freeze(why: string): void {
    if (this.store.frozen) return;
    this.message(LOG_ERR, why);
    this.store.frozen = true;
    if (!this.readOnly) this.quietly(() => this.journal?.abort());
    this.readOnly = true;
  }

  /** Writing failed with `e` in a way that cannot be repaired. `told` is from before the attempt. */
  private giveUp(what: string, e: unknown, told: number): void {
    if (!(e instanceof Errno)) return;
    if (this.told === told) this.tell(EIO, null);
    this.freeze(`${what} (${e.name}), nothing is written any more`);
  }

  /** Run something whose failure must not stop the caller. The reason was logged already. */
  quietly<T>(fn: () => T): T | null {
    try {
      return fn();
    } catch (e) {
      if (e instanceof Errno) return null;
      throw e;
    }
  }

  // ---- mounting

  private readSuper(): Geometry {
    const at = this.options.superBlock === null ? SUPER_OFFSET : this.options.superBlock * SUPER_SIZE;
    if (at + SUPER_SIZE > this.device.size) this.refuse(EINVAL, 'device is too small');
    const raw = new Uint8Array(SUPER_SIZE);
    try {
      this.device.read(at, raw);
    } catch (e) {
      if (e instanceof Errno) throw e;
      this.refuse(EIO, `cannot read the superblock: ${String(e)}`);
    }
    return readGeometry(new DataView(raw.buffer), this.device.size, (text) => this.message(LOG_ERR, text));
  }

  private checkFeatures(geo: Geometry): void {
    const limits = TYPE_LIMITS[this.type.name];
    if (limits && (geo.incompat & ~limits.incompat || geo.roCompat & ~limits.roCompat || limits.compat & ~geo.compat))
      this.refuse(EINVAL, `is no ${this.type.name}, going by its features`);
    const unknown = geo.incompat & ~KNOWN_INCOMPAT;
    if (unknown !== 0) this.refuse(EINVAL, `needs features that are not supported (0x${unknown.toString(16)})`);
  }

  private superU32(at: number): number {
    return this.superBlock.view.getUint32(this.superAt + at, true);
  }
  private superPair(lo: number, hi: number): number {
    return this.superU32(lo) + (this.wide ? this.superU32(hi) * 2 ** 32 : 0);
  }

  /** Where the blocks of the journal are. */
  private locate = (index: number): { start: number; count: number } => {
    const run = this.journalRuns.find((r) => index >= r.from && index < r.from + r.count);
    if (!run) return this.corrupt(`journal has no block ${index}`);
    return { start: run.start + index - run.from, count: run.count - (index - run.from) };
  };

  private loadJournal(inode: Ext4Inode): Journal {
    if (!isReg(inode.mode) || inode.nlink === 0 || !inode.map) this.corrupt('the journal is not a file');
    const blocks = Math.floor(inode.size / this.geo.blockSize);
    this.journalRuns.length = 0;
    for (let at = 0; at < blocks; ) {
      const run = inode.map!.lookup(at);
      if (run.physical === 0) this.corrupt('the journal has holes');
      const count = Math.min(run.count, blocks - at);
      this.journalRuns.push({ from: at, start: run.physical, count });
      at += count;
    }
    return new Journal(this.disk, this.locate, blocks, (text) => this.message(LOG_ERR, text));
  }

  /**
   * Finish what is in the journal, before anything else is read. Until then the
   * disk can be half way between two states, so checksums say nothing. But
   * neither the place of the inode table nor the inode of the journal ever
   * change, so the journal can be found.
   */
  private recoverJournal(): void {
    if (this.device.readOnly) this.refuse(EROFS, 'the journal must be recovered, but the device is read-only. The option "noload" ignores it');
    const { geo } = this;
    const raw = new Uint8Array(SUPER_SIZE);
    this.device.read(SUPER_OFFSET, raw);
    const ino = new DataView(raw.buffer).getUint32(SB.journalInode, true);
    if (ino < 1 || ino > geo.inodesPerGroup) this.corrupt('the journal is missing');
    const { view } = this.store.read(descBlock(geo, 0));
    const table = view.getUint32(GD.inodeTableLo, true) + (geo.descSize >= 64 ? view.getUint32(GD.inodeTableHi, true) * 2 ** 32 : 0);
    const at = (ino - 1) * geo.inodeSize;
    if (table + geo.tableBlocks > geo.blocks) this.corrupt('the inode of the journal is missing');
    const block = this.store.read(table + Math.floor(at / geo.blockSize));
    const journal = this.loadJournal(this.openRecord(ino, block.data.slice(at % geo.blockSize, (at % geo.blockSize) + geo.inodeSize)));
    const count = journal.recover((target, data) => this.disk.write(target, data));
    this.disk.flush();
    journal.reset();
    this.disk.flush();
    this.knownError = journal.error !== 0;
    this.note(`recovered the journal, ${count} transactions`);
    // The flag in the superblock goes away with the next clean unmount.
  }

  private findJournal(): void {
    // The older type works without it.
    if (!(this.geo.compat & COMPAT.HAS_JOURNAL) || this.options.noload || this.type.name === 'ext2') return;
    const ino = this.superU32(SB.journalInode);
    if (ino === 0) {
      if (this.superU32(SB.journalDevice) !== 0) this.refuse(EINVAL, 'journals on another device are not supported');
      this.corrupt('the journal is missing');
    }
    this.journal = this.loadJournal(this.getInode(ino));
    // No other file can be there.
    for (const run of this.journalRuns) this.groups.zones.add(run.start, run.count);
    this.groups.zones.build();
  }

  private startWriting(): void {
    const { geo, journal } = this;
    if (this.store.frozen) this.refuse(EROFS, 'cannot write after an error');
    const v = this.superBlock.view;
    const at = this.superAt;
    const now = this.kernel.realtime();
    if (geo.incompat & INCOMPAT.MMP) {
      const block = this.superU32(SB.mmpBlock) + this.superU32(SB.mmpBlock + 4) * 2 ** 32;
      const guard = new MountGuard(this.disk, block, geo.checksums ? geo.seed : null);
      if (!guard.acquire(now)) this.refuse(EBUSY, 'is used by another system. If it is not, "tune2fs -f -E clear_mmp" says so');
      this.guard = guard;
    }
    if (journal && journal.capacity < 256) this.refuse(EINVAL, 'journal is too small');
    if (!(v.getUint16(at + SB.state, true) & STATE_CLEAN) && !journal) this.warn('was not unmounted cleanly, running e2fsck is recommended');
    if (this.knownError || (journal && journal.error !== 0)) v.setUint16(at + SB.state, v.getUint16(at + SB.state, true) | STATE_ERRORS, true);
    if (v.getUint16(at + SB.state, true) & STATE_ERRORS) this.warn('has known errors, running e2fsck is recommended');

    if (journal) this.setBits(SB.incompat, INCOMPAT.RECOVER, true);
    else v.setUint16(at + SB.state, v.getUint16(at + SB.state, true) & ~STATE_CLEAN, true);
    if (geo.compat & COMPAT.ORPHAN_FILE) this.setRoCompat(RO_COMPAT.ORPHAN_PRESENT, true);
    v.setUint16(at + SB.mountCount, v.getUint16(at + SB.mountCount, true) + 1, true);
    v.setUint32(at + SB.mountTime, seconds(now), true);
    v.setUint8(at + SB.mountTimeHi, Math.floor(seconds(now) / 2 ** 32));
    this.writeSuperNow();
    if (journal) {
      journal.open(this.wide, geo.checksums);
      this.disk.flush();
      this.maxTransaction = Math.min(16384, Math.floor(journal.capacity / 2));
      this.budget = Math.max(16, Math.min(512, Math.floor(this.maxTransaction / 8)));
      this.store.journaled = true;
    }
    this.readOnly = false;
    if (!this.recovered) {
      this.recovered = true;
      this.orphans.recover();
    }
    for (const ino of this.leftover.splice(0)) this.quietly(() => this.finishOrphan(this.getInode(ino)));
    this.commit();
  }

  /** Leave the disk as if nobody had it mounted. */
  private stopWriting(): void {
    if (this.readOnly) return;
    for (const inode of [...this.inodes.values()]) {
      if (inode.nlink === 0 && inode.orphan && !inode.pinned) {
        this.quietly(() => this.finishOrphan(inode));
        continue;
      }
      this.quietly(() => inode.pages?.writeOut());
      this.quietly(() => inode.trimExcess());
      this.groups.dropWindow(inode);
    }
    this.commit();
    if (this.store.frozen) return;
    const { told } = this;
    try {
      this.checkpoint(false);
      this.journal?.close();
      this.disk.flush();
      const v = this.superBlock.view;
      const at = this.superAt;
      if (this.journal) this.setBits(SB.incompat, INCOMPAT.RECOVER, false);
      if (this.orphans.empty) this.setRoCompat(RO_COMPAT.ORPHAN_PRESENT, false);
      if (!this.errors) v.setUint16(at + SB.state, v.getUint16(at + SB.state, true) | STATE_CLEAN, true);
      this.fillSuper();
      this.writeSuperNow();
      this.guard?.release(this.kernel.realtime());
    } catch (e) {
      // There is no way back to a journal that is half closed.
      this.giveUp('could not finish writing', e, told);
      throw e;
    }
    this.guard = null;
    this.readOnly = true;
  }

  override remount(readOnly: boolean, options: ByteString): void {
    const next = parseOptions(options, this.options);
    if (next.superBlock !== this.options.superBlock || next.noload !== this.options.noload) fail(EINVAL);
    if (next.abort && !this.store.frozen) {
      // For tests of how programs cope with it.
      this.options = next;
      this.tell(ESHUTDOWN, null);
      this.freeze('gives up, because the option "abort" asks for it');
      return;
    }
    if (readOnly) {
      this.stopWriting();
      this.readOnly = true;
    } else if (this.readOnly) {
      if (this.device.readOnly || this.geo.roCompat & ~KNOWN_RO_COMPAT || next.superBlock !== null) fail(EROFS);
      if (this.geo.incompat & INCOMPAT.RECOVER && next.noload) fail(EINVAL);
      this.startWriting();
    }
    this.options = next;
    this.disk.barrier = next.barrier;
  }

  override shutdown(): void {
    // Nobody is left who could do something about an error.
    this.quietly(() => this.stopWriting());
    // Still there when writing had to stop. Others may repair the disk now.
    this.quietly(() => this.guard?.release(this.kernel.realtime()));
    this.guard = null;
    for (const inode of this.inodes.values()) inode.pages?.drop();
    this.inodes.clear();
    this.dirty.clear();
  }

  override showOptions(): ByteString {
    return showOptions(this.options);
  }

  // ---- the superblock

  private setBits(field: number, bits: number, on: boolean): void {
    const v = this.superBlock.view;
    const old = v.getUint32(this.superAt + field, true);
    v.setUint32(this.superAt + field, on ? old | bits : old & ~bits, true);
  }
  private setRoCompat(bits: number, on: boolean): void {
    this.roCompat = on ? this.roCompat | bits : this.roCompat & ~bits;
    this.setBits(SB.roCompat, bits, on);
  }

  /** Note that a feature is in use from now on. It is written with the next commit. */
  addCompat(bits: number): void {
    this.compat |= bits;
  }
  addRoCompat(bits: number): void {
    this.roCompat |= bits;
  }

  private get freeBlocks(): number {
    return this.groups.freeClusters * this.blocksPerCluster;
  }

  /** Is there anything that `fillSuper` has to bring up to date? The times alone are not worth a write. */
  private get superIsOld(): boolean {
    return this.superPair(SB.freeBlocksLo, SB.freeBlocksHi) !== this.freeBlocks || this.superU32(SB.freeInodes) !== this.groups.freeInodes ||
      this.superU32(SB.compat) !== this.compat >>> 0 || this.superU32(SB.roCompat) !== this.roCompat >>> 0 || this.errors !== null;
  }

  /**
   * Counters and features. The superblock has to be written after this: an
   * earlier version can still be on its way to its place, and must not go
   * there with new content and an old checksum.
   */
  private fillSuper(): void {
    const v = this.superBlock.view;
    const at = this.superAt;
    const free = this.freeBlocks;
    v.setUint32(at + SB.freeBlocksLo, free, true);
    if (this.wide) v.setUint32(at + SB.freeBlocksHi, Math.floor(free / 2 ** 32), true);
    v.setUint32(at + SB.freeInodes, this.groups.freeInodes, true);
    v.setUint32(at + SB.compat, this.compat, true);
    v.setUint32(at + SB.roCompat, this.roCompat, true);
    const now = seconds(this.kernel.realtime());
    v.setUint32(at + SB.writeTime, now, true);
    v.setUint8(at + SB.writeTimeHi, Math.floor(now / 2 ** 32));
    const kbytes = Math.floor((this.disk.written - this.countedBytes) / 1024);
    this.countedBytes += kbytes * 1024;
    v.setBigUint64(at + SB.kbytesWritten, v.getBigUint64(at + SB.kbytesWritten, true) + BigInt(kbytes), true);
    if (this.errors) this.fillErrors(this.errors);
  }

  private fillErrors(e: { count: number; first: string; last: string; time: bigint }): void {
    const v = this.superBlock.view;
    const at = this.superAt;
    v.setUint16(at + SB.state, (v.getUint16(at + SB.state, true) | STATE_ERRORS) & ~STATE_CLEAN, true);
    const count = v.getUint32(at + SB.errorCount, true);
    v.setUint32(at + SB.errorCount, count + e.count, true);
    const put = (time: number, timeHi: number, where: number, text: string): void => {
      v.setUint32(at + time, seconds(e.time), true);
      v.setUint8(at + timeHi, Math.floor(seconds(e.time) / 2 ** 32));
      for (let i = 0; i < 32; i++) v.setUint8(at + where + i, i < text.length && i < 31 ? text.charCodeAt(i) & 0x7f : 0);
    };
    if (count === 0) put(SB.firstErrorTime, SB.firstErrorTimeHi, SB.firstErrorWhere, e.first);
    put(SB.lastErrorTime, SB.lastErrorTimeHi, SB.lastErrorWhere, e.last);
    this.errors = null;
  }

  /** Write the superblock to its place, not through the journal. Only while the journal is empty. */
  private writeSuperNow(): void {
    this.superBlock.seal!(this.superBlock);
    this.disk.write(this.superBlock.nr, this.superBlock.data);
    this.disk.flush();
  }

  // ---- operations and commits

  mustBeWritable(): void {
    if (this.readOnly) fail(EROFS);
  }

  /** Limit for a step of a long job. None when the job is part of a larger operation, which cannot be split. */
  get budgetNow(): number {
    return this.store.busy ? Infinity : this.budget;
  }

  private get isBig(): boolean {
    return this.store.changed.size + this.dirtyTables.size + Math.ceil(this.store.revoked.size / 100) >= this.maxTransaction;
  }

  /** Run `fn` as one operation: completely, or not at all if it throws. */
  atomic<T>(fn: () => T): T {
    if (!this.store.busy && this.isBig) {
      if (!this.committing) this.commit();
      else if (this.covered) this.commitBlocks();
    }
    return this.store.atomic(fn);
  }

  /** Like `atomic`. When space runs out, makes freed space usable and tries once more. */
  atomicRetry<T>(fn: () => T): T {
    try {
      return this.atomic(fn);
    } catch (e) {
      if (!isErrno(e, ENOSPC) || this.store.busy || this.committing || this.groups.freedClusters === 0) throw e;
      this.commit();
      return this.atomic(fn);
    }
  }

  /** Make everything done so far permanent. */
  commit(): void {
    if (this.committing || this.store.frozen || this.readOnly) return;
    if (this.store.busy) throw new Error('ext4 commit inside of an operation');
    this.committing = true;
    const { told } = this;
    try {
      // First all content, then the metadata that shows it.
      for (const inode of [...this.dirty.values()]) {
        inode.trimExcess();
        inode.coverNewBlocks();
      }
      this.covered = true;
      for (const inode of [...this.dirty.values()]) this.settle(inode);
      this.commitBlocks();
      this.lastCommit = this.kernel.now();
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      this.giveUp('commit failed', e, told);
      throw e;
    } finally {
      this.committing = this.covered = false;
    }
  }

  private settle(inode: Ext4Inode): void {
    try {
      inode.settle();
    } catch (e) {
      // A damaged file. It must not keep the others from reaching the disk.
      if (!isErrno(e, EUCLEAN)) throw e;
      inode.pending.clear();
    }
  }

  private commitBlocks(): void {
    const { store, disk, journal } = this;
    for (const inode of this.dirty.values()) this.writeRecord(inode);
    this.dirty.clear();
    this.dirtyTables.clear();
    if (store.changed.size === 0 && store.revoked.size === 0 && this.errors === null) {
      disk.flush();
      return;
    }
    if (this.superIsOld) {
      this.fillSuper();
      store.put(this.superBlock);
    }
    const list = [...store.changed.values()].sort((a, b) => a.order - b.order || a.nr - b.nr);
    for (const block of list) block.seal?.(block);
    if (journal) {
      journal.commit(list, [...store.revoked], this.kernel.realtime());
      for (const block of list) {
        store.logged.set(block.nr, block);
        store.inLog.add(block.nr);
      }
    } else {
      store.writeHome(list);
      disk.flush();
    }
    store.changed.clear();
    store.revoked.clear();
    this.transaction++;
    this.groups.committed(this.options.discard ? (block, count) => disk.discard(block, count) : null);
    if (journal && journal.usedBlocks > journal.capacity / 4) this.checkpoint(true);
  }

  /** Write everything from the journal to its place, and empty the journal. */
  private checkpoint(goesOn: boolean): void {
    const { store, disk, journal } = this;
    if (!journal) return;
    store.writeHome(store.logged.values());
    disk.flush();
    if (goesOn) {
      journal.emptied();
      disk.flush();
    }
    store.logged.clear();
    store.inLog.clear();
  }

  override sync(): void {
    if (this.readOnly) return;
    for (const inode of [...this.inodes.values()]) inode.pages?.writeOut();
    this.commit();
  }

  syncInode(inode: Ext4Inode, dataOnly: boolean): void {
    // Whoever ran into the failure heard EIO. Observed on a real system: after that it is this one.
    if (this.store.frozen) fail(EROFS);
    if (this.readOnly) return;
    inode.pages?.writeOut();
    if (dataOnly && inode.pages && inode.layoutChangedIn < this.transaction && inode.pending.empty && inode.shownSize === inode.size) this.disk.flush();
    else this.commit();
    if (this.store.frozen) fail(EROFS);
  }

  override writeback(): void {
    if (this.readOnly || this.kernel.now() - this.lastCommit < this.options.commit * 1e9) return;
    this.sync();
    if (this.guard && !this.guard.renew(this.kernel.realtime())) {
      this.guard = null;
      this.tell(EIO, null);
      this.freeze('is used by another system at the same time');
    }
  }

  // ---- inodes

  /** The record of an inode: block and offset. */
  place(ino: number): { nr: number; at: number } {
    const { geo } = this;
    const index = (ino - 1) % geo.inodesPerGroup;
    const nr = this.groups.tableAt(this.groups.groupOfInode(ino)) + Math.floor(index / geo.inodesPerBlock);
    return { nr, at: (index % geo.inodesPerBlock) * geo.inodeSize };
  }

  private writeRecord(inode: Ext4Inode): void {
    const { nr, at } = this.place(inode.ino);
    inode.encode();
    const block = this.store.read(nr);
    block.data.set(inode.raw, at);
    this.store.put(block);
  }

  inodeChanged(inode: Ext4Inode): void {
    if (this.readOnly || inode.erased || this.dirty.has(inode.ino)) return;
    this.dirty.set(inode.ino, inode);
    this.dirtyTables.add(this.place(inode.ino).nr);
  }

  cachedInode(ino: number): Ext4Inode | undefined {
    return this.inodes.get(ino);
  }

  /** The inode with this number, from memory or disk. */
  getInode(ino: number): Ext4Inode {
    const have = this.inodes.get(ino);
    if (have) return have;
    if (!(ino >= 1 && ino <= this.geo.inodes)) this.corrupt(`inode ${ino} does not exist`);
    const { nr, at } = this.place(ino);
    const raw = this.store.read(nr).data.slice(at, at + this.geo.inodeSize);
    const inode = this.openRecord(ino, raw);
    if (this.inodes.size >= this.shrinkAt) this.shrinkInodes();
    this.inodes.set(ino, inode);
    return inode;
  }

  /** For handles of files. The number can be any, it comes from a program. */
  override findInode(ino: number): Inode | null {
    const { geo } = this;
    if (!(ino === ROOT_INODE || (ino >= geo.firstInode && ino <= geo.inodes)) || ino === this.orphans.fileInode) return null;
    if (!this.groups.inodeInUse(ino)) return null;
    const inode = this.getInode(ino);
    return inode.nlink === 0 || inode.flags & FL.EA_INODE ? null : inode;
  }

  /** Make sense of an inode record, or find it damaged. */
  openRecord(ino: number, raw: Uint8Array): Ext4Inode {
    const { geo } = this;
    const inode = new Ext4Inode(this, ino, raw);
    const bad = (what: string): never => {
      // Only good for naming the culprit. Its storage must not be touched.
      inode.erased = true;
      return this.corrupt(`inode ${ino} has ${what}`, inode);
    };
    if (geo.inodeSize > OLD_INODE_SIZE) {
      const extra = inode.extraSize;
      if (extra % 4 !== 0 || OLD_INODE_SIZE + extra > geo.inodeSize) bad('an impossible size of its extra fields');
    }
    if (!inode.checksumIsGood()) bad('a wrong checksum');
    const type = inode.mode >>> 12;
    if (![1, 2, 4, 6, 8, 10, 12].includes(type)) bad(`an impossible type (mode 0${inode.mode.toString(8)})`);
    if (inode.flags & (FL.ENCRYPT | FL.CASEFOLD)) bad('features that the filesystem does not have');
    if (inode.flags & FL.INLINE_DATA && !(geo.incompat & INCOMPAT.INLINE_DATA)) bad('inline content on a filesystem without it');
    if (inode.flags & FL.EXTENTS && !(geo.incompat & INCOMPAT.EXTENTS)) bad('extents on a filesystem without them');
    if (inode.xattrBlock !== 0 && !this.canOwn(inode.xattrBlock, 1)) bad('its attributes in an impossible place');
    if (isDir(inode.mode) && !(inode.flags & FL.INLINE_DATA) && (inode.size === 0 || inode.size % geo.blockSize !== 0)) bad('an impossible size for a directory');
    if (isLink(inode.mode) && inode.size > geo.blockSize) bad('an impossible size for a link');
    if (inode.size > this.maxFileSize) bad('an impossible size');
    inode.openMap();
    return inode;
  }

  /** What a directory entry leads to. */
  inodeFromEntry(ino: number, dir: Ext4Inode): Ext4Inode {
    if (ino > this.geo.inodes || (ino < this.geo.firstInode && ino !== ROOT_INODE)) this.corrupt(`directory ${dir.ino} has an entry for inode ${ino}`, dir);
    const inode = this.getInode(ino);
    if (inode.nlink === 0 && !inode.orphan) this.corrupt(`directory ${dir.ino} has an entry for the deleted inode ${ino}`, dir);
    if (inode.flags & FL.EA_INODE) this.corrupt(`directory ${dir.ino} has an entry for the attribute value ${ino}`, dir);
    return inode;
  }

  openDirectory(inode: Ext4Inode): Directory {
    return (inode.dir ??= new Directory(inode));
  }

  /** Create an inode without a name, close to `near`. */
  newInode(near: Ext4Inode, mode: number, owner: Owner, flags = 0): Ext4Inode {
    const { geo, store } = this;
    const { ino, blankTable } = this.groups.allocateInode(this.groups.groupOfInode(near.ino), isDir(mode), near.ino === ROOT_INODE || (near.flags & FL.TOPDIR) !== 0);
    if (this.inodes.get(ino)) this.corrupt(`inode ${ino} is in use, but marked as free`);
    if (blankTable) store.fresh(this.place(ino).nr);

    if (flags === 0) {
      flags = near.flags & INHERITED_FLAGS;
      if (!isDir(mode)) flags &= ~DIRECTORY_FLAGS;
      if (!isDir(mode) && !isReg(mode)) flags &= FL.NODUMP | FL.NOATIME;
    }
    const raw = new Uint8Array(geo.inodeSize);
    const v = new DataView(raw.buffer);
    v.setUint16(INO.mode, mode, true);
    v.setUint32(INO.flags, flags, true);
    this.generation = (Math.imul(this.generation, 1664525) + 1013904223) >>> 0;
    v.setUint32(INO.generation, this.generation, true);
    if (geo.inodeSize > OLD_INODE_SIZE) {
      const wanted = this.superBlock.view.getUint16(this.superAt + SB.wantExtraSize, true);
      const room = geo.inodeSize - OLD_INODE_SIZE;
      v.setUint16(INO.extraSize, Math.min(room, wanted >= EXTRA_SIZE && wanted % 4 === 0 && wanted <= room / 2 ? wanted : EXTRA_SIZE), true);
      if (this.roCompat & RO_COMPAT.PROJECT && near.flags & FL.PROJINHERIT) v.setUint32(INO.project, near.project, true);
    }
    const inode = new Ext4Inode(this, ino, raw);
    const replaced = this.dirty.get(ino);
    store.onUndo(() => {
      this.inodes.delete(ino);
      if (replaced) this.dirty.set(ino, replaced);
      else this.dirty.delete(ino);
      inode.erased = true;
    });
    // The record of a file that had this number before is of no interest any more.
    this.dirty.delete(ino);
    this.inodes.set(ino, inode);
    inode.nlink = 0;
    inode.uid = owner.uid;
    inode.gid = owner.gid;
    inode.atime = inode.mtime = inode.ctime = inode.btime = this.kernel.realtime();
    inode.touch();
    // On a real system even fdatasync(2) makes a new file permanent.
    inode.layoutChangedIn = this.transaction;
    if (isReg(mode) || isDir(mode)) inode.startMap();
    return inode;
  }

  /** The inode has no names and no blocks any more: give it back. */
  eraseInode(inode: Ext4Inode): void {
    const { store } = this;
    inode.touch();
    inode.map?.remove(0, LOGICAL_LIMIT, Infinity);
    inode.xattrs.removeAll();
    this.orphans.remove(inode);
    this.groups.releaseInode(inode.ino, isDir(inode.mode));
    inode.nlink = 0;
    inode.size = inode.storedSize = 0;
    inode.view.setUint32(INO.dtime, seconds(this.kernel.realtime()), true);
    this.inodes.delete(inode.ino);
    inode.erased = true;
    store.onUndo(() => {
      inode.erased = false;
      this.inodes.set(inode.ino, inode);
    });
  }

  /** Free a deleted file, or finish cutting one off. */
  finishOrphan(inode: Ext4Inode): void {
    if (inode.nlink > 0) {
      inode.removeBlocks(Math.ceil(inode.size / this.geo.blockSize), LOGICAL_LIMIT);
      if (inode.orphan) this.atomic(() => this.orphans.remove(inode));
      return;
    }
    inode.pages?.drop();
    this.groups.dropWindow(inode);
    inode.removeBlocks(0, LOGICAL_LIMIT);
    this.atomic(() => this.eraseInode(inode));
  }

  override release(inode: Inode): void {
    const own = inode as Ext4Inode;
    if (own.erased) return;
    this.groups.dropWindow(own);
    if (own.nlink === 0) {
      if (this.readOnly) {
        own.pages?.drop();
        this.inodes.delete(own.ino);
        this.leftover.push(own.ino);
      } else {
        this.quietly(() => this.finishOrphan(own));
      }
      return;
    }
    this.quietly(() => own.trimExcess());
    // To the end of the queue of those that may go.
    this.inodes.delete(own.ino);
    this.inodes.set(own.ino, own);
    if (this.inodes.size >= this.shrinkAt) this.shrinkInodes();
  }

  /** Forget unused inodes, those not used for the longest time first. */
  private shrinkInodes(): void {
    if (this.inodes.size < this.idleInodes) return;
    let goal = this.idleInodes / 8;
    for (const inode of this.inodes.values()) {
      if (goal <= 0) break;
      goal -= 0.1;
      if (inode.pinned || inode === this.root || this.dirty.has(inode.ino) || inode.orphan || (inode.pages?.dirtyCount ?? 0) > 0) continue;
      inode.pages?.drop();
      this.inodes.delete(inode.ino);
      goal -= 0.9;
    }
    // Most were still needed. Do not look at them again for every new one.
    this.shrinkAt = Math.max(this.idleInodes, this.inodes.size + this.idleInodes / 8);
  }

  // ---- space

  /** Can a file own these blocks? */
  canOwn(start: number, count: number): boolean {
    return start > this.geo.firstBlock && start + count <= this.geo.blocks && !this.zones?.overlaps(start, count);
  }

  /** Do the mount options allow attributes of this kind? */
  allowsXattr(index: number): boolean {
    return index === 1 ? this.options.userXattr : index === 2 || index === 3 ? this.options.acl : true;
  }

  /** Where the first block of a file goes. */
  groupGoal(inode: Ext4Inode): number {
    return groupStart(this.geo, this.groups.groupOfInode(inode.ino));
  }

  /** May the current thread use the space that is reserved for the administrator? */
  privileged(): boolean {
    const task = this.kernel.currentTask?.();
    if (!task) return true;
    const uid = this.options.resuid ?? this.superBlock.view.getUint16(this.superAt + SB.reservedUid, true);
    const gid = this.options.resgid ?? this.superBlock.view.getUint16(this.superAt + SB.reservedGid, true);
    return task.cred.fsuid === uid || (gid !== 0 && task.cred.inGroup(gid)) || task.capable(CAP_SYS_RESOURCE);
  }

  /** May the current thread use up shared resources? */
  isAdministrator(): boolean {
    return this.kernel.currentTask?.()?.capable(CAP_SYS_RESOURCE) ?? true;
  }

  /** Blocks that never hold files. */
  private get overhead(): number {
    const known = this.superU32(SB.overhead) * this.blocksPerCluster;
    if (known > 0 && known < this.geo.blocks) return known;
    let n = this.geo.firstBlock;
    this.groups.zones.within(this.geo.firstBlock, this.geo.blocks, (_, count) => (n += count));
    return n;
  }

  override statfs(): StatFs {
    const { groups, geo } = this;
    const u = new DataView(geo.uuid.buffer, geo.uuid.byteOffset, 16);
    return {
      type: SUPER_MAGIC,
      blockSize: geo.blockSize,
      fragment: geo.blockSize,
      blocks: geo.blocks - this.overhead,
      free: groups.freeClusters * this.blocksPerCluster,
      available: Math.max(0, groups.freeClusters - groups.reserved - groups.pool) * this.blocksPerCluster,
      files: geo.inodes,
      filesFree: groups.freeInodes,
      id: [(u.getUint32(0, true) ^ u.getUint32(8, true)) >>> 0, (u.getUint32(4, true) ^ u.getUint32(12, true)) >>> 0],
      nameMax: 255,
    };
  }
}
