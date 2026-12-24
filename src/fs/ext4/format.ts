import { EINVAL, ENOSPC, fail } from '../../kernel/errno.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { BlockDevice } from '../block.ts';
import { putBits } from './bits.ts';
import { crc32c, crc32cU32, crc32cZeros } from './crc.ts';
import { descBlock, groupBlocks, groupStart, hasSuper, headerBlocks, readGeometry } from './geometry.ts';
import type { Geometry } from './geometry.ts';
import {
  COMPAT, EXTENT_MAGIC, EXTRA_SIZE, FL, GD, GROUP_BLOCKS_UNINIT, GROUP_INODES_UNINIT, GROUP_TABLE_ZEROED, HASH_FLAG_SIGNED, INCOMPAT, INO,
  JOURNAL_INODE, MAX_EXTENT, OLD_INODE_SIZE, ROOT_INODE, RO_COMPAT, SB, STATE_CLEAN, SUPER_MAGIC, SUPER_OFFSET, SUPER_SIZE, TYPE_CHECKSUM,
  TYPE_DIRECTORY,
} from './layout.ts';
import { HASH_HALF_MD4 } from './namehash.ts';

export interface FormatOptions {
  /** 1024, 2048 or 4096, the default. */
  blockSize?: number;
  /** Bytes of the device to use. Default: all. */
  size?: number;
  /** At least this many inodes. Default: one for every 16 KiB, or every 4 KiB on small disks. */
  inodes?: number;
  /** Up to 16 characters. */
  label?: ByteString;
  /** 16 bytes. Default: random. */
  uuid?: Uint8Array;
  /** 16 bytes that make the order of large directories hard to guess. Default: random. */
  hashSeed?: Uint8Array;
  /** Blocks of the journal, 0 for none. Default: depends on the size of the disk. */
  journalBlocks?: number;
  /** Share of the blocks that only root can use. Default: 5. */
  reservedPercent?: number;
  /** Owner of the root directory. */
  owner?: { uid: number; gid: number };
  /** Nanoseconds since 1970. Default: now. */
  time?: bigint;
}

const FIRST_INODE = 11;
const LOST_FOUND_INODE = 11;
const LOST_FOUND_BYTES = 16384;
const GROUPS_PER_FLEX = 16;
/** A last group with less room for files than this is left out. */
const SMALLEST_GROUP = 64;

interface Run {
  start: number;
  count: number;
}

/**
 * Make an empty ext4 filesystem on a device, with the features that mke2fs
 * chooses today, except for space to grow in place (resize_inode).
 *
 * Only blocks with content are written. Bitmaps and inode tables of unused
 * groups are marked as uninitialised instead, so this is fast on any size.
 */
export function formatExt4(device: BlockDevice, options: FormatOptions = {}): void {
  new Formatter(device, options).run();
}

class Formatter {
  private readonly device: BlockDevice;
  private readonly options: FormatOptions;
  private readonly time: number;
  private readonly sb = new DataView(new ArrayBuffer(SUPER_SIZE));
  private readonly geo: Geometry;
  /** Bitmaps of groups that have more in them than copies of the superblock. */
  private readonly bitmaps = new Map<number, Uint8Array>();
  private readonly descriptors: Uint8Array;
  private readonly desc: DataView;
  private readonly records = new Map<number, Uint8Array>();

  constructor(device: BlockDevice, options: FormatOptions) {
    this.device = device;
    this.options = options;
    this.time = options.time === undefined ? Math.floor(Date.now() / 1000) : Number(options.time / 1_000_000_000n);
    this.geo = this.plan();
    this.descriptors = new Uint8Array(this.geo.descBlocks * this.geo.blockSize);
    this.desc = new DataView(this.descriptors.buffer);
  }

  // ---- numbers

  private plan(): Geometry {
    const { options, device, sb } = this;
    const blockSize = options.blockSize ?? 4096;
    if (![1024, 2048, 4096].includes(blockSize)) fail(EINVAL);
    const size = Math.min(options.size ?? device.size, device.size);
    const firstBlock = blockSize === 1024 ? 1 : 0;
    const perGroup = blockSize * 8;
    const inodeSize = 256;
    let blocks = Math.floor(size / blockSize);
    if (blocks < 64 + firstBlock) fail(ENOSPC);

    const wanted = options.inodes ?? Math.floor(size / (size < 512 * 2 ** 20 ? 4096 : 16384));
    const perBlock = blockSize / inodeSize;
    let groups = 0;
    let inodesPerGroup = 0;
    const divide = (): void => {
      groups = Math.ceil((blocks - firstBlock) / perGroup);
      const n = Math.ceil(Math.max(wanted, 16) / groups / Math.max(perBlock, 8)) * Math.max(perBlock, 8);
      inodesPerGroup = Math.min(n, perGroup);
    };
    divide();
    // The last group must have room for its own bitmaps and inodes, and for some files.
    const last = (blocks - firstBlock) % perGroup;
    if (groups > 1 && last > 0 && last < inodesPerGroup / perBlock + 2 + SMALLEST_GROUP + 1 + Math.ceil((groups * 64) / blockSize)) {
      blocks -= last;
      divide();
    }

    const u32 = (at: number, value: number): void => sb.setUint32(at, value, true);
    const u16 = (at: number, value: number): void => sb.setUint16(at, value, true);
    const bytes = new Uint8Array(sb.buffer);
    u32(SB.inodes, groups * inodesPerGroup);
    u32(SB.blocksLo, blocks);
    u32(SB.blocksHi, Math.floor(blocks / 2 ** 32));
    const reserved = Math.floor((blocks * (options.reservedPercent ?? 5)) / 100);
    u32(SB.reservedLo, reserved);
    u32(SB.reservedHi, Math.floor(reserved / 2 ** 32));
    u32(SB.firstDataBlock, firstBlock);
    u32(SB.logBlockSize, Math.log2(blockSize / 1024));
    u32(SB.logClusterSize, Math.log2(blockSize / 1024));
    u32(SB.blocksPerGroup, perGroup);
    u32(SB.clustersPerGroup, perGroup);
    u32(SB.inodesPerGroup, inodesPerGroup);
    u32(SB.writeTime, this.time);
    u16(SB.maxMountCount, 0xffff);
    u16(SB.magic, SUPER_MAGIC);
    u16(SB.state, STATE_CLEAN);
    u16(SB.errors, 1);
    u32(SB.lastCheck, this.time);
    u32(SB.revision, 1);
    u32(SB.firstInode, FIRST_INODE);
    u16(SB.inodeSize, inodeSize);
    u32(SB.compat, COMPAT.EXT_ATTR | COMPAT.DIR_INDEX);
    u32(SB.incompat, INCOMPAT.FILETYPE | INCOMPAT.EXTENTS | INCOMPAT.B64 | INCOMPAT.FLEX_BG);
    u32(
      SB.roCompat,
      RO_COMPAT.SPARSE_SUPER | RO_COMPAT.LARGE_FILE | RO_COMPAT.HUGE_FILE | RO_COMPAT.DIR_NLINK | RO_COMPAT.EXTRA_ISIZE | RO_COMPAT.METADATA_CSUM,
    );
    const uuid = options.uuid ?? randomUuid();
    const hashSeed = options.hashSeed ?? randomUuid();
    const label = options.label ?? '';
    if (uuid.length !== 16 || hashSeed.length !== 16 || label.length > 16) fail(EINVAL);
    bytes.set(uuid, SB.uuid);
    for (let i = 0; i < label.length; i++) bytes[SB.label + i] = label.charCodeAt(i);
    bytes.set(hashSeed, SB.hashSeed);
    bytes[SB.hashVersion] = HASH_HALF_MD4;
    u16(SB.descSize, 64);
    // user_xattr and acl, like everywhere.
    u32(SB.defaultMountOptions, 0xc);
    u32(SB.createTime, this.time);
    u16(SB.minExtraSize, EXTRA_SIZE);
    u16(SB.wantExtraSize, EXTRA_SIZE);
    u32(SB.flags, HASH_FLAG_SIGNED);
    bytes[SB.logGroupsPerFlex] = Math.log2(GROUPS_PER_FLEX);
    bytes[SB.checksumType] = 1;
    for (const at of [SB.writeTimeHi, SB.createTimeHi, SB.lastCheckHi]) bytes[at] = Math.floor(this.time / 2 ** 32);
    u32(SB.lostFoundInode, LOST_FOUND_INODE);
    this.sealSuper(sb);
    return readGeometry(sb, device.size, () => {});
  }

  private sealSuper(sb: DataView): void {
    sb.setInt32(SB.checksum, crc32c(-1, new Uint8Array(sb.buffer), 0, SB.checksum), true);
  }

  // ---- space

  private bitmap(group: number): Uint8Array {
    let b = this.bitmaps.get(group);
    if (!b) {
      const g = this.geo;
      b = new Uint8Array(g.blockSize);
      putBits(b, 0, headerBlocks(g, group), true);
      const used = groupBlocks(g, group);
      putBits(b, used, g.blockSize * 8 - used, true);
      this.bitmaps.set(group, b);
    }
    return b;
  }

  /** The first free run at or after `from` with `count` blocks, or with as many as there are before something else. */
  private take(from: number, count: number, whole: boolean): Run {
    const g = this.geo;
    for (let at = from; at < g.blocks; ) {
      const group = Math.floor((at - g.firstBlock) / g.blocksPerGroup);
      const start = groupStart(g, group);
      const free = (block: number): boolean => {
        const bit = block - start;
        return (this.bitmap(group)[bit >>> 3]! & (1 << (bit & 7))) === 0;
      };
      const end = start + groupBlocks(g, group);
      while (at < end && !free(at)) at++;
      let n = 0;
      while (n < count && at + n < end && free(at + n)) n++;
      if (n === count || (n > 0 && !whole)) {
        putBits(this.bitmap(group), at - start, n, true);
        return { start: at, count: n };
      }
      at += Math.max(n, 1);
    }
    return fail(ENOSPC);
  }

  private takeAll(from: number, count: number): Run[] {
    const runs: Run[] = [];
    for (let left = count; left > 0; ) {
      const run = this.take(from, Math.min(left, MAX_EXTENT), false);
      runs.push(run);
      from = run.start + run.count;
      left -= run.count;
    }
    return runs;
  }

  // ---- writing

  private write(block: number, data: Uint8Array): void {
    this.device.write(block * this.geo.blockSize, data);
  }

  run(): void {
    const g = this.geo;
    const { desc } = this;
    // Bitmaps and inode tables of 16 groups lie together in the first of them.
    for (let flex = 0; flex < g.groups; flex += GROUPS_PER_FLEX) {
      const end = Math.min(g.groups, flex + GROUPS_PER_FLEX);
      let at = groupStart(g, flex);
      const place = (count: number, lo: number, hi: number): void => {
        for (let i = flex; i < end; i++) {
          const run = this.take(at, count, true);
          at = run.start + run.count;
          desc.setUint32(i * 64 + lo, run.start, true);
          desc.setUint32(i * 64 + hi, Math.floor(run.start / 2 ** 32), true);
        }
      };
      place(1, GD.blockBitmapLo, GD.blockBitmapHi);
      place(1, GD.inodeBitmapLo, GD.inodeBitmapHi);
      place(g.tableBlocks, GD.inodeTableLo, GD.inodeTableHi);
    }

    this.makeDirectory(ROOT_INODE, ROOT_INODE, 0o755, this.options.owner ?? { uid: 0, gid: 0 }, g.blockSize, [['lost+found', LOST_FOUND_INODE]]);
    this.makeDirectory(LOST_FOUND_INODE, ROOT_INODE, 0o700, { uid: 0, gid: 0 }, Math.max(LOST_FOUND_BYTES, g.blockSize), []);
    this.makeJournal();
    this.writeInodes();
    this.writeGroups();
    this.writeSupers();
    this.device.flush();
  }

  private descriptor(group: number): number {
    return group * 64;
  }

  // ---- files

  private record(ino: number, mode: number, links: number, size: number, runs: readonly Run[], owner = { uid: 0, gid: 0 }): void {
    const g = this.geo;
    const raw = new Uint8Array(g.inodeSize);
    const v = new DataView(raw.buffer);
    const extra = (Math.floor(this.time / 2 ** 32) & 3) >>> 0;
    v.setUint16(INO.mode, mode, true);
    v.setUint16(INO.uidLo, owner.uid, true);
    v.setUint16(INO.uidHi, owner.uid >>> 16, true);
    v.setUint16(INO.gidLo, owner.gid, true);
    v.setUint16(INO.gidHi, owner.gid >>> 16, true);
    v.setUint16(INO.links, links, true);
    v.setUint32(INO.sizeLo, size, true);
    v.setUint32(INO.flags, FL.EXTENTS, true);
    v.setUint16(INO.extraSize, EXTRA_SIZE, true);
    for (const at of [INO.atime, INO.ctime, INO.mtime, INO.crtime]) v.setUint32(at, this.time, true);
    for (const at of [INO.atimeExtra, INO.ctimeExtra, INO.mtimeExtra, INO.crtimeExtra]) v.setUint32(at, extra, true);
    let blocks = runs.reduce((n, r) => n + r.count, 0);

    const seed = crc32cU32(crc32cU32(g.seed, ino), 0);
    if (runs.length <= 4) {
      writeExtents(v, INO.map, 4, runs);
    } else {
      const leaf = this.take(runs[0]!.start, 1, true).start;
      const max = Math.floor((g.blockSize - 12) / 12);
      if (runs.length > max) fail(ENOSPC);
      const data = new Uint8Array(g.blockSize);
      const lv = new DataView(data.buffer);
      writeExtents(lv, 0, max, runs);
      lv.setInt32(12 * (max + 1), crc32c(seed, data, 0, 12 * (max + 1)), true);
      this.write(leaf, data);
      writeExtents(v, INO.map, 4, []);
      v.setUint16(INO.map + 2, 1, true);
      v.setUint16(INO.map + 6, 1, true);
      v.setUint32(INO.map + 16, leaf, true);
      v.setUint16(INO.map + 20, Math.floor(leaf / 2 ** 32), true);
      blocks++;
    }
    v.setUint32(INO.blocksLo, (blocks * g.blockSize) / 512, true);
    const c = crc32c(seed, raw);
    v.setUint16(INO.checksumLo, c, true);
    v.setUint16(INO.checksumHi, c >>> 16, true);
    this.records.set(ino, raw);
  }

  private makeDirectory(ino: number, parent: number, mode: number, owner: { uid: number; gid: number }, size: number, children: [string, number][]): void {
    const g = this.geo;
    const seed = crc32cU32(crc32cU32(g.seed, ino), 0);
    const runs = this.takeAll(this.dataStart, size / g.blockSize);
    let list: [string, number][] = [['.', ino], ['..', parent], ...children];
    for (const run of runs) {
      for (let i = 0; i < run.count; i++) {
        const data = new Uint8Array(g.blockSize);
        const v = new DataView(data.buffer);
        const end = g.blockSize - 12;
        let at = 0;
        list.forEach(([name, target], k) => {
          const length = k === list.length - 1 ? end - at : (8 + name.length + 3) & ~3;
          v.setUint32(at, target, true);
          v.setUint16(at + 4, length, true);
          v.setUint8(at + 6, name.length);
          v.setUint8(at + 7, TYPE_DIRECTORY);
          for (let c = 0; c < name.length; c++) data[at + 8 + c] = name.charCodeAt(c);
          at += length;
        });
        if (list.length === 0) v.setUint16(4, end, true);
        list = [];
        v.setUint16(end + 4, 12, true);
        v.setUint8(end + 7, TYPE_CHECKSUM);
        v.setInt32(end + 8, crc32c(seed, data, 0, end), true);
        this.write(run.start + i, data);
      }
    }
    this.record(ino, 0o040000 | mode, 2 + children.length, size, runs, owner);
  }

  /** Where content may start: behind the metadata of the first groups. */
  private get dataStart(): number {
    const last = Math.min(this.geo.groups, GROUPS_PER_FLEX) - 1;
    const at = this.descriptor(last);
    return this.desc.getUint32(at + GD.inodeTableLo, true) + this.geo.tableBlocks;
  }

  private makeJournal(): void {
    const g = this.geo;
    const { sb } = this;
    // Large enough for a few seconds of heavy use, small compared to the disk.
    const count = this.options.journalBlocks ?? (g.blocks < 2048 ? 0 : Math.max(1024, Math.min(32768, Math.floor(g.blocks / 64))));
    if (count === 0) return;
    if (count < 1024) fail(EINVAL);
    const runs = this.takeAll(this.dataStart, count);
    this.record(JOURNAL_INODE, 0o100600, 1, count * g.blockSize, runs);
    const data = new Uint8Array(g.blockSize);
    const v = new DataView(data.buffer);
    v.setUint32(0x0, 0xc03b3998);
    v.setUint32(0x4, 4);
    v.setUint32(0xc, g.blockSize);
    v.setUint32(0x10, count);
    v.setUint32(0x14, 1);
    v.setUint32(0x18, 1);
    data.set(g.uuid, 0x30);
    v.setUint32(0x40, 1);
    this.write(runs[0]!.start, data);

    sb.setUint32(SB.compat, sb.getUint32(SB.compat, true) | COMPAT.HAS_JOURNAL, true);
    sb.setUint32(SB.journalInode, JOURNAL_INODE, true);
    // A copy of its map, for e2fsck.
    const record = new DataView(this.records.get(JOURNAL_INODE)!.buffer);
    for (let i = 0; i < 15; i++) sb.setUint32(SB.journalBackup + 4 * i, record.getUint32(INO.map + 4 * i, true), true);
    sb.setUint32(SB.journalBackup + 60, record.getUint32(INO.sizeHi, true), true);
    sb.setUint32(SB.journalBackup + 64, record.getUint32(INO.sizeLo, true), true);
    sb.setUint8(SB.journalBackupType, 1);
  }

  // ---- metadata

  /** The used part of the first inode table. */
  private writeInodes(): void {
    const g = this.geo;
    const table = new Uint8Array(Math.ceil(LOST_FOUND_INODE / g.inodesPerBlock) * g.blockSize);
    // An inode that was never used still has a checksum, if the bitmap claims that it is in use.
    for (let ino = 1; ino < FIRST_INODE; ino++) if (!this.records.has(ino)) this.blankRecord(ino);
    for (const [ino, raw] of this.records) table.set(raw, (ino - 1) * g.inodeSize);
    this.write(this.desc.getUint32(GD.inodeTableLo, true), table);
  }

  private blankRecord(ino: number): void {
    const g = this.geo;
    const raw = new Uint8Array(g.inodeSize);
    const v = new DataView(raw.buffer);
    const head = crc32c(crc32cU32(crc32cU32(g.seed, ino), 0), raw, 0, OLD_INODE_SIZE);
    // Without extra fields there is only the lower half.
    const c = crc32cZeros(head, g.inodeSize - OLD_INODE_SIZE);
    v.setUint16(INO.checksumLo, c, true);
    this.records.set(ino, raw);
  }

  private writeGroups(): void {
    const g = this.geo;
    const { desc, sb } = this;
    let freeBlocks = 0;
    let overhead = g.firstBlock + (sb.getUint32(SB.compat, true) & COMPAT.HAS_JOURNAL ? 0 : 0);
    // The last group has bits behind its end, which only a written bitmap can show.
    this.bitmap(g.groups - 1);
    for (let i = 0; i < g.groups; i++) {
      const at = this.descriptor(i);
      const bitmap = this.bitmaps.get(i);
      let free = groupBlocks(g, i) - headerBlocks(g, i);
      let flags = 0;
      if (bitmap) {
        let used = 0;
        for (const b of bitmap) for (let x = b; x !== 0; x &= x - 1) used++;
        free = g.blockSize * 8 - used;
        const c = crc32c(g.seed, bitmap, 0, g.clustersPerGroup / 8);
        desc.setUint16(at + GD.blockBitmapSumLo, c, true);
        desc.setUint16(at + GD.blockBitmapSumHi, c >>> 16, true);
        this.write(this.placeOf(at, GD.blockBitmapLo, GD.blockBitmapHi), bitmap);
      } else {
        flags |= GROUP_BLOCKS_UNINIT;
      }
      freeBlocks += free;
      overhead += headerBlocks(g, i) + 2 + g.tableBlocks;
      desc.setUint16(at + GD.freeBlocksLo, free, true);
      desc.setUint16(at + GD.freeBlocksHi, free >>> 16, true);

      let freeInodes = g.inodesPerGroup;
      if (i === 0) {
        freeInodes -= LOST_FOUND_INODE;
        const inodes = new Uint8Array(g.blockSize);
        putBits(inodes, 0, LOST_FOUND_INODE, true);
        putBits(inodes, g.inodesPerGroup, g.blockSize * 8 - g.inodesPerGroup, true);
        const c = crc32c(g.seed, inodes, 0, g.inodesPerGroup / 8);
        desc.setUint16(at + GD.inodeBitmapSumLo, c, true);
        desc.setUint16(at + GD.inodeBitmapSumHi, c >>> 16, true);
        desc.setUint16(at + GD.usedDirsLo, 2, true);
        this.write(this.placeOf(at, GD.inodeBitmapLo, GD.inodeBitmapHi), inodes);
      } else {
        flags |= GROUP_INODES_UNINIT;
      }
      desc.setUint16(at + GD.freeInodesLo, freeInodes, true);
      desc.setUint16(at + GD.unusedInodesLo, freeInodes, true);
      // The rest of the tables may contain anything, so GROUP_TABLE_ZEROED stays off, unless there is no rest.
      if (i === 0 && g.tableBlocks * g.inodesPerBlock <= LOST_FOUND_INODE) flags |= GROUP_TABLE_ZEROED;
      desc.setUint16(at + GD.flags, flags, true);
      const head = crc32c(crc32cU32(g.seed, i), this.descriptors, at, at + GD.checksum);
      desc.setUint16(at + GD.checksum, crc32c(crc32cZeros(head, 2), this.descriptors, at + GD.checksum + 2, at + 64), true);
    }
    const journal = this.records.get(JOURNAL_INODE);
    if (journal) overhead += new DataView(journal.buffer).getUint32(INO.sizeLo, true) / g.blockSize;
    sb.setUint32(SB.freeBlocksLo, freeBlocks, true);
    sb.setUint32(SB.freeBlocksHi, Math.floor(freeBlocks / 2 ** 32), true);
    sb.setUint32(SB.freeInodes, g.inodes - LOST_FOUND_INODE, true);
    sb.setUint32(SB.overhead, overhead, true);
  }

  private placeOf(at: number, lo: number, hi: number): number {
    return this.desc.getUint32(at + lo, true) + this.desc.getUint32(at + hi, true) * 2 ** 32;
  }

  private writeSupers(): void {
    const g = this.geo;
    for (let i = g.groups - 1; i >= 0; i--) {
      if (!hasSuper(g, i)) continue;
      this.sb.setUint16(SB.groupNumber, i, true);
      this.sealSuper(this.sb);
      const block = new Uint8Array(g.blockSize);
      const boot = i === 0 && g.blockSize > SUPER_OFFSET;
      block.set(new Uint8Array(this.sb.buffer), boot ? SUPER_OFFSET : 0);
      const at = i === 0 ? descBlock(g, 0) - 1 : groupStart(g, i);
      this.write(at + 1, this.descriptors);
      // The first superblock comes last: without it there is no filesystem.
      if (i === 0) this.device.flush();
      this.write(at, block);
    }
    // What was on the disk before must not be recognised any more.
    if (g.blockSize === SUPER_OFFSET) this.device.write(0, new Uint8Array(SUPER_OFFSET));
  }
}

function writeExtents(v: DataView, at: number, max: number, runs: readonly Run[]): void {
  v.setUint16(at, EXTENT_MAGIC, true);
  v.setUint16(at + 2, runs.length, true);
  v.setUint16(at + 4, max, true);
  let logical = 0;
  runs.forEach((run, i) => {
    const p = at + 12 * (i + 1);
    v.setUint32(p, logical, true);
    v.setUint16(p + 4, run.count, true);
    v.setUint16(p + 6, Math.floor(run.start / 2 ** 32), true);
    v.setUint32(p + 8, run.start, true);
    logical += run.count;
  });
}

function randomUuid(): Uint8Array {
  const id = crypto.getRandomValues(new Uint8Array(16));
  id[6] = (id[6]! & 0xf) | 0x40;
  id[8] = (id[8]! & 0x3f) | 0x80;
  return id;
}
