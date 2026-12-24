import { ENOSPC, fail } from '../../kernel/errno.ts';
import { countZeros, nextOne, nextZero, putBits } from './bits.ts';
import { crc16, crc32c, crc32cU32, crc32cZeros } from './crc.ts';
import { descBlock, groupClusters, groupStart, headerBlocks } from './geometry.ts';
import type { Geometry } from './geometry.ts';
import { GD, GROUP_BLOCKS_UNINIT, GROUP_INODES_UNINIT } from './layout.ts';
import type { Block, Store } from './store.ts';
import { Zones } from './zones.ts';

/** Where damage on the disk is reported. */
export interface Trouble {
  /** Write it down and go on without the damaged part. */
  report(message: string): void;
  /** Write it down and fail with EUCLEAN. */
  corrupt(message: string): never;
}

/** Free space that is set aside in memory for one growing file, in clusters. */
export interface Window {
  group: number;
  bit: number;
  count: number;
  /** Used since the last commit. */
  fresh: boolean;
}
export interface WindowOwner {
  window: Window | null;
}

/** A run of clusters found by the allocator, as blocks. */
export interface BlockRun {
  start: number;
  count: number;
}

export interface AllocateOptions {
  /** The goal continues the file, so even a short run there is welcome. */
  continues?: boolean;
  /** Set this much more aside for the file. */
  extra?: number;
  owner?: WindowOwner | null;
  /** May take the last free blocks. */
  privileged?: boolean;
  /** Needed to finish something already promised, may use the emergency pool. */
  urgent?: boolean;
}

/** A continuation shorter than this is given up when there is a better place. */
const SHORT_RUN = 16;

/**
 * Block groups: descriptors, bitmaps, and where new blocks and inodes go.
 *
 * Next to the bitmaps of the disk there is a second one per group, `taken`. It
 * also has bits for space that must not be given out for other reasons: windows
 * of growing files, and blocks that were freed but whose release is not yet
 * committed (a crash would bring the old owner back).
 */
export class Groups {
  readonly geo: Geometry;
  private readonly store: Store;
  private readonly trouble: Trouble;
  private readonly tables: Block[] = [];
  readonly zones = new Zones();
  private readonly taken: (Uint8Array | undefined)[];
  private readonly takenWords: (Uint32Array | undefined)[];
  /** No free run of a group is longer than this. */
  private readonly longest: Uint32Array;
  /** Groups whose bitmaps contradict their descriptor. Nothing is allocated there. */
  private readonly broken: Uint8Array;
  /** Lowest inode of each group that may be free. */
  private readonly inodeHint: Uint32Array;
  private readonly windows = new Set<WindowOwner>();
  private freed: { group: number; bit: number; count: number }[] = [];
  /** Clusters in `freed`. */
  freedClusters = 0;
  freeClusters = 0;
  freeInodes = 0;
  /** Clusters only privileged tasks may take. */
  reserved = 0;
  /** Clusters kept back, so that promised writes can always be finished. */
  readonly pool: number;

  constructor(geo: Geometry, store: Store, trouble: Trouble) {
    this.geo = geo;
    this.store = store;
    this.trouble = trouble;
    this.taken = new Array<undefined>(geo.groups);
    this.takenWords = new Array<undefined>(geo.groups);
    this.longest = new Uint32Array(geo.groups).fill(0xffffffff);
    this.broken = new Uint8Array(geo.groups);
    this.inodeHint = new Uint32Array(geo.groups);
    // Observed: the real system also keeps 2% back, but at most 4096 clusters.
    this.pool = Math.min(4096, Math.floor(geo.blocks / 2 ** geo.clusterBits / 50));
    this.load();
  }

  // ---- descriptors

  private load(): void {
    const g = this.geo;
    for (let i = 0; i < g.descBlocks; i++) {
      const nr = descBlock(g, i);
      if (nr >= g.blocks) this.trouble.corrupt(`descriptor block ${i} lies outside of the filesystem`);
      const block = this.store.read(nr);
      block.pinned = true;
      block.seal = () => this.sealTable(i);
      this.tables.push(block);
    }
    const summed = g.checksums || g.oldChecksums;
    for (let i = 0; i < g.groups; i++) {
      const v = this.view(i);
      const at = this.at(i);
      if (summed && v.getUint16(at + GD.checksum, true) !== this.descChecksum(i)) this.trouble.corrupt(`checksum of group ${i} is wrong`);
      const places: [number, number][] = [[this.blockBitmapAt(i), 1], [this.inodeBitmapAt(i), 1], [this.tableAt(i), g.tableBlocks]];
      for (const [start, count] of places) {
        if (start <= g.firstBlock || start + count > g.blocks) this.trouble.corrupt(`group ${i} has its bitmaps or inode table outside of the filesystem`);
        this.zones.add(start, count);
      }
      this.zones.add(groupStart(g, i), headerBlocks(g, i));
      this.freeClusters += this.freeIn(i);
      this.freeInodes += this.freeInodesIn(i);
    }
    if (g.firstBlock === 1) this.zones.add(0, 1);
  }

  private view(group: number): DataView {
    return this.tables[Math.floor(group / this.geo.descsPerBlock)]!.view;
  }
  private at(group: number): number {
    return (group % this.geo.descsPerBlock) * this.geo.descSize;
  }
  private get wide(): boolean {
    return this.geo.descSize >= 64;
  }
  private u32pair(group: number, lo: number, hi: number): number {
    const v = this.view(group);
    const at = this.at(group);
    return v.getUint32(at + lo, true) + (this.wide ? v.getUint32(at + hi, true) * 2 ** 32 : 0);
  }
  private u16pair(group: number, lo: number, hi: number): number {
    const v = this.view(group);
    const at = this.at(group);
    return v.getUint16(at + lo, true) + (this.wide ? v.getUint16(at + hi, true) * 65536 : 0);
  }
  private setPair(group: number, lo: number, hi: number, value: number): void {
    const v = this.view(group);
    const at = this.at(group);
    v.setUint16(at + lo, value, true);
    if (this.wide) v.setUint16(at + hi, value >>> 16, true);
  }
  blockBitmapAt(group: number): number {
    return this.u32pair(group, GD.blockBitmapLo, GD.blockBitmapHi);
  }
  inodeBitmapAt(group: number): number {
    return this.u32pair(group, GD.inodeBitmapLo, GD.inodeBitmapHi);
  }
  tableAt(group: number): number {
    return this.u32pair(group, GD.inodeTableLo, GD.inodeTableHi);
  }
  private freeIn(group: number): number {
    return this.u16pair(group, GD.freeBlocksLo, GD.freeBlocksHi);
  }
  private freeInodesIn(group: number): number {
    return this.u16pair(group, GD.freeInodesLo, GD.freeInodesHi);
  }
  private dirsIn(group: number): number {
    return this.u16pair(group, GD.usedDirsLo, GD.usedDirsHi);
  }
  /** Inodes at the end of the table that were never used. Only kept with descriptor checksums. */
  private unusedIn(group: number): number {
    return this.geo.checksums || this.geo.oldChecksums ? this.u16pair(group, GD.unusedInodesLo, GD.unusedInodesHi) : 0;
  }
  private flags(group: number): number {
    if (!this.geo.checksums && !this.geo.oldChecksums) return 0;
    return this.view(group).getUint16(this.at(group) + GD.flags, true);
  }
  private clearFlag(group: number, flag: number): void {
    this.view(group).setUint16(this.at(group) + GD.flags, this.flags(group) & ~flag, true);
  }
  private changeDescriptor(group: number): void {
    this.store.change(this.tables[Math.floor(group / this.geo.descsPerBlock)]!);
  }

  private descChecksum(group: number): number {
    const g = this.geo;
    const bytes = this.tables[Math.floor(group / g.descsPerBlock)]!.data;
    const at = this.at(group);
    const end = at + g.descSize;
    if (g.checksums) {
      const head = crc32c(crc32cU32(g.seed, group), bytes, at, at + GD.checksum);
      return crc32c(crc32cZeros(head, 2), bytes, at + GD.checksum + 2, end) & 0xffff;
    }
    const number = Uint8Array.of(group, group >>> 8, group >>> 16, group >>> 24);
    const head = crc16(crc16(crc16(0xffff, g.uuid), number), bytes, at, at + GD.checksum);
    return crc16(head, bytes, at + GD.checksum + 2, end);
  }

  private sealTable(index: number): void {
    const g = this.geo;
    if (!g.checksums && !g.oldChecksums) return;
    const last = Math.min(g.groups, (index + 1) * g.descsPerBlock);
    for (let i = index * g.descsPerBlock; i < last; i++)
      this.view(i).setUint16(this.at(i) + GD.checksum, this.descChecksum(i), true);
  }

  // ---- bitmaps

  private bitmapChecksum(block: Block, bits: number): number {
    return crc32c(this.geo.seed, block.data, 0, bits >>> 3) >>> 0;
  }

  private bitmapIsGood(block: Block, bits: number, group: number, lo: number, hi: number): boolean {
    if (!this.geo.checksums) return true;
    const mask = this.wide ? 0xffffffff : 0xffff;
    return ((this.bitmapChecksum(block, bits) ^ this.u16pair(group, lo, hi)) & mask) === 0;
  }

  private markBroken(group: number, message: string): null {
    if (this.broken[group] === 0) {
      this.broken[group] = 1;
      this.trouble.report(message);
    }
    return null;
  }

  /** The block bitmap of a group, or null if it cannot be trusted. */
  private blockBitmap(group: number): Block | null {
    const g = this.geo;
    const nr = this.blockBitmapAt(group);
    let block: Block;
    if (this.flags(group) & GROUP_BLOCKS_UNINIT) {
      // Nothing but fixed structures is in this group, so the bitmap can be computed.
      block = this.store.fresh(nr);
      const start = groupStart(g, group);
      this.zones.within(start, g.blocksPerGroup, (from, count) => {
        const first = Math.floor((from - start) / 2 ** g.clusterBits);
        const last = Math.floor((from + count - 1 - start) / 2 ** g.clusterBits);
        putBits(block.data, first, last - first + 1, true);
      });
      const used = groupClusters(g, group);
      putBits(block.data, used, g.blockSize * 8 - used, true);
      this.changeDescriptor(group);
      this.clearFlag(group, GROUP_BLOCKS_UNINIT);
    } else {
      block = this.store.read(nr);
      if (!block.checked) {
        if (!this.bitmapIsGood(block, g.clustersPerGroup, group, GD.blockBitmapSumLo, GD.blockBitmapSumHi))
          return this.markBroken(group, `checksum of the block bitmap of group ${group} is wrong`);
        block.checked = true;
      }
    }
    block.order = 0;
    block.seal ??= () => {
      if (g.checksums) this.setPair(group, GD.blockBitmapSumLo, GD.blockBitmapSumHi, this.bitmapChecksum(block, g.clustersPerGroup));
    };
    return block;
  }

  /** The bitmap of unavailable clusters, or null if the group is broken. */
  private takenIn(group: number): Uint32Array | null {
    if (this.broken[group]) return null;
    const have = this.takenWords[group];
    if (have) return have;
    const block = this.blockBitmap(group);
    if (!block) return null;
    const g = this.geo;
    const copy = block.data.slice();
    const limit = groupClusters(g, group);
    putBits(copy, limit, copy.length * 8 - limit, true);
    const free = countZeros(copy, copy.length * 8);
    if (free !== this.freeIn(group)) return this.markBroken(group, `group ${group} has ${free} free clusters, but claims ${this.freeIn(group)}`);
    this.taken[group] = copy;
    return (this.takenWords[group] = new Uint32Array(copy.buffer));
  }

  // ---- clusters

  /** Clusters that a new allocation may hope for. */
  available(privileged: boolean, urgent = false): number {
    return Math.max(0, this.freeClusters - this.freedClusters - (urgent ? 0 : this.pool) - (privileged || urgent ? 0 : this.reserved));
  }

  /**
   * Allocate up to `want` clusters near block `goal`, at least one, in one run.
   * Fails with ENOSPC.
   */
  allocate(goal: number, want: number, options: AllocateOptions = {}): BlockRun {
    const g = this.geo;
    const owner = options.owner ?? null;
    const available = this.available(options.privileged === true, options.urgent === true);
    if (available === 0) fail(ENOSPC);
    want = Math.min(want, available, g.clustersPerGroup);
    if (goal < g.firstBlock || goal >= g.blocks) goal = g.firstBlock;
    const goalGroup = Math.floor((goal - g.firstBlock) / g.blocksPerGroup);
    const goalBit = Math.floor((goal - groupStart(g, goalGroup)) / 2 ** g.clusterBits);

    const window = owner?.window;
    if (owner && window) {
      if (window.group === goalGroup && window.bit === goalBit) {
        const count = Math.min(want, window.count);
        window.bit += count;
        window.count -= count;
        window.fresh = true;
        if (window.count === 0) this.dropWindow(owner);
        return this.take(goalGroup, goalBit, count);
      }
      this.dropWindow(owner);
    }
    // No windows when space gets tight.
    const extra = owner && available > g.clustersPerGroup / 4 ? (options.extra ?? 0) : 0;
    // No group has more than this.
    const most = Math.min(want + extra, g.clustersPerGroup);
    const found =
      this.search(goalGroup, goalBit, most, options.continues === true) ??
      (this.windows.size > 0 ? (this.dropWindows(), this.searchSmaller(goalGroup, goalBit, most)) : this.searchSmaller(goalGroup, goalBit, Math.floor(most / 2)));
    if (!found) return fail(ENOSPC);
    const count = Math.min(want, found.count);
    const rest = found.count - count;
    if (owner && rest > 0) {
      putBits(this.taken[found.group]!, found.bit + count, rest, true);
      owner.window = { group: found.group, bit: found.bit + count, count: rest, fresh: true };
      this.windows.add(owner);
    }
    return this.take(found.group, found.bit, count);
  }

  private searchSmaller(group: number, bit: number, want: number): { group: number; bit: number; count: number } | null {
    for (let n = want; n >= 1; n = Math.floor(n / 2)) {
      const found = this.search(group, bit, n, false);
      if (found) return found;
    }
    return null;
  }

  /** A free run of at least `want` clusters, or a shorter one right at the goal if that is fine. */
  private search(group: number, bit: number, want: number, continues: boolean): { group: number; bit: number; count: number } | null {
    const groups = this.geo.groups;
    for (let i = 0; i <= groups; i++) {
      // The first group comes twice, the second time from its start.
      const at = i === 0 ? group : (group + i - 1) % groups;
      if (this.broken[at] || this.longest[at]! < want || this.freeIn(at) < want) {
        if (i > 0 || !continues) continue;
      }
      const words = this.takenIn(at);
      if (!words) continue;
      const limit = this.geo.clustersPerGroup;
      const start = i === 0 ? bit : 0;
      let longest = 0;
      for (let p = nextZero(words, start, limit); p < limit; ) {
        const end = nextOne(words, p, Math.min(limit, p + want));
        const count = end - p;
        if (count >= want || (continues && i === 0 && p === bit && count >= SHORT_RUN)) return { group: at, bit: p, count };
        if (count > longest) longest = count;
        p = nextZero(words, end, limit);
      }
      if (start === 0) this.longest[at] = longest;
    }
    return null;
  }

  private take(group: number, bit: number, count: number): BlockRun {
    const g = this.geo;
    const bitmap = this.blockBitmap(group);
    if (!bitmap) return this.trouble.corrupt(`block bitmap of group ${group} is damaged`);
    this.store.change(bitmap);
    if (putBits(bitmap.data, bit, count, true) !== count) this.trouble.corrupt(`block bitmap of group ${group} changed by itself`);
    putBits(this.taken[group]!, bit, count, true);
    this.changeDescriptor(group);
    this.setPair(group, GD.freeBlocksLo, GD.freeBlocksHi, this.freeIn(group) - count);
    this.freeClusters -= count;
    this.store.onUndo(() => {
      this.freeClusters += count;
      putBits(this.taken[group]!, bit, count, false);
      this.longest[group] = 0xffffffff;
    });
    return { start: groupStart(g, group) + bit * 2 ** g.clusterBits, count: count * 2 ** g.clusterBits };
  }

  /** Free whole clusters. They can be used again after the next commit. */
  release(start: number, count: number): void {
    const g = this.geo;
    if (!(start >= g.firstBlock) || start + count > g.blocks + 2 ** g.clusterBits - 1 || this.zones.overlaps(start, count))
      this.trouble.corrupt(`blocks ${start} to ${start + count - 1} cannot belong to a file`);
    const keep = this.freed.length;
    const clusters = Math.ceil(count / 2 ** g.clusterBits);
    let group = Math.floor((start - g.firstBlock) / g.blocksPerGroup);
    let bit = Math.floor((start - groupStart(g, group)) / 2 ** g.clusterBits);
    for (let left = clusters; left > 0; group++, bit = 0) {
      const n = Math.min(left, g.clustersPerGroup - bit);
      // Loading `taken` first makes sure that the space stays unavailable for now.
      const known = this.takenIn(group);
      const bitmap = known && this.blockBitmap(group);
      if (bitmap) {
        this.store.change(bitmap);
        if (putBits(bitmap.data, bit, n, false) !== n) this.trouble.corrupt(`blocks of group ${group} are freed twice`);
        this.changeDescriptor(group);
        this.setPair(group, GD.freeBlocksLo, GD.freeBlocksHi, this.freeIn(group) + n);
        this.freed.push({ group, bit, count: n });
        this.freeClusters += n;
        this.freedClusters += n;
        this.store.onUndo(() => {
          this.freeClusters -= n;
          this.freedClusters -= n;
          this.freed.length = keep;
        });
      }
      left -= n;
    }
  }

  /** The current transaction is committed: what it freed can be used again. */
  committed(discard: ((block: number, count: number) => void) | null): void {
    for (const { group, bit, count } of this.freed) {
      putBits(this.taken[group]!, bit, count, false);
      this.longest[group] = 0xffffffff;
      discard?.(groupStart(this.geo, group) + bit * 2 ** this.geo.clusterBits, count * 2 ** this.geo.clusterBits);
    }
    this.freed = [];
    this.freedClusters = 0;
    for (const owner of [...this.windows]) {
      if (owner.window?.fresh) owner.window.fresh = false;
      else this.dropWindow(owner);
    }
  }

  /** Give back what was set aside for a file. */
  dropWindow(owner: WindowOwner): void {
    const w = owner.window;
    if (!w) return;
    if (w.count > 0) {
      putBits(this.taken[w.group]!, w.bit, w.count, false);
      this.longest[w.group] = 0xffffffff;
    }
    owner.window = null;
    this.windows.delete(owner);
  }
  private dropWindows(): void {
    for (const owner of [...this.windows]) this.dropWindow(owner);
  }

  // ---- inodes

  groupOfInode(ino: number): number {
    return Math.floor((ino - 1) / this.geo.inodesPerGroup);
  }

  private inodeBitmap(group: number): Block | null {
    const g = this.geo;
    if (this.broken[group]) return null;
    const nr = this.inodeBitmapAt(group);
    let block: Block;
    if (this.flags(group) & GROUP_INODES_UNINIT) {
      block = this.store.fresh(nr);
      putBits(block.data, g.inodesPerGroup, g.blockSize * 8 - g.inodesPerGroup, true);
    } else {
      block = this.store.read(nr);
      if (!block.checked) {
        if (!this.bitmapIsGood(block, g.inodesPerGroup, group, GD.inodeBitmapSumLo, GD.inodeBitmapSumHi))
          return this.markBroken(group, `checksum of the inode bitmap of group ${group} is wrong`);
        block.checked = true;
      }
    }
    block.order = 0;
    block.seal ??= () => {
      if (g.checksums) this.setPair(group, GD.inodeBitmapSumLo, GD.inodeBitmapSumHi, this.bitmapChecksum(block, g.inodesPerGroup));
    };
    return block;
  }

  /** Is the inode in use? Only meaningful inside of an operation. */
  inodeInUse(ino: number): boolean {
    const group = this.groupOfInode(ino);
    if (this.flags(group) & GROUP_INODES_UNINIT) return false;
    const block = this.inodeBitmap(group);
    const bit = (ino - 1) % this.geo.inodesPerGroup;
    return block !== null && (block.data[bit >>> 3]! & (1 << (bit & 7))) !== 0;
  }

  /**
   * Where a new directory goes. Those near the root are spread over the disk,
   * because each is likely to collect files of its own. Others stay near their
   * parent as long as there is room.
   */
  private directoryGroup(parent: number, spread: boolean): number {
    const g = this.geo;
    const flex = g.groupsPerFlex;
    const areas = Math.ceil(g.groups / flex);
    if (spread && areas > 1) {
      let best = -1;
      let bestScore = -1;
      for (let a = 0; a < areas; a++) {
        let inodes = 0;
        let clusters = 0;
        let dirs = 0;
        for (let i = a * flex; i < Math.min(g.groups, (a + 1) * flex); i++) {
          inodes += this.freeInodesIn(i);
          clusters += this.freeIn(i);
          dirs += this.dirsIn(i);
        }
        const score = inodes === 0 ? -1 : clusters / (dirs + 1);
        if (score > bestScore) {
          best = a;
          bestScore = score;
        }
      }
      if (best >= 0) parent = best * flex;
    }
    const enoughInodes = Math.min(g.inodesPerGroup / 4, this.freeInodes / g.groups);
    const enoughClusters = Math.min(g.clustersPerGroup / 4, this.freeClusters / g.groups);
    for (let i = 0; i < g.groups; i++) {
      const group = (parent + i) % g.groups;
      if (!this.broken[group] && this.freeInodesIn(group) > 0 && this.freeInodesIn(group) >= enoughInodes && this.freeIn(group) >= enoughClusters) return group;
    }
    return parent;
  }

  /** Returns the number, and whether its block of the inode table was never written. */
  allocateInode(parentGroup: number, directory: boolean, spread: boolean): { ino: number; blankTable: boolean } {
    const g = this.geo;
    const first = directory ? this.directoryGroup(parentGroup, spread) : parentGroup;
    for (let i = 0; i < g.groups; i++) {
      const group = (first + i) % g.groups;
      if (this.freeInodesIn(group) === 0) continue;
      const block = this.inodeBitmap(group);
      if (!block) continue;
      const from = Math.max(this.inodeHint[group]!, group === 0 ? g.firstInode - 1 : 0);
      const bit = nextZero(new Uint32Array(block.data.buffer), from, g.inodesPerGroup);
      if (bit === g.inodesPerGroup) {
        this.markBroken(group, `group ${group} claims free inodes, but has none`);
        continue;
      }
      this.store.change(block);
      putBits(block.data, bit, 1, true);
      this.changeDescriptor(group);
      this.setPair(group, GD.freeInodesLo, GD.freeInodesHi, this.freeInodesIn(group) - 1);
      if (directory) this.setPair(group, GD.usedDirsLo, GD.usedDirsHi, this.dirsIn(group) + 1);
      let blankTable = false;
      if (g.checksums || g.oldChecksums) {
        const used = this.flags(group) & GROUP_INODES_UNINIT ? 0 : g.inodesPerGroup - this.unusedIn(group);
        blankTable = Math.floor(bit / g.inodesPerBlock) * g.inodesPerBlock >= used;
        if (bit >= used) this.setPair(group, GD.unusedInodesLo, GD.unusedInodesHi, g.inodesPerGroup - bit - 1);
        this.clearFlag(group, GROUP_INODES_UNINIT);
      }
      this.freeInodes--;
      this.inodeHint[group] = bit + 1;
      this.store.onUndo(() => {
        this.freeInodes++;
        this.inodeHint[group] = Math.min(this.inodeHint[group]!, bit);
      });
      return { ino: group * g.inodesPerGroup + bit + 1, blankTable };
    }
    return fail(ENOSPC);
  }

  releaseInode(ino: number, directory: boolean): void {
    const group = this.groupOfInode(ino);
    const bit = (ino - 1) % this.geo.inodesPerGroup;
    const block = this.inodeBitmap(group);
    if (!block) return this.trouble.corrupt(`inode bitmap of group ${group} is damaged`);
    this.store.change(block);
    if (putBits(block.data, bit, 1, false) !== 1) this.trouble.corrupt(`inode ${ino} is freed twice`);
    this.changeDescriptor(group);
    this.setPair(group, GD.freeInodesLo, GD.freeInodesHi, this.freeInodesIn(group) + 1);
    if (directory) this.setPair(group, GD.usedDirsLo, GD.usedDirsHi, Math.max(0, this.dirsIn(group) - 1));
    this.freeInodes++;
    this.inodeHint[group] = Math.min(this.inodeHint[group]!, bit);
    this.store.onUndo(() => {
      this.freeInodes--;
    });
  }
}
