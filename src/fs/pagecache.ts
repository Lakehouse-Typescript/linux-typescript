import { PAGE_SHIFT, PAGE_SIZE } from '../cpu/layout.ts';
import type { PhysMem } from '../mm/phys.ts';
import type { Inode } from './vfs.ts';

/** Someone who mapped pages of a file into an address space and has to let go when the file shrinks. */
export interface PageUser {
  /** Forget page `index` of the file, or only its write permission. */
  unmapPage(index: number, onlyWrite: boolean): void;
}

/**
 * The content of one regular file in frames of physical memory. Reads, writes
 * and mappings all work on these frames, so they always agree.
 */
export class PageCache {
  readonly phys: PhysMem;
  readonly inode: Inode;
  private readonly frames = new Map<number, number>();
  private readonly dirtyPages = new Set<number>();
  readonly users = new Set<PageUser>();
  /** True for filesystems without storage behind them: pages are never dropped or written out. */
  readonly permanent: boolean;

  constructor(phys: PhysMem, inode: Inode, permanent = false) {
    this.phys = phys;
    this.inode = inode;
    this.permanent = permanent;
  }

  get count(): number {
    return this.frames.size;
  }
  get dirtyCount(): number {
    return this.dirtyPages.size;
  }
  indexes(): IterableIterator<number> {
    return this.frames.keys();
  }

  /** The frame of a page if it is in memory. The cache keeps its use count. */
  peek(index: number): number | undefined {
    return this.frames.get(index);
  }

  private add(index: number, frame: number): void {
    if (this.frames.size === 0) this.phys.caches.add(this);
    this.frames.set(index, frame);
  }
  private remove(index: number): void {
    this.frames.delete(index);
    if (this.frames.size === 0) this.phys.caches.delete(this);
  }

  /** The frame of a page, read from the filesystem if needed. */
  load(index: number): number {
    const have = this.frames.get(index);
    if (have !== undefined) return have;
    const frame = this.phys.alloc(false);
    try {
      this.inode.readPage(index, this.phys.page(frame));
    } catch (e) {
      this.phys.put(frame);
      throw e;
    }
    this.add(index, frame);
    return frame;
  }

  /** The frame of a page whose old content does not matter. */
  fresh(index: number): number {
    const have = this.frames.get(index);
    if (have !== undefined) return have;
    const frame = this.phys.alloc(true);
    this.add(index, frame);
    return frame;
  }

  markDirty(index: number): void {
    if (this.permanent || this.dirtyPages.has(index)) return;
    this.dirtyPages.add(index);
    this.phys.onDirty?.(1);
  }
  isDirty(index: number): boolean {
    return this.dirtyPages.has(index);
  }

  /** Hand dirty pages in [from, to) to the filesystem. */
  writeOut(from = 0, to = Infinity): void {
    if (this.dirtyPages.size === 0) return;
    const list = [...this.dirtyPages].filter((i) => i >= from && i < to).sort((a, b) => a - b);
    for (const index of list) {
      this.dirtyPages.delete(index);
      // A later store through a mapping has to be noticed again.
      for (const u of this.users) u.unmapPage(index, true);
      const frame = this.frames.get(index);
      if (frame !== undefined && index * PAGE_SIZE < this.inode.size) this.inode.writePage(index, this.phys.page(frame));
    }
  }

  /** Forget pages in [from, to), dirty or not, and take them out of all mappings. */
  drop(from = 0, to = Infinity): void {
    const forget = (index: number, frame: number): void => {
      for (const u of this.users) u.unmapPage(index, false);
      this.remove(index);
      if (this.dirtyPages.delete(index)) this.phys.onDirty?.(-1);
      this.phys.put(frame);
    };
    if (to - from < this.frames.size) {
      for (let i = from; i < to; i++) {
        const frame = this.frames.get(i);
        if (frame !== undefined) forget(i, frame);
      }
    } else {
      for (const [i, frame] of [...this.frames]) if (i >= from && i < to) forget(i, frame);
    }
  }

  /** The file now ends at `size`: drop pages behind it and clear the rest of the last one. */
  truncate(size: number): void {
    const keep = Math.ceil(size / PAGE_SIZE);
    this.drop(keep);
    const within = size % PAGE_SIZE;
    if (within !== 0) {
      const frame = this.frames.get(keep - 1);
      if (frame !== undefined) this.phys.u8.fill(0, (frame << PAGE_SHIFT) + within, (frame + 1) * PAGE_SIZE);
    }
  }

  /** Give back clean pages in [from, to) that nobody maps. Returns how many frames were freed. */
  shrink(limit: number, from = 0, to = Infinity, only?: (frame: number) => boolean): number {
    if (this.permanent) return 0;
    let freed = 0;
    for (const [i, frame] of this.frames) {
      if (freed >= limit) break;
      if (i < from || i >= to) continue;
      if (this.phys.uses[frame] !== 1 || this.dirtyPages.has(i)) continue;
      if (only && !only(frame)) continue;
      this.remove(i);
      this.phys.put(frame);
      freed++;
    }
    return freed;
  }
}
