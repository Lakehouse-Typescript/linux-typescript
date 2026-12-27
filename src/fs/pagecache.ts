import { PAGE_SIZE } from '../cpu/layout.ts';
import type { PhysMem } from '../mm/phys.ts';
import { areaOf } from '../mm/swap.ts';
import type { Inode } from './vfs.ts';

/** Can we visit fewer pages by counting through the range than by walking the cache? */
function smallRange(from: number, to: number, count: number): boolean {
  return to - from < count && Number.isSafeInteger(from) && Number.isSafeInteger(to);
}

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
  /** Such pages may go to swap instead. */
  swappable = false;
  /** Nobody but the programs that mapped them may look at the pages, not even through the kernel. */
  secret = false;
  /** Control groups that pay for pages in memory, and how many. */
  readonly payers = new Map<number, number>();
  /** Pages that tell the filesystem when a program gets to them through a mapping. */
  marks: Map<number, number> | null = null;
  private hand: Iterator<[index: number, frame: number]> | null = null;
  /** Pages in swap by index, as entries of a page table. */
  private away: Map<number, number> | null = null;
  /** Built only when a seek crosses a large hole. Includes pages in swap. */
  private ordered: number[] | null = null;

  constructor(phys: PhysMem, inode: Inode, permanent = false) {
    this.phys = phys;
    this.inode = inode;
    this.permanent = permanent;
  }

  /** Pages in memory. */
  get count(): number {
    return this.frames.size;
  }
  get swappedCount(): number {
    return this.away?.size ?? 0;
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
  /** How many pages of a range are in swap. */
  swappedIn(from: number, to: number): number {
    let n = 0;
    if (this.away) for (const i of this.away.keys()) if (i >= from && i < to) n++;
    return n;
  }
  /** Whether a page has content, in memory or in swap. */
  has(index: number): boolean {
    return this.frames.has(index) || this.isSwapped(index);
  }
  isSwapped(index: number): boolean {
    return this.away !== null && this.away.has(index);
  }

  /** First allocated page in [from, end), or end if the rest is a hole. */
  nextIndex(from: number, end: number): number {
    if (!this.ordered) {
      const list = [...this.frames.keys()];
      if (this.away) for (const i of this.away.keys()) list.push(i);
      this.ordered = list.sort((a, b) => a - b);
    }
    const list = this.ordered;
    let lo = 0;
    let hi = list.length;
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      if (list[mid]! < from) lo = mid + 1;
      else hi = mid;
    }
    return Math.min(list[lo] ?? end, end);
  }

  private add(index: number, frame: number, fromSwap = false): void {
    if (!fromSwap) this.ordered = null;
    if (this.frames.size === 0) this.phys.caches.add(this);
    this.frames.set(index, frame);
    this.pay(frame, 1);
  }
  private pay(frame: number, by: number): void {
    const payer = this.phys.payers[frame]!;
    if (payer === 0) return;
    const n = (this.payers.get(payer) ?? 0) + by;
    if (n === 0) this.payers.delete(payer);
    else this.payers.set(payer, n);
    if (!this.permanent) this.phys.onCached!(payer, by);
  }
  /** Comes before the frame is given back. */
  private remove(index: number): void {
    this.pay(this.frames.get(index)!, -1);
    this.frames.delete(index);
    if (this.frames.size === 0) this.phys.caches.delete(this);
  }

  /** The frame of a page, read from the filesystem if needed. */
  load(index: number, order = 0): number {
    const have = this.frames.get(index);
    if (have !== undefined) return have;
    if (this.isSwapped(index)) return this.comeBack(index);
    const frame = this.phys.alloc(false);
    try {
      this.inode.readPage(index, this.phys.page(frame), order);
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
    if (this.isSwapped(index)) return this.comeBack(index);
    const frame = this.phys.alloc(true);
    this.add(index, frame);
    return frame;
  }

  private comeBack(index: number): number {
    const { swap } = this.phys;
    const entry = this.away!.get(index)!;
    const frame = this.phys.alloc(false, swap.payerOf(entry));
    try {
      swap.read(entry, this.phys.page(frame));
    } catch (e) {
      this.phys.put(frame);
      throw e;
    }
    this.forgetSwapped(index, entry);
    this.add(index, frame, true);
    return frame;
  }
  private forgetSwapped(index: number, entry: number): void {
    const { swap } = this.phys;
    this.away!.delete(index);
    if (this.away!.size === 0) swap.caches.delete(this);
    swap.release(entry);
  }
  /** Read back what is in swap of a range. */
  expectSwapped(from: number, to: number): void {
    for (const index of [...(this.away?.keys() ?? [])]) if (index >= from && index < to) this.comeBack(index);
  }
  /** Read back what is in one area of swap. */
  returnFrom(area: number): void {
    for (const [index, entry] of [...(this.away ?? [])]) if (areaOf(entry) === area) this.comeBack(index);
  }

  markDirty(index: number): void {
    if (this.permanent || this.dirtyPages.has(index)) return;
    this.dirtyPages.add(index);
    this.phys.onDirty?.(1);
  }
  isDirty(index: number): boolean {
    return this.dirtyPages.has(index);
  }

  /** Dirty pages in file order. A snapshot, as writePage can dirty more pages. */
  dirtyIn(from: number, to: number): number[] {
    const list: number[] = [];
    // A small sync should not visit the rest of a large file.
    if (smallRange(from, to, this.dirtyPages.size)) {
      for (let i = from; i < to; i++) if (this.dirtyPages.has(i)) list.push(i);
    } else {
      // Sequential writes are already in file order.
      let ordered = true;
      for (const i of this.dirtyPages) {
        if (!(i >= from && i < to)) continue;
        if (list.length && i < list[list.length - 1]!) ordered = false;
        list.push(i);
      }
      if (!ordered) list.sort((a, b) => a - b);
    }
    return list;
  }

  /** Hand dirty pages in [from, to) to the filesystem. */
  writeOut(from = 0, to = Infinity): void {
    if (this.dirtyPages.size === 0) return;
    for (const index of this.dirtyIn(from, to)) {
      // An earlier write may have flushed or dropped another page in the snapshot.
      if (!this.dirtyPages.delete(index)) continue;
      const frame = this.frames.get(index);
      if (frame === undefined) continue;
      // The filesystem may need to reclaim memory while it still uses this frame.
      this.phys.get(frame);
      try {
        // A later store through a mapping has to be noticed again.
        for (const u of this.users) u.unmapPage(index, true);
        const within = this.inode.size - index * PAGE_SIZE;
        if (within <= 0) continue;
        const page = this.phys.page(frame);
        // What a mapping left behind the end of the file is not part of it.
        if (within < PAGE_SIZE) page.fill(0, within);
        this.inode.writePage(index, page);
      } catch (e) {
        // Retry the same page without charging the writer for it again.
        if (this.frames.get(index) === frame) this.dirtyPages.add(index);
        throw e;
      } finally {
        this.phys.put(frame);
      }
    }
  }

  /** Forget pages in [from, to), dirty or not, and take them out of all mappings. */
  drop(from = 0, to = Infinity): void {
    this.ordered = null;
    const forget = (index: number, frame: number): void => {
      for (const u of this.users) u.unmapPage(index, false);
      this.remove(index);
      if (this.dirtyPages.delete(index)) this.phys.onDirty?.(-1);
      this.phys.put(frame);
    };
    if (smallRange(from, to, this.frames.size)) {
      for (let i = from; i < to; i++) {
        const frame = this.frames.get(i);
        if (frame !== undefined) forget(i, frame);
      }
    } else {
      for (const [i, frame] of [...this.frames]) if (i >= from && i < to) forget(i, frame);
    }
    for (const [i, entry] of [...(this.away ?? [])]) if (i >= from && i < to) this.forgetSwapped(i, entry);
  }

  /** The file now ends at `size`: drop pages behind it and clear the rest of the last one. */
  truncate(size: number): void {
    const keep = Math.ceil(size / PAGE_SIZE);
    this.drop(keep);
    const within = size % PAGE_SIZE;
    if (within !== 0) {
      if (this.isSwapped(keep - 1)) this.comeBack(keep - 1);
      const frame = this.frames.get(keep - 1);
      if (frame !== undefined) this.phys.page(frame).fill(0, within);
    }
  }

  /** Give back clean pages in [from, to) that nobody maps. Returns how many frames were freed. */
  shrink(limit: number, from = 0, to = Infinity, only?: (frame: number) => boolean): number {
    if (this.permanent) return 0;
    // DONTNEED names a range. Leave the cursor for memory pressure alone.
    if (limit === Infinity && !only && smallRange(from, to, this.frames.size)) {
      let freed = 0;
      for (let i = from; i < to; i++) if (this.giveUp(i)) freed++;
      return freed;
    }
    return this.leave(limit, from, to, only);
  }
  /** The same for files in memory: their pages go to swap. */
  swapOut(limit: number, only?: (frame: number) => boolean): number {
    return this.swappable ? this.leave(limit, 0, Infinity, only) : 0;
  }
  /** Goes on where it stopped the last time, so that pages that have to stay are not looked at again and again. */
  private leave(limit: number, from: number, to: number, only?: (frame: number) => boolean): number {
    const { uses } = this.phys;
    let freed = 0;
    for (let left = this.frames.size; left > 0 && freed < limit; left--) {
      let next = (this.hand ??= this.frames.entries()).next();
      if (next.done) next = (this.hand = this.frames.entries()).next();
      if (next.done) break;
      const [i, frame] = next.value;
      if (uses[frame] === 1 && i >= from && i < to && this.giveUp(i, only)) freed++;
    }
    return freed;
  }
  /** Let go of a page if nobody maps it and nothing is lost. Returns whether its frame is free now. */
  giveUp(index: number, only?: (frame: number) => boolean): boolean {
    const { phys } = this;
    const frame = this.frames.get(index);
    if (frame === undefined || phys.uses[frame] !== 1 || this.dirtyPages.has(index) || (this.permanent && !this.swappable)) return false;
    if (only && !only(frame)) return false;
    if (this.permanent) {
      const entry = phys.swap.store(phys.page(frame), phys.payers[frame]!);
      if (entry === 0) return false;
      (this.away ??= new Map()).set(index, entry);
      phys.swap.caches.add(this);
    } else this.ordered = null;
    this.remove(index);
    phys.put(frame);
    return true;
  }
}
