/** Room for pages outside of memory: the areas that swapon(2) adds, and who has pages there. */
import { PAGE_SHIFT, PAGE_SIZE, PTE_PRESENT, PTE_SOFT0 } from '../cpu/layout.ts';
import type { BlockDevice } from '../fs/block.ts';
import type { PageCache } from '../fs/pagecache.ts';
import type { OpenFile } from '../fs/vfs.ts';
import { Errno } from '../kernel/errno.ts';
import { Changes } from '../kernel/wait.ts';

/** As many as swapon(2) names, and as fit into an entry. */
export const MAX_AREAS = 32;
/** Slots have 20 bits in an entry. */
export const MAX_SLOTS = 2 ** 20;

/** The page stays, but the program may not touch it (PROT_NONE). PTE_PRESENT is clear then. */
export const PTE_HIDDEN = PTE_SOFT0;
/**
 * An entry of a page table whose page is in swap has neither of these bits:
 * bits 1 to 5 are the area, and the slot is where the frame would be.
 */
export const isSwapped = (entry: number): boolean => entry !== 0 && (entry & (PTE_PRESENT | PTE_HIDDEN)) === 0;
export const areaOf = (entry: number): number => (entry >>> 1) & (MAX_AREAS - 1);
export const slotOf = (entry: number): number => entry >>> PAGE_SHIFT;

/** Pages of an area that lie next to each other on the device, in bytes. */
export interface SwapRun {
  logical: number;
  physical: number;
  length: number;
}

export interface SwapSource {
  /** Keeps the file or device open. */
  file: OpenFile;
  device: BlockDevice;
  runs: readonly SwapRun[];
  /** Slots from 1 to this one. Slot 0 is the header. */
  last: number;
  bad: readonly number[];
  /** Given to swapon(2), or null for the usual order. */
  priority: number | null;
  /** Tell the device about slots that became free. */
  discards: boolean;
}

export class SwapArea {
  readonly number: number;
  readonly file: OpenFile;
  priority: number;
  /** The priority was not given and follows from the order. */
  readonly usual: boolean;
  /** Slots that pages can go to. */
  readonly size: number;
  /** Nothing goes there any more, see swapoff(2). */
  closing = false;
  private readonly source: SwapSource;
  /** How many page tables and files point to each slot. */
  private readonly users: Uint32Array;
  /** The control group that pays for each slot. */
  private readonly payers: Uint32Array;
  /** Free slots, the next one last. */
  private readonly spare: Uint32Array;
  private spareCount = 0;

  constructor(number: number, source: SwapSource, priority: number) {
    this.number = number;
    this.source = source;
    this.file = source.file;
    this.priority = priority;
    this.usual = source.priority === null;
    this.users = new Uint32Array(source.last + 1);
    this.payers = new Uint32Array(source.last + 1);
    this.spare = new Uint32Array(source.last);
    const bad = new Set(source.bad);
    for (let slot = source.last; slot > 0; slot--) if (!bad.has(slot)) this.spare[this.spareCount++] = slot;
    this.size = this.spareCount;
  }

  get free(): number {
    return this.spareCount;
  }
  get used(): number {
    return this.size - this.spareCount;
  }

  take(payer: number): number {
    const slot = this.spare[--this.spareCount]!;
    this.users[slot] = 1;
    this.payers[slot] = payer;
    return slot;
  }
  giveBack(slot: number): void {
    this.spare[this.spareCount++] = slot;
  }
  usersOf(slot: number): number {
    return this.users[slot]!;
  }
  payerOf(slot: number): number {
    return this.payers[slot]!;
  }
  share(slot: number, by: number): number {
    return (this.users[slot]! += by);
  }

  /** The pieces of the device that make up a slot. */
  private pieces(slot: number, fn: (offset: number, from: number, to: number) => void): void {
    const { runs } = this.source;
    const start = slot * PAGE_SIZE;
    let lo = 0;
    let hi = runs.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (runs[mid]!.logical + runs[mid]!.length <= start) lo = mid + 1;
      else hi = mid;
    }
    for (let at = start; at < start + PAGE_SIZE; lo++) {
      const run = runs[lo]!;
      const to = Math.min(start + PAGE_SIZE, run.logical + run.length);
      fn(run.physical + at - run.logical, at - start, to - start);
      at = to;
    }
  }
  read(slot: number, page: Uint8Array): void {
    this.pieces(slot, (offset, from, to) => this.source.device.read(offset, page.subarray(from, to)));
  }
  write(slot: number, page: Uint8Array): void {
    this.pieces(slot, (offset, from, to) => this.source.device.write(offset, page.subarray(from, to)));
  }
  discard(slot: number): void {
    const { device, discards } = this.source;
    if (discards) this.pieces(slot, (offset, from, to) => device.discard?.(offset, to - from));
  }
}

/** Control groups count their pages here. */
export interface SwapAccounts {
  /** Whether one more page may go here. */
  admit(payer: number): boolean;
  /** No area had room. */
  refused(payer: number): void;
  charge(payer: number, pages: number): void;
  /** A page was read back. */
  returned(payer: number): void;
}

export class SwapSpace {
  /** Areas come and go. */
  readonly changes = new Changes();
  /** Areas by number, with gaps. */
  readonly areas: (SwapArea | undefined)[] = [];
  /** The same by priority, the best first. */
  private order: SwapArea[] = [];
  /** Files in memory that have pages here. */
  readonly caches = new Set<PageCache>();
  /** Pages that came in and went out since the start. */
  pagesIn = 0;
  pagesOut = 0;
  accounts: SwapAccounts | null = null;

  /** In pages. */
  get total(): number {
    return this.order.reduce((n, a) => n + a.size, 0);
  }
  get free(): number {
    return this.order.reduce((n, a) => n + a.free, 0);
  }
  /** Whether a page could go somewhere. */
  get open(): boolean {
    for (const a of this.order) if (!a.closing && a.free > 0) return true;
    return false;
  }

  /** Null when there are too many areas. */
  add(source: SwapSource): SwapArea | null {
    let number = 0;
    while (this.areas[number]) number++;
    if (number >= MAX_AREAS) return null;
    // Without a wish an area comes after all others, see swapon(2).
    const lowest = this.order.reduce((n, a) => Math.min(n, a.priority), -1);
    const area = new SwapArea(number, source, source.priority ?? lowest - 1);
    this.areas[number] = area;
    this.sort();
    this.changes.happened();
    return area;
  }
  /** Nobody has pages there any more. */
  remove(area: SwapArea): void {
    this.areas[area.number] = undefined;
    for (const a of this.order) if (area.usual && a.usual && a.priority < area.priority) a.priority++;
    this.sort();
    this.changes.happened();
  }
  private sort(): void {
    this.order = this.areas.filter((a) => a !== undefined).sort((a, b) => b.priority - a.priority);
  }

  /** Bring a page to safety. Returns the entry to find it again, or 0 when there is no room. */
  store(page: Uint8Array, payer: number): number {
    if (!this.open || (payer !== 0 && this.accounts?.admit(payer) === false)) return 0;
    const { order } = this;
    for (let i = 0; i < order.length; i++) {
      const area = order[i]!;
      if (area.closing || area.free === 0) continue;
      const slot = area.take(payer);
      try {
        area.write(slot, page);
      } catch (e) {
        if (!(e instanceof Errno)) throw e;
        area.giveBack(slot);
        continue;
      }
      // Areas of the same priority take turns.
      let last = i;
      while (order[last + 1]?.priority === area.priority) last++;
      if (last > i) order.splice(last, 0, ...order.splice(i, 1));
      this.pagesOut++;
      if (payer !== 0) this.accounts?.charge(payer, 1);
      return ((slot << PAGE_SHIFT) | (area.number << 1)) >>> 0;
    }
    if (payer !== 0) this.accounts?.refused(payer);
    return 0;
  }

  /** Read a page back. It stays where it is until `release`. */
  read(entry: number, page: Uint8Array): void {
    this.areas[areaOf(entry)]!.read(slotOf(entry), page);
    this.pagesIn++;
    const payer = this.payerOf(entry);
    if (payer !== 0) this.accounts?.returned(payer);
  }
  usersOf(entry: number): number {
    return this.areas[areaOf(entry)]!.usersOf(slotOf(entry));
  }
  payerOf(entry: number): number {
    return this.areas[areaOf(entry)]!.payerOf(slotOf(entry));
  }
  /** One more points to the page. */
  share(entry: number): void {
    this.areas[areaOf(entry)]!.share(slotOf(entry), 1);
  }
  /** One less. The last one makes room. */
  release(entry: number): void {
    const area = this.areas[areaOf(entry)]!;
    const slot = slotOf(entry);
    if (area.share(slot, -1) > 0) return;
    area.giveBack(slot);
    area.discard(slot);
    const payer = area.payerOf(slot);
    if (payer !== 0) this.accounts?.charge(payer, -1);
  }
}
