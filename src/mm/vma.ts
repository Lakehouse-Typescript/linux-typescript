import type { OpenFile } from '../fs/vfs.ts';
import type { PageCache, PageUser } from '../fs/pagecache.ts';
import { PAGE_SIZE } from '../cpu/layout.ts';
import type { AddressSpace } from './address-space.ts';
import type { PageWatcher } from './watch.ts';

export const PROT_READ = 1;
export const PROT_WRITE = 2;
export const PROT_EXEC = 4;
export const PROT_ALL = 7;

/** One contiguous mapping with the same properties throughout. Addresses are page aligned. */
export class Vma implements PageUser {
  readonly space: AddressSpace;
  start: number;
  end: number;
  prot: number;
  /** What mprotect may turn on. */
  maxProt = PROT_ALL;
  /** Stores are visible to everyone who maps the same object. */
  shared = false;
  /** Content, or null for private zero-filled memory. */
  pages: PageCache | null = null;
  /** The file it was mapped from. The mapping holds a reference. */
  file: OpenFile | null = null;
  /** Page of the object at `start`. */
  pageOffset = 0;
  growsDown = false;
  locked = false;
  lockOnFault = false;
  dontFork = false;
  wipeOnFork = false;
  dontDump = false;
  noReserve = false;
  sealed = false;
  /** MAP_DROPPABLE: the content may go at any time when memory is short, and is zero then. */
  droppable = false;
  /** madvise(MADV_HUGEPAGE / NOHUGEPAGE): 1 or -1. Only shown, there are no huge pages. */
  huge = 0;
  /** Label in /proc/PID/maps: [heap], [stack], [vdso] or [anon:NAME]. */
  label = '';
  /** Attached by shmat: tells the segment about attach and detach. */
  segment: { attach(space: AddressSpace): void; detach(space: AddressSpace): void } | null = null;

  /** Who hears about faults instead of the kernel, and about which (WATCH_…), see userfaultfd(2). */
  watcher: PageWatcher | null = null;
  watched = 0;

  constructor(space: AddressSpace, start: number, end: number, prot: number) {
    this.space = space;
    this.start = start;
    this.end = end;
    this.prot = prot;
  }

  get pageCount(): number {
    return (this.end - this.start) / PAGE_SIZE;
  }
  /** Private and writable memory counts against the commit limit. */
  get accounted(): boolean {
    return !this.shared && (this.prot & PROT_WRITE) !== 0 && !this.noReserve;
  }

  /** Page of the object that `va` shows. */
  objectPage(va: number): number {
    return this.pageOffset + (va - this.start) / PAGE_SIZE;
  }

  attach(): void {
    this.pages?.users.add(this);
    this.file?.hold();
    this.segment?.attach(this.space);
    if (this.droppable) this.space.phys.droppable.add(this);
  }
  detach(): void {
    this.pages?.users.delete(this);
    this.file?.drop();
    this.segment?.detach(this.space);
    if (this.droppable) this.space.phys.droppable.delete(this);
  }

  /** PageUser: the object gives up a page, or wants to notice the next store to it. */
  unmapPage(index: number, onlyWrite: boolean): void {
    const va = this.start + (index - this.pageOffset) * PAGE_SIZE;
    if (va >= this.start && va < this.end) this.space.dropObjectPage(this, va, index, onlyWrite);
  }

  /** The same mapping over another range. The object offset follows. */
  slice(start: number, end: number, space = this.space): Vma {
    const v = new Vma(space, start, end, this.prot);
    v.maxProt = this.maxProt;
    v.shared = this.shared;
    v.pages = this.pages;
    v.file = this.file;
    v.pageOffset = this.pageOffset + (start - this.start) / PAGE_SIZE;
    v.growsDown = this.growsDown && start === this.start;
    v.locked = this.locked;
    v.lockOnFault = this.lockOnFault;
    v.dontFork = this.dontFork;
    v.wipeOnFork = this.wipeOnFork;
    v.dontDump = this.dontDump;
    v.noReserve = this.noReserve;
    v.sealed = this.sealed;
    v.droppable = this.droppable;
    v.huge = this.huge;
    v.label = this.label;
    v.segment = this.segment;
    v.watcher = this.watcher;
    v.watched = this.watched;
    return v;
  }

  /** Whether `next`, which starts where this ends, could be the same mapping. */
  joins(next: Vma): boolean {
    return (
      this.end === next.start &&
      this.prot === next.prot &&
      this.maxProt === next.maxProt &&
      this.shared === next.shared &&
      this.pages === next.pages &&
      this.file === next.file &&
      (this.pages === null || next.pageOffset === this.pageOffset + this.pageCount) &&
      this.growsDown === next.growsDown &&
      this.locked === next.locked &&
      this.lockOnFault === next.lockOnFault &&
      this.dontFork === next.dontFork &&
      this.wipeOnFork === next.wipeOnFork &&
      this.dontDump === next.dontDump &&
      this.noReserve === next.noReserve &&
      this.sealed === next.sealed &&
      this.droppable === next.droppable &&
      this.huge === next.huge &&
      this.label === next.label &&
      this.watcher === next.watcher &&
      this.watched === next.watched &&
      this.segment === null &&
      next.segment === null
    );
  }
}
