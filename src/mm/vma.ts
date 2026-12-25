import type { OpenFile } from '../fs/vfs.ts';
import type { PageCache, PageUser } from '../fs/pagecache.ts';
import { PAGE_SIZE } from '../cpu/layout.ts';
import type { AddressSpace } from './address-space.ts';
import type { PageWatcher } from './watch.ts';

export const PROT_READ = 1;
export const PROT_WRITE = 2;
export const PROT_EXEC = 4;
export const PROT_ALL = 7;

/** Where the pages should come from, see mbind(2). There is one node, so it is only kept to be shown. */
export interface MemoryPolicy {
  readonly mode: number;
  readonly nodes: number;
}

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
  /** madvise(MADV_RANDOM / SEQUENTIAL): 1 or 2. */
  order = 0;
  /** Label in /proc/PID/maps: [heap], [stack], [vdso] or [anon:NAME]. */
  label = '';
  policy: MemoryPolicy | null = null;

  // Private mappings get an identity with the first page that is written. Only
  // mappings of the same origin, or without any, can become one.
  origin: object | null = null;
  /** The origin came with fork, and nothing new can join it. */
  inherited = false;
  /** How far memory without a file was moved after it was written, in bytes. */
  moved = 0;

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
  /** The page with the kernel's own functions. */
  get ofKernel(): boolean {
    return this.label === '[vdso]';
  }
  /** Memory that only programs who mapped it can use, see memfd_secret(2). */
  get secret(): boolean {
    return this.pages?.secret === true;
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
    v.order = this.order;
    v.label = this.label;
    v.segment = this.segment;
    v.watcher = this.watcher;
    v.watched = this.watched;
    v.policy = this.policy;
    v.origin = this.origin;
    v.inherited = this.inherited;
    v.moved = this.moved;
    return v;
  }

  /** Whether `next`, which starts where this ends, could be the same mapping. */
  joins(next: Vma): boolean {
    if (this.prot !== next.prot || !this.goesOnAs(next)) return false;
    if (this.origin === null || next.origin === null) return !this.inherited && !next.inherited;
    return this.origin === next.origin;
  }

  /** Whether `next` differs in nothing but access rights and origin. */
  private goesOnAs(next: Vma): boolean {
    return (
      this.end === next.start &&
      this.moved === next.moved &&
      this.policy?.mode === next.policy?.mode &&
      this.policy?.nodes === next.policy?.nodes &&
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
      this.order === next.order &&
      this.label === next.label &&
      this.watcher === next.watcher &&
      this.watched === next.watched &&
      this.segment === null &&
      next.segment === null
    );
  }

  /** A private page is about to be written. A neighbour that could be the same mapping shares its origin. */
  noteWrite(before: Vma | undefined, after: Vma | undefined): void {
    if (after && !after.inherited && after.origin && this.goesOnAs(after)) this.origin = after.origin;
    else this.origin = before && !before.inherited && before.origin && before.goesOnAs(this) ? before.origin : {};
  }
}
