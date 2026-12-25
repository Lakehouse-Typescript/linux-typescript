import {
  ACCESS_EXEC,
  ACCESS_READ,
  ACCESS_WRITE,
  PAGE_MASK,
  PAGE_SHIFT,
  PAGE_SIZE,
  PTE_ACCESSED,
  PTE_DIRTY,
  PTE_EXEC,
  PTE_PRESENT,
  PTE_READ,
  PTE_SOFT1,
  PTE_SOFT2,
  PTE_SOFT3,
  PTE_SOFT4,
  PTE_WRITE,
  TASK_SIZE,
} from '../cpu/layout.ts';
import type { Access } from '../cpu/layout.ts';
import type { Cpu } from '../cpu/types.ts';
import type { PageCache } from '../fs/pagecache.ts';
import { EACCES, EBUSY, EEXIST, EFAULT, EHWPOISON, EINVAL, ENAMETOOLONG, ENOMEM, EPERM, Errno, ETXTBSY, fail } from '../kernel/errno.ts';
import type { UserMemory } from '../kernel/iobuf.ts';
import { fromBytes } from '../lib/bytes.ts';
import { getI64, getU64, setU64 } from '../lib/struct.ts';
import { PageSet } from './page-set.ts';
import type { PhysMem } from './phys.ts';
import { areaOf, isSwapped, PTE_HIDDEN } from './swap.ts';
import { PROT_EXEC, PROT_READ, PROT_WRITE, Vma } from './vma.ts';
import { AnswerNeeded } from '../kernel/talk.ts';
import { FAULT_IS_WRITE, FAULT_MINOR, FAULT_WRITE_PROTECTED, PageNeeded, WATCH_MINOR, WATCH_MISSING, WATCH_WRITES } from './watch.ts';
import type { PageWatcher, Patience, WatchedChange, WatchedFault } from './watch.ts';

/** The frame belongs to a page cache, not to this program alone. */
const PTE_FILE = PTE_SOFT1;
/** Same, for memory without storage behind it (tmpfs, shared anonymous memory). */
const PTE_SHMEM = PTE_SOFT2;
/** The machine's zero frame. It has no use count. */
const PTE_ZERO = PTE_SOFT3;
/** The page may be thrown away unless it was written to since, see MADV_FREE. */
const PTE_LENT = PTE_SOFT4;

export const SIGBUS = 7;
export const SIGSEGV = 11;
export const SEGV_MAPERR = 1;
export const SEGV_ACCERR = 2;
export const BUS_ADRERR = 2;
/** The machine is out of memory and this program has to go. */
export const FAULT_OOM = -1;
/** A watcher in user space has to do something first. `waitsFor` tells more. */
export const FAULT_WATCHED = -2;
/** The page is there. The thread has something else to do before it goes on. */
export const FAULT_LATER = -3;
/** Not an address: the bytes are stored when the system call is over. */
const LATER = -3;

/** Untouched pages between a growing stack and the mapping below it. */
const STACK_GUARD = 256 * PAGE_SIZE;
/** Faults on file mappings map cached neighbours within this window too. */
const AROUND = 16 * PAGE_SIZE;

/** What /proc shows about a page. */
export interface PageInfo {
  frame: number;
  anon: boolean;
  dirty: boolean;
  accessed: boolean;
  /** Free to be thrown away. */
  lent: boolean;
  /** Programs that have it mapped. */
  uses: number;
}

/** What to take when memory has to be given back. */
export interface Eviction {
  /** Number of frames that should become free. */
  most: number;
  /** Take pages even if they were in use a moment ago. */
  force?: boolean;
  /** Only pages that are written to swap, or only others. */
  kind?: 'swapped' | 'dropped';
  /** Pages that this is about. */
  mine?: ((frame: number) => boolean) | undefined;
  /** Asked last, about a page that is as good as gone. */
  wanted?: ((frame: number) => boolean) | undefined;
  /** Where private pages of several programs were seen, by frame and place of the entry. Without it they stay. */
  shared?: Map<number, Map<number, { space: AddressSpace; va: number }>> | undefined;
  /** Who pays for pages that swap had no room for. */
  refused?: Set<number> | undefined;
}

/** What the machine offers to every address space. */
export interface Machine {
  readonly phys: PhysMem;
  readonly cpu: Cpu;
  /** The address space that is loaded into the CPU. */
  activeSpace: AddressSpace | null;
  /** A frame full of zeros that is never freed or written. */
  readonly zeroFrame: number;
  /** Pages that programs could still ask to be filled in (overcommit bookkeeping). */
  committed: number;
  /** Whether `pages` more may be promised. */
  mayCommit(pages: number, space: AddressSpace): boolean;
  realtime(): bigint;
  /**
   * Set while a system call runs that can wait for pages from user space. What
   * it stores into such pages is collected in `late`, or refused with
   * PageNeeded when that is null.
   */
  readonly patience: Patience | null;
  /** About how many mappings a program may have. */
  readonly settings: { readonly maxMapCount: number };
}

export interface MapRequest {
  start: number;
  length: number;
  prot: number;
  maxProt?: number;
  shared?: boolean;
  pages?: PageCache | null;
  file?: Vma['file'];
  pageOffset?: number;
  growsDown?: boolean;
  noReserve?: boolean;
  droppable?: boolean;
  label?: string;
  segment?: Vma['segment'];
}

export const pageDown = (a: number): number => a - (a % PAGE_SIZE);
export const pageUp = (a: number): number => Math.ceil(a / PAGE_SIZE) * PAGE_SIZE;

/** No call takes that much at once. */
const LARGEST_COPY = 2 ** 31;

/** The memory of a program: its mappings, its page table, and the kernel's access to it. */
export class AddressSpace implements UserMemory {
  readonly machine: Machine;
  readonly phys: PhysMem;
  /** Sorted by address, never overlapping. */
  vmas: Vma[] = [];
  private lastHit: Vma | null = null;
  /** There is no gap from `from` up to `base`, where the search for free addresses begins. */
  private full = { base: 0, from: 0 };
  /** Pages that madvise(MADV_GUARD_INSTALL) made off limits, whatever the mapping allows. */
  guards: PageSet | null = null;
  /** Pages that a watcher declared broken, and those it write protected. */
  private poisoned: PageSet | null = null;
  private writeProtected: PageSet | null = null;
  /** What watchers have to hear about. The running system call takes it from here. */
  changes: WatchedChange[] = [];
  /** Physical address of the top page table. */
  readonly root: number;
  private tables = 1;
  users = 1;
  readonly onDestroy: (() => void)[] = [];

  // Set by exec, shown in /proc and changed by prctl(PR_SET_MM).
  codeStart = 0;
  codeEnd = 0;
  dataStart = 0;
  dataEnd = 0;
  brkStart = 0;
  brk = 0;
  stackStart = 0;
  argStart = 0;
  argEnd = 0;
  envStart = 0;
  envEnd = 0;
  vdso = 0;
  auxv = new Uint8Array(0);
  /** New mappings go below this address. */
  mmapBase = TASK_SIZE - 0x10000000;
  exe: Vma['file'] = null;
  /** prctl(PR_SET_DUMPABLE). */
  dumpable = 1;

  /** Resident pages by kind. */
  rssAnon = 0;
  rssFile = 0;
  rssShared = 0;
  /** There can be pages that madvise(MADV_FREE) was called for. */
  lends = false;
  /** Private pages in swap. */
  swapped = 0;
  peakRss = 0;
  peakSize = 0;
  /** Pages in all mappings. */
  totalPages = 0;
  lockedPages = 0;
  dataPages = 0;
  /** mlockall(MCL_FUTURE). */
  lockFuture = false;
  lockFutureOnFault = false;
  minorFaults = 0;
  majorFaults = 0;
  /**
   * The pages that were needed last. One instruction can need four, and it
   * would never get done if they took each other's place.
   */
  private readonly needed = new Float64Array(8).fill(-1);
  private faultCount = 0;

  /** Limits of the owning process, looked up on use. */
  stackLimit: () => number = () => 8 << 20;

  /** Details of the last refused fault. */
  faultSignal = 0;
  faultCode = 0;
  waitsFor: WatchedFault | AnswerNeeded | null = null;

  constructor(machine: Machine) {
    this.machine = machine;
    this.phys = machine.phys;
    this.root = this.phys.alloc() * PAGE_SIZE;
    this.phys.spaces.add(this);
  }

  // -------------------------------------------------------------------------
  // Page table
  // -------------------------------------------------------------------------

  /** Index into phys.u32 of the entry for `va`, or -1 when there is no table for it. */
  private entry(va: number): number {
    const u32 = this.phys.u32;
    const lo = va >>> 0;
    const t1 = u32[(this.root >>> 2) + ((va / 4294967296) | 0)]!;
    if (t1 === 0) return -1;
    const t2 = u32[((t1 & ~PAGE_MASK) >>> 2) + (lo >>> 22)]!;
    if (t2 === 0) return -1;
    return ((t2 & ~PAGE_MASK) >>> 2) + ((lo >>> PAGE_SHIFT) & 1023);
  }

  private makeEntry(va: number): number {
    const u32 = this.phys.u32;
    const lo = va >>> 0;
    const i0 = (this.root >>> 2) + ((va / 4294967296) | 0);
    let t1 = u32[i0]!;
    if (t1 === 0) {
      t1 = u32[i0] = ((this.phys.alloc() << PAGE_SHIFT) | PTE_PRESENT) >>> 0;
      this.tables++;
    }
    const i1 = ((t1 & ~PAGE_MASK) >>> 2) + (lo >>> 22);
    let t2 = u32[i1]!;
    if (t2 === 0) {
      t2 = u32[i1] = ((this.phys.alloc() << PAGE_SHIFT) | PTE_PRESENT) >>> 0;
      this.tables++;
    }
    return ((t2 & ~PAGE_MASK) >>> 2) + ((lo >>> PAGE_SHIFT) & 1023);
  }

  private setEntry(index: number, va: number, value: number): void {
    this.phys.u32[index] = value;
    if (this.machine.activeSpace === this) this.machine.cpu.flushPage(va);
  }

  /**
   * Visit every filled entry in [start, end). `fn` gets the index into
   * phys.u32, and can end the round with true. Returns where to go on.
   */
  private eachEntry(start: number, end: number, fn: (index: number, va: number, value: number) => boolean | void): number {
    const u32 = this.phys.u32;
    let va = start;
    while (va < end) {
      const t1 = u32[(this.root >>> 2) + ((va / 4294967296) | 0)]!;
      if (t1 === 0) {
        va = (Math.floor(va / 4294967296) + 1) * 4294967296;
        continue;
      }
      const t2 = u32[((t1 & ~PAGE_MASK) >>> 2) + ((va >>> 0) >>> 22)]!;
      const tableEnd = (Math.floor(va / 0x400000) + 1) * 0x400000;
      if (t2 === 0) {
        va = tableEnd;
        continue;
      }
      const base = (t2 & ~PAGE_MASK) >>> 2;
      const stop = Math.min(end, tableEnd);
      for (; va < stop; va += PAGE_SIZE) {
        const i = base + (((va >>> 0) >>> PAGE_SHIFT) & 1023);
        const e = u32[i]!;
        if (e !== 0 && fn(i, va, e) === true) return va + PAGE_SIZE;
      }
    }
    return end;
  }

  private flush(start: number, end: number): void {
    if (this.machine.activeSpace !== this) return;
    if (end - start === PAGE_SIZE) this.machine.cpu.flushPage(start);
    else this.machine.cpu.flushRange(start, end);
  }

  /** Keep the counters of /proc/PID/status up to date when an entry appears or goes away. */
  private count(entry: number, by: number): void {
    if (entry & PTE_ZERO) return;
    if (isSwapped(entry)) {
      this.swapped += by;
      return;
    }
    if (entry & PTE_SHMEM) this.rssShared += by;
    else if (entry & PTE_FILE) this.rssFile += by;
    else this.rssAnon += by;
    if (by > 0 && this.rss > this.peakRss) this.peakRss = this.rss;
  }

  get rss(): number {
    return this.rssAnon + this.rssFile + this.rssShared;
  }
  get tableBytes(): number {
    return this.tables * PAGE_SIZE;
  }

  /** Every page the program can reach right now. */
  eachPage(fn: (frame: number, anon: boolean) => void): void {
    this.eachEntry(0, TASK_SIZE, (_i, _va, e) => {
      if (!(e & PTE_ZERO) && !isSwapped(e)) fn(e >>> PAGE_SHIFT, (e & (PTE_FILE | PTE_SHMEM)) === 0);
    });
  }
  tableFrames(): number[] {
    const { u32 } = this.phys;
    const out = [this.root >>> PAGE_SHIFT];
    const filled = (table: number, count: number): number[] => [...u32.subarray(table >>> 2, (table >>> 2) + count)].filter((e) => e !== 0);
    for (const t1 of filled(this.root, TASK_SIZE / 4294967296)) {
      out.push(t1 >>> PAGE_SHIFT);
      for (const t2 of filled((t1 & ~PAGE_MASK) >>> 0, 1024)) out.push(t2 >>> PAGE_SHIFT);
    }
    return out;
  }

  /** Empty an entry and let go of its frame, or its place in swap. */
  private clearEntry(index: number, entry: number): void {
    this.phys.u32[index] = 0;
    this.count(entry, -1);
    if (isSwapped(entry)) this.phys.swap.release(entry);
    else if (!(entry & PTE_ZERO)) this.phys.put(entry >>> PAGE_SHIFT);
  }

  private release(start: number, end: number): void {
    this.eachEntry(start, end, (i, _va, e) => this.clearEntry(i, e));
    this.flush(start, end);
  }

  /** Give back page tables in [start, end), which holds no mapping. */
  private freeTables(start: number, end: number): void {
    const u32 = this.phys.u32;
    const span = 0x400000;
    for (let va = Math.ceil(start / span) * span; va + span <= end; ) {
      const t1 = u32[(this.root >>> 2) + ((va / 4294967296) | 0)]!;
      if (t1 === 0) {
        va = (Math.floor(va / 4294967296) + 1) * 4294967296;
        continue;
      }
      const i1 = ((t1 & ~PAGE_MASK) >>> 2) + ((va >>> 0) >>> 22);
      if (u32[i1] !== 0) {
        this.phys.put(u32[i1]! >>> PAGE_SHIFT);
        u32[i1] = 0;
        this.tables--;
      }
      va += span;
    }
  }

  // -------------------------------------------------------------------------
  // Finding and changing mappings
  // -------------------------------------------------------------------------

  /** Position of the first mapping that ends above `va`. */
  private position(va: number): number {
    const list = this.vmas;
    let lo = 0;
    let hi = list.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (list[mid]!.end <= va) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  }

  find(va: number): Vma | null {
    const last = this.lastHit;
    if (last !== null && va >= last.start && va < last.end) return last;
    const v = this.vmas[this.position(va)];
    if (v === undefined || va < v.start) return null;
    this.lastHit = v;
    return v;
  }

  /** Mappings that touch [start, end). */
  overlapping(start: number, end: number): Vma[] {
    const out: Vma[] = [];
    for (let i = this.position(start); i < this.vmas.length && this.vmas[i]!.start < end; i++) out.push(this.vmas[i]!);
    return out;
  }

  /** True when every byte of [start, end) is mapped. */
  covers(start: number, end: number, writable = false): boolean {
    let at = start;
    for (const v of this.overlapping(start, end)) {
      if (v.start > at || (writable && !(v.prot & PROT_WRITE))) return false;
      at = v.end;
    }
    return at >= end;
  }

  private insert(vma: Vma): void {
    this.vmas.splice(this.position(vma.start), 0, vma);
    vma.attach();
    this.account(vma, 1);
  }

  private remove(vma: Vma): void {
    this.vmas.splice(this.position(vma.start), 1);
    this.full.from = Math.max(this.full.from, Math.min(this.full.base, vma.end));
    if (this.lastHit === vma) this.lastHit = null;
    this.account(vma, -1);
    vma.detach();
  }

  private account(vma: Vma, sign: number): void {
    const n = vma.pageCount * sign;
    this.totalPages += n;
    if (this.totalPages > this.peakSize) this.peakSize = this.totalPages;
    if (vma.locked) this.lockedPages += n;
    if (vma.accounted) {
      this.machine.committed += n;
      if (!vma.growsDown) this.dataPages += n;
    }
  }

  /** Change properties of a mapping with the bookkeeping kept right. */
  private modify(vma: Vma, change: (v: Vma) => void): void {
    this.account(vma, -1);
    change(vma);
    this.account(vma, 1);
  }

  /** Cut the mapping at `at` into two. */
  private split(vma: Vma, at: number): void {
    const upper = vma.slice(at, vma.end);
    this.account(vma, -1);
    vma.end = at;
    this.account(vma, 1);
    this.insert(upper);
  }

  /** Fails when there is no room for `more` mappings in addition. */
  private demandRoom(more: number): void {
    if (this.vmas.length + more > this.machine.settings.maxMapCount) fail(ENOMEM);
  }

  /** Make sure mapping borders exist at both ends, and return the mappings in between. */
  private carve(start: number, end: number, limited = true): Vma[] {
    for (const edge of [start, end]) {
      const v = this.vmas[this.position(edge)];
      if (!v || v.start >= edge || v.end <= edge) continue;
      if (limited) this.demandRoom(1);
      this.split(v, edge);
    }
    return this.overlapping(start, end);
  }

  /** Join neighbours that became equal around [start, end]. */
  private join(start: number, end: number): void {
    let i = Math.max(0, this.position(start) - 1);
    while (i + 1 < this.vmas.length && this.vmas[i]!.start <= end) {
      const a = this.vmas[i]!;
      const b = this.vmas[i + 1]!;
      if (a.joins(b)) {
        const stop = b.end;
        this.remove(b);
        this.account(a, -1);
        a.end = stop;
        a.origin ??= b.origin;
        this.account(a, 1);
      } else {
        i++;
      }
    }
  }

  /** The highest free range of this length below mmapBase, or above it if there is none. */
  findFree(length: number, align = PAGE_SIZE, limit = this.mmapBase, floor = 0x10000): number {
    const usual = limit === this.mmapBase;
    if (usual && this.full.base !== limit) this.full = { base: limit, from: limit };
    let top = usual ? this.full.from : limit;
    let dense = usual;
    for (let i = this.position(top - 1); i >= 0; i--) {
      const v = this.vmas[i];
      if (v !== undefined) {
        if (v.end <= top) {
          const at = Math.floor((top - length) / align) * align;
          if (at >= v.end) return at;
        }
        dense &&= v.end >= top && !v.growsDown;
        if (dense) this.full.from = Math.min(top, v.start);
        // Leave room for a stack to grow.
        top = Math.min(top, v.growsDown ? v.start - STACK_GUARD : v.start);
      }
    }
    const at = Math.floor((top - length) / align) * align;
    if (at >= floor) return at;
    if (limit < TASK_SIZE) return this.findFree(length, align, TASK_SIZE, this.mmapBase);
    return fail(ENOMEM);
  }

  isFree(start: number, end: number): boolean {
    const v = this.vmas[this.position(start)];
    return v === undefined || v.start >= end;
  }

  /** Map [start, start + length), replacing what is there. */
  map(r: MapRequest): Vma {
    const end = r.start + r.length;
    const v = new Vma(this, r.start, end, r.prot);
    v.maxProt = r.maxProt ?? 7;
    v.shared = r.shared ?? false;
    v.pages = r.pages ?? null;
    v.file = r.file ?? null;
    v.pageOffset = r.pageOffset ?? 0;
    v.growsDown = r.growsDown ?? false;
    v.noReserve = r.noReserve ?? false;
    v.droppable = v.wipeOnFork = v.dontDump = r.droppable ?? false;
    v.label = r.label ?? '';
    v.segment = r.segment ?? null;
    if (this.lockFuture && !v.droppable) {
      v.locked = true;
      v.lockOnFault = this.lockFutureOnFault;
    }
    if (v.accounted && !this.machine.mayCommit(v.pageCount, this)) fail(ENOMEM);
    this.unmap(r.start, end);
    this.insert(v);
    this.join(r.start, end);
    const result = this.find(r.start)!;
    if (this.lockFuture && !this.lockFutureOnFault) this.populate(r.start, end, false);
    return result;
  }

  unmap(start: number, end: number): void {
    const first = this.vmas[this.position(start)];
    // Cutting a hole into a mapping makes one more of them.
    if (first && first.start < start && first.end > end) this.demandRoom(1);
    const list = this.carve(start, end, false);
    if (list.length === 0) return;
    if (list.some((v) => v.sealed)) fail(EPERM);
    for (const v of list) {
      this.release(v.start, v.end);
      this.forgetMarks(v.start, v.end);
      if (v.watcher?.hearsUnmaps) this.noteUnmap(v.watcher, v.start, v.end);
      this.remove(v);
    }
    const i = this.position(start);
    this.freeTables(i > 0 ? this.vmas[i - 1]!.end : 0, i < this.vmas.length ? this.vmas[i]!.start : TASK_SIZE);
  }

  private forgetMarks(start: number, end: number): void {
    this.guards?.take(start, end);
    this.poisoned?.take(start, end);
    this.writeProtected?.take(start, end);
  }
  /** Neighbours with the same watcher are one piece for it. */
  private noteUnmap(watcher: PageWatcher, start: number, end: number): void {
    const last = this.changes.at(-1);
    if (last?.kind === 'unmap' && last.watcher === watcher && last.end === start) this.changes.pop();
    else return void this.changes.push({ kind: 'unmap', watcher, start, end });
    this.changes.push({ ...last, end });
  }

  /** Hardware permissions for a protection, without the right to write. */
  private static readable(prot: number): number {
    if (prot === 0) return PTE_HIDDEN;
    let bits = PTE_PRESENT;
    // A page that can be written can be read, the hardware knows nothing else.
    if (prot & (PROT_READ | PROT_WRITE)) bits |= PTE_READ;
    if (prot & PROT_EXEC) bits |= PTE_EXEC;
    return bits;
  }

  protect(start: number, end: number, prot: number): void {
    const list = this.overlapping(start, end);
    let at = start;
    for (const v of list) {
      if (v.start > at) fail(ENOMEM);
      if (v.sealed) fail(EPERM);
      if ((prot & ~v.maxProt) !== 0) fail(EACCES);
      at = v.end;
    }
    if (at < end) fail(ENOMEM);
    let growth = 0;
    for (const v of list) {
      if (!v.shared && !v.noReserve && prot & PROT_WRITE && !(v.prot & PROT_WRITE)) {
        growth += (Math.min(end, v.end) - Math.max(start, v.start)) / PAGE_SIZE;
      }
    }
    if (growth > 0 && !this.machine.mayCommit(growth, this)) fail(ENOMEM);
    // Code that was just written there may run from now on.
    if (prot & PROT_EXEC) this.machine.cpu.syncInstructionCache();
    const base = AddressSpace.readable(prot);
    const u32 = this.phys.u32;
    for (const v of this.carve(start, end)) {
      if (v.prot === prot) continue;
      this.modify(v, () => (v.prot = prot));
      const ownWrite = !v.shared && (prot & PROT_WRITE) !== 0;
      this.eachEntry(v.start, v.end, (i, va, e) => {
        // A page in swap gets its rights when it comes back.
        if (isSwapped(e)) return;
        let next = (e & ~(PTE_PRESENT | PTE_READ | PTE_WRITE | PTE_EXEC | PTE_HIDDEN)) | base;
        // Spare a fault for pages that only this program has.
        if (ownWrite && !(e & (PTE_FILE | PTE_SHMEM | PTE_ZERO)) && this.phys.uses[e >>> PAGE_SHIFT] === 1 && !this.writeProtected?.has(va)) next |= PTE_WRITE;
        u32[i] = next;
      });
      this.flush(v.start, v.end);
    }
    this.join(start, end);
  }

  /** Apply a property change to all mappings in a range. Fails with ENOMEM on holes, after changing the rest. */
  update(start: number, end: number, change: (v: Vma) => void): void {
    const whole = this.covers(start, end);
    for (const v of this.carve(start, end)) this.modify(v, change);
    this.join(start, end);
    if (!whole) fail(ENOMEM);
  }

  /** Move or resize a mapping, see mremap(2). Returns the new address. */
  remap(old: number, oldLength: number, newLength: number, target: number | null, mayMove: boolean, keepOld: boolean): number {
    const v = this.find(old);
    if (!v) return fail(EFAULT);
    if (v.sealed || this.overlapping(old, old + oldLength).some((o) => o.sealed)) fail(EPERM);
    if (oldLength === 0) {
      // A second view of shared memory.
      if (!v.shared) fail(EINVAL);
      if (!mayMove) fail(ENOMEM);
      const at = target ?? this.findFree(newLength);
      this.map({ ...describe(v, old), start: at, length: newLength });
      return at;
    }
    if (target === null && !keepOld && newLength < oldLength && old + newLength <= v.end) {
      if (old + oldLength > TASK_SIZE) fail(EINVAL);
      this.unmap(old + newLength, old + oldLength);
      return old;
    }
    if (old + oldLength > v.end) fail(EFAULT);
    if (target === null && !keepOld) {
      if (newLength === oldLength) return old;
      const grown = old + newLength;
      if (old + oldLength === v.end && grown <= TASK_SIZE && this.isFree(v.end, grown)) {
        const more = (grown - v.end) / PAGE_SIZE;
        if (v.accounted && !this.machine.mayCommit(more, this)) fail(ENOMEM);
        const from = v.end;
        this.account(v, -1);
        v.end = grown;
        this.account(v, 1);
        this.join(old, grown);
        if (v.locked && !v.lockOnFault) this.populate(from, grown, false);
        return old;
      }
      if (!mayMove) fail(ENOMEM);
    }
    // Moving can need three more on the way.
    this.demandRoom(4);
    if (v.accounted && !this.machine.mayCommit(newLength / PAGE_SIZE, this)) fail(ENOMEM);
    const at = target ?? this.findFree(newLength);
    if (target !== null) this.unmap(at, at + newLength);
    if (newLength < oldLength) {
      this.unmap(old + newLength, old + oldLength);
      oldLength = newLength;
    }
    const [source] = this.carve(old, old + oldLength);
    const moved = source!.slice(old, old + oldLength);
    moved.start = at;
    moved.end = at + newLength;
    if (moved.origin !== null && moved.pages === null) moved.moved += at - old;
    const { watcher } = moved;
    if (watcher && !watcher.hearsMoves) {
      moved.watcher = null;
      moved.watched = 0;
      this.writeProtected?.take(old, old + oldLength);
    }
    this.insert(moved);
    const u32 = this.phys.u32;
    this.eachEntry(old, old + oldLength, (i, va, e) => {
      u32[i] = 0;
      u32[this.makeEntry(at + (va - old))] = e;
    });
    for (const set of [this.guards, this.poisoned, this.writeProtected]) set?.move(old, at, oldLength);
    if (watcher?.hearsMoves) this.changes.push({ kind: 'move', watcher, from: old, to: at, length: oldLength });
    this.flush(old, old + oldLength);
    if (keepOld) {
      if (source!.locked) this.modify(source!, (s) => (s.locked = false));
    } else {
      if (watcher?.hearsUnmaps) this.noteUnmap(watcher, old, old + oldLength);
      this.remove(source!);
    }
    this.join(at, at + newLength);
    if (moved.locked && !moved.lockOnFault) this.populate(at + oldLength, at + newLength, false);
    return at;
  }

  /** Forget the content of private pages, and the view of shared ones (MADV_DONTNEED). */
  discard(start: number, end: number): void {
    for (const v of this.overlapping(start, end)) {
      const from = Math.max(v.start, start);
      const to = Math.min(v.end, end);
      this.release(from, to);
      this.poisoned?.take(from, to);
      if (v.pages === null) this.writeProtected?.take(from, to);
    }
  }

  /** The content may go when memory is needed, page by page, until the program writes there again (MADV_FREE). */
  lend(start: number, end: number): void {
    this.lends = true;
    this.eachEntry(start, end, (i, _va, e) => {
      if (isSwapped(e)) this.clearEntry(i, e);
      else if (!(e & (PTE_FILE | PTE_SHMEM | PTE_ZERO))) this.phys.u32[i] = ((e & ~(PTE_DIRTY | PTE_ACCESSED)) | PTE_LENT) >>> 0;
    });
    this.flush(start, end);
  }

  /** Throw away up to `most` pages of a droppable mapping. Returns how many went. */
  dropPages(v: Vma, most: number, wanted?: (frame: number) => boolean): number {
    let n = 0;
    if (most <= 0) return n;
    this.eachEntry(v.start, v.end, (_i, va, e) => {
      if (e & PTE_ZERO || isSwapped(e) || (wanted && !wanted(e >>> PAGE_SHIFT))) return false;
      this.release(va, va + PAGE_SIZE);
      return ++n >= most;
    });
    return n;
  }

  /** madvise(MADV_GUARD_INSTALL): the content goes, and every access is an error. */
  guard(start: number, end: number): void {
    this.release(start, end);
    this.forgetMarks(start, end);
    (this.guards ??= new PageSet()).add(start, end);
  }
  unguard(start: number, end: number): void {
    this.guards?.take(start, end);
    if (this.guards?.empty) this.guards = null;
  }

  /** Bring pages in ahead of their use. Problems are ignored unless `strict`. */
  populate(start: number, end: number, strict: boolean, write?: boolean): void {
    for (const v of this.overlapping(start, end)) {
      if (v.prot === 0 && !strict) continue;
      const store = write ?? (!v.shared && (v.prot & PROT_WRITE) !== 0);
      const access = store ? ACCESS_WRITE : v.prot & (PROT_READ | PROT_WRITE) ? ACCESS_READ : ACCESS_EXEC;
      const need = store ? PTE_WRITE | PTE_PRESENT : PTE_PRESENT;
      for (let va = Math.max(start, v.start); va < Math.min(end, v.end); va += PAGE_SIZE) {
        const i = this.entry(va);
        if (i >= 0 && (this.phys.u32[i]! & need) === need) continue;
        if (!this.fault(va, access)) {
          if (!strict) break;
          if (this.faultSignal === FAULT_WATCHED) this.demandPage();
          fail(this.faultSignal === FAULT_OOM ? ENOMEM : this.poisoned?.has(va) ? EHWPOISON : EFAULT);
        }
      }
    }
  }

  /** Whether the page is in memory, for mincore(2). */
  resident(va: number): boolean {
    const i = this.entry(va);
    const e = i < 0 ? 0 : this.phys.u32[i]!;
    if (e !== 0) return !isSwapped(e);
    const v = this.find(va);
    return v?.pages?.peek(v.objectPage(va)) !== undefined;
  }
  /** Whether there is something at `va`, in memory or in swap. */
  filled(va: number): boolean {
    const i = this.entry(va);
    if (i >= 0 && this.phys.u32[i] !== 0) return true;
    const v = this.find(va);
    return v?.pages?.has(v.objectPage(va)) === true;
  }

  /** The entry for /proc/PID/pagemap and smaps: what kind of page is at `va`. */
  inspect(va: number): PageInfo | null {
    const i = this.entry(va);
    return i < 0 ? null : this.describe(this.phys.u32[i]!);
  }
  /** The same for all pages of a range, or the entry of a page in swap. */
  inspectAll(start: number, end: number, fn: (page: PageInfo | null, swapped: number) => void): void {
    this.eachEntry(start, end, (_i, _va, e) => fn(this.describe(e), isSwapped(e) ? e : 0));
  }
  private describe(e: number): PageInfo | null {
    if (e === 0 || e & PTE_ZERO || isSwapped(e)) return null;
    const frame = e >>> PAGE_SHIFT;
    const fromFile = (e & (PTE_FILE | PTE_SHMEM)) !== 0;
    return {
      frame,
      anon: !fromFile,
      dirty: (e & PTE_DIRTY) !== 0,
      accessed: (e & PTE_ACCESSED) !== 0,
      lent: (e & (PTE_LENT | PTE_DIRTY)) === PTE_LENT,
      uses: this.phys.uses[frame]! - (fromFile ? 1 : 0),
    };
  }

  /** The entry of a private page that is in swap, or 0. */
  inspectSwapped(va: number): number {
    const i = this.entry(va);
    const e = i < 0 ? 0 : this.phys.u32[i]!;
    return isSwapped(e) ? e : 0;
  }

  /** What else /proc/PID/pagemap shows: a page of zeros that everybody shares, guards, and what a watcher did. */
  marks(va: number): { zero: boolean; guarded: boolean; poisoned: boolean; writeProtected: boolean } {
    const i = this.entry(va);
    const zero = i >= 0 && (this.phys.u32[i]! & PTE_ZERO) !== 0;
    const [guarded, poisoned, writeProtected] = [this.guards, this.poisoned, this.writeProtected].map((set) => set?.has(va) ?? false) as [boolean, boolean, boolean];
    return { zero, guarded, poisoned, writeProtected };
  }

  // -------------------------------------------------------------------------
  // Watchers in user space, see userfaultfd(2)
  // -------------------------------------------------------------------------

  /** Report faults of the kinds in `mode` to `watcher` from now on. Mappings that do so already stay as they are. */
  watch(start: number, end: number, watcher: PageWatcher, mode: number): void {
    for (const v of this.overlapping(start, end)) {
      if (v.watcher === watcher && (v.watched & mode) === mode) continue;
      for (const part of this.carve(Math.max(start, v.start), Math.min(end, v.end))) {
        part.watcher = watcher;
        part.watched = mode;
        if (!(mode & WATCH_WRITES)) this.writeProtected?.take(part.start, part.end);
      }
    }
    this.join(start, end);
  }
  unwatch(start: number, end: number, watcher: PageWatcher): void {
    if (!this.overlapping(start, end).some((v) => v.watcher === watcher)) return;
    for (const v of this.carve(start, end)) {
      if (v.watcher !== watcher) continue;
      v.watcher = null;
      v.watched = 0;
      this.writeProtected?.take(v.start, v.end);
    }
    this.join(start, end);
  }

  /** What to tell the watcher of a mapping about an access (FAULT_…), or -1 when it is none of its business. */
  private watchedFault(vma: Vma, page: number, write: boolean): number {
    const mode = vma.watched;
    const i = this.entry(page);
    if (i < 0 || this.phys.u32[i] === 0) {
      const cache = vma.pages;
      const index = vma.objectPage(page);
      if (cache && index * PAGE_SIZE >= cache.inode.size) return -1;
      const known = cache?.has(index) === true;
      if (mode & WATCH_MISSING && !known) return write ? FAULT_IS_WRITE : 0;
      if (mode & WATCH_MINOR && known) return FAULT_MINOR | (write ? FAULT_IS_WRITE : 0);
    }
    if (!write || !(mode & WATCH_WRITES) || !this.writeProtected?.has(page)) return -1;
    if (!vma.watcher!.liftsAlone) return FAULT_WRITE_PROTECTED | FAULT_IS_WRITE;
    this.writeProtected.delete(page);
    return -1;
  }

  /** Whether an entry or a mark stands in the way of a new page. */
  private occupied(page: number, marksToo: boolean): boolean {
    const i = this.entry(page);
    if (i >= 0 && this.phys.u32[i] !== 0) return true;
    return marksToo && [this.guards, this.poisoned, this.writeProtected].some((set) => set?.has(page));
  }
  /** Entry bits of a page that a watcher puts in place. */
  private placed(vma: Vma, page: number, writable: boolean, protect: boolean): number {
    this.forgetMarks(page, page + PAGE_SIZE);
    if (protect) (this.writeProtected ??= new PageSet()).add(page);
    return AddressSpace.readable(vma.prot) | PTE_ACCESSED | (writable && !protect && vma.prot & PROT_WRITE ? PTE_WRITE : 0);
  }

  /** Give the program a page with this content, or with zeros. */
  provide(vma: Vma, page: number, content: Uint8Array | null, protect: boolean): void {
    const { phys } = this;
    const cache = vma.shared ? vma.pages : null;
    if (cache) {
      const index = vma.objectPage(page);
      if (index * PAGE_SIZE >= cache.inode.size) fail(EFAULT);
      if (cache.has(index) || this.occupied(page, content === null)) fail(EEXIST);
      cache.inode.prepareWrite(index * PAGE_SIZE, PAGE_SIZE);
      const frame = cache.fresh(index);
      if (content) phys.u8.set(content, frame * PAGE_SIZE);
      phys.get(frame);
      this.fill(this.makeEntry(page), page, frame, this.placed(vma, page, true, protect) | PTE_SHMEM | PTE_DIRTY);
      return;
    }
    if (this.occupied(page, content === null)) fail(EEXIST);
    if (!content) {
      this.setEntry(this.makeEntry(page), page, ((this.machine.zeroFrame << PAGE_SHIFT) | this.placed(vma, page, false, protect) | PTE_ZERO) >>> 0);
      return;
    }
    this.noteWrite(vma);
    const frame = phys.alloc(false);
    phys.u8.set(content, frame * PAGE_SIZE);
    this.fill(this.makeEntry(page), page, frame, this.placed(vma, page, true, protect) | PTE_DIRTY);
  }

  /** Let the program see a page that the object has already. */
  reveal(vma: Vma, page: number, protect: boolean): void {
    const cache = vma.pages!;
    const index = vma.objectPage(page);
    if (!cache.has(index)) fail(EFAULT);
    if (this.occupied(page, false)) fail(EEXIST);
    const frame = cache.load(index);
    this.phys.get(frame);
    this.fill(this.makeEntry(page), page, frame, this.placed(vma, page, vma.shared, protect) | PTE_SHMEM);
  }

  /** Every access to the page is an error from now on. */
  poison(page: number): void {
    if (this.occupied(page, true)) fail(EEXIST);
    (this.poisoned ??= new PageSet()).add(page);
  }

  /** Take a page away from one private mapping and give it to another. False when there is none at `from`. */
  transplant(from: number, vma: Vma, page: number): boolean {
    if (this.occupied(page, false)) fail(EEXIST);
    if (this.occupied(page, true)) fail(EBUSY);
    const i = this.entry(from);
    const e = i < 0 ? 0 : this.phys.u32[i]!;
    if (e === 0) return false;
    // A page that a fork made read-only may still have other users. The next store sorts that out.
    const own = isSwapped(e) ? this.phys.swap.usersOf(e) === 1 : !(e & (PTE_FILE | PTE_SHMEM)) && this.phys.uses[e >>> PAGE_SHIFT] === 1 && ((e & PTE_WRITE) !== 0 || this.writeProtected?.has(from));
    if (!(e & PTE_ZERO) && !own) fail(EBUSY);
    this.setEntry(i, from, 0);
    this.forgetMarks(from, from + PAGE_SIZE);
    this.setEntry(this.makeEntry(page), page, e);
    return true;
  }

  /** Report the next store to these pages. Untouched private memory is left out unless `untouchedToo`. */
  protectWrites(start: number, end: number, untouchedToo: boolean): void {
    const set = (this.writeProtected ??= new PageSet());
    for (const v of this.overlapping(start, end)) {
      const from = Math.max(v.start, start);
      const to = Math.min(v.end, end);
      if (untouchedToo || v.pages) {
        set.add(from, to);
        for (const others of [this.guards, this.poisoned]) for (const va of others?.addresses(from, to) ?? []) set.delete(va);
      }
      this.eachEntry(from, to, (i, va, e) => {
        set.add(va);
        if (!isSwapped(e)) this.phys.u32[i] = (e & ~PTE_WRITE) >>> 0;
      });
    }
    this.flush(start, end);
  }
  permitWrites(start: number, end: number): void {
    this.writeProtected?.take(start, end);
  }

  // -------------------------------------------------------------------------
  // Page faults
  // -------------------------------------------------------------------------

  /** Make `va` usable. Returns false, with faultSignal and faultCode set, when the access is an error. */
  fault(va: number, access: Access): boolean {
    if (!(va >= 0 && va < TASK_SIZE)) return this.refuse(SIGSEGV, SEGV_MAPERR);
    const vma = this.find(va) ?? this.growStack(va);
    if (!vma) return this.refuse(SIGSEGV, SEGV_MAPERR);
    const need = access === ACCESS_WRITE ? PROT_WRITE : access === ACCESS_EXEC ? PROT_EXEC : PROT_READ | PROT_WRITE;
    if ((vma.prot & need) === 0) return this.refuse(SIGSEGV, SEGV_ACCERR);
    if (this.guards?.has(va)) return this.refuse(SIGSEGV, SEGV_MAPERR);
    if (this.poisoned?.has(va)) return this.refuse(SIGBUS, BUS_ADRERR);
    if (vma.watcher) {
      const flags = this.watchedFault(vma, pageDown(va), access === ACCESS_WRITE);
      if (flags >= 0) {
        if (vma.watcher.onlySignals) return this.refuse(SIGBUS, BUS_ADRERR);
        this.waitsFor = { watcher: vma.watcher, address: va, flags };
        return this.refuse(FAULT_WATCHED, 0);
      }
    }
    const major = this.majorFaults;
    this.needed[this.faultCount++ % this.needed.length] = pageDown(va);
    try {
      this.resolve(vma, pageDown(va), access === ACCESS_WRITE);
      if (this.majorFaults === major) this.minorFaults++;
      return true;
    } catch (e) {
      if (e instanceof AnswerNeeded) {
        this.waitsFor = e;
        return this.refuse(FAULT_WATCHED, 0);
      }
      if (!(e instanceof Errno)) throw e;
      return e.errno === ENOMEM ? this.refuse(FAULT_OOM, 0) : this.refuse(SIGBUS, BUS_ADRERR);
    }
  }

  private refuse(signal: number, code: number): false {
    this.faultSignal = signal;
    this.faultCode = code;
    return false;
  }

  private growStack(va: number): Vma | null {
    const v = this.vmas[this.position(va)];
    if (!v || !v.growsDown || va >= v.start) return null;
    const start = pageDown(va);
    if (v.end - start > this.stackLimit()) return null;
    const below = this.vmas[this.position(va) - 1];
    if (below && below.end + (below.growsDown || below.prot === 0 ? 0 : STACK_GUARD) > start) return null;
    const more = (v.start - start) / PAGE_SIZE;
    if (!this.machine.mayCommit(more, this)) return null;
    this.account(v, -1);
    v.pageOffset -= more;
    v.start = start;
    this.account(v, 1);
    return v;
  }

  private resolve(vma: Vma, page: number, write: boolean): void {
    const i = this.makeEntry(page);
    let e = this.phys.u32[i]!;
    if (isSwapped(e)) e = this.comeBack(vma, page, i, e);
    if (e !== 0) {
      if (write && !(e & PTE_WRITE)) this.makeWritable(vma, page, i, e);
      else this.setEntry(i, page, e | PTE_ACCESSED);
      return;
    }
    const base = AddressSpace.readable(vma.prot) | PTE_ACCESSED;
    const { phys } = this;
    if (write) this.noteWrite(vma);
    if (vma.pages === null) {
      if (write) this.fill(i, page, phys.alloc(), base | PTE_WRITE | PTE_DIRTY);
      else this.setEntry(i, page, ((this.machine.zeroFrame << PAGE_SHIFT) | base | PTE_ZERO) >>> 0);
      return;
    }
    const cache = vma.pages;
    const index = vma.objectPage(page);
    if (index < 0 || index * PAGE_SIZE >= cache.inode.size) fail(EFAULT);
    if (cache.isSwapped(index) || (cache.peek(index) === undefined && !cache.permanent)) this.majorFaults++;
    if (cache.marks?.has(index)) cache.inode.passMark(index);
    if (write && !vma.shared) {
      const source = cache.load(index, vma.order);
      phys.get(source); // the allocation below may shrink the cache
      try {
        const copy = phys.alloc(false);
        phys.u8.copyWithin(copy * PAGE_SIZE, source * PAGE_SIZE, (source + 1) * PAGE_SIZE);
        this.fill(i, page, copy, base | PTE_WRITE | PTE_DIRTY);
      } finally {
        phys.put(source);
      }
      return;
    }
    const kind = cache.permanent ? PTE_SHMEM : PTE_FILE;
    const direct = write || (vma.shared && cache.permanent && (vma.prot & PROT_WRITE) !== 0 && !this.writeProtected?.has(page));
    const frame = cache.load(index, vma.order);
    phys.get(frame);
    if (write) {
      try {
        this.announceStore(vma, index);
      } catch (e) {
        phys.put(frame);
        throw e;
      }
    }
    this.fill(i, page, frame, base | kind | (direct ? PTE_WRITE : 0) | (write ? PTE_DIRTY : 0));
    if (!write && !(vma.watched & (WATCH_WRITES | WATCH_MINOR))) this.mapAround(vma, page, base | kind | (direct ? PTE_WRITE : 0));
  }

  private noteWrite(vma: Vma): void {
    if (vma.origin !== null || vma.shared) return;
    const i = this.position(vma.start);
    vma.noteWrite(this.vmas[i - 1], this.vmas[i + 1]);
  }

  private fill(index: number, va: number, frame: number, bits: number): void {
    const e = ((frame << PAGE_SHIFT) | bits) >>> 0;
    this.setEntry(index, va, e);
    this.count(e, 1);
  }

  /** Pages of the file that are in memory anyway are mapped along, which saves most faults of a program start. */
  private mapAround(vma: Vma, page: number, bits: number): void {
    const cache = vma.pages!;
    const { phys } = this;
    const from = Math.max(vma.start, page - (page % AROUND));
    const to = Math.min(vma.end, from + AROUND);
    const lastPage = Math.ceil(cache.inode.size / PAGE_SIZE);
    for (let va = from; va < to; va += PAGE_SIZE) {
      if (va === page) continue;
      const index = vma.objectPage(va);
      if (index >= lastPage) break;
      const frame = cache.peek(index);
      if (frame === undefined || cache.marks?.has(index)) continue;
      const i = this.makeEntry(va);
      if (phys.u32[i] !== 0) continue;
      phys.get(frame);
      const e = ((frame << PAGE_SHIFT) | (bits & ~PTE_ACCESSED)) >>> 0;
      phys.u32[i] = e;
      this.count(e, 1);
    }
  }

  /** The program is about to change a page of a file through a shared mapping. */
  private announceStore(vma: Vma, index: number): void {
    const cache = vma.pages!;
    const { inode } = cache;
    if (inode.swapping) fail(ETXTBSY);
    if (!cache.permanent) {
      const at = index * PAGE_SIZE;
      inode.prepareWrite(at, Math.min(PAGE_SIZE, inode.size - at));
      cache.markDirty(index);
    }
    inode.mtime = inode.ctime = this.machine.realtime();
    inode.markDirty();
  }

  private makeWritable(vma: Vma, page: number, index: number, e: number): void {
    const { phys } = this;
    if (vma.shared) {
      this.announceStore(vma, vma.objectPage(page));
      this.setEntry(index, page, e | PTE_WRITE | PTE_DIRTY | PTE_ACCESSED);
      return;
    }
    const frame = e >>> PAGE_SHIFT;
    if (!(e & (PTE_FILE | PTE_SHMEM | PTE_ZERO)) && phys.uses[frame] === 1) {
      this.setEntry(index, page, e | PTE_WRITE | PTE_DIRTY | PTE_ACCESSED);
      return;
    }
    this.noteWrite(vma);
    let copy: number;
    if (e & PTE_ZERO) {
      copy = phys.alloc();
    } else {
      phys.get(frame); // the allocation may take the page away
      try {
        copy = phys.alloc(false);
        phys.u8.copyWithin(copy * PAGE_SIZE, frame * PAGE_SIZE, (frame + 1) * PAGE_SIZE);
      } finally {
        phys.put(frame);
      }
    }
    const now = phys.u32[index]!;
    if (now !== 0) this.clearEntry(index, now);
    this.fill(index, page, copy, AddressSpace.readable(vma.prot) | PTE_ACCESSED | PTE_WRITE | PTE_DIRTY);
  }

  // -------------------------------------------------------------------------
  // Giving memory back
  // -------------------------------------------------------------------------

  /** Read a private page from swap. Returns its new entry, which cannot be written to yet. */
  private comeBack(vma: Vma, page: number, index: number, e: number): number {
    const { phys } = this;
    const frame = phys.alloc(false, phys.swap.payerOf(e));
    try {
      phys.swap.read(e, phys.page(frame));
    } catch (x) {
      phys.put(frame);
      throw x;
    }
    this.clearEntry(index, e);
    this.fill(index, page, frame, AddressSpace.readable(vma.prot));
    this.majorFaults++;
    return phys.u32[index]!;
  }
  /** Read back everything that is in one area of swap. */
  returnFrom(area: number): void {
    for (const v of this.vmas) {
      this.eachEntry(v.start, v.end, (i, va, e) => {
        if (isSwapped(e) && areaOf(e) === area) this.comeBack(v, va, i, e);
      });
    }
  }
  /** Have the pages of a range in memory, see MADV_WILLNEED. */
  expectSwapped(start: number, end: number): void {
    for (const v of this.overlapping(start, end)) {
      const [from, to] = [Math.max(v.start, start), Math.min(v.end, end)];
      this.eachEntry(from, to, (i, va, e) => {
        if (isSwapped(e)) this.comeBack(v, va, i, e);
      });
      v.pages?.expectSwapped(v.objectPage(from), v.objectPage(to));
    }
  }
  /** Count these pages as unused, see MADV_COLD. */
  cool(start: number, end: number): void {
    this.eachEntry(start, end, (i, _va, e) => {
      if (!isSwapped(e)) this.phys.u32[i] = (e & ~PTE_ACCESSED) >>> 0;
    });
    this.flush(start, end);
  }

  /**
   * Take pages away that were not used since the last time, and forget about
   * the use of the others. `at` is where it stopped, `end` if it got through.
   */
  evict(start: number, end: number, how: Eviction): { freed: number; at: number } {
    const { u32, uses, swap } = this.phys;
    const mayStore = how.kind !== 'dropped' && swap.open;
    let freed = 0;
    for (const v of this.overlapping(start, end)) {
      if (v.locked) continue;
      const some = mayStore || (how.kind !== 'swapped' && (v.droppable || this.lends || (v.pages !== null && !v.pages.permanent)));
      if (!some) continue;
      const from = Math.max(v.start, start);
      let changed = false;
      const at = this.eachEntry(from, Math.min(v.end, end), (i, va, e) => {
        if (e & PTE_ZERO || isSwapped(e)) return false;
        const inFile = (e & (PTE_FILE | PTE_SHMEM)) !== 0;
        const lent = (e & (PTE_LENT | PTE_DIRTY)) === PTE_LENT;
        const stored = inFile ? v.pages!.permanent : !v.droppable && !lent;
        if (stored ? !mayStore || (inFile && !v.pages!.swappable) : how.kind === 'swapped') return false;
        // Whoever watches would hear about pages that were never gone.
        if (inFile && v.watcher) return false;
        const frame = e >>> PAGE_SHIFT;
        if (how.mine && !how.mine(frame)) return false;
        const payer = this.phys.payers[frame]!;
        if (stored && how.refused?.has(payer)) return false;
        // Asked for by one program, so it is not for others to suffer.
        if (how.force && inFile && uses[frame]! > 2) return false;
        if (!how.force && !lent) {
          if (e & PTE_ACCESSED) {
            u32[i] = (e & ~PTE_ACCESSED) >>> 0;
            changed = true;
            return false;
          }
          if (this.needed.includes(va)) return false;
        }
        if (inFile) {
          this.clearEntry(i, e);
          changed = true;
          // The last mapping that lets go frees the page.
          if (v.pages!.giveUp(v.objectPage(va), how.wanted)) freed++;
          return freed >= how.most;
        }
        if (uses[frame]! > 1) {
          // Programs share it since a fork. It can go once all of them were found.
          if (!how.shared) return false;
          let seen = how.shared.get(frame);
          if (!seen) how.shared.set(frame, (seen = new Map()));
          seen.set(i, { space: this, va });
          if (seen.size < uses[frame]!) return false;
          how.shared.delete(frame);
          if (!this.evictShared(frame, seen, how)) return false;
        } else {
          if (how.wanted && !how.wanted(frame)) return false;
          const entry = stored ? swap.store(this.phys.page(frame), payer) : 0;
          if (stored && entry === 0) {
            how.refused?.add(payer);
            return false;
          }
          this.replaceEntry(i, entry);
        }
        changed = true;
        return ++freed >= how.most;
      });
      if (changed) this.flush(from, at);
      if (freed >= how.most) return { freed, at };
    }
    return { freed, at: end };
  }

  private evictShared(frame: number, places: Map<number, { space: AddressSpace; va: number }>, how: Eviction): boolean {
    const { u32, swap } = this.phys;
    if (how.wanted && !how.wanted(frame)) return false;
    const lent = [...places.keys()].every((i) => (u32[i]! & (PTE_LENT | PTE_DIRTY)) === PTE_LENT);
    const entry = lent ? 0 : swap.store(this.phys.page(frame), this.phys.payers[frame]!);
    if (entry === 0 && !lent) return false;
    let first = true;
    for (const [i, { space, va }] of places) {
      if (entry !== 0 && !first) swap.share(entry);
      first = false;
      space.replaceEntry(i, entry);
      space.flush(va, va + PAGE_SIZE);
    }
    return true;
  }
  /** The page goes, and the entry says where to find it, if anywhere. */
  private replaceEntry(index: number, entry: number): void {
    const { u32 } = this.phys;
    this.clearEntry(index, u32[index]!);
    if (entry === 0) return;
    u32[index] = entry;
    this.count(entry, 1);
  }

  /** The object behind a mapping takes a page away (truncate), or wants to hear about the next store (write-back). */
  dropObjectPage(vma: Vma, va: number, index: number, onlyWrite: boolean): void {
    const i = this.entry(va);
    if (i < 0) return;
    const e = this.phys.u32[i]!;
    if (!(e & (PTE_FILE | PTE_SHMEM))) return;
    if (onlyWrite) {
      if (e & PTE_WRITE) this.setEntry(i, va, (e & ~(PTE_WRITE | PTE_DIRTY)) >>> 0);
    } else {
      this.clearEntry(i, e);
      if (this.machine.activeSpace === this) this.machine.cpu.flushPage(va);
    }
  }

  // -------------------------------------------------------------------------
  // Life of the whole address space
  // -------------------------------------------------------------------------

  /** A copy for a new process. Private pages are shared until one side writes. */
  fork(): AddressSpace {
    const child = new AddressSpace(this.machine);
    const fields = [
      'codeStart', 'codeEnd', 'dataStart', 'dataEnd', 'brkStart', 'brk', 'stackStart', 'argStart', 'argEnd',
      'envStart', 'envEnd', 'vdso', 'auxv', 'mmapBase', 'dumpable', 'stackLimit',
    ] as const;
    for (const f of fields) (child as unknown as Record<string, unknown>)[f] = this[f];
    child.exe = this.exe?.hold() ?? null;
    child.lends = this.lends;
    child.guards = this.guards?.copy() ?? null;
    child.poisoned = this.poisoned?.copy() ?? null;
    const watchers = new Map<PageWatcher, PageWatcher | null>();
    let promised = 0;
    for (const v of this.vmas) if (v.accounted && !v.dontFork) promised += v.pageCount;
    if (!this.machine.mayCommit(promised, this)) {
      child.destroy();
      fail(ENOMEM);
    }
    const { u32, uses } = this.phys;
    try {
      for (const v of this.vmas) {
        if (v.dontFork) continue;
        const copy = v.slice(v.start, v.end, child);
        copy.locked = copy.lockOnFault = false;
        if (v.origin !== null) {
          copy.origin = {};
          copy.inherited = true;
        }
        if (v.watcher) {
          if (!watchers.has(v.watcher)) watchers.set(v.watcher, v.watcher.forChild(child));
          copy.watcher = watchers.get(v.watcher)!;
          if (!copy.watcher) copy.watched = 0;
        }
        child.vmas.push(copy);
        copy.attach();
        child.account(copy, 1);
        if (v.wipeOnFork) child.forgetMarks(v.start, v.end);
        if (copy.watcher && !v.wipeOnFork) for (const va of this.writeProtected?.addresses(v.start, v.end) ?? []) (child.writeProtected ??= new PageSet()).add(va);
        if (v.shared || v.wipeOnFork) continue;
        this.eachEntry(v.start, v.end, (i, va, before) => {
          // Pages of files and zeros are found again by a fault.
          if (before & (PTE_FILE | PTE_SHMEM | PTE_ZERO)) return;
          const to = child.makeEntry(va);
          // Making room for a table can move the page to swap.
          const e = u32[i]!;
          if (isSwapped(e)) {
            this.phys.swap.share(e);
            u32[to] = e;
            child.count(e, 1);
            return;
          }
          const shared = (e & ~PTE_WRITE) >>> 0;
          u32[i] = shared;
          u32[to] = shared;
          uses[shared >>> PAGE_SHIFT]!++;
          child.count(shared, 1);
        });
      }
    } catch (e) {
      child.destroy();
      throw e;
    } finally {
      if (this.machine.activeSpace === this) this.machine.cpu.flushAll();
    }
    for (const [watcher, copy] of watchers) if (copy) this.changes.push({ kind: 'fork', watcher, child: copy });
    return child;
  }

  hold(): this {
    this.users++;
    return this;
  }
  /** One thread less uses it. The last one frees everything. */
  drop(): void {
    if (--this.users === 0) this.destroy();
  }

  private destroy(): void {
    this.phys.spaces.delete(this);
    for (const fn of this.onDestroy) fn();
    const { u32 } = this.phys;
    if (this.machine.activeSpace === this) {
      this.machine.activeSpace = null;
      this.machine.cpu.flushAll();
    }
    for (const v of this.vmas) {
      this.eachEntry(v.start, v.end, (i, _va, e) => this.clearEntry(i, e));
      this.account(v, -1);
      v.detach();
    }
    this.vmas = [];
    this.lastHit = null;
    for (let i0 = 0; i0 < 64; i0++) {
      const t1 = u32[(this.root >>> 2) + i0]!;
      if (t1 === 0) continue;
      const base = (t1 & ~PAGE_MASK) >>> 2;
      for (let i1 = 0; i1 < 1024; i1++) if (u32[base + i1] !== 0) this.phys.put(u32[base + i1]! >>> PAGE_SHIFT);
      this.phys.put(t1 >>> PAGE_SHIFT);
    }
    this.phys.put(this.root / PAGE_SIZE);
    this.exe?.drop();
    this.exe = null;
  }

  // -------------------------------------------------------------------------
  // The kernel reads and writes the program's memory
  // -------------------------------------------------------------------------

  /** Physical address behind `va`, or -1 when the program itself could not access it that way. LATER only for stores. */
  private locate(va: number, write: boolean, mayWait = true): number {
    const need = write ? PTE_PRESENT | PTE_WRITE : PTE_PRESENT | PTE_READ;
    const mark = write ? PTE_ACCESSED | PTE_DIRTY : PTE_ACCESSED;
    for (let round = 0; round < 3; round++) {
      if (!(va >= 0 && va < TASK_SIZE)) return -1;
      const i = this.entry(va);
      if (i >= 0) {
        const e = this.phys.u32[i]!;
        if ((e & need) === need) {
          if ((e & mark) !== mark) this.phys.u32[i] = e | mark;
          return ((e & ~PAGE_MASK) >>> 0) + ((va >>> 0) & PAGE_MASK);
        }
      }
      if (!this.fault(va, write ? ACCESS_WRITE : ACCESS_READ)) return this.faultSignal === FAULT_WATCHED && mayWait ? this.waitForPage(write) : -1;
    }
    return -1;
  }
  /** How much of a range comes before the first secret memory. */
  beforeSecrets(va: number, length: number): number {
    const v = this.overlapping(va, va + length).find((m) => m.secret);
    return v ? Math.max(0, v.start - va) : length;
  }
  /** The frame behind an address, or -1 when the program cannot read there or keeps it secret. */
  frameAt(va: number): number {
    if (this.find(va)?.secret) return -1;
    const p = this.locate(va, false);
    return p < 0 ? -1 : Math.floor(p / PAGE_SIZE);
  }
  /** Only system calls can wait for a page from user space. */
  private waitForPage(write: boolean): number {
    const { patience } = this.machine;
    if (!patience) return -1;
    if (write && patience.late && this.canCome) return LATER;
    this.demandPage();
    return -1;
  }
  /** Whether the kernel may wait for the page at all. */
  private get canCome(): boolean {
    const missing = this.waitsFor!;
    return missing instanceof AnswerNeeded || missing.watcher.servesKernel;
  }
  /** Stop here until the page is there, if the kernel may wait for it. */
  private demandPage(): void {
    const missing = this.waitsFor!;
    if (missing instanceof AnswerNeeded) throw missing;
    if (missing.watcher.servesKernel) throw new PageNeeded(missing);
  }
  private storeLater(addr: number, bytes: Uint8Array): void {
    this.machine.patience!.late!.push({ space: this, addr, bytes });
  }
  /** Wait for the pages of a range now, before the call that needs them all has done anything. */
  expect(addr: number, length: number): void {
    if (!this.machine.patience) return;
    for (let va = pageDown(addr); va < addr + length; va += PAGE_SIZE) if (this.locate(va, false) < 0) return;
  }

  private at(va: number, size: number, write: boolean): number {
    // Values that straddle two pages go through a buffer instead, see the callers.
    if (((va >>> 0) & PAGE_MASK) + size > PAGE_SIZE) return -2;
    const p = this.locate(va, write);
    return p >= 0 ? p : p === LATER ? -2 : fail(EFAULT);
  }

  readSome(addr: number, dst: Uint8Array): number {
    const { u8 } = this.phys;
    let done = 0;
    while (done < dst.length) {
      const va = addr + done;
      const n = Math.min(dst.length - done, PAGE_SIZE - ((va >>> 0) & PAGE_MASK));
      const p = this.locate(va, false);
      if (p < 0) break;
      dst.set(u8.subarray(p, p + n), done);
      done += n;
    }
    return done;
  }
  writeSome(addr: number, src: Uint8Array): number {
    const { u8 } = this.phys;
    let done = 0;
    while (done < src.length) {
      const va = addr + done;
      const n = Math.min(src.length - done, PAGE_SIZE - ((va >>> 0) & PAGE_MASK));
      const p = this.locate(va, true);
      if (p >= 0) u8.set(n === src.length ? src : src.subarray(done, done + n), p);
      else if (p === LATER) this.storeLater(va, src.slice(done, done + n));
      else break;
      done += n;
    }
    return done;
  }
  read(addr: number, length: number): Uint8Array {
    if (length < 0 || length > LARGEST_COPY) fail(EFAULT);
    const out = new Uint8Array(length);
    if (this.readSome(addr, out) !== length) fail(EFAULT);
    return out;
  }
  readInto(addr: number, dst: Uint8Array): void {
    if (this.readSome(addr, dst) !== dst.length) fail(EFAULT);
  }
  write(addr: number, data: Uint8Array): void {
    if (this.writeSome(addr, data) !== data.length) fail(EFAULT);
  }
  zero(addr: number, length: number): void {
    for (let done = 0; done < length; ) {
      const va = addr + done;
      const n = Math.min(length - done, PAGE_SIZE - ((va >>> 0) & PAGE_MASK));
      const p = this.locate(va, true);
      if (p >= 0) this.phys.u8.fill(0, p, p + n);
      else if (p === LATER) this.storeLater(va, new Uint8Array(n));
      else fail(EFAULT);
      done += n;
    }
  }

  readU8(a: number): number {
    return this.phys.u8[this.at(a, 1, false)]!;
  }
  readU16(a: number): number {
    const p = this.at(a, 2, false);
    return p < 0 ? new DataView(this.read(a, 2).buffer).getUint16(0, true) : this.phys.view.getUint16(p, true);
  }
  readU32(a: number): number {
    const p = this.at(a, 4, false);
    return p < 0 ? new DataView(this.read(a, 4).buffer).getUint32(0, true) : this.phys.view.getUint32(p, true);
  }
  readI32(a: number): number {
    return this.readU32(a) | 0;
  }
  readI64(a: number): number {
    const p = this.at(a, 8, false);
    return p < 0 ? getI64(new DataView(this.read(a, 8).buffer), 0) : getI64(this.phys.view, p);
  }
  readU64(a: number): number {
    const p = this.at(a, 8, false);
    return p < 0 ? getU64(new DataView(this.read(a, 8).buffer), 0) : getU64(this.phys.view, p);
  }
  readBig(a: number): bigint {
    const p = this.at(a, 8, false);
    return p < 0 ? new DataView(this.read(a, 8).buffer).getBigUint64(0, true) : this.phys.view.getBigUint64(p, true);
  }
  writeU8(a: number, v: number): void {
    const p = this.at(a, 1, true);
    if (p >= 0) this.phys.u8[p] = v;
    else this.write(a, Uint8Array.of(v));
  }
  writeU16(a: number, v: number): void {
    this.write(a, Uint8Array.of(v, v >>> 8));
  }
  writeU32(a: number, v: number): void {
    const p = this.at(a, 4, true);
    if (p >= 0) return this.phys.view.setUint32(p, v, true);
    this.write(a, Uint8Array.of(v, v >>> 8, v >>> 16, v >>> 24));
  }
  writeU64(a: number, v: number | bigint): void {
    const p = this.at(a, 8, true);
    if (p >= 0) return setU64(this.phys.view, p, v);
    const b = new Uint8Array(8);
    setU64(new DataView(b.buffer), 0, v);
    this.write(a, b);
  }
  readString(addr: number, max = 4096, tooLong = ENAMETOOLONG): string {
    const { u8 } = this.phys;
    let out = '';
    for (let done = 0; done < max; ) {
      const va = addr + done;
      const n = Math.min(max - done, PAGE_SIZE - ((va >>> 0) & PAGE_MASK));
      const p = this.locate(va, false);
      if (p < 0) return fail(EFAULT);
      const end = u8.subarray(p, p + n).indexOf(0);
      if (end >= 0) return out + fromBytes(u8, p, p + end);
      out += fromBytes(u8, p, p + n);
      done += n;
    }
    return fail(tooLong);
  }

  /** Access for a debugger: ignores the protection of private mappings, a write makes a private copy. */
  peek(va: number, dst: Uint8Array): number {
    return this.forced(va, dst.length, false, (p, done, n) => dst.set(this.phys.u8.subarray(p, p + n), done));
  }
  poke(va: number, src: Uint8Array): number {
    return this.forced(va, src.length, true, (p, done, n) => {
      this.phys.u8.set(src.subarray(done, done + n), p);
      const frame = p >>> PAGE_SHIFT;
      if (this.machine.cpu.codeFrames[frame] !== 0) this.machine.cpu.dropCode(frame);
    });
  }
  private forced(addr: number, length: number, write: boolean, copy: (phys: number, done: number, n: number) => void): number {
    let done = 0;
    while (done < length) {
      const va = addr + done;
      const n = Math.min(length - done, PAGE_SIZE - ((va >>> 0) & PAGE_MASK));
      const vma = this.find(va);
      if (!vma || vma.label === '[vvar]' || vma.secret) break;
      const need = write ? PROT_WRITE : PROT_READ;
      let p: number;
      if (vma.prot & need) {
        p = this.locate(va, write, false);
      } else {
        if (write && (vma.shared || !(vma.maxProt & PROT_WRITE))) break;
        // Lift the protection for the length of the copy.
        const prot = vma.prot;
        vma.prot |= need | PROT_READ;
        const page = pageDown(va);
        if (vma.watcher && this.watchedFault(vma, page, write) >= 0) {
          vma.prot = prot;
          break;
        }
        try {
          this.resolve(vma, page, write);
          const i = this.entry(va);
          p = ((this.phys.u32[i]! & ~PAGE_MASK) >>> 0) + ((va >>> 0) & PAGE_MASK);
        } catch (e) {
          if (!(e instanceof Errno)) throw e;
          p = -1;
        }
        vma.prot = prot;
        const i = this.entry(va);
        if (i >= 0 && this.phys.u32[i] !== 0) {
          const keep = this.phys.u32[i]! & ~(PTE_PRESENT | PTE_READ | PTE_WRITE | PTE_EXEC | PTE_HIDDEN);
          this.setEntry(i, page, (keep | AddressSpace.readable(prot)) >>> 0);
        }
      }
      if (p < 0) break;
      copy(p, done, n);
      done += n;
    }
    return done;
  }

  /** Identity of the memory behind an address, so that futexes in shared memory meet across processes. */
  shareKey(va: number): string {
    const vma = this.find(va);
    if (vma?.shared && vma.pages) {
      const { inode } = vma.pages;
      return `${inode.sb.dev}:${inode.ino}:${inode.generation}:${vma.objectPage(pageDown(va))}:${va % PAGE_SIZE}`;
    }
    return '';
  }

  /** Charge against RLIMIT_MEMLOCK. */
  wouldLock(start: number, end: number): number {
    let pages = 0;
    for (const v of this.overlapping(start, end)) {
      if (!v.locked) pages += (Math.min(end, v.end) - Math.max(start, v.start)) / PAGE_SIZE;
    }
    return pages;
  }
}

function describe(v: Vma, from: number): Omit<MapRequest, 'start' | 'length'> {
  return {
    prot: v.prot,
    maxProt: v.maxProt,
    shared: v.shared,
    pages: v.pages,
    file: v.file,
    pageOffset: v.objectPage(from),
    growsDown: v.growsDown,
    noReserve: v.noReserve,
    label: v.label,
    segment: v.segment,
  };
}
