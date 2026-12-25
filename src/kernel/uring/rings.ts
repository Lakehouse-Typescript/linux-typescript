/** The memory that programs and the kernel share: two rings and the submission entries. */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { HiddenInode } from '../../fs/anon.ts';
import type { HiddenFs } from '../../fs/anon.ts';
import { PageCache } from '../../fs/pagecache.ts';
import { StructWriter } from '../../lib/struct.ts';
import type { AddressSpace } from '../../mm/address-space.ts';
import type { PhysMem } from '../../mm/phys.ts';
import { EFAULT, Errno, fail } from '../errno.ts';
import type { Kernel } from '../kernel.ts';
import { CQE_F_32, CQE_F_SKIP, SETUP_CQE_MIXED, SETUP_CQE32, SETUP_NO_SQARRAY, SETUP_SQE128, Sqe } from './abi.ts';

export interface Shared {
  readonly size: number;
  get(at: number): number;
  set(at: number, value: number): void;
  read(at: number, length: number): Uint8Array;
  write(at: number, bytes: Uint8Array): void;
}

/** Pages of the kernel. A program sees them at several offsets of the ring's file, `first` names the page of an index. */
class RingPages extends PageCache {
  private readonly most: number;
  private readonly first: (index: number) => number;
  constructor(phys: PhysMem, inode: HiddenInode, count: number, first: (index: number) => number) {
    super(phys, inode, true);
    this.most = count;
    this.first = first;
  }
  private place(index: number): number {
    const i = this.first(index);
    return i < this.most ? i : fail(EFAULT);
  }
  override peek(index: number): number | undefined {
    return super.peek(this.first(index));
  }
  override load(index: number): number {
    return super.fresh(this.place(index));
  }
  override fresh(index: number): number {
    return super.fresh(this.place(index));
  }
}

export class KernelPages implements Shared {
  readonly size: number;
  readonly pages: PageCache;
  private readonly phys: PhysMem;

  constructor(kernel: Kernel, size: number, first: (index: number) => number) {
    this.phys = kernel.phys;
    this.size = Math.ceil(size / PAGE_SIZE) * PAGE_SIZE;
    const inode = new HiddenInode(kernel.filesystems.anonFs as HiddenFs, 0o600, kernel.realtime());
    this.pages = new RingPages(kernel.phys, inode, this.size / PAGE_SIZE, first);
    inode.pages = this.pages;
    // It is mapped far behind its beginning.
    inode.size = 2 ** 40;
    for (let i = 0; i < this.size / PAGE_SIZE; i++) this.pages.fresh(i);
  }
  /** No value crosses a page. */
  private place(at: number): number {
    return this.pages.fresh(Math.floor(at / PAGE_SIZE)) * PAGE_SIZE + (at % PAGE_SIZE);
  }
  get(at: number): number {
    return this.phys.view.getUint32(this.place(at), true);
  }
  set(at: number, value: number): void {
    this.phys.view.setUint32(this.place(at), value, true);
  }
  read(at: number, length: number): Uint8Array {
    const from = this.place(at);
    return this.phys.u8.slice(from, from + length);
  }
  write(at: number, bytes: Uint8Array): void {
    this.phys.u8.set(bytes, this.place(at));
  }
  free(): void {
    this.pages.drop();
  }
}

/** Memory that the program brought along, see IORING_SETUP_NO_MMAP. What it takes away again is lost. */
export class ProgramPages implements Shared {
  readonly size: number;
  readonly space: AddressSpace;
  readonly base: number;
  constructor(space: AddressSpace, base: number, size: number) {
    this.space = space;
    this.base = base;
    this.size = size;
  }
  private static safe<T>(fn: () => T, otherwise: T): T {
    try {
      return fn();
    } catch (e) {
      if (e instanceof Errno) return otherwise;
      throw e;
    }
  }
  get(at: number): number {
    return ProgramPages.safe(() => this.space.readU32(this.base + at), 0);
  }
  set(at: number, value: number): void {
    ProgramPages.safe(() => this.space.writeU32(this.base + at, value), undefined);
  }
  read(at: number, length: number): Uint8Array {
    return ProgramPages.safe(() => this.space.read(this.base + at, length), new Uint8Array(length));
  }
  write(at: number, bytes: Uint8Array): void {
    ProgramPages.safe(() => this.space.write(this.base + at, bytes), undefined);
  }
}

const SQ_HEAD = 0;
const SQ_TAIL = 4;
const CQ_HEAD = 8;
const CQ_TAIL = 0xc;
const SQ_MASK = 0x10;
const CQ_MASK = 0x14;
const SQ_ENTRIES = 0x18;
const CQ_ENTRIES = 0x1c;
const SQ_DROPPED = 0x20;
const SQ_FLAGS = 0x24;
const CQ_FLAGS = 0x28;
const CQ_OVERFLOW = 0x2c;
const CQES = 0x40;

export interface Cqe {
  data: bigint;
  result: number;
  flags: number;
  /** The other half of a large entry. */
  extra: [bigint, bigint] | null;
}

export interface RingShape {
  setup: number;
  sqEntries: number;
  cqEntries: number;
}

export class Rings {
  readonly shape: RingShape;
  readonly sqeSize: number;
  readonly cqeSize: number;
  /** Where the list of entry numbers begins, 0 without one. */
  readonly array: number;
  readonly head: Shared;
  readonly entries: Shared;
  /** Entries taken, and results posted, so far. The program cannot change these. */
  taken = 0;
  posted = 0;

  static sizes(s: RingShape): { array: number; head: number; entries: number } {
    const results = CQES + s.cqEntries * (s.setup & SETUP_CQE32 ? 32 : 16);
    const array = s.setup & SETUP_NO_SQARRAY ? 0 : results;
    return { array, head: array === 0 ? results : array + s.sqEntries * 4, entries: s.sqEntries * (s.setup & SETUP_SQE128 ? 128 : 64) };
  }
  constructor(shape: RingShape, head: Shared, entries: Shared) {
    this.shape = shape;
    this.sqeSize = shape.setup & SETUP_SQE128 ? 128 : 64;
    this.cqeSize = shape.setup & SETUP_CQE32 ? 32 : 16;
    this.array = Rings.sizes(shape).array;
    this.head = head;
    this.entries = entries;
    head.set(SQ_HEAD, 0);
    head.set(SQ_TAIL, 0);
    head.set(CQ_HEAD, 0);
    head.set(CQ_TAIL, 0);
    head.set(SQ_MASK, shape.sqEntries - 1);
    head.set(CQ_MASK, shape.cqEntries - 1);
    head.set(SQ_ENTRIES, shape.sqEntries);
    head.set(CQ_ENTRIES, shape.cqEntries);
    head.set(SQ_FLAGS, 0);
  }

  /** struct io_sqring_offsets and struct io_cqring_offsets. */
  offsets(sqUser = 0, cqUser = 0): Uint8Array {
    const w = new StructWriter(80);
    w.u32(SQ_HEAD).u32(SQ_TAIL).u32(SQ_MASK).u32(SQ_ENTRIES).u32(SQ_FLAGS).u32(SQ_DROPPED).u32(this.array).u32(0).u64(sqUser);
    w.u32(CQ_HEAD).u32(CQ_TAIL).u32(CQ_MASK).u32(CQ_ENTRIES).u32(CQ_OVERFLOW).u32(CQES).u32(CQ_FLAGS).u32(0).u64(cqUser);
    return w.bytes;
  }

  // ---- submissions

  /** Entries that the program has added and nobody has taken. */
  get submitted(): number {
    return Math.min((this.head.get(SQ_TAIL) - this.taken) >>> 0, this.shape.sqEntries);
  }
  get sqTail(): number {
    return this.head.get(SQ_TAIL);
  }
  get cqHead(): number {
    return this.head.get(CQ_HEAD);
  }
  /** The next entry, or null when its number makes no sense. */
  take(): Sqe | null {
    const slot = this.taken & (this.shape.sqEntries - 1);
    const index = this.array === 0 ? slot : this.head.get(this.array + slot * 4);
    this.taken = (this.taken + 1) >>> 0;
    if (index >= this.shape.sqEntries) {
      this.head.set(SQ_DROPPED, this.head.get(SQ_DROPPED) + 1);
      return null;
    }
    return new Sqe(this.entries.read(index * this.sqeSize, this.sqeSize));
  }
  /** Tell the program which places it may use again. */
  publishTaken(): void {
    this.head.set(SQ_HEAD, this.taken);
  }

  // ---- results

  /** Results that the program has not seen. */
  get ready(): number {
    return (this.posted - this.head.get(CQ_HEAD)) >>> 0;
  }
  get hasRoom(): boolean {
    return this.ready < this.shape.cqEntries;
  }
  /** False when there is no room for it. */
  put(c: Cqe): boolean {
    const { cqEntries, setup } = this.shape;
    const mixed = (setup & SETUP_CQE_MIXED) !== 0 && c.extra !== null;
    const room = cqEntries - this.ready;
    if (room <= 0) return false;
    const place = (): number => CQES + (this.posted & (cqEntries - 1)) * this.cqeSize;
    if (mixed) {
      // A large entry lies in one piece. The last place of the ring stays empty if need be.
      if ((this.posted & (cqEntries - 1)) === cqEntries - 1) {
        this.head.write(place(), new StructWriter(16).at(12).u32(CQE_F_SKIP).bytes);
        this.advance(1);
        return room >= 3 && this.put(c);
      }
      if (room < 2) return false;
    }
    const w = new StructWriter(mixed ? 32 : this.cqeSize).u64(c.data).u32(c.result).u32(mixed ? c.flags | CQE_F_32 : c.flags);
    if (mixed || this.cqeSize === 32) w.u64(c.extra?.[0] ?? 0n).u64(c.extra?.[1] ?? 0n);
    this.head.write(place(), w.bytes);
    this.advance(mixed ? 2 : 1);
    return true;
  }
  private advance(n: number): void {
    this.posted = (this.posted + n) >>> 0;
    this.head.set(CQ_TAIL, this.posted);
  }
  peek(position: number): Uint8Array {
    return this.head.read(CQES + (position & (this.shape.cqEntries - 1)) * this.cqeSize, this.cqeSize);
  }
  peekEntry(position: number): Uint8Array {
    const slot = position & (this.shape.sqEntries - 1);
    const index = this.array === 0 ? slot : this.head.get(this.array + slot * 4);
    return this.entries.read((index & (this.shape.sqEntries - 1)) * this.sqeSize, this.sqeSize);
  }
  lose(): void {
    this.head.set(CQ_OVERFLOW, this.head.get(CQ_OVERFLOW) + 1);
  }
  /** Tell the program about something in the flags of the submission ring. */
  mark(flag: number, on: boolean): void {
    const now = this.head.get(SQ_FLAGS);
    const next = on ? now | flag : now & ~flag;
    if (next !== now) this.head.set(SQ_FLAGS, next);
  }
  get flags(): number {
    return this.head.get(CQ_FLAGS);
  }
  /** Take over what is still waiting in smaller or larger rings. */
  adopt(old: Rings): void {
    const seen = old.cqHead;
    const waiting = (old.sqTail - old.taken) >>> 0;
    for (let i = 0; i < waiting; i++) {
      const at = (old.taken + i) >>> 0;
      const slot = at & (this.shape.sqEntries - 1);
      this.entries.write(slot * this.sqeSize, old.peekEntry(at));
      if (this.array !== 0) this.head.set(this.array + slot * 4, slot);
    }
    for (let at = seen; at !== old.posted; at = (at + 1) >>> 0) {
      this.head.write(CQES + (at & (this.shape.cqEntries - 1)) * this.cqeSize, old.peek(at));
    }
    this.taken = old.taken;
    this.posted = old.posted;
    this.head.set(SQ_HEAD, old.taken);
    this.head.set(SQ_TAIL, old.sqTail);
    this.head.set(CQ_HEAD, seen);
    this.head.set(CQ_TAIL, old.posted);
    for (const at of [SQ_DROPPED, SQ_FLAGS, CQ_FLAGS, CQ_OVERFLOW]) this.head.set(at, old.head.get(at));
  }
}
