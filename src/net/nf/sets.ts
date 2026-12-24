/** Sets and maps of nft(8): single values, ranges, and tuples of ranges. */
import { EEXIST, EINVAL, ENFILE, fail } from '../../kernel/errno.ts';
import type { KernelServices } from '../../kernel/services.ts';
import { fromBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { CONTINUE } from './eval.ts';
import type { Eval, Expression, Verdict } from './eval.ts';
import type { NftObject } from './objects.ts';
import type { Table } from './ruleset.ts';

export const SET_ANONYMOUS = 0x1;
export const SET_CONSTANT = 0x2;
export const SET_INTERVAL = 0x4;
export const SET_MAP = 0x8;
export const SET_TIMEOUT = 0x10;
export const SET_EVAL = 0x20;
export const SET_OBJECT = 0x40;
export const SET_CONCAT = 0x80;
export const SET_EXPR = 0x100;

export const ELEMENT_INTERVAL_END = 1;
export const ELEMENT_CATCHALL = 2;

export interface Element {
  key: ByteString;
  /** Last value of a tuple of ranges. */
  last: ByteString | null;
  flags: number;
  data: Uint8Array | null;
  verdict: Verdict | null;
  object: NftObject | null;
  /** Milliseconds, 0 for the default of the set. */
  timeout: number;
  /** Monotonic nanoseconds, 0 for never. */
  expires: number;
  userdata: Uint8Array | null;
  exprs: Expression[];
}

/** Something that belongs to a value is in use as long as the element is. */
export function attachElement(e: Element, by: 1 | -1): void {
  if (e.verdict?.chain) e.verdict.chain.references += by;
  if (e.object) e.object.uses += by;
  for (const x of e.exprs) {
    if (by > 0) x.attach?.();
    else x.detach?.();
  }
}

/** How elements are kept. Keys are strings of bytes, which compare the way numbers in network byte order do. */
interface Store {
  readonly size: number;
  find(key: ByteString): Element | null;
  /** The element with exactly this key. */
  exact(key: ByteString, last: ByteString | null, end: boolean): Element | undefined;
  /** The element that a request with this key means. */
  named(key: ByteString, end: boolean): Element | undefined;
  insert(e: Element): void;
  /** Put back what was there before, without looking for conflicts. */
  restore(e: Element): void;
  remove(e: Element): void;
  list(): Iterable<Element>;
}

class Values implements Store {
  private readonly map = new Map<ByteString, Element>();
  get size(): number {
    return this.map.size;
  }
  find(key: ByteString): Element | null {
    return this.map.get(key) ?? null;
  }
  exact(key: ByteString): Element | undefined {
    return this.map.get(key);
  }
  named(key: ByteString): Element | undefined {
    return this.map.get(key);
  }
  insert(e: Element): void {
    this.map.set(e.key, e);
  }
  restore(e: Element): void {
    this.map.set(e.key, e);
  }
  remove(e: Element): void {
    this.map.delete(e.key);
  }
  list(): Iterable<Element> {
    return this.map.values();
  }
}

/** Ranges come as two elements: where one begins, and the first value behind it. */
class Ranges implements Store {
  private readonly marks: Element[] = [];
  /** The last start that was added although it was there. */
  private again: Element | null = null;
  get size(): number {
    return this.marks.length;
  }
  private static rank(e: { key: ByteString; flags: number }): number {
    return e.flags & ELEMENT_INTERVAL_END ? 0 : 1;
  }
  /** Position of the first mark that is not before this one. */
  private place(key: ByteString, rank: number): number {
    let low = 0;
    let high = this.marks.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      const m = this.marks[mid]!;
      if (m.key < key || (m.key === key && Ranges.rank(m) < rank)) low = mid + 1;
      else high = mid;
    }
    return low;
  }
  find(key: ByteString): Element | null {
    const m = this.marks[this.place(key, 2) - 1];
    return m && !(m.flags & ELEMENT_INTERVAL_END) ? m : null;
  }
  exact(key: ByteString, _last: ByteString | null, end: boolean): Element | undefined {
    const m = this.marks[this.place(key, end ? 0 : 1)];
    return m && m.key === key && ((m.flags & ELEMENT_INTERVAL_END) !== 0) === end ? m : undefined;
  }
  named(key: ByteString, end: boolean): Element | undefined {
    return this.exact(key, null, end);
  }
  /** Adding a range once more is fine, but both ends have to be of the same one. */
  repeat(e: Element): void {
    if (!(e.flags & ELEMENT_INTERVAL_END)) this.again = e;
    else if (this.again && this.marks[this.marks.indexOf(e) - 1] !== this.again) fail(EEXIST);
  }
  insert(e: Element): void {
    const at = this.place(e.key, Ranges.rank(e));
    const before = this.marks[at - 1];
    const next = this.marks[at];
    const ends = (m: Element | undefined): boolean => m !== undefined && (m.flags & ELEMENT_INTERVAL_END) !== 0;
    // A range must not begin within another one, and two ends in a row make no sense.
    if (ends(e) ? ends(before) || ends(next) : before && !ends(before)) fail(EEXIST);
    this.marks.splice(at, 0, e);
    this.again = null;
  }
  restore(e: Element): void {
    this.marks.splice(this.place(e.key, Ranges.rank(e)), 0, e);
  }
  /** Where the range ends that a value is in. */
  endOf(key: ByteString): Element | null {
    const m = this.marks[this.place(key, 2)];
    return m && m.flags & ELEMENT_INTERVAL_END ? m : null;
  }
  remove(e: Element): void {
    const at = this.marks.indexOf(e);
    if (at >= 0) this.marks.splice(at, 1);
    this.again = null;
  }
  *list(): Iterable<Element> {
    for (let i = this.marks.length - 1; i >= 0; i--) yield this.marks[i]!;
  }
}

/** Tuples where every field may be a range. */
class Boxes implements Store {
  private readonly boxes: Element[] = [];
  /** End of each field within the key. */
  private readonly fields: number[] = [];
  constructor(lengths: number[]) {
    let at = 0;
    for (const n of lengths) this.fields.push((at += (n + 3) & ~3));
  }
  get size(): number {
    return this.boxes.length;
  }
  private inside(b: Element, key: ByteString): boolean {
    let from = 0;
    for (const to of this.fields) {
      const v = key.slice(from, to);
      if (v < b.key.slice(from, to) || v > (b.last ?? b.key).slice(from, to)) return false;
      from = to;
    }
    return true;
  }
  find(key: ByteString): Element | null {
    return this.boxes.find((b) => this.inside(b, key)) ?? null;
  }
  exact(key: ByteString, last: ByteString | null): Element | undefined {
    return this.boxes.find((b) => b.key === key && (b.last ?? b.key) === (last ?? key));
  }
  /** Any value within will do. */
  named(key: ByteString): Element | undefined {
    return this.find(key) ?? undefined;
  }
  insert(e: Element): void {
    let from = 0;
    for (const to of this.fields) {
      if (e.last !== null && e.last.slice(from, to) < e.key.slice(from, to)) fail(EINVAL);
      from = to;
    }
    // Linux only looks at both corners. A larger one around another is taken.
    if (this.find(e.key) || (e.last !== null && this.find(e.last))) fail(EEXIST);
    this.boxes.push(e);
  }
  restore(e: Element): void {
    this.boxes.push(e);
  }
  remove(e: Element): void {
    const at = this.boxes.indexOf(e);
    if (at >= 0) this.boxes.splice(at, 1);
  }
  list(): Iterable<Element> {
    return this.boxes;
  }
}

export interface SetShape {
  flags: number;
  keyType: number;
  keyLength: number;
  dataType: number;
  dataLength: number;
  objectType: number;
  /** Milliseconds. */
  timeout: number;
  gcInterval: number;
  policy: number;
  /** Most elements, 0 for no limit. */
  size: number;
  fields: number[];
  userdata: Uint8Array | null;
}

export class NftSet {
  readonly table: Table;
  name: string;
  readonly handle: number;
  readonly shape: SetShape;
  /** What every new element gets, like a counter. */
  exprs: Expression[] = [];
  /** Rules that use it. */
  uses = 0;
  catchAll: Element | null = null;
  private readonly kernel: KernelServices;
  private readonly store: Store;
  private additions = 0;

  constructor(table: Table, name: string, handle: number, shape: SetShape) {
    this.table = table;
    this.name = name;
    this.handle = handle;
    this.shape = shape;
    this.kernel = table.ns.kernel;
    const { flags, fields } = shape;
    this.store = !(flags & SET_INTERVAL) ? new Values() : flags & SET_CONCAT && fields.length > 1 ? new Boxes(fields) : new Ranges();
  }
  get size(): number {
    return this.store.size + (this.catchAll ? 1 : 0);
  }
  /** As people count, where a range is one thing. */
  get count(): number {
    if (!(this.store instanceof Ranges)) return this.size;
    let n = 0;
    for (const e of this) if (!(e.flags & ELEMENT_INTERVAL_END)) n++;
    return n;
  }
  /** Leave the table, and come back. */
  vanish(): void {
    if (this.table.sets.get(this.name) !== this) return;
    this.table.sets.delete(this.name);
    for (const e of this) attachElement(e, -1);
  }
  appear(): void {
    if (this.table.sets.get(this.name) === this) return;
    this.table.sets.set(this.name, this);
    for (const e of this) attachElement(e, 1);
  }

  private alive(e: Element): boolean {
    return e.expires === 0 || e.expires > this.kernel.now();
  }
  /** The element for a key in the registers. Runs what is attached to it. */
  lookup(e: Eval, at: number): Element | null {
    const key = fromBytes(e.regs, at, at + this.shape.keyLength);
    const found = this.store.find(key) ?? this.catchAll;
    if (!found || !this.alive(found)) return null;
    for (const x of found.exprs) {
      x.run(e);
      if (e.code !== CONTINUE) {
        e.code = CONTINUE;
        return null;
      }
    }
    return found;
  }
  /** The element as it was added, for requests. */
  get(key: ByteString, flags: number): Element | undefined {
    if (flags & ELEMENT_CATCHALL) return this.catchAll ?? undefined;
    const e = this.store.named(key, (flags & ELEMENT_INTERVAL_END) !== 0);
    return e && this.alive(e) ? e : undefined;
  }
  restore(e: Element): void {
    if (e.flags & ELEMENT_CATCHALL) this.catchAll = e;
    else this.store.restore(e);
    attachElement(e, 1);
  }
  /** The element that covers a value, or where that range ends. */
  covering(key: ByteString, end = false): Element | null {
    if (end) return this.store instanceof Ranges ? this.store.endOf(key) : null;
    const e = this.store.find(key) ?? this.catchAll;
    return e && this.alive(e) ? e : null;
  }

  /** Returns the element that is there already when it may stay. */
  add(e: Element, exclusive: boolean): Element | null {
    if (e.flags & ELEMENT_CATCHALL) {
      if (this.catchAll) return exclusive ? fail(EEXIST) : this.catchAll;
      this.catchAll = e;
      attachElement(e, 1);
      return null;
    }
    const old = this.store.exact(e.key, e.last, (e.flags & ELEMENT_INTERVAL_END) !== 0);
    if (old) {
      if (!this.alive(old)) this.remove(old);
      else {
        const same = sameBytes(old.data, e.data) && old.verdict?.code === e.verdict?.code && old.verdict?.chain === e.verdict?.chain && old.object === e.object;
        if (exclusive) fail(EEXIST);
        if (!same) fail(EEXIST);
        if (this.store instanceof Ranges) this.store.repeat(old);
        return old;
      }
    }
    if (this.shape.size > 0 && this.size >= this.shape.size) {
      if (!this.makeRoom()) fail(ENFILE);
    }
    this.store.insert(e);
    attachElement(e, 1);
    // Old elements are only thrown out now and then.
    if (this.shape.flags & (SET_TIMEOUT | SET_EVAL) && ++this.additions >= 256) this.expire();
    return null;
  }
  remove(e: Element): void {
    if (e === this.catchAll) this.catchAll = null;
    else this.store.remove(e);
    attachElement(e, -1);
  }
  /** Throw out what is too old. Returns whether something fits in again. */
  makeRoom(): boolean {
    this.expire();
    return this.size < this.shape.size;
  }
  private expire(): void {
    this.additions = 0;
    for (const e of [...this.store.list()]) if (!this.alive(e)) this.remove(e);
  }
  *[Symbol.iterator](): Iterator<Element> {
    for (const e of this.store.list()) if (this.alive(e)) yield e;
    if (this.catchAll && this.alive(this.catchAll)) yield this.catchAll;
  }
}

function sameBytes(a: Uint8Array | null, b: Uint8Array | null): boolean {
  if (a === null || b === null) return a === b;
  return a.length === b.length && a.every((v, i) => v === b[i]);
}
