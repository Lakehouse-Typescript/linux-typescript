/**
 * Maps: tables that BPF programs and processes share, see bpf(2) and the
 * documents on map types in Documentation/bpf. The errors are those that a real
 * system answers with.
 */
import { fromBytes } from '../../lib/bytes.ts';
import { E2BIG, EBUSY, EEXIST, EINVAL, ENOENT, ENOMEM, ENOSPC, ENOTSUPP, EOPNOTSUPP, EPERM, fail } from '../errno.ts';
import { POLLIN, POLLRDNORM, WaitQueue } from '../wait.ts';
import { Buffer, readBytes, SharedBuffer, writeBytes } from './memory.ts';
import type { Region } from './memory.ts';
import type { Program } from './programs.ts';

export const HASH = 1;
export const ARRAY = 2;
export const PROG_ARRAY = 3;
export const PERCPU_HASH = 5;
export const PERCPU_ARRAY = 6;
export const LRU_HASH = 9;
export const LRU_PERCPU_HASH = 10;
export const LPM_TRIE = 11;
export const QUEUE = 22;
export const STACK = 23;
export const RINGBUF = 27;
export const BLOOM_FILTER = 30;

// How update(2) treats what is there already.
const ANY = 0;
const NOEXIST = 1;
export const EXIST = 2;

const NO_PREALLOC = 1;
const NO_COMMON_LRU = 2;
export const NUMA_NODE = 4;
export const RDONLY = 8;
export const WRONLY = 16;
const ZERO_SEED = 64;
export const RDONLY_PROG = 128;
export const WRONLY_PROG = 256;
const MMAPABLE = 1024;
const ACCESS = RDONLY | WRONLY | RDONLY_PROG | WRONLY_PROG;

/** What bpf(BPF_MAP_CREATE) asks for. */
export interface MapSpec {
  type: number;
  keySize: number;
  valueSize: number;
  maxEntries: number;
  flags: number;
  name: string;
  extra: number;
}
/** What maps need from the kernel. */
export interface MapHost {
  /** Bytes that one map may take. */
  readonly limit: number;
  pages(size: number, mirror?: number): SharedBuffer;
}

const PAGE = 4096;
const round8 = (n: number): number => (n + 7) & ~7;

export abstract class BpfMap {
  readonly spec: MapSpec;
  /** Where the values are. */
  abstract readonly region: Region;
  id = 0;
  frozen = false;
  /** How many of the uses are descriptors and names. */
  private holders = 0;
  /** Descriptors, programs and names in a filesystem that keep it. */
  private uses = 1;
  onFree: (() => void) | null = null;

  constructor(spec: MapSpec) {
    this.spec = spec;
  }
  get type(): number {
    return this.spec.type;
  }
  get keySize(): number {
    return this.spec.keySize;
  }
  get valueSize(): number {
    return this.spec.valueSize;
  }
  /** What a process hands over for a value. Values per CPU are padded, and there is one CPU. */
  get userValueSize(): number {
    return this.perCpu ? round8(this.valueSize) : this.valueSize;
  }
  get perCpu(): boolean {
    return [PERCPU_HASH, PERCPU_ARRAY, LRU_PERCPU_HASH].includes(this.type);
  }
  /** Bytes, for /proc/PID/fdinfo. */
  get charged(): number {
    return Math.ceil((this.spec.maxEntries * (round8(this.keySize) + round8(this.valueSize) + 48)) / 8) * 8;
  }

  hold(): this {
    this.uses++;
    return this;
  }
  drop(): void {
    if (--this.uses > 0) return;
    this.release();
    this.onFree?.();
  }
  protected release(): void {}
  /** A process got a descriptor or a name for it. */
  enter(): this {
    this.holders++;
    return this.hold();
  }
  leave(): void {
    if (--this.holders === 0) this.abandoned();
    this.drop();
  }
  /** Processes cannot reach it any more. */
  protected abandoned(): void {}

  /** Offset of a value in the region, or -1. `used` counts as a use for maps that push out the oldest. */
  find(_key: Uint8Array, _used = false): number {
    return fail(ENOTSUPP);
  }
  /** A copy of the value for a process. */
  lookup(key: Uint8Array): Uint8Array {
    const at = this.find(key);
    if (at < 0) fail(ENOENT);
    const out = new Uint8Array(this.userValueSize);
    out.set(readBytes(this.region, at, this.valueSize));
    return out;
  }
  update(_key: Uint8Array, _value: Uint8Array, _flags: number): void {
    fail(ENOTSUPP);
  }
  remove(_key: Uint8Array): void {
    fail(ENOTSUPP);
  }
  /** The key after this one. Starts from the beginning when there is none, or it is not in the map. */
  next(_key: Uint8Array | null): Uint8Array {
    return fail(ENOTSUPP);
  }
  /** Looks up and removes. */
  take(_key: Uint8Array): Uint8Array {
    return fail(ENOTSUPP);
  }
  /** Only for maps with one descriptor per value. */
  checkFreeze(): void {}
}

function demandFlags(flags: number): void {
  if (flags !== ANY && flags !== NOEXIST && flags !== EXIST) fail(EINVAL);
}

// ---------------------------------------------------------------------------

export class ArrayMap extends BpfMap {
  readonly region: Region;
  private readonly stride: number;

  constructor(spec: MapSpec, host: MapHost) {
    super(spec);
    this.stride = round8(spec.valueSize);
    const size = this.stride * spec.maxEntries;
    if (size > host.limit) fail(ENOMEM);
    this.region = spec.flags & MMAPABLE ? host.pages(size) : new Buffer(size);
  }
  static index(key: Uint8Array): number {
    return (key[0]! | (key[1]! << 8) | (key[2]! << 16) | (key[3]! << 24)) >>> 0;
  }
  override find(key: Uint8Array): number {
    const i = ArrayMap.index(key);
    return i < this.spec.maxEntries ? i * this.stride : -1;
  }
  override update(key: Uint8Array, value: Uint8Array, flags: number): void {
    demandFlags(flags);
    const at = this.find(key);
    if (at < 0) fail(E2BIG);
    if (flags === NOEXIST) fail(EEXIST);
    writeBytes(this.region, at, value.subarray(0, this.valueSize));
  }
  override remove(): void {
    fail(EINVAL);
  }
  override next(key: Uint8Array | null): Uint8Array {
    const i = key ? ArrayMap.index(key) : Infinity;
    if (i === this.spec.maxEntries - 1) fail(ENOENT);
    return number32(i < this.spec.maxEntries ? i + 1 : 0);
  }
  override checkFreeze(): void {
    if (this.region instanceof SharedBuffer && this.region.pages.users.size > 0) fail(EBUSY);
  }
  protected override release(): void {
    if (this.region instanceof SharedBuffer) this.region.free();
  }
}
const number32 = (v: number): Uint8Array => new Uint8Array(new Uint32Array([v]).buffer);

// ---------------------------------------------------------------------------

/** Keys find a slot. The slots are linked in the order in which they were filled, or last used. */
export class HashMap extends BpfMap {
  readonly region: Buffer;
  private readonly slots = new Map<string, number>();
  private readonly keys: string[] = [];
  private readonly after: number[] = [];
  private readonly before: number[] = [];
  private first = -1;
  private last = -1;
  private readonly unused: number[] = [];
  private readonly stride: number;
  private readonly forgets: boolean;

  constructor(spec: MapSpec, host: MapHost) {
    super(spec);
    this.stride = round8(spec.valueSize);
    if (spec.maxEntries > 0x40000000) fail(E2BIG);
    if ((this.stride + round8(spec.keySize)) * spec.maxEntries > host.limit) fail(ENOMEM);
    this.region = new Buffer(this.stride * spec.maxEntries);
    this.forgets = spec.type === LRU_HASH || spec.type === LRU_PERCPU_HASH;
  }
  private link(slot: number): void {
    this.before[slot] = this.last;
    this.after[slot] = -1;
    if (this.last < 0) this.first = slot;
    else this.after[this.last] = slot;
    this.last = slot;
  }
  private unlink(slot: number): void {
    const [before, after] = [this.before[slot]!, this.after[slot]!];
    if (before < 0) this.first = after;
    else this.after[before] = after;
    if (after < 0) this.last = before;
    else this.before[after] = before;
  }
  private forget(slot: number): void {
    this.unlink(slot);
    this.slots.delete(this.keys[slot]!);
    this.unused.push(slot);
  }
  override find(key: Uint8Array, used = false): number {
    const slot = this.slots.get(fromBytes(key));
    if (slot === undefined) return -1;
    if (used && this.forgets && slot !== this.last) {
      this.unlink(slot);
      this.link(slot);
    }
    return slot * this.stride;
  }
  override update(key: Uint8Array, value: Uint8Array, flags: number): void {
    demandFlags(flags);
    const name = fromBytes(key);
    let slot = this.slots.get(name);
    if (slot === undefined) {
      if (flags === EXIST) fail(ENOENT);
      if (this.slots.size >= this.spec.maxEntries) {
        if (!this.forgets) fail(E2BIG);
        this.forget(this.first);
      }
      slot = this.unused.pop() ?? this.keys.length;
      this.keys[slot] = name;
      this.slots.set(name, slot);
      this.link(slot);
    } else if (flags === NOEXIST) fail(EEXIST);
    writeBytes(this.region, slot * this.stride, value.subarray(0, this.valueSize));
  }
  override remove(key: Uint8Array): void {
    this.forget(this.slots.get(fromBytes(key)) ?? fail(ENOENT));
  }
  override next(key: Uint8Array | null): Uint8Array {
    const slot = key ? this.slots.get(fromBytes(key)) : undefined;
    const next = slot === undefined ? this.first : this.after[slot]!;
    if (next < 0) fail(ENOENT);
    return Uint8Array.from(this.keys[next]!, (c) => c.charCodeAt(0));
  }
  override take(key: Uint8Array): Uint8Array {
    const out = this.lookup(key);
    this.remove(key);
    return out;
  }
}

// ---------------------------------------------------------------------------

/** The longest prefix that fits. A key is the number of bits that count and the data. */
export class PrefixMap extends BpfMap {
  readonly region: Buffer;
  /** For each length, the data that is there and its slot. */
  private readonly byLength: Map<string, number>[];
  private readonly entries: (Uint8Array | null)[] = [];
  private readonly unused: number[] = [];
  private count = 0;
  private readonly bits: number;
  private readonly stride: number;

  constructor(spec: MapSpec, host: MapHost) {
    super(spec);
    this.bits = (spec.keySize - 4) * 8;
    this.stride = round8(spec.valueSize);
    if ((this.stride + spec.keySize) * spec.maxEntries > host.limit) fail(ENOMEM);
    this.region = new Buffer(this.stride * spec.maxEntries);
    this.byLength = Array.from({ length: this.bits + 1 }, () => new Map<string, number>());
  }
  private static masked(key: Uint8Array, bits: number): string {
    const data = key.slice(4);
    for (let i = 0; i < data.length; i++) data[i]! &= i * 8 >= bits ? 0 : 0xff00 >> Math.min(8, bits - i * 8);
    return fromBytes(data);
  }
  override find(key: Uint8Array): number {
    for (let n = Math.min(ArrayMap.index(key), this.bits); n >= 0; n--) {
      const list = this.byLength[n]!;
      const slot = list.size > 0 ? list.get(PrefixMap.masked(key, n)) : undefined;
      if (slot !== undefined) return slot * this.stride;
    }
    return -1;
  }
  private exact(key: Uint8Array): { list: Map<string, number>; name: string; slot: number | undefined } {
    const n = ArrayMap.index(key);
    if (n > this.bits) fail(EINVAL);
    const list = this.byLength[n]!;
    const name = PrefixMap.masked(key, n);
    return { list, name, slot: list.get(name) };
  }
  override update(key: Uint8Array, value: Uint8Array, flags: number): void {
    demandFlags(flags);
    let { list, name, slot } = this.exact(key);
    if (slot === undefined) {
      if (flags === EXIST) fail(ENOENT);
      if (this.count >= this.spec.maxEntries) fail(ENOSPC);
      this.count++;
      slot = this.unused.pop() ?? this.entries.length;
      list.set(name, slot);
      const kept = key.slice();
      for (let i = 0; i < name.length; i++) kept[4 + i] = name.charCodeAt(i);
      this.entries[slot] = kept;
    } else if (flags === NOEXIST) fail(EEXIST);
    writeBytes(this.region, slot * this.stride, value.subarray(0, this.valueSize));
  }
  override remove(key: Uint8Array): void {
    const { list, name, slot } = this.exact(key);
    if (slot === undefined) return fail(ENOENT);
    list.delete(name);
    this.entries[slot] = null;
    this.unused.push(slot);
    this.count--;
  }
  /** From left to right through the tree of bits, longer prefixes before the shorter ones around them. */
  private static order(a: Uint8Array, b: Uint8Array): number {
    const [x, y] = [ArrayMap.index(a), ArrayMap.index(b)];
    const both = Math.min(x, y);
    for (let i = 0; i < both; i++) {
      const [p, q] = [(a[4 + (i >> 3)]! >> (7 - (i & 7))) & 1, (b[4 + (i >> 3)]! >> (7 - (i & 7))) & 1];
      if (p !== q) return p - q;
    }
    if (x === y) return 0;
    return y - x;
  }
  override next(key: Uint8Array | null): Uint8Array {
    const from = key && ArrayMap.index(key) <= this.bits && this.exact(key).slot !== undefined ? key : null;
    let best: Uint8Array | null = null;
    for (const e of this.entries) {
      if (!e || (from && PrefixMap.order(e, from) <= 0)) continue;
      if (!best || PrefixMap.order(e, best) < 0) best = e;
    }
    return best ? best.slice() : fail(ENOENT);
  }
}

// ---------------------------------------------------------------------------

/** QUEUE gives back the oldest value first, STACK the newest. There are no keys. */
export class QueueMap extends BpfMap {
  readonly region: Buffer;
  private start = 0;
  private count = 0;

  constructor(spec: MapSpec, host: MapHost) {
    super(spec);
    if (spec.valueSize * spec.maxEntries > host.limit) fail(ENOMEM);
    this.region = new Buffer(spec.valueSize * spec.maxEntries);
  }
  private place(n: number): number {
    return ((this.start + n) % this.spec.maxEntries) * this.valueSize;
  }
  push(value: Uint8Array, flags: number): void {
    if (flags !== ANY && flags !== EXIST) fail(EINVAL);
    if (this.count === this.spec.maxEntries) {
      if (flags !== EXIST) fail(E2BIG);
      this.start = (this.start + 1) % this.spec.maxEntries;
      this.count--;
    }
    writeBytes(this.region, this.place(this.count++), value);
  }
  peek(): Uint8Array {
    if (this.count === 0) fail(ENOENT);
    return readBytes(this.region, this.place(this.type === QUEUE ? 0 : this.count - 1), this.valueSize);
  }
  pop(): Uint8Array {
    const out = this.peek();
    if (this.type === QUEUE) this.start = (this.start + 1) % this.spec.maxEntries;
    this.count--;
    return out;
  }
  override lookup(): Uint8Array {
    return this.peek();
  }
  override update(_key: Uint8Array, value: Uint8Array, flags: number): void {
    this.push(value, flags);
  }
  override remove(): void {
    fail(EINVAL);
  }
  override next(): Uint8Array {
    return fail(EINVAL);
  }
  override take(): Uint8Array {
    return this.pop();
  }
}

/** Tells whether a value was put in. Being sure is allowed, so this keeps the values. */
export class SeenMap extends BpfMap {
  readonly region = new Buffer(0);
  private readonly values = new Set<string>();
  push(value: Uint8Array, flags: number): void {
    if (flags !== ANY) fail(EINVAL);
    this.values.add(fromBytes(value));
  }
  demand(value: Uint8Array): void {
    if (!this.values.has(fromBytes(value))) fail(ENOENT);
  }
  override update(_key: Uint8Array, value: Uint8Array, flags: number): void {
    this.push(value, flags);
  }
  override remove(): void {
    fail(EOPNOTSUPP);
  }
  override next(): Uint8Array {
    return fail(EOPNOTSUPP);
  }
}

// ---------------------------------------------------------------------------

/** Programs to go on with, see bpf_tail_call in bpf-helpers(7). */
export class ProgramMap extends BpfMap {
  readonly region = new Buffer(0);
  private readonly programs: (Program | null)[] = [];
  /** Only programs like the first one fit. */
  private kind: number | null = null;

  accepts(p: Program): boolean {
    this.kind ??= p.type;
    return this.kind === p.type;
  }
  get owner(): number | null {
    return this.kind;
  }
  at(index: number): Program | null {
    return this.programs[index] ?? null;
  }
  set(index: number, p: Program | null): void {
    if (index >= this.spec.maxEntries) fail(E2BIG);
    if (p && !this.accepts(p)) fail(EINVAL);
    const old = this.at(index);
    if (!old && !p) fail(ENOENT);
    this.programs[index] = p?.hold() ?? null;
    old?.drop();
  }
  override lookup(key: Uint8Array): Uint8Array {
    return number32(this.at(ArrayMap.index(key))?.id ?? fail(ENOENT));
  }
  override remove(key: Uint8Array): void {
    this.set(ArrayMap.index(key), null);
  }
  override next(key: Uint8Array | null): Uint8Array {
    return ArrayMap.prototype.next.call(this, key);
  }
  private clear(): void {
    for (const p of this.programs.splice(0)) p?.drop();
  }
  /** The programs in it can lead back to the map, so they must not keep each other. */
  protected override abandoned(): void {
    this.clear();
  }
  protected override release(): void {
    this.clear();
  }
}

// ---------------------------------------------------------------------------

const RECORD_HEAD = 8;
const BUSY = 0x80000000;
const DISCARDED = 0x40000000;
export const NO_WAKEUP = 1;
export const FORCE_WAKEUP = 2;

/** See Documentation/bpf/ringbuf.rst: a page with the reader's position, one with the writer's, then the records. */
export class RingMap extends BpfMap {
  readonly region: SharedBuffer;
  readonly queue = new WaitQueue();
  private readonly mask: number;

  constructor(spec: MapSpec, host: MapHost) {
    super(spec);
    const size = spec.maxEntries;
    if (size % PAGE !== 0 || size & (size - 1)) fail(EINVAL);
    if (size > host.limit * 8) fail(ENOMEM);
    this.mask = size - 1;
    this.region = host.pages(2 * PAGE + size, size / PAGE);
  }
  private position(page: number): number {
    const at = this.region.find(page * PAGE, 8);
    return this.region.view.getUint32(at + 4, true) * 2 ** 32 + this.region.view.getUint32(at, true);
  }
  get read(): number {
    return this.position(0);
  }
  get written(): number {
    return this.position(1);
  }
  private head(off: number): number {
    return this.region.find(off - RECORD_HEAD, RECORD_HEAD);
  }
  /** Room for a record. Returns the offset of its data in the region, or -1. */
  reserve(size: number): number {
    if (size > this.spec.maxEntries - RECORD_HEAD) return -1;
    const start = this.written;
    const length = round8(size + RECORD_HEAD);
    if (start + length - this.read > this.spec.maxEntries) return -1;
    const off = 2 * PAGE + (start % this.spec.maxEntries) + RECORD_HEAD;
    const at = this.head(off);
    const { view } = this.region;
    view.setUint32(at, (size | BUSY) >>> 0, true);
    view.setUint32(at + 4, Math.floor(off / PAGE) + 1, true);
    const end = start + length;
    const mine = this.region.find(PAGE, 8);
    view.setUint32(mine, end, true);
    view.setUint32(mine + 4, Math.floor(end / 2 ** 32), true);
    return off;
  }
  /** The record is complete, or not wanted after all. */
  commit(off: number, discard: boolean, flags: number): void {
    const at = this.head(off);
    const { view } = this.region;
    view.setUint32(at, ((view.getUint32(at, true) & ~BUSY) | (discard ? DISCARDED : 0)) >>> 0, true);
    // Someone who is still busy with older records will see this one.
    const caughtUp = (this.read & this.mask) === off - RECORD_HEAD - 2 * PAGE;
    if (flags & FORCE_WAKEUP || (caughtUp && !(flags & NO_WAKEUP))) this.queue.wakeAll(POLLIN | POLLRDNORM);
  }
  override checkFreeze(): void {
    fail(ENOTSUPP);
  }
  protected override release(): void {
    this.region.free();
  }
}

// ---------------------------------------------------------------------------

const HASH_FLAGS = NO_PREALLOC | NUMA_NODE | ZERO_SEED | ACCESS;
type Maker = new (spec: MapSpec, host: MapHost) => BpfMap;
/** Which class, and which flags it takes. */
const KINDS: Record<number, [Maker, number]> = {
  [HASH]: [HashMap, HASH_FLAGS],
  [PERCPU_HASH]: [HashMap, HASH_FLAGS & ~NUMA_NODE],
  [LRU_HASH]: [HashMap, HASH_FLAGS | NO_COMMON_LRU],
  [LRU_PERCPU_HASH]: [HashMap, (HASH_FLAGS & ~NUMA_NODE) | NO_COMMON_LRU],
  [ARRAY]: [ArrayMap, NUMA_NODE | ACCESS | MMAPABLE],
  [PERCPU_ARRAY]: [ArrayMap, ACCESS],
  [LPM_TRIE]: [PrefixMap, NO_PREALLOC | NUMA_NODE | ACCESS],
  [QUEUE]: [QueueMap, NUMA_NODE | ACCESS],
  [STACK]: [QueueMap, NUMA_NODE | ACCESS],
  [PROG_ARRAY]: [ProgramMap, NUMA_NODE],
  [RINGBUF]: [RingMap, NUMA_NODE],
  [BLOOM_FILTER]: [SeenMap, NUMA_NODE | ZERO_SEED | ACCESS],
};

/** The largest value for one CPU. */
const PERCPU_MOST = 32768;

export function createMap(spec: MapSpec, host: MapHost): BpfMap {
  const { type, keySize, valueSize, maxEntries, flags } = spec;
  const [Kind, allowed] = KINDS[type] ?? fail(EINVAL);
  if (flags & ~allowed) fail(EINVAL);
  if ((flags & RDONLY && flags & WRONLY) || (flags & RDONLY_PROG && flags & WRONLY_PROG)) fail(EINVAL);
  if (spec.extra !== 0 && type !== BLOOM_FILTER) fail(EINVAL);
  if (maxEntries === 0) fail(EINVAL);
  if (type === RINGBUF) {
    if (keySize !== 0 || valueSize !== 0) fail(EINVAL);
  } else if (valueSize === 0) fail(EINVAL);
  switch (type) {
    case HASH:
    case PERCPU_HASH:
    case LRU_HASH:
    case LRU_PERCPU_HASH:
      if (keySize === 0) fail(EINVAL);
      if (flags & NO_PREALLOC && (type === LRU_HASH || type === LRU_PERCPU_HASH)) fail(ENOTSUPP);
      if (keySize + valueSize > 2 ** 31 - 1024) fail(E2BIG);
      break;
    case ARRAY:
    case PERCPU_ARRAY:
      if (keySize !== 4) fail(EINVAL);
      if (valueSize > 2 ** 31 - 1024) fail(E2BIG);
      break;
    case PROG_ARRAY:
      if (keySize !== 4 || valueSize !== 4) fail(EINVAL);
      break;
    case LPM_TRIE:
      if (!(flags & NO_PREALLOC) || keySize < 5 || keySize > 260) fail(EINVAL);
      break;
    case RINGBUF:
      break;
    default:
      if (keySize !== 0) fail(EINVAL);
  }
  if ([PERCPU_HASH, PERCPU_ARRAY, LRU_PERCPU_HASH].includes(type) && round8(valueSize) > PERCPU_MOST) fail(E2BIG);
  return new Kind(spec, host);
}

/** A map that processes may not change any more. */
export function demandWritable(map: BpfMap): void {
  if (map.frozen) fail(EPERM);
}
