/**
 * A disk in a file that only holds the chunks that were written.
 *
 * Images are kept and passed around in this form: it is as small as their
 * content, needs no support from the filesystem below, and single chunks can be
 * fetched over a network. On top of another disk it holds just the difference.
 *
 * The file, all numbers little-endian:
 *   0     "LTSDISK1", then u32 bytes per chunk, u32 zero, u64 bytes of the disk,
 *         u32 length of the file in units of 4096 bytes
 *   4096  table of index pages, one u32 per page
 *   ...   index pages of 4096 bytes and chunks, in any order
 * An entry is the place of a page or chunk in units of 4096 bytes, 0 when there
 * is none, or 1 for a chunk of zeros that hides one of the disk below.
 */
import type { BlockDevice } from './block.ts';

/** Random access to stored bytes. All calls are synchronous. What was never written reads as zeros. */
export interface DiskFile {
  readonly size: number;
  read(at: number, dst: Uint8Array): void;
  write(at: number, src: Uint8Array): void;
  /** Return once everything written so far survives a crash. */
  flush(): void;
  close(): void;
}

/** A disk that somebody has to close. */
export type Disk = BlockDevice & { close(): void };

const MAGIC = 'LTSDISK1';
const UNIT = 4096;
const PER_PAGE = UNIT / 4;
const NONE = 0;
const ZEROS = 1;

export interface SparseOptions {
  readOnly?: boolean;
  /** Shows through where nothing was written. Closed together with this one. */
  base?: BlockDevice & { close?(): void };
  /** The content will not be used again, so it need not survive anything. */
  volatile?: boolean;
}

export const isSparseDisk = (head: Uint8Array): boolean => head.length >= 8 && String.fromCharCode(...head.subarray(0, 8)) === MAGIC;

export class SparseDisk implements BlockDevice {
  readonly name: string;
  readonly size: number;
  readonly sectorSize = 512;
  readonly readOnly: boolean;
  readonly chunk: number;
  private readonly file: DiskFile;
  readonly base: (BlockDevice & { close?(): void }) | null;
  private readonly volatile: boolean;
  private readonly table: Uint32Array;
  private readonly pages = new Map<number, Uint32Array>();
  private readonly dirtyPages = new Set<number>();
  private tableDirty = false;
  private written = false;
  /** Length of the file, in units. */
  private end: number;
  /** Chunks nobody needs any more. After a flush they can be used again. */
  private readonly spare: number[] = [];
  private freed: number[] = [];

  private constructor(name: string, file: DiskFile, size: number, chunk: number, table: Uint32Array, end: number, options: SparseOptions) {
    this.name = name;
    this.file = file;
    this.size = size;
    this.chunk = chunk;
    this.table = table;
    this.end = end;
    this.readOnly = options.readOnly ?? false;
    this.base = options.base ?? null;
    this.volatile = options.volatile ?? false;
  }

  /** Start with an empty file. */
  static create(name: string, file: DiskFile, size: number, options: SparseOptions & { chunk?: number } = {}): SparseDisk {
    const chunk = options.chunk ?? 65536;
    const table = new Uint32Array(Math.ceil(size / (chunk * PER_PAGE)));
    const disk = new SparseDisk(name, file, size, chunk, table, 1 + Math.ceil(table.byteLength / UNIT), options);
    if (!disk.volatile) {
      disk.tableDirty = true;
      disk.flush();
    }
    return disk;
  }
  static open(name: string, file: DiskFile, options: SparseOptions = {}): SparseDisk {
    const head = new Uint8Array(UNIT);
    file.read(0, head);
    if (!isSparseDisk(head)) throw new Error(`${name} is no disk image of linux-typescript`);
    const v = new DataView(head.buffer);
    const chunk = v.getUint32(8, true);
    const size = Number(v.getBigUint64(16, true));
    const table = new Uint32Array(Math.ceil(size / (chunk * PER_PAGE)));
    file.read(UNIT, new Uint8Array(table.buffer));
    // An index page can reach storage before the header that reserves its chunks.
    const end = Math.max(v.getUint32(24, true), Math.ceil(file.size / UNIT));
    return new SparseDisk(name, file, size, chunk, table, end, options);
  }

  private page(index: number): Uint32Array | null {
    const have = this.pages.get(index);
    if (have) return have;
    const at = this.table[index]!;
    if (at === NONE) return null;
    const page = new Uint32Array(PER_PAGE);
    this.file.read(at * UNIT, new Uint8Array(page.buffer));
    this.pages.set(index, page);
    return page;
  }
  private entry(nr: number): number {
    return this.page(Math.floor(nr / PER_PAGE))?.[nr % PER_PAGE] ?? NONE;
  }
  private setEntry(nr: number, value: number): void {
    const index = Math.floor(nr / PER_PAGE);
    let page = this.page(index);
    if (!page) {
      if (value === NONE) return;
      this.pages.set(index, (page = new Uint32Array(PER_PAGE)));
      if (!this.volatile) {
        this.table[index] = this.end++;
        this.tableDirty = true;
      }
    }
    page[nr % PER_PAGE] = value;
    this.dirtyPages.add(index);
  }

  read(offset: number, dst: Uint8Array): void {
    const { chunk } = this;
    for (let done = 0; done < dst.length; ) {
      const at = offset + done;
      const nr = Math.floor(at / chunk);
      const within = at - nr * chunk;
      let n = Math.min(chunk - within, dst.length - done);
      const place = this.entry(nr);
      if (place > ZEROS) {
        // Neighbours are often stored next to each other.
        for (let i = 1; done + n < dst.length && this.entry(nr + i) === place + (i * chunk) / UNIT; i++) n = Math.min(n + chunk, dst.length - done);
        this.file.read(place * UNIT + within, n === dst.length ? dst : dst.subarray(done, done + n));
      } else {
        const part = n === dst.length ? dst : dst.subarray(done, done + n);
        if (place === NONE && this.base) this.readBase(at, part);
        else part.fill(0);
      }
      done += n;
    }
  }
  private readBase(at: number, dst: Uint8Array): void {
    const base = this.base!;
    const n = Math.max(0, Math.min(dst.length, base.size - at));
    if (n > 0) base.read(at, n === dst.length ? dst : dst.subarray(0, n));
    if (n < dst.length) dst.fill(0, n);
  }

  write(offset: number, src: Uint8Array): void {
    const { chunk } = this;
    this.written = true;
    for (let done = 0; done < src.length; ) {
      const at = offset + done;
      const nr = Math.floor(at / chunk);
      const within = at - nr * chunk;
      const n = Math.min(chunk - within, src.length - done);
      const part = n === src.length ? src : src.subarray(done, done + n);
      done += n;
      const place = this.entry(nr);
      if (place > ZEROS) {
        this.file.write(place * UNIT + within, part);
        continue;
      }
      if (n === chunk) {
        this.setEntry(nr, this.store(part));
        continue;
      }
      if (place === ZEROS || !this.base) {
        // Zeros where there are zeros already.
        if (part.every((b) => b === 0)) continue;
      }
      const whole = new Uint8Array(chunk);
      if (place === NONE && this.base) this.readBase(nr * chunk, whole);
      whole.set(part, within);
      this.setEntry(nr, this.store(whole));
    }
  }
  /** Find a place for a chunk and write it there. */
  private store(whole: Uint8Array): number {
    const place = this.spare.at(-1) ?? this.end;
    this.file.write(place * UNIT, whole);
    if (this.spare.length) this.spare.pop();
    else this.end += this.chunk / UNIT;
    return place;
  }

  discard(offset: number, length: number): void {
    const { chunk } = this;
    const last = Math.floor((offset + length) / chunk);
    for (let nr = Math.ceil(offset / chunk); nr < last; nr++) {
      const place = this.entry(nr);
      const empty = this.base ? ZEROS : NONE;
      if (place === empty || (place === NONE && !this.base)) continue;
      this.setEntry(nr, empty);
      this.written = true;
      // Until the index is stored, the old content has to stay.
      if (place > ZEROS) (this.volatile ? this.spare : this.freed).push(place);
    }
  }

  flush(): void {
    if (this.volatile || this.readOnly) return;
    if (this.dirtyPages.size === 0 && !this.tableDirty) {
      if (this.written) this.file.flush();
      this.written = false;
      return;
    }
    // Content first, then what leads to it.
    this.file.flush();
    for (const index of this.dirtyPages) this.file.write(this.table[index]! * UNIT, new Uint8Array(this.pages.get(index)!.buffer));
    if (this.tableDirty) {
      this.file.flush();
      this.file.write(UNIT, new Uint8Array(this.table.buffer));
    }
    const head = new Uint8Array(UNIT);
    for (let i = 0; i < MAGIC.length; i++) head[i] = MAGIC.charCodeAt(i);
    const v = new DataView(head.buffer);
    v.setUint32(8, this.chunk, true);
    v.setBigUint64(16, BigInt(this.size), true);
    v.setUint32(24, this.end, true);
    this.file.write(0, head);
    this.file.flush();
    // Keep the whole metadata update available for retry until it is durable.
    this.dirtyPages.clear();
    this.tableDirty = false;
    this.written = false;
    for (const place of this.freed) this.spare.push(place);
    this.freed = [];
  }

  /** All chunks that are stored, for copying them somewhere else. */
  *stored(includeDiscards = false): Generator<{ offset: number; bytes: Uint8Array }> {
    const { chunk } = this;
    for (let index = 0; index < this.table.length; index++) {
      const page = this.page(index);
      if (!page) continue;
      for (let i = 0; i < PER_PAGE; i++) {
        if (page[i] === NONE || (!includeDiscards && page[i] === ZEROS)) continue;
        const offset = (index * PER_PAGE + i) * chunk;
        const bytes = new Uint8Array(Math.min(chunk, this.size - offset));
        if (page[i] !== ZEROS) this.file.read(page[i]! * UNIT, bytes);
        yield { offset, bytes };
      }
    }
  }
  close(): void {
    try {
      this.flush();
    } finally {
      try {
        this.file.close();
      } finally {
        this.base?.close?.();
      }
    }
  }
}

/** A disk image as it is: every byte of the disk at its place in the file. */
export class RawDisk implements BlockDevice {
  readonly name: string;
  readonly size: number;
  readonly sectorSize = 512;
  readonly readOnly: boolean;
  private readonly file: DiskFile;

  constructor(name: string, file: DiskFile, readOnly = false) {
    this.name = name;
    this.file = file;
    this.size = Math.floor(file.size / 512) * 512;
    this.readOnly = readOnly;
  }
  read(offset: number, dst: Uint8Array): void {
    this.file.read(offset, dst);
  }
  write(offset: number, src: Uint8Array): void {
    this.file.write(offset, src);
  }
  flush(): void {
    if (!this.readOnly) this.file.flush();
  }
  close(): void {
    try {
      this.flush();
    } finally {
      this.file.close();
    }
  }
}

/** Bytes in memory that behave like a file. */
export class MemoryFile implements DiskFile {
  private static readonly PART = 1 << 20;
  size = 0;
  private readonly parts: (Uint8Array | undefined)[] = [];
  constructor(content?: Uint8Array) {
    const P = MemoryFile.PART;
    if (!content) return;
    this.size = content.length;
    // Without a copy, unless somebody writes.
    for (let at = 0; at < content.length; at += P) this.parts.push(content.subarray(at, at + P));
  }
  private each(at: number, length: number, fn: (part: number, within: number, done: number, n: number) => void): void {
    const P = MemoryFile.PART;
    for (let done = 0; done < length; ) {
      const part = Math.floor((at + done) / P);
      const within = at + done - part * P;
      const n = Math.min(P - within, length - done);
      fn(part, within, done, n);
      done += n;
    }
  }
  read(at: number, dst: Uint8Array): void {
    this.each(at, dst.length, (part, within, done, n) => {
      const from = this.parts[part]?.subarray(within, within + n);
      if (from) dst.set(from, done);
      if (!from || from.length < n) dst.fill(0, done + (from?.length ?? 0), done + n);
    });
  }
  write(at: number, src: Uint8Array): void {
    this.each(at, src.length, (part, within, done, n) => {
      let to = this.parts[part];
      if (!to || to.length < MemoryFile.PART) {
        to = new Uint8Array(MemoryFile.PART);
        to.set(this.parts[part] ?? []);
        this.parts[part] = to;
      }
      to.set(src.subarray(done, done + n), within);
    });
    this.size = Math.max(this.size, at + src.length);
  }
  flush(): void {}
  close(): void {
    this.parts.length = 0;
  }
  toBytes(): Uint8Array {
    const out = new Uint8Array(this.size);
    this.read(0, out);
    return out;
  }
}
