/**
 * Memory that programs reach through addresses. An address holds the number of
 * a region in its upper half and the offset inside in the lower one, so a stray
 * one never points to anything else.
 */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { HiddenInode } from '../../fs/anon.ts';
import type { HiddenFs } from '../../fs/anon.ts';
import { PageCache } from '../../fs/pagecache.ts';
import type { PhysMem } from '../../mm/phys.ts';

export interface Region {
  readonly number: number;
  /** Where `size` bytes from `off` on are in `view`, or -1 if they are not in one piece or outside. */
  find(off: number, size: number): number;
  readonly view: DataView;
  readonly size: number;
}

/** Numbers below this belong to the context, the stack and the packet of the program that runs. */
export const FIRST_REGION = 16;
let lastRegion = FIRST_REGION;

/** Grows when it is used, up to `size`. */
export class Buffer implements Region {
  readonly number = lastRegion++;
  readonly size: number;
  view = new DataView(new ArrayBuffer(0));

  constructor(size: number) {
    this.size = size;
  }
  find(off: number, size: number): number {
    if (off < 0 || off + size > this.size) return -1;
    if (off + size > this.view.byteLength) this.grow(off + size);
    return off;
  }
  private grow(needed: number): void {
    const bytes = new Uint8Array(Math.min(this.size, Math.max(256, needed, this.view.byteLength * 2)));
    bytes.set(new Uint8Array(this.view.buffer));
    this.view = new DataView(bytes.buffer);
  }
}

/** The same in pages that processes can map. `mirror` pages at the end are shown a second time behind it. */
class SharedPages extends PageCache {
  private readonly pages: number;
  private readonly mirror: number;
  constructor(phys: PhysMem, inode: HiddenInode, pages: number, mirror: number) {
    super(phys, inode, true);
    this.pages = pages;
    this.mirror = mirror;
  }
  private real(index: number): number {
    return index >= this.pages ? index - this.mirror : index;
  }
  override peek(index: number): number | undefined {
    return super.peek(this.real(index));
  }
  override load(index: number): number {
    return super.fresh(this.real(index));
  }
  override fresh(index: number): number {
    return super.fresh(this.real(index));
  }
}

export class SharedBuffer implements Region {
  readonly number = lastRegion++;
  readonly size: number;
  readonly pages: PageCache;
  private readonly phys: PhysMem;
  /** Pages behind the end that show the last ones again. */
  private readonly mirror: number;

  constructor(fs: HiddenFs, phys: PhysMem, size: number, now: bigint, mirror = 0) {
    this.phys = phys;
    this.size = size;
    this.mirror = mirror;
    const inode = new HiddenInode(fs, 0o600, now);
    this.pages = new SharedPages(phys, inode, Math.ceil(size / PAGE_SIZE), mirror);
    inode.pages = this.pages;
    inode.size = this.mapped;
  }
  get view(): DataView {
    return this.phys.view;
  }
  /** Bytes that a process can map. */
  get mapped(): number {
    return (Math.ceil(this.size / PAGE_SIZE) + this.mirror) * PAGE_SIZE;
  }
  find(off: number, size: number): number {
    if (off < 0 || off + size > this.size + this.mirror * PAGE_SIZE) return -1;
    const within = off % PAGE_SIZE;
    return within + size > PAGE_SIZE ? -1 : this.pages.fresh((off - within) / PAGE_SIZE) * PAGE_SIZE + within;
  }
  free(): void {
    this.pages.drop();
  }
}

// ---- copies, piece by piece where a page ends

function* pieces(region: Region, off: number, size: number): Generator<[at: number, done: number, length: number]> {
  for (let done = 0; done < size; ) {
    let length = size - done;
    if (region instanceof SharedBuffer) length = Math.min(length, PAGE_SIZE - ((off + done) % PAGE_SIZE));
    const at = region.find(off + done, length);
    if (at < 0) throw new RangeError(`bpf: ${size} bytes at ${off} are outside`);
    yield [at, done, length];
    done += length;
  }
}
export function readBytes(region: Region, off: number, size: number): Uint8Array {
  const out = new Uint8Array(size);
  for (const [at, done, length] of pieces(region, off, size)) out.set(new Uint8Array(region.view.buffer, region.view.byteOffset + at, length), done);
  return out;
}
export function writeBytes(region: Region, off: number, bytes: Uint8Array): void {
  for (const [at, done, length] of pieces(region, off, bytes.length)) new Uint8Array(region.view.buffer, region.view.byteOffset + at, length).set(bytes.subarray(done, done + length));
}
