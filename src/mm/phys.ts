import { ENOMEM, fail } from '../kernel/errno.ts';
import type { PageCache } from '../fs/pagecache.ts';
import { PAGE_SHIFT, PAGE_SIZE } from '../cpu/layout.ts';
import type { AddressSpace } from './address-space.ts';
import { Evictor } from './evictor.ts';
import { SwapSpace } from './swap.ts';
import type { Vma } from './vma.ts';

/** What the CPU gets on top of the machine's memory. It is address space until code runs. */
const CPU_MEGABYTES = 64;
const MAX_MEGABYTES = 4096;

/**
 * The machine's memory, handed out in 4 KiB frames with a use count each.
 * It is one WebAssembly memory of fixed size, so the views below never go stale.
 */
const RESERVE = 32;

export class PhysMem {
  readonly memory: WebAssembly.Memory;
  readonly u8: Uint8Array;
  readonly u32: Uint32Array;
  readonly i32: Int32Array;
  readonly view: DataView;
  /** Number of frames including those reserved for the CPU. */
  readonly frames: number;
  /** The first frame that is not reserved for the CPU. */
  readonly first: number;
  /** How many users each frame has. 0 means free. */
  readonly uses: Int32Array;
  /** The control group that pays for each frame, 0 for none. */
  readonly payers: Uint32Array;
  /** Who pays for frames that are taken from now on. */
  payer = 0;
  onCharge: ((payer: number, frames: number) => void) | null = null;
  /** The same for frames with content of files, which are a part of the others. */
  onCached: ((payer: number, frames: number) => void) | null = null;
  private readonly freeList: Uint32Array;
  private freeCount = 0;
  /** All page caches that hold frames, oldest first. */
  readonly caches = new Set<PageCache>();
  /** All programs' memory, also that of programs on their way in or out. */
  readonly spaces = new Set<AddressSpace>();
  /** Where pages go when there is no room for them here. */
  readonly swap = new SwapSpace();
  readonly evictor = new Evictor(this);
  /** Frames that only whoever makes room may take: writing pages out needs some memory, too. */
  private reserve = RESERVE;
  /** Mappings whose content may be thrown away. */
  readonly droppable = new Set<Vma>();
  /** Asked to release memory when frames run out. Returns true if it freed something. */
  reclaim: (() => boolean) | null = null;
  /** Called before a frame that held program code goes back to the free list. */
  onFree: ((frame: number) => void) | null = null;
  /** Pages of files that will have to be written to storage, negative when that turned out unnecessary. */
  onDirty: ((pages: number) => void) | null = null;
  /** Called after the kernel wrote to a frame that may hold program code. */
  onWrite: ((frame: number) => void) | null = null;

  constructor(megabytes: number) {
    const pages = Math.min(megabytes + CPU_MEGABYTES, MAX_MEGABYTES) * 16;
    this.memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
    const buffer = this.memory.buffer;
    this.u8 = new Uint8Array(buffer);
    this.u32 = new Uint32Array(buffer);
    this.i32 = new Int32Array(buffer);
    this.view = new DataView(buffer);
    this.frames = this.u8.length / PAGE_SIZE;
    this.first = (CPU_MEGABYTES << 20) / PAGE_SIZE;
    this.uses = new Int32Array(this.frames);
    this.payers = new Uint32Array(this.frames);
    this.freeList = new Uint32Array(this.frames);
    // Low frames come out first, which keeps the touched part of the memory small.
    for (let f = this.frames - 1; f >= this.first; f--) this.freeList[this.freeCount++] = f;
  }

  get free(): number {
    return this.freeCount;
  }
  get total(): number {
    return this.frames - this.first;
  }

  /** A frame with one user. Zeroed unless the caller overwrites all of it anyway. */
  alloc(zeroed = true, payer = this.payer): number {
    while (this.freeCount <= this.reserve) if (!this.makeRoom()) fail(ENOMEM);
    const frame = this.freeList[--this.freeCount]!;
    this.uses[frame] = 1;
    if (payer !== 0) {
      this.payers[frame] = payer;
      this.onCharge!(payer, 1);
    }
    if (zeroed) this.u8.fill(0, frame << PAGE_SHIFT, (frame << PAGE_SHIFT) + PAGE_SIZE);
    return frame;
  }

  private makeRoom(): boolean {
    if (!this.reclaim || this.reserve === 0) return false;
    this.reserve = 0;
    try {
      return this.reclaim();
    } finally {
      this.reserve = RESERVE;
    }
  }

  get(frame: number): void {
    this.uses[frame]!++;
  }

  put(frame: number): void {
    const n = --this.uses[frame]!;
    if (n > 0) return;
    if (n < 0) throw new Error(`frame ${frame} released twice`);
    this.onFree?.(frame);
    const payer = this.payers[frame]!;
    if (payer !== 0) {
      this.payers[frame] = 0;
      this.onCharge!(payer, -1);
    }
    this.freeList[this.freeCount++] = frame;
  }

  /** The bytes of a frame. */
  page(frame: number): Uint8Array {
    const start = frame * PAGE_SIZE;
    return this.u8.subarray(start, start + PAGE_SIZE);
  }
}
