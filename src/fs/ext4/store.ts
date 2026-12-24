import { EROFS, Errno, fail } from '../../kernel/errno.ts';
import type { Disk } from './device.ts';

/** A metadata block in memory. */
export class Block {
  readonly nr: number;
  readonly data: Uint8Array;
  readonly view: DataView;
  /** Puts the checksum into the block. Runs once per commit, not once per change. */
  seal: ((block: Block) => void) | null = null;
  /** The content passed its checks after it was read. */
  checked = false;
  /** Used since the cache was last cleaned. */
  used = true;
  /** Stays in memory for good. */
  pinned = false;
  /** Bitmaps are sealed first, because their checksums go into the descriptors. The superblock comes last. */
  order: 0 | 1 | 2 = 1;
  /** Operation that last saved the content for undoing. */
  savedBy = 0;

  constructor(nr: number, size: number) {
    this.nr = nr;
    this.data = new Uint8Array(size);
    this.view = new DataView(this.data.buffer);
  }
}

interface Saved {
  block: Block;
  /** Content before the operation. null for a block that the operation brought into being. */
  before: Uint8Array | null;
  seal: Block['seal'];
  checked: boolean;
}

/**
 * All metadata blocks in memory, and the changes on their way to the disk.
 *
 * Changes happen in operations. An operation takes effect as a whole or not at
 * all: when it throws, every block and every value registered with `onUndo` is
 * put back. That is what keeps the filesystem consistent on every error path,
 * wherever the error comes from.
 */
export class Store {
  readonly disk: Disk;
  private readonly cache = new Map<number, Block>();
  /** Blocks to keep, except for those that cannot go. */
  maxBlocks: number;
  /** Size of the cache that makes it worth looking for blocks to drop. */
  private evictAt = 0;
  /** Changed since the last commit. */
  readonly changed = new Map<number, Block>();
  /** In the journal, but not yet in place. */
  readonly logged = new Map<number, Block>();
  /** Every block number in the journal since it was last emptied. */
  readonly inLog = new Set<number>();
  /** Freed in this transaction. Older copies in the journal must not come back. */
  readonly revoked = new Set<number>();
  /** Keep track of revocations at all? */
  journaled = false;
  /** Told when metadata cannot be read, before that fails. */
  onBadRead: ((nr: number, error: Errno) => void) | null = null;
  /** Set when changes are no longer allowed. */
  frozen = false;

  private depth = 0;
  private serial = 1;
  private failed = false;
  private readonly saved: Saved[] = [];
  private readonly undo: (() => void)[] = [];
  private readonly dropped: number[] = [];
  private readonly spare: Uint8Array[] = [];

  constructor(disk: Disk, cacheBytes: number) {
    this.disk = disk;
    this.maxBlocks = Math.ceil(cacheBytes / disk.blockSize);
  }

  /** Number of the running operation. */
  get operation(): number {
    return this.serial;
  }
  get busy(): boolean {
    return this.depth > 0;
  }
  /** Blocks touched by the running operation. Long ones stop and continue in another one. */
  get touched(): number {
    return this.saved.length;
  }

  /** The block from memory or disk. The caller has to look at `checked`. */
  read(nr: number): Block {
    let block = this.cache.get(nr);
    if (block) {
      block.used = true;
      return block;
    }
    if (this.cache.size >= this.evictAt && this.depth === 0) this.evict();
    block = new Block(nr, this.disk.blockSize);
    try {
      this.disk.read(nr, block.data);
    } catch (e) {
      if (e instanceof Errno) this.onBadRead?.(nr, e);
      throw e;
    }
    this.cache.set(nr, block);
    return block;
  }

  /** The block if it is in memory. */
  peek(nr: number): Block | undefined {
    return this.cache.get(nr);
  }

  /** A block with new content, zeros at first. */
  fresh(nr: number): Block {
    const old = this.cache.get(nr);
    if (old) {
      this.change(old);
      old.data.fill(0);
      old.seal = null;
      old.checked = true;
      return old;
    }
    this.mustBeOpen();
    const block = new Block(nr, this.disk.blockSize);
    block.checked = true;
    block.savedBy = this.serial;
    this.cache.set(nr, block);
    this.saved.push({ block, before: null, seal: null, checked: false });
    return block;
  }

  /** Announce a change, before making it. */
  change(block: Block): void {
    if (block.savedBy === this.serial) return;
    this.mustBeOpen();
    if (this.cache.get(block.nr) !== block) throw new Error(`stale ext4 block ${block.nr}`);
    const before = this.spare.pop() ?? new Uint8Array(this.disk.blockSize);
    before.set(block.data);
    this.saved.push({ block, before, seal: block.seal, checked: block.checked });
    block.savedBy = this.serial;
  }

  /** Note a change made between operations, while a commit collects what belongs to it. */
  put(block: Block): void {
    this.changed.set(block.nr, block);
    this.revoked.delete(block.nr);
  }

  /** The metadata block was freed. */
  drop(nr: number): void {
    this.mustBeOpen();
    this.dropped.push(nr);
  }

  /** Something other than a block changed: how to take it back. */
  onUndo(fn: () => void): void {
    this.mustBeOpen();
    this.undo.push(fn);
  }

  private mustBeOpen(): void {
    if (this.depth === 0) throw new Error('ext4 change outside of an operation');
  }

  /** Run `fn` as one operation. Operations inside of operations belong to the outermost one. */
  atomic<T>(fn: () => T): T {
    if (this.depth === 0) {
      if (this.frozen) fail(EROFS);
      if (this.cache.size >= this.evictAt) this.evict();
      this.failed = false;
    }
    this.depth++;
    try {
      const result = fn();
      // Someone caught an error of an inner operation. The parts of it cannot be told apart any more.
      if (this.failed) throw new Error('ext4 operation continued after a failure');
      if (this.depth === 1) this.finish();
      return result;
    } catch (e) {
      this.failed = true;
      if (this.depth === 1) this.rollBack();
      throw e;
    } finally {
      this.depth--;
    }
  }

  private finish(): void {
    for (const { block, before } of this.saved) {
      this.changed.set(block.nr, block);
      if (this.revoked.size > 0) this.revoked.delete(block.nr);
      if (before) this.recycle(before);
    }
    for (const nr of this.dropped) {
      this.cache.delete(nr);
      this.changed.delete(nr);
      this.logged.delete(nr);
      if (this.journaled && this.inLog.has(nr)) this.revoked.add(nr);
    }
    this.reset();
  }

  private rollBack(): void {
    for (let i = this.saved.length - 1; i >= 0; i--) {
      const { block, before, seal, checked } = this.saved[i]!;
      if (before) {
        block.data.set(before);
        block.seal = seal;
        block.checked = checked;
        this.recycle(before);
      } else {
        this.cache.delete(block.nr);
      }
    }
    for (let i = this.undo.length - 1; i >= 0; i--) this.undo[i]!();
    this.reset();
  }

  private reset(): void {
    this.saved.length = 0;
    this.undo.length = 0;
    this.dropped.length = 0;
    this.serial++;
  }

  private recycle(buffer: Uint8Array): void {
    if (this.spare.length < 64) this.spare.push(buffer);
  }

  /** Drop clean blocks that were not used lately. */
  private evict(): void {
    if (this.cache.size < this.maxBlocks) return;
    const step = Math.ceil(this.maxBlocks / 8);
    let goal = step;
    for (const [nr, block] of this.cache) {
      if (goal === 0) break;
      if (block.pinned || block.used || this.changed.has(nr) || this.logged.has(nr)) {
        // Another chance at the end of the queue.
        block.used = false;
        this.cache.delete(nr);
        this.cache.set(nr, block);
        goal -= 0.25;
        if (goal < 0) goal = 0;
        continue;
      }
      this.cache.delete(nr);
      goal = Math.max(0, goal - 1);
    }
    // During a large transaction most blocks cannot go. Do not search in vain for each new one.
    this.evictAt = Math.max(this.maxBlocks, this.cache.size + step);
  }

  /** Forget everything that can be read again. */
  clear(): void {
    for (const [nr, block] of this.cache) if (!block.pinned && !this.changed.has(nr) && !this.logged.has(nr)) this.cache.delete(nr);
  }

  /** Write blocks to their places, neighbours in one go. */
  writeHome(blocks: Iterable<Block>): void {
    const size = this.disk.blockSize;
    const list = [...blocks].sort((a, b) => a.nr - b.nr);
    const most = Math.max(1, Math.floor((1 << 20) / size));
    let buffer: Uint8Array | null = null;
    for (let i = 0; i < list.length; ) {
      let n = 1;
      while (i + n < list.length && n < most && list[i + n]!.nr === list[i]!.nr + n) n++;
      if (n === 1) {
        this.disk.write(list[i]!.nr, list[i]!.data);
      } else {
        buffer ??= new Uint8Array(most * size);
        for (let k = 0; k < n; k++) buffer.set(list[i + k]!.data, k * size);
        this.disk.write(list[i]!.nr, buffer.subarray(0, n * size));
      }
      i += n;
    }
  }
}
