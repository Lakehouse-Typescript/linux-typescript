import { EINVAL, EIO, EUCLEAN, fail } from '../../kernel/errno.ts';
import { crc32c, crc32cU32 } from './crc.ts';
import type { Disk } from './device.ts';
import type { Block } from './store.ts';

/**
 * The journal: a ring of blocks in the jbd2 format, see "Journal (jbd2)" in the
 * kernel documentation. Numbers are big-endian here.
 *
 * Transactions are written one after the other. Once enough of the ring is
 * used, right after a commit, all blocks in it are written to their places and
 * the ring starts over from empty. Nothing uncommitted is in memory at that
 * moment except in later operations, so no block ever needs two versions.
 */

const MAGIC = 0xc03b3998;
const DESCRIPTOR = 1;
const COMMIT = 2;
const SUPER_V1 = 3;
const SUPER_V2 = 4;
const REVOKE = 5;

const JSB = {
  type: 0x4, blockSize: 0xc, length: 0x10, first: 0x14, sequence: 0x18, start: 0x1c, errno: 0x20, compat: 0x24, incompat: 0x28,
  roCompat: 0x2c, uuid: 0x30, checksumType: 0x50, fastBlocks: 0x54, head: 0x58, checksum: 0xfc,
} as const;

const J_REVOKE = 0x1;
const J_64BIT = 0x2;
const J_ASYNC = 0x4;
const J_CSUM_V2 = 0x8;
const J_CSUM_V3 = 0x10;
const J_FAST_COMMIT = 0x20;
const J_KNOWN = J_REVOKE | J_64BIT | J_ASYNC | J_CSUM_V2 | J_CSUM_V3 | J_FAST_COMMIT;
const CRC32C = 4;

const TAG_ESCAPED = 1;
const TAG_SAME_UUID = 2;
const TAG_LAST = 8;

/** Where blocks of the journal file are on the disk. */
export type Locate = (index: number) => { start: number; count: number };

interface Tag {
  target: number;
  /** Position in the ring. */
  at: number;
  escaped: boolean;
  checksum: number;
}
interface Transaction {
  sequence: number;
  tags: Tag[];
  revoked: number[];
}

export class Journal {
  private readonly disk: Disk;
  private readonly locate: Locate;
  private readonly log: (message: string) => void;
  private readonly size: number;
  private readonly superBlock: Uint8Array;
  private readonly sb: DataView;
  private readonly v2: boolean;
  /** The ring is [first, end). */
  private readonly first: number;
  private readonly end: number;
  /** Next transaction number and position to write. */
  private sequence: number;
  private head: number;
  private used = 0;
  private smallBuffer?: Uint8Array;
  private incompat: number;
  private seed: number;

  constructor(disk: Disk, locate: Locate, length: number, log: (message: string) => void) {
    this.disk = disk;
    this.locate = locate;
    this.log = log;
    this.size = disk.blockSize;
    this.superBlock = new Uint8Array(this.size);
    this.sb = new DataView(this.superBlock.buffer);
    const bad = (message: string): never => {
      log(`journal: ${message}`);
      return fail(EUCLEAN);
    };
    if (length < 2) bad('file is too short');
    this.readBlock(0, this.superBlock);
    const type = this.sb.getUint32(JSB.type);
    if (this.sb.getUint32(0) !== MAGIC || (type !== SUPER_V1 && type !== SUPER_V2)) bad('no superblock');
    this.v2 = type === SUPER_V2;
    this.incompat = this.v2 ? this.sb.getUint32(JSB.incompat) : 0;
    if (this.incompat & ~J_KNOWN || (this.v2 && this.sb.getUint32(JSB.roCompat) !== 0)) {
      log('journal: uses features that are not supported');
      fail(EINVAL);
    }
    if (this.sb.getUint32(JSB.blockSize) !== this.size) bad('has another block size than the filesystem');
    if (this.checksums) {
      if (this.sb.getUint8(JSB.checksumType) !== CRC32C) bad('unknown checksum algorithm');
      if (this.superChecksum() !== this.sb.getInt32(JSB.checksum)) bad('superblock checksum is wrong');
    }
    const total = this.sb.getUint32(JSB.length);
    this.first = this.sb.getUint32(JSB.first);
    const fast = this.incompat & J_FAST_COMMIT ? this.sb.getUint32(JSB.fastBlocks) || 256 : 0;
    this.end = total - fast;
    if (total > length || this.first < 1 || this.end - this.first < 16) bad('impossible size');
    this.seed = crc32c(-1, this.superBlock, JSB.uuid, JSB.uuid + 16);
    this.sequence = this.sb.getUint32(JSB.sequence);
    this.head = this.first;
    const start = this.sb.getUint32(JSB.start);
    if (start !== 0 && (start < this.first || start >= this.end)) bad('impossible start');
  }

  /** Blocks in the ring. */
  get capacity(): number {
    return this.end - this.first;
  }
  get usedBlocks(): number {
    return this.used;
  }
  /** The last user did not shut down cleanly. */
  get needsRecovery(): boolean {
    return this.sb.getUint32(JSB.start) !== 0;
  }
  /** An error the last user left here. */
  get error(): number {
    return this.sb.getInt32(JSB.errno);
  }
  private get checksums(): boolean {
    return (this.incompat & (J_CSUM_V2 | J_CSUM_V3)) !== 0;
  }
  private get wide(): boolean {
    return (this.incompat & J_64BIT) !== 0;
  }
  /** Bytes of a tag, without the UUID behind the first one. Observed with debugfs for version 2. */
  private get tagSize(): number {
    if (this.incompat & J_CSUM_V3) return 16;
    return 8 + (this.wide ? 4 : 0) + (this.incompat & J_CSUM_V2 ? 2 : 0);
  }

  private readBlock(index: number, dst: Uint8Array): void {
    this.disk.read(this.locate(index).start, dst);
  }

  private superChecksum(): number {
    const copy = this.superBlock.slice(0, 1024);
    copy.fill(0, JSB.checksum, JSB.checksum + 4);
    return crc32c(-1, copy);
  }

  private writeSuper(start: number, sequence = this.sequence): void {
    this.sb.setUint32(JSB.start, start);
    this.sb.setUint32(JSB.sequence, sequence);
    if (this.checksums) this.sb.setInt32(JSB.checksum, this.superChecksum());
    this.disk.write(this.locate(0).start, this.superBlock);
  }

  /** Nothing more will be written. Leave a note for the next user of the disk. */
  abort(): void {
    this.sb.setInt32(JSB.errno, -EIO);
    this.writeSuper(this.sb.getUint32(JSB.start), this.sb.getUint32(JSB.sequence));
  }

  private next(at: number): number {
    return at + 1 === this.end ? this.first : at + 1;
  }

  /** Is the 32-bit checksum at `at` that of the block with the field counted as zero? */
  private blockIsGood(block: Uint8Array, view: DataView, at: number): boolean {
    if (!this.checksums) return true;
    const want = view.getInt32(at);
    view.setInt32(at, 0);
    const got = crc32c(this.seed, block);
    view.setInt32(at, want);
    return got === want;
  }

  private dataChecksum(sequence: number, data: Uint8Array): number {
    // The number goes in as it stands in the header, big-endian.
    const swapped = ((sequence & 0xff) << 24) | ((sequence & 0xff00) << 8) | ((sequence >>> 8) & 0xff00) | (sequence >>> 24);
    const c = crc32c(crc32cU32(this.seed, swapped), data);
    return this.incompat & J_CSUM_V3 ? c : c & 0xffff;
  }

  /** Find the complete transactions, oldest first. */
  private scan(): Transaction[] {
    const found: Transaction[] = [];
    const block = new Uint8Array(this.size);
    const view = new DataView(block.buffer);
    const data = new Uint8Array(this.size);
    let at = this.sb.getUint32(JSB.start);
    let sequence = this.sb.getUint32(JSB.sequence);
    let left = this.capacity;
    let current: Transaction = { sequence, tags: [], revoked: [] };
    const step = (n: number): boolean => {
      left -= n;
      for (let i = 0; i < n && left >= 0; i++) at = this.next(at);
      return left > 0;
    };
    while (left > 0) {
      this.readBlock(at, block);
      if (view.getUint32(0) !== MAGIC || view.getUint32(8) !== sequence) break;
      const type = view.getUint32(4);
      if (type === DESCRIPTOR) {
        if (!this.blockIsGood(block, view, this.size - 4)) break;
        const tags = this.readTags(view, at);
        current.tags.push(...tags);
        if (!step(1 + tags.length)) break;
      } else if (type === REVOKE) {
        if (!this.blockIsGood(block, view, this.size - 4)) break;
        const bytes = Math.min(view.getUint32(12), this.size);
        const width = this.wide ? 8 : 4;
        for (let p = 16; p + width <= bytes; p += width)
          current.revoked.push(this.wide ? view.getUint32(p) * 2 ** 32 + view.getUint32(p + 4) : view.getUint32(p));
        if (!step(1)) break;
      } else if (type === COMMIT) {
        if (!this.blockIsGood(block, view, 16)) break;
        // The blocks have to be the ones that were committed, whatever the disk did.
        const damaged = this.checksums && current.tags.some((t) => {
          this.readBlock(t.at, data);
          return this.dataChecksum(sequence, data) !== t.checksum;
        });
        if (damaged) {
          this.log(`journal: transaction ${sequence} is damaged, stopping before it`);
          break;
        }
        found.push(current);
        sequence = (sequence + 1) >>> 0;
        current = { sequence, tags: [], revoked: [] };
        if (!step(1)) break;
      } else {
        break;
      }
    }
    return found;
  }

  private readTags(view: DataView, descriptor: number): Tag[] {
    const tags: Tag[] = [];
    const limit = this.size - (this.checksums ? 4 : 0);
    let at = descriptor;
    for (let p = 12; p + this.tagSize <= limit && tags.length < this.capacity; ) {
      const v3 = (this.incompat & J_CSUM_V3) !== 0;
      const flags = v3 ? view.getUint32(p + 4) : view.getUint16(p + 6);
      const high = this.wide ? view.getUint32(p + 8) : 0;
      at = this.next(at);
      tags.push({
        target: high * 2 ** 32 + view.getUint32(p),
        at,
        escaped: (flags & TAG_ESCAPED) !== 0,
        checksum: v3 ? view.getInt32(p + 12) : view.getUint16(p + 4),
      });
      p += this.tagSize + (flags & TAG_SAME_UUID ? 0 : 16);
      if (flags & TAG_LAST) break;
    }
    return tags;
  }

  /**
   * Bring the blocks of all complete transactions to their places. `put`
   * receives the newest version of each. Returns the number of transactions.
   */
  recover(put: (target: number, data: Uint8Array) => void): number {
    if (!this.needsRecovery) return 0;
    if (this.incompat & J_FAST_COMMIT) this.refuseFastCommits();
    if (this.incompat & J_ASYNC && !this.checksums) {
      this.log('journal: asynchronous commits without checksums cannot be recovered safely, run e2fsck');
      fail(EINVAL);
    }
    const list = this.scan();
    // A revocation hides the block in its own and in all earlier transactions.
    const revoked = new Map<number, number>();
    list.forEach((t, i) => t.revoked.forEach((nr) => revoked.set(nr, i)));
    const newest = new Map<number, Tag>();
    list.forEach((t, i) => {
      for (const tag of t.tags) {
        if ((revoked.get(tag.target) ?? -1) >= i) continue;
        if (tag.target >= this.disk.blocks) {
          this.log(`journal: transaction ${t.sequence} changes block ${tag.target}, which does not exist`);
          fail(EUCLEAN);
        }
        newest.set(tag.target, tag);
      }
    });
    const data = new Uint8Array(this.size);
    for (const [target, tag] of [...newest].sort((a, b) => a[0] - b[0])) {
      this.readBlock(tag.at, data);
      if (tag.escaped) new DataView(data.buffer).setUint32(0, MAGIC);
      put(target, data);
    }
    // One number is skipped, so that a half-written transaction is not mistaken for a new one.
    this.sequence = (this.sb.getUint32(JSB.sequence) + list.length + 1) >>> 0;
    return list.length;
  }

  private refuseFastCommits(): void {
    const block = new Uint8Array(this.size);
    this.readBlock(this.end, block);
    if (block.every((b) => b === 0)) return;
    this.log('journal: contains fast commits, run e2fsck to recover them');
    fail(EINVAL);
  }

  /** After recovery: the ring is empty. */
  reset(): void {
    this.writeSuper(0);
    this.head = this.first;
    this.used = 0;
  }

  /** Get ready to write. Only possible while the ring is empty. */
  open(wide: boolean, checksums: boolean): void {
    if (this.v2) {
      this.incompat = (this.incompat & ~J_ASYNC) | J_REVOKE | (wide ? J_64BIT : 0);
      if (checksums) this.incompat = (this.incompat & ~J_CSUM_V2) | J_CSUM_V3;
      this.sb.setUint32(JSB.incompat, this.incompat);
      // The old way of checksums does not go together with the new one.
      this.sb.setUint32(JSB.compat, 0);
      if (this.checksums) this.sb.setUint8(JSB.checksumType, CRC32C);
      this.sb.setUint32(JSB.errno, 0);
    }
    this.emptied();
  }

  /** All blocks in the ring are in place. Later transactions start with an empty one. */
  emptied(): void {
    this.used = 0;
    this.writeSuper(this.head);
  }

  /** The last user is done, and nothing is left to recover. */
  close(): void {
    if (this.v2) this.sb.setUint32(JSB.head, this.head);
    this.writeSuper(0);
  }

  private get tagsPerBlock(): number {
    return Math.floor((this.size - 12 - 16 - (this.checksums ? 4 : 0)) / this.tagSize);
  }
  private get revokesPerBlock(): number {
    return Math.floor((this.size - 16 - (this.checksums ? 4 : 0)) / (this.wide ? 8 : 4));
  }

  /** Blocks of the ring that a transaction takes. */
  cost(blocks: number, revoked: number): number {
    return blocks + Math.ceil(blocks / this.tagsPerBlock) + Math.ceil(revoked / this.revokesPerBlock) + 1;
  }

  /**
   * Write a transaction. When this returns, it survives a crash, and so does
   * everything written to the disk before.
   */
  commit(blocks: readonly Block[], revoked: readonly number[], time: bigint): void {
    const cost = this.cost(blocks.length, revoked.length);
    if (cost > this.capacity - this.used) {
      this.log(`journal: a transaction of ${cost} blocks does not fit`);
      fail(EIO);
    }
    // Frequent small fsyncs can share a buffer. A large transaction should not keep its buffer for the life of the mount.
    const buffer = cost <= 16 ? (this.smallBuffer ??= new Uint8Array(this.size * 16)) : new Uint8Array(this.size * 128);
    const out = new RingWriter(this.disk, this.locate, this.head, this.first, this.end, buffer);
    const header = (type: number): DataView => {
      const v = out.take();
      v.setUint32(0, MAGIC);
      v.setUint32(4, type);
      v.setUint32(8, this.sequence);
      return v;
    };
    const seal = (v: DataView, at: number): void => {
      if (this.checksums) v.setInt32(at, crc32c(this.seed, new Uint8Array(v.buffer, v.byteOffset, this.size)));
    };

    for (let i = 0; i < revoked.length; i += this.revokesPerBlock) {
      const part = revoked.slice(i, i + this.revokesPerBlock);
      const v = header(REVOKE);
      let p = 16;
      for (const nr of part) {
        if (this.wide) {
          v.setUint32(p, Math.floor(nr / 2 ** 32));
          p += 4;
        }
        v.setUint32(p, nr);
        p += 4;
      }
      v.setUint32(12, p);
      seal(v, this.size - 4);
    }

    for (let i = 0; i < blocks.length; i += this.tagsPerBlock) {
      const part = blocks.slice(i, i + this.tagsPerBlock);
      const v = header(DESCRIPTOR);
      let p = 12;
      part.forEach((block, k) => {
        const escaped = block.view.getUint32(0) === MAGIC;
        if (escaped) block.view.setUint32(0, 0);
        const flags = (escaped ? TAG_ESCAPED : 0) | (k > 0 ? TAG_SAME_UUID : 0) | (k === part.length - 1 ? TAG_LAST : 0);
        const checksum = this.checksums ? this.dataChecksum(this.sequence, block.data) : 0;
        if (escaped) block.view.setUint32(0, MAGIC);
        v.setUint32(p, block.nr);
        if (this.incompat & J_CSUM_V3) {
          v.setUint32(p + 4, flags);
          v.setInt32(p + 12, checksum);
        } else {
          v.setUint16(p + 4, checksum);
          v.setUint16(p + 6, flags);
        }
        if (this.wide) v.setUint32(p + 8, Math.floor(block.nr / 2 ** 32));
        // The first tag is followed by a UUID, which nobody uses. It stays zero.
        p += this.tagSize + (k === 0 ? 16 : 0);
      });
      seal(v, this.size - 4);
      for (const block of part) {
        const copy = out.take();
        new Uint8Array(copy.buffer, copy.byteOffset, this.size).set(block.data);
        if (copy.getUint32(0) === MAGIC) copy.setUint32(0, 0);
      }
    }
    out.write();
    // Everything has to be there before the block that says so.
    this.disk.flush();

    const v = header(COMMIT);
    v.setUint32(0x30, Number(time / 1_000_000_000n / 2n ** 32n));
    v.setUint32(0x34, Number((time / 1_000_000_000n) & 0xffffffffn));
    v.setUint32(0x38, Number(time % 1_000_000_000n));
    seal(v, 16);
    out.write();
    this.disk.flush();

    this.head = out.at === this.end ? this.first : out.at;
    this.used += cost;
    this.sequence = (this.sequence + 1) >>> 0;
  }
}

/** Collects neighbouring blocks of the ring into large writes. */
class RingWriter {
  private readonly disk: Disk;
  private readonly locate: Locate;
  private readonly first: number;
  private readonly end: number;
  private readonly buffer: Uint8Array;
  private filled = 0;
  /** Position of the first block in the buffer. */
  private from: number;
  /** Position of the next block. */
  at: number;

  constructor(disk: Disk, locate: Locate, at: number, first: number, end: number, buffer: Uint8Array) {
    this.disk = disk;
    this.locate = locate;
    this.at = this.from = at;
    this.first = first;
    this.end = end;
    this.buffer = buffer;
  }

  /** The next block, zeroed. Valid until the next call. */
  take(): DataView {
    const size = this.disk.blockSize;
    if (this.filled === this.buffer.length || this.at === this.end) this.write();
    if (this.at === this.end) this.at = this.from = this.first;
    const start = this.filled;
    this.filled += size;
    this.at++;
    this.buffer.fill(0, start, start + size);
    return new DataView(this.buffer.buffer, start, size);
  }

  write(): void {
    const size = this.disk.blockSize;
    for (let done = 0; done < this.filled; ) {
      const run = this.locate(this.from);
      const n = Math.min(run.count, (this.filled - done) / size);
      this.disk.write(run.start, this.buffer.subarray(done, done + n * size));
      done += n * size;
      this.from += n;
    }
    this.filled = 0;
  }
}
