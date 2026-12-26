import { ENAMETOOLONG, ENOSPC, fail } from '../../kernel/errno.ts';
import { fromBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { DirEmit } from '../vfs.ts';
import { crc32c, crc32cZeros } from './crc.ts';
import type { Ext4Inode } from './inode.ts';
import { COMPAT, FL, INCOMPAT, INO, MAP_BYTES, MODE_OF_TYPE, TYPE_CHECKSUM, TYPE_DIRECTORY } from './layout.ts';
import { HASH_HALF_MD4, HASH_UNSIGNED, hashSupported, nameHash } from './namehash.ts';
import type { NameHash } from './namehash.ts';
import type { Block } from './store.ts';
import { INLINE_INDEX, INLINE_NAME } from './xattr.ts';

/** Bytes of the fake entry with the checksum. */
const TAIL = 12;
/** First index entry of the root and of the other index blocks. */
const ROOT_BASE = 32;
const NODE_BASE = 8;

const entrySize = (nameLength: number): number => (8 + nameLength + 3) & ~3;

/** A stretch of bytes filled with entries: a block, or part of an inode. */
interface Area {
  bytes: Uint8Array;
  view: DataView;
  start: number;
  end: number;
  /** Call before changing the bytes. */
  open(): void;
  /** Call after changing them. */
  close(): void;
}

/** A found entry. Only good until the directory changes. */
export interface Slot {
  area: Area;
  at: number;
  /** Entry before it in the same area, or -1. */
  before: number;
  ino: number;
  type: number;
}

interface Listed {
  name: ByteString;
  ino: number;
  type: number;
  cookie: number;
}
interface Hashed extends NameHash {
  name: ByteString;
  ino: number;
  type: number;
}

/** A block of the index, and the entry that was followed. */
interface Level {
  logical: number;
  block: Block;
  base: number;
  at: number;
}

const COOKIE_END = 2 ** 52 + 2;
const noop = (): void => {};

/**
 * The names in a directory.
 *
 * Small directories are a list in one block (or in the inode itself). When the
 * block is full and the filesystem has dir_index, an index goes in front: a
 * tree over the hashes of the names that leads to the block with an entry.
 *
 * Positions for readers follow the hash as well, already while the directory is
 * small. Entries then keep their position when blocks are split or an index is
 * added, so a reader sees every entry that stays exactly once.
 */
export class Directory {
  readonly inode: Ext4Inode;
  private readonly size: number;
  /** End of the entries in a block. */
  private readonly end: number;
  private version = 0;
  /** Decided when first read, and kept as long as the directory is in memory. */
  private byHash: boolean | null = null;
  private listing: { version: number; from: number; to: number; list: Listed[] } | null = null;
  /** Positions given to entries whose hashes are equal in all bits that a position has. */
  private readonly unusual = new Map<ByteString, number>();
  /** Blocks of a list before this one have no room for an entry of `size` bytes. */
  private full = { size: 0, logical: 0 };

  constructor(inode: Ext4Inode) {
    this.inode = inode;
    this.size = inode.fs.geo.blockSize;
    this.end = this.size - (inode.fs.geo.checksums ? TAIL : 0);
  }

  /** The directory went back to an earlier state. */
  forget(): void {
    this.changed();
    this.full = { size: 0, logical: 0 };
  }
  private changed(): void {
    this.version++;
    this.listing = null;
  }

  private bad(what: string): never {
    return this.inode.fs.corrupt(`directory ${this.inode.ino}: ${what}`, this.inode);
  }

  private get blocks(): number {
    return Math.ceil(this.inode.size / this.size);
  }
  private get inline(): boolean {
    return (this.inode.flags & FL.INLINE_DATA) !== 0;
  }
  private get indexed(): boolean {
    return (this.inode.flags & FL.INDEX) !== 0 && (this.inode.fs.geo.compat & COMPAT.DIR_INDEX) !== 0;
  }

  // ---- blocks and checksums

  /** Directory block `logical`, with its checksum verified. */
  private block(logical: number): Block {
    const block = this.inode.metaBlock(logical);
    if (!block.checked) {
      if (this.inode.fs.geo.checksums && !this.checksumIsGood(block, logical)) this.bad(`checksum of block ${logical} is wrong`);
      block.checked = true;
    }
    this.own(block, logical);
    return block;
  }

  // Only the first block is special for the checksum.
  private readonly sealFirst = (block: Block): void => this.seal(block, 0);
  private readonly sealOther = (block: Block): void => this.seal(block, 1);

  /**
   * Have the checksum of this block kept up to date. The block can stay in
   * memory longer than the inode, so this also replaces an earlier owner,
   * who does not know what happened since, like a new index.
   */
  private own(block: Block, logical: number): void {
    if (this.inode.fs.geo.checksums) block.seal = logical === 0 ? this.sealFirst : this.sealOther;
  }

  /** Where the index in this block starts, or 0 when the block has none. */
  private indexBase(block: Block, logical: number): number {
    if (!this.indexed) return 0;
    if (logical === 0) return ROOT_BASE;
    const v = block.view;
    return v.getUint32(0, true) === 0 && v.getUint16(4, true) === this.size ? NODE_BASE : 0;
  }

  private indexLimit(base: number): number {
    return Math.floor((this.size - base - (this.inode.fs.geo.checksums ? 8 : 0)) / 8);
  }

  private indexChecksum(block: Block, base: number): number {
    const limit = this.indexLimit(base);
    const count = Math.min(limit, block.view.getUint16(base + 2, true));
    const tail = base + 8 * limit;
    let c = crc32c(this.inode.seed, block.data, 0, base + 8 * count);
    c = crc32c(c, block.data, tail, tail + 4);
    return crc32cZeros(c, 4);
  }

  private hasTail(block: Block): boolean {
    const v = block.view;
    const at = this.size - TAIL;
    return v.getUint32(at, true) === 0 && v.getUint16(at + 4, true) === TAIL && v.getUint8(at + 6) === 0 && v.getUint8(at + 7) === TYPE_CHECKSUM;
  }

  private checksumIsGood(block: Block, logical: number): boolean {
    const base = this.indexBase(block, logical);
    if (base > 0) return block.view.getInt32(base + 8 * this.indexLimit(base) + 4, true) === this.indexChecksum(block, base);
    // A block from the time before the filesystem got checksums.
    if (!this.hasTail(block)) return true;
    return block.view.getInt32(this.size - 4, true) === crc32c(this.inode.seed, block.data, 0, this.size - TAIL);
  }

  private seal(block: Block, logical: number): void {
    const base = this.indexBase(block, logical);
    if (base > 0) block.view.setInt32(base + 8 * this.indexLimit(base) + 4, this.indexChecksum(block, base), true);
    else if (this.hasTail(block)) block.view.setInt32(this.size - 4, crc32c(this.inode.seed, block.data, 0, this.size - TAIL), true);
  }

  // ---- entries

  private blockArea(logical: number): Area {
    const block = this.block(logical);
    const { store } = this.inode.fs;
    const end = this.inode.fs.geo.checksums && this.hasTail(block) ? this.end : this.size;
    return { bytes: block.data, view: block.view, start: 0, end, open: () => store.change(block), close: noop };
  }

  /** The two parts of a directory inside of an inode. */
  private inlineAreas(): Area[] {
    const { inode } = this;
    const areas: Area[] = [
      { bytes: inode.raw, view: inode.view, start: INO.map + 4, end: INO.map + MAP_BYTES, open: () => inode.touch(), close: noop },
    ];
    const rest = inode.xattrs.get(INLINE_INDEX, INLINE_NAME)?.slice();
    if (rest && rest.length > 0) {
      const store = (): void => inode.xattrs.set(INLINE_INDEX, INLINE_NAME, rest, 0);
      areas.push({ bytes: rest, view: new DataView(rest.buffer), start: 0, end: rest.length, open: noop, close: store });
    }
    return areas;
  }

  /** Length of the entry at `at`, after making sure that it lies inside of the area. */
  private step(area: Area, at: number): number {
    if (at + 8 > area.end) return this.bad('cut off entry');
    const length = area.view.getUint16(at + 4, true);
    if (length < 8 || length % 4 !== 0 || at + length > area.end || (area.view.getUint32(at, true) !== 0 && entrySize(this.nameLength(area, at)) > length))
      this.bad(`impossible entry at ${at}`);
    return length;
  }

  private nameLength(area: Area, at: number): number {
    return area.view.getUint8(at + 6);
  }
  private typeAt(area: Area, at: number): number {
    return this.inode.fs.geo.incompat & INCOMPAT.FILETYPE ? area.view.getUint8(at + 7) : 0;
  }

  private findIn(area: Area, name: ByteString): Slot | null {
    const { bytes, view } = area;
    const length = name.length;
    // Numbered files and shared prefixes often differ only near the end.
    const first = name.charCodeAt(0);
    const last = name.charCodeAt(length - 1);
    let before = -1;
    for (let at = area.start; at < area.end; ) {
      const step = this.step(area, at);
      if (bytes[at + 6] === length && bytes[at + 8] === first && bytes[at + 7 + length] === last && view.getUint32(at, true) !== 0) {
        let i = 1;
        while (i < length - 1 && bytes[at + 8 + i] === name.charCodeAt(i)) i++;
        if (i >= length - 1) return { area, at, before, ino: view.getUint32(at, true), type: this.typeAt(area, at) };
      }
      before = at;
      at += step;
    }
    return null;
  }

  /** Put an entry into free space of the area. False if there is not enough in one piece. */
  private insertInto(area: Area, name: ByteString, ino: number, type: number): boolean {
    const { view } = area;
    const need = entrySize(name.length);
    for (let at = area.start; at < area.end; ) {
      const step = this.step(area, at);
      const used = view.getUint32(at, true) === 0 ? 0 : entrySize(this.nameLength(area, at));
      if (step - used >= need) {
        area.open();
        if (used > 0) view.setUint16(at + 4, used, true);
        this.write(area.bytes, view, at + used, step - used, name, ino, type);
        area.close();
        return true;
      }
      at += step;
    }
    return false;
  }

  private write(bytes: Uint8Array, view: DataView, at: number, length: number, name: ByteString, ino: number, type: number): void {
    view.setUint32(at, ino, true);
    view.setUint16(at + 4, length, true);
    view.setUint8(at + 6, name.length);
    view.setUint8(at + 7, this.inode.fs.geo.incompat & INCOMPAT.FILETYPE ? type : 0);
    for (let i = 0; i < name.length; i++) bytes[at + 8 + i] = name.charCodeAt(i);
  }

  /** Fill a block with these entries, one after the other. */
  private fill(block: Block, list: readonly { name: ByteString; ino: number; type: number }[], start = 0): void {
    block.data.fill(0, start);
    let at = start;
    list.forEach((e, i) => {
      const length = i === list.length - 1 ? this.end - at : entrySize(e.name.length);
      this.write(block.data, block.view, at, length, e.name, e.ino, e.type);
      at += length;
    });
    if (at === start) block.view.setUint16(at + 4, this.end - at, true);
    if (this.end === this.size) return;
    block.view.setUint16(this.end + 4, TAIL, true);
    block.view.setUint8(this.end + 7, TYPE_CHECKSUM);
  }

  /** Everything except "." and "..". */
  private entriesOf(area: Area, skipDots: boolean): { name: ByteString; ino: number; type: number; at: number; next: number }[] {
    const list = [];
    for (let at = area.start; at < area.end; ) {
      const step = this.step(area, at);
      const ino = area.view.getUint32(at, true);
      if (ino !== 0) {
        const name = fromBytes(area.bytes, at + 8, at + 8 + this.nameLength(area, at));
        if (name.length === 0 || name.includes('/') || name.includes('\0')) this.bad(`impossible name at ${at}`);
        if (!skipDots || (name !== '.' && name !== '..')) list.push({ name, ino, type: this.typeAt(area, at), at, next: at + step });
      }
      at += step;
    }
    return list;
  }

  // ---- the index

  private hash(name: ByteString): NameHash {
    return nameHash(name, this.hashVersion(), this.inode.fs.geo.hashSeed);
  }

  /** Version of this directory's hash, with the kind of characters taken into account. */
  private hashVersion(): number {
    const { geo } = this.inode.fs;
    const own = this.indexed ? this.block(0).view.getUint8(0x1c) : hashSupported(geo.hashVersion) ? geo.hashVersion : HASH_HALF_MD4;
    return own < HASH_UNSIGNED && geo.hashUnsigned ? own + HASH_UNSIGNED : own;
  }

  /** The index is there and we can compute its hash. Without that the directory is still a readable list. */
  private get usable(): boolean {
    return this.indexed && !this.inline && hashSupported(this.hashVersion());
  }

  private readIndex(logical: number, base: number): Level {
    const block = this.block(logical);
    const v = block.view;
    const count = v.getUint16(base + 2, true);
    if (this.indexBase(block, logical) !== base || v.getUint16(base, true) !== this.indexLimit(base) || count === 0 || count > this.indexLimit(base))
      this.bad(`impossible index in block ${logical}`);
    return { logical, block, base, at: 0 };
  }

  private get levels(): number {
    const v = this.block(0).view;
    const levels = v.getUint8(0x1e);
    if (v.getUint8(0x1d) !== 8 || levels > this.maxLevels) this.bad('impossible index root');
    return levels;
  }
  private get maxLevels(): number {
    return this.inode.fs.geo.incompat & INCOMPAT.LARGEDIR ? 2 : 1;
  }

  private countOf(l: Level): number {
    return l.block.view.getUint16(l.base + 2, true);
  }
  private hashAt(l: Level, i: number): number {
    return i === 0 ? 0 : l.block.view.getUint32(l.base + 8 * i, true);
  }
  private targetAt(l: Level, i: number): number {
    const logical = l.block.view.getUint32(l.base + 8 * i + 4, true);
    if (logical === 0 || logical >= this.blocks) this.bad(`index leads to block ${logical}`);
    return logical;
  }

  /** The way to the first block that can have entries with this hash. */
  private descend(hash: number): Level[] {
    const path: Level[] = [];
    const depth = this.levels;
    let l = this.readIndex(0, ROOT_BASE);
    for (let i = 0; ; i++) {
      let lo = 1;
      let hi = this.countOf(l);
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (this.hashAt(l, mid) <= hash) lo = mid + 1;
        else hi = mid;
      }
      l.at = lo - 1;
      path.push(l);
      if (i === depth) return path;
      l = this.readIndex(this.targetAt(l, l.at), NODE_BASE);
    }
  }

  private leafOf(path: Level[]): number {
    const last = path[path.length - 1]!;
    return this.targetAt(last, last.at);
  }

  /** Lowest hash in the next leaf, or null when there is none. The lowest bit says that it continues a hash of this leaf. */
  private nextHash(path: Level[]): number | null {
    for (let i = path.length - 1; i >= 0; i--) if (path[i]!.at + 1 < this.countOf(path[i]!)) return this.hashAt(path[i]!, path[i]!.at + 1);
    return null;
  }

  /** Move `path` to the next leaf. */
  private advance(path: Level[]): void {
    let i = path.length - 1;
    while (path[i]!.at + 1 >= this.countOf(path[i]!)) i--;
    path[i]!.at++;
    for (i++; i < path.length; i++) path[i] = this.readIndex(this.targetAt(path[i - 1]!, path[i - 1]!.at), NODE_BASE);
  }

  // ---- finding

  find(name: ByteString): Slot | null {
    if (name.length > 255) fail(ENAMETOOLONG);
    if (this.inline) {
      for (const area of this.inlineAreas()) {
        const slot = this.findIn(area, name);
        if (slot) return slot;
      }
      return null;
    }
    if (this.usable) {
      const { major } = this.hash(name);
      const path = this.descend(major);
      for (let left = this.blocks; left > 0; left--) {
        const slot = this.findIn(this.blockArea(this.leafOf(path)), name);
        if (slot) return slot;
        if (this.nextHash(path) !== major + 1) return null;
        this.advance(path);
      }
      return this.bad('index runs in circles');
    }
    for (let i = 0; i < this.blocks; i++) {
      const slot = this.findIn(this.blockArea(i), name);
      if (slot) return slot;
    }
    return null;
  }

  lookup(name: ByteString): number | null {
    return this.find(name)?.ino ?? null;
  }

  isEmpty(): boolean {
    if (this.inline) return this.inlineAreas().every((a) => this.entriesOf(a, true).length === 0);
    for (let i = 0; i < this.blocks; i++) if (this.entriesOf(this.blockArea(i), true).length > 0) return false;
    return true;
  }

  get parent(): number {
    if (this.inline) return this.inode.view.getUint32(INO.map, true);
    const slot = this.findIn(this.blockArea(0), '..');
    return slot ? slot.ino : this.bad('no entry for the parent');
  }

  // ---- changing, inside of an operation

  /** Make this the content of a new directory. */
  init(parent: number): void {
    const { logical, block } = this.inode.appendMeta();
    this.fill(block, [{ name: '.', ino: this.inode.ino, type: TYPE_DIRECTORY }, { name: '..', ino: parent, type: TYPE_DIRECTORY }]);
    this.own(block, logical);
  }

  setParent(ino: number): void {
    if (this.inline) {
      this.inode.touch();
      this.inode.view.setUint32(INO.map, ino, true);
      return;
    }
    const slot = this.findIn(this.blockArea(0), '..') ?? this.bad('no entry for the parent');
    slot.area.open();
    slot.area.view.setUint32(slot.at, ino, true);
  }

  /** Let the entry lead to another inode. */
  replace(slot: Slot, ino: number, type: number): void {
    slot.area.open();
    slot.area.view.setUint32(slot.at, ino, true);
    if (this.inode.fs.geo.incompat & INCOMPAT.FILETYPE) slot.area.view.setUint8(slot.at + 7, type);
    slot.area.close();
    this.changed();
  }

  remove(slot: Slot): void {
    const { area, at, before } = slot;
    area.open();
    const length = area.view.getUint16(at + 4, true);
    if (before >= 0) area.view.setUint16(before + 4, area.view.getUint16(before + 4, true) + length, true);
    area.view.setUint32(at, 0, true);
    area.close();
    this.full = { size: 0, logical: 0 };
    this.changed();
  }

  add(name: ByteString, ino: number, type: number): void {
    if (name.length > 255) fail(ENAMETOOLONG);
    this.changed();
    if (this.inline) this.leaveInode();
    if (this.indexed && !this.usable) this.dropIndex();
    if (this.indexed) this.addIndexed(name, ino, type);
    else this.addToList(name, ino, type);
  }

  private addToList(name: ByteString, ino: number, type: number): void {
    const { geo } = this.inode.fs;
    const need = entrySize(name.length);
    let i = this.full.size > 0 && need >= this.full.size ? this.full.logical : 0;
    for (; i < this.blocks; i++) if (this.insertInto(this.blockArea(i), name, ino, type)) return;
    if (this.blocks === 1 && geo.compat & COMPAT.DIR_INDEX && hashSupported(geo.hashVersion)) {
      this.buildIndex();
      this.addIndexed(name, ino, type);
      return;
    }
    const { logical, block } = this.inode.appendMeta();
    this.fill(block, [{ name, ino, type }]);
    this.own(block, logical);
    this.full = { size: need, logical };
  }

  /** Move a directory out of its inode into a block. */
  private leaveInode(): void {
    // Readers keep their positions by hash.
    this.byHash ??= true;
    const { inode } = this;
    const list = this.inlineAreas().flatMap((a) => this.entriesOf(a, true));
    const parent = this.parent;
    inode.touch();
    if (inode.xattrs.get(INLINE_INDEX, INLINE_NAME)) inode.xattrs.remove(INLINE_INDEX, INLINE_NAME);
    inode.startMap();
    inode.size = 0;
    const { logical, block } = inode.appendMeta();
    this.fill(block, [{ name: '.', ino: inode.ino, type: TYPE_DIRECTORY }, { name: '..', ino: parent, type: TYPE_DIRECTORY }, ...list]);
    this.own(block, logical);
  }

  /** Turn a full single block into an index with one leaf. */
  private buildIndex(): void {
    this.byHash ??= true;
    const { inode } = this;
    const root = this.block(0);
    const list = this.entriesOf(this.blockArea(0), true);
    const parent = this.parent;
    const leaf = inode.appendMeta();
    this.fill(leaf.block, list);
    this.own(leaf.block, leaf.logical);
    inode.fs.store.change(root);
    root.data.fill(0);
    this.write(root.data, root.view, 0, 12, '.', inode.ino, TYPE_DIRECTORY);
    this.write(root.data, root.view, 12, this.size - 12, '..', parent, TYPE_DIRECTORY);
    root.view.setUint8(0x1c, inode.fs.geo.hashVersion % HASH_UNSIGNED);
    root.view.setUint8(0x1d, 8);
    this.startIndex(root, ROOT_BASE, [[0, leaf.logical]]);
    inode.touch();
    inode.setFlagBits(inode.flags | FL.INDEX);
  }

  /** Write the pairs of hash and block into an index block. The first hash is not stored. */
  private startIndex(block: Block, base: number, pairs: readonly (readonly [number, number])[]): void {
    block.data.fill(0, base);
    block.view.setUint16(base, this.indexLimit(base), true);
    block.view.setUint16(base + 2, pairs.length, true);
    pairs.forEach(([hash, logical], i) => {
      if (i > 0) block.view.setUint32(base + 8 * i, hash, true);
      block.view.setUint32(base + 8 * i + 4, logical, true);
    });
  }

  private pairsOf(l: Level): [number, number][] {
    return Array.from({ length: this.countOf(l) }, (_, i) => [this.hashAt(l, i), l.block.view.getUint32(l.base + 8 * i + 4, true)]);
  }

  /** A directory whose hash we cannot compute: forget the index, keep the entries. */
  private dropIndex(): void {
    const { inode } = this;
    const parent = this.parent;
    const inner: number[] = [];
    for (let i = 1; i < this.blocks; i++) if (this.indexBase(this.block(i), i) > 0) inner.push(i);
    inode.touch();
    inode.setFlagBits(inode.flags & ~FL.INDEX);
    for (const i of [0, ...inner]) {
      const block = this.block(i);
      inode.fs.store.change(block);
      this.fill(block, i > 0 ? [] : [{ name: '.', ino: inode.ino, type: TYPE_DIRECTORY }, { name: '..', ino: parent, type: TYPE_DIRECTORY }]);
    }
  }

  private addIndexed(name: ByteString, ino: number, type: number): void {
    const hash = this.hash(name);
    for (let tries = 0; tries < 8; tries++) {
      const path = this.descend(hash.major);
      const logical = this.leafOf(path);
      if (this.insertInto(this.blockArea(logical), name, ino, type)) return;
      if (this.makeRoom(path)) {
        this.splitLeaf(path, logical, { ...hash, name, ino, type });
        return;
      }
    }
    this.bad('index cannot be split');
  }

  /** See to it that the lowest index block has room for one more. False when something moved and the way has to be found again. */
  private makeRoom(path: Level[]): boolean {
    const isFull = (l: Level): boolean => this.countOf(l) >= this.indexLimit(l.base);
    if (!isFull(path[path.length - 1]!)) return true;
    const { store } = this.inode.fs;
    let i = path.length - 1;
    while (i >= 0 && isFull(path[i]!)) i--;
    const root = path[0]!;
    if (i < 0) {
      // Every level is full. The entries of the root move down one level.
      if (this.levels >= this.maxLevels) fail(ENOSPC);
      const pairs = this.pairsOf(root);
      const node = this.newIndexBlock(pairs);
      store.change(root.block);
      this.startIndex(root.block, ROOT_BASE, [[0, node]]);
      root.block.view.setUint8(0x1e, path.length);
      return false;
    }
    const parent = path[i]!;
    const child = path[i + 1]!;
    const pairs = this.pairsOf(child);
    // Names that arrive in order of their hash do not exist, so halves are fine.
    const half = pairs.length >>> 1;
    const node = this.newIndexBlock(pairs.slice(half));
    store.change(child.block);
    this.startIndex(child.block, child.base, pairs.slice(0, half));
    this.insertPair(parent, pairs[half]![0], node);
    return false;
  }

  private newIndexBlock(pairs: readonly (readonly [number, number])[]): number {
    const { logical, block } = this.inode.appendMeta();
    block.view.setUint16(4, this.size, true);
    this.startIndex(block, NODE_BASE, pairs);
    this.own(block, logical);
    return logical;
  }

  /** Enter a block right behind the one that `l` points to. */
  private insertPair(l: Level, hash: number, logical: number): void {
    this.inode.fs.store.change(l.block);
    const count = this.countOf(l);
    const at = l.base + 8 * (l.at + 1);
    l.block.data.copyWithin(at + 8, at, l.base + 8 * count);
    l.block.view.setUint32(at, hash, true);
    l.block.view.setUint32(at + 4, logical, true);
    l.block.view.setUint16(l.base + 2, count + 1, true);
  }

  /** Distribute the entries of a full leaf and a new one over two blocks. */
  private splitLeaf(path: Level[], logical: number, extra: Hashed): void {
    const list: Hashed[] = this.entriesOf(this.blockArea(logical), false).map((e) => ({ ...e, ...this.hash(e.name) }));
    list.push(extra);
    list.sort((a, b) => a.major - b.major || a.minor - b.minor);
    const total = list.reduce((n, e) => n + entrySize(e.name.length), 0);
    let half = 0;
    let bytes = 0;
    while (half < list.length - 1 && (half === 0 || bytes + entrySize(list[half]!.name.length) <= total / 2)) bytes += entrySize(list[half++]!.name.length);
    const upper = list.slice(half);
    // The lowest bit tells that entries with this hash are also in the block before.
    const split = upper[0]!.major + (list[half - 1]!.major === upper[0]!.major ? 1 : 0);
    const next = this.inode.appendMeta();
    this.fill(next.block, upper);
    this.own(next.block, next.logical);
    const old = this.block(logical);
    this.inode.fs.store.change(old);
    this.fill(old, list.slice(0, half));
    this.insertPair(path[path.length - 1]!, split, next.logical);
  }

  // ---- reading

  iterate(cookie: number, emit: DirEmit): void {
    this.byHash ??= this.inline || this.indexed || this.blocks <= 1;
    if (!this.byHash) return this.iterateByPlace(cookie, emit);
    let from = Math.max(cookie, 2);
    while (from < COOKIE_END) {
      const { list, to } = this.listFrom(from);
      let lo = 0;
      let hi = list.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (list[mid]!.cookie >= from) hi = mid;
        else lo = mid + 1;
      }
      for (; lo < list.length; lo++) {
        const e = list[lo]!;
        if (!emit(e.name, e.ino, MODE_OF_TYPE[e.type] ?? 0, e.cookie + 1)) return;
      }
      from = Math.max(from + 1, to);
    }
  }

  private iterateByPlace(cookie: number, emit: DirEmit): void {
    for (let i = Math.floor(cookie / this.size); i < this.blocks; i++) {
      for (const e of this.entriesOf(this.blockArea(i), true)) {
        const place = i * this.size;
        if (place + e.at >= cookie && !emit(e.name, e.ino, MODE_OF_TYPE[e.type] ?? 0, place + e.next)) return;
      }
    }
  }

  private static cookieOf(h: NameHash): number {
    return 2 + (h.major / 2) * 2 ** 21 + (h.minor >>> 11);
  }

  /** Sorted entries around the position `from`, and the position where the next ones start. */
  private listFrom(from: number): { list: Listed[]; to: number } {
    const have = this.listing;
    if (have && have.version === this.version && from >= have.from && from < have.to) return have;
    let start = 2;
    let to = COOKIE_END;
    let entries: { name: ByteString; ino: number; type: number }[] = [];
    if (this.inline) {
      entries = this.inlineAreas().flatMap((a) => this.entriesOf(a, true));
    } else if (this.usable) {
      const major = Math.floor((from - 2) / 2 ** 21) * 2;
      const path = this.descend(major);
      start = from;
      for (let left = this.blocks; ; left--) {
        entries.push(...this.entriesOf(this.blockArea(this.leafOf(path)), true));
        const next = this.nextHash(path);
        if (next === null) break;
        if (left === 0) this.bad('index runs in circles');
        if (next % 2 === 0) {
          to = Directory.cookieOf({ major: next, minor: 0 });
          break;
        }
        this.advance(path);
      }
    } else {
      for (let i = 0; i < this.blocks; i++) entries.push(...this.entriesOf(this.blockArea(i), true));
    }
    const list = this.withCookies(entries);
    this.listing = { version: this.version, from: start, to, list };
    return { list, to };
  }

  private withCookies(entries: { name: ByteString; ino: number; type: number }[]): Listed[] {
    const version = this.hashVersion();
    const { hashSeed } = this.inode.fs.geo;
    const known = hashSupported(version) ? version : HASH_HALF_MD4;
    const list: Listed[] = entries.map(({ name, ino, type }) => ({
      name, ino, type, cookie: this.unusual.get(name) ?? Directory.cookieOf(nameHash(name, known, hashSeed)),
    }));
    list.sort((a, b) => a.cookie - b.cookie);
    for (let i = 1; i < list.length; i++) {
      if (list[i]!.cookie > list[i - 1]!.cookie) continue;
      list[i]!.cookie = list[i - 1]!.cookie + 1;
      this.unusual.set(list[i]!.name, list[i]!.cookie);
    }
    return list;
  }
}
