import { EEXIST, ENODATA, ENOSPC, EOPNOTSUPP, ERANGE, fail } from '../../kernel/errno.ts';
import { fromBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { XATTR_CREATE, XATTR_REPLACE } from '../vfs.ts';
import { crc32c, crc32cU32, crc32cZeros } from './crc.ts';
import type { Ext4Inode } from './inode.ts';
import { COMPAT, INCOMPAT, XATTR_MAGIC } from './layout.ts';
import type { Block } from './store.ts';

/**
 * Extended attributes: between the end of the inode and the next one, in one
 * extra block that files with equal attributes share, and, for large values,
 * in inodes of their own.
 */
export interface Attribute {
  /** Stands for the first part of the name. */
  index: number;
  name: ByteString;
  value: Uint8Array;
  /** Inode that holds the value, or 0. */
  holder: number;
}

const PREFIXES: readonly [string, number][] = [
  ['user.', 1],
  ['trusted.', 4],
  ['security.', 6],
  ['system.', 7],
];
export const ACCESS_ACL: ByteString = 'system.posix_acl_access';
export const DEFAULT_ACL: ByteString = 'system.posix_acl_default';
const WHOLE_NAMES: Record<number, string> = { 2: ACCESS_ACL, 3: DEFAULT_ACL, 8: 'system.richacl' };

/** Content of a small file or directory that did not fit into `i_block`. */
export const INLINE_INDEX = 7;
export const INLINE_NAME: ByteString = 'data';

/** Holds an attribute block at most this often. Observed limit of the real system. */
const SHARE_LIMIT = 1024;
const BLOCK_HEADER = 32;

/** Split a full name into its index and the rest. Fails for names outside of the known name spaces. */
export function splitName(name: ByteString): { index: number; name: ByteString } {
  if (name === ACCESS_ACL) return { index: 2, name: '' };
  if (name === DEFAULT_ACL) return { index: 3, name: '' };
  for (const [prefix, index] of PREFIXES)
    if (index !== INLINE_INDEX && name.startsWith(prefix) && name.length > prefix.length) return { index, name: name.slice(prefix.length) };
  return fail(EOPNOTSUPP);
}

function fullName(a: Attribute): ByteString | null {
  const whole = WHOLE_NAMES[a.index];
  if (whole) return whole;
  const prefix = PREFIXES.find(([, index]) => index === a.index);
  return prefix ? prefix[0] + a.name : a.index === 0 ? a.name : null;
}

const pad = (n: number): number => (n + 3) & ~3;
const rotate = (v: number, n: number): number => (v << n) | (v >>> (32 - n));

/** Hashes of names and values. Worked out from attributes that a real system wrote, see test/ext4/xattr.test.ts. */
export function entryHash(name: ByteString, value: Uint8Array, holder: number, seed: number): number {
  let h = 0;
  for (let i = 0; i < name.length; i++) h = rotate(h, 5) ^ name.charCodeAt(i);
  if (holder !== 0) return (rotate(h, 16) ^ crc32c(seed, value)) >>> 0;
  for (let i = 0; i < value.length; i += 4)
    h = rotate(h, 16) ^ ((value[i] ?? 0) | ((value[i + 1] ?? 0) << 8) | ((value[i + 2] ?? 0) << 16) | ((value[i + 3] ?? 0) << 24));
  return h >>> 0;
}

/** Order inside of a block, so that equal sets give equal blocks. */
function compare(a: Attribute, b: Attribute): number {
  return a.index - b.index || a.name.length - b.name.length || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
}

const inPlace = (a: Attribute): number => (a.holder === 0 ? pad(a.value.length) : 0);
/** Bytes for entries and values, with the zeros that end the list. */
const spaceFor = (list: readonly Attribute[]): number => list.reduce((n, a) => n + pad(16 + a.name.length) + inPlace(a), 4);

/** Write entries from the front and values from the back of `area`. Offsets of values count from `base`. */
function encode(area: Uint8Array, base: number, list: readonly Attribute[], seed: number, hashes: boolean): number {
  const v = new DataView(area.buffer, area.byteOffset, area.length);
  area.fill(0);
  let at = 0;
  let end = area.length;
  let all = 0;
  for (const a of list) {
    const inside = inPlace(a);
    end -= inside;
    v.setUint8(at, a.name.length);
    v.setUint8(at + 1, a.index);
    v.setUint16(at + 2, inside > 0 ? base + end : 0, true);
    v.setUint32(at + 4, a.holder, true);
    v.setUint32(at + 8, a.value.length, true);
    // Inside of inodes only entries with a value elsewhere carry a hash.
    const hash = hashes || a.holder !== 0 ? entryHash(a.name, a.value, a.holder, seed) : 0;
    v.setUint32(at + 12, hash, true);
    for (let i = 0; i < a.name.length; i++) area[at + 16 + i] = a.name.charCodeAt(i);
    if (inside > 0) area.set(a.value, end);
    all = rotate(all, 16) ^ hash;
    at += pad(16 + a.name.length);
  }
  return all >>> 0;
}

export class Xattrs {
  private readonly inode: Ext4Inode;
  private cached: { body: Attribute[]; block: Attribute[] } | null = null;

  constructor(inode: Ext4Inode) {
    this.inode = inode;
  }

  /** The inode went back to an earlier state. */
  forget(): void {
    this.cached = null;
  }

  // ---- reading

  /** Where attributes start in the inode record, or -1 when there is no room for them. */
  private get bodyStart(): number {
    const extra = this.inode.extraSize;
    const start = 128 + extra;
    return extra > 0 && start + 8 <= this.inode.raw.length ? start : -1;
  }

  /** Position in the inode record, if any attributes are kept there. */
  get startInRecord(): number | null {
    const start = this.bodyStart;
    return start >= 0 && this.inode.view.getUint32(start, true) === XATTR_MAGIC ? start : null;
  }

  private decode(area: Uint8Array, start: number, base: number): Attribute[] {
    const fs = this.inode.fs;
    const bad = (what: string): never => fs.corrupt(`inode ${this.inode.ino}: ${what} in extended attributes`, this.inode);
    const v = new DataView(area.buffer, area.byteOffset, area.length);
    const list: Attribute[] = [];
    for (let at = start; ; ) {
      if (at + 4 > area.length) return bad('missing end');
      if (v.getUint32(at, true) === 0) return list;
      if (at + 16 > area.length) return bad('cut off entry');
      const nameLength = v.getUint8(at);
      const index = v.getUint8(at + 1);
      const holder = v.getUint32(at + 4, true);
      const size = v.getUint32(at + 8, true);
      const offset = v.getUint16(at + 2, true) + base;
      const next = at + pad(16 + nameLength);
      if (next > area.length) return bad('cut off name');
      const name = fromBytes(area, at + 16, at + 16 + nameLength);
      let value: Uint8Array;
      if (holder !== 0) {
        if (!(fs.geo.incompat & INCOMPAT.EA_INODE) || size > 65536) return bad('value in another inode');
        value = fs.values.read(holder, size, this.inode);
      } else {
        if (size > 0 && (offset < next || offset + size > area.length)) return bad('value outside of its area');
        value = area.slice(offset, offset + size);
      }
      list.push({ index, name, value: size === 0 ? new Uint8Array(0) : value, holder });
      at = next;
    }
  }

  private load(): { body: Attribute[]; block: Attribute[] } {
    if (this.cached) return this.cached;
    const { inode } = this;
    const start = this.bodyStart;
    const body = start >= 0 && inode.view.getUint32(start, true) === XATTR_MAGIC ? this.decode(inode.raw.subarray(start + 4), 0, 0) : [];
    let block: Attribute[] = [];
    if (inode.xattrBlock !== 0) {
      const b = this.readBlock(inode.xattrBlock);
      block = this.decode(b.data, BLOCK_HEADER, 0);
    }
    return (this.cached = { body, block });
  }

  private readBlock(nr: number): Block {
    const fs = this.inode.fs;
    if (!fs.canOwn(nr, 1)) fs.corrupt(`inode ${this.inode.ino}: attribute block ${nr} is in an impossible place`, this.inode);
    const b = fs.store.read(nr);
    if (b.view.getUint32(0, true) !== XATTR_MAGIC || b.view.getUint32(8, true) !== 1) fs.corrupt(`block ${nr} is no attribute block`, this.inode);
    if (!b.checked) {
      if (fs.geo.checksums && b.view.getInt32(16, true) !== blockChecksum(b, fs.geo.seed)) fs.corrupt(`checksum of attribute block ${nr} is wrong`, this.inode);
      b.checked = true;
      b.seal = (x) => sealBlock(x, fs);
      this.remember(b.view.getUint32(12, true), nr);
    }
    return b;
  }

  private remember(hash: number, nr: number): void {
    const { sharedXattrs } = this.inode.fs;
    if (sharedXattrs.size > 4096) sharedXattrs.clear();
    sharedXattrs.set(hash, nr);
  }

  private find(index: number, name: ByteString): Attribute | null {
    const { body, block } = this.load();
    const same = (a: Attribute): boolean => a.index === index && a.name === name;
    return body.find(same) ?? block.find(same) ?? null;
  }

  get(index: number, name: ByteString): Uint8Array | null {
    return this.find(index, name)?.value ?? null;
  }

  list(allowed: (index: number) => boolean): ByteString[] {
    const { body, block } = this.load();
    const names: ByteString[] = [];
    for (const a of [...body, ...block]) {
      if (a.index === INLINE_INDEX || !allowed(a.index)) continue;
      const name = fullName(a);
      if (name !== null) names.push(name);
    }
    return names;
  }

  // ---- changing, inside of an operation

  /** Bytes that inline content may have behind `i_block`. */
  get inlineRoom(): number {
    const start = this.bodyStart;
    if (start < 0) return 0;
    const others = this.load().body.filter((a) => a.index !== INLINE_INDEX);
    return Math.max(0, this.inode.raw.length - start - 4 - spaceFor(others) - pad(16 + INLINE_NAME.length)) & ~3;
  }

  set(index: number, name: ByteString, value: Uint8Array, flags: number): void {
    const fs = this.inode.fs;
    if (name.length > 255) fail(ERANGE);
    const old = this.find(index, name);
    if (old && flags & XATTR_CREATE) fail(EEXIST);
    if (!old && flags & XATTR_REPLACE) fail(ENODATA);
    const same = (a: Attribute): boolean => a.index === index && a.name === name;
    const now = this.load();
    const body = now.body.filter((a) => !same(a));
    const block = now.block.filter((a) => !same(a));
    const next: Attribute = { index, name, value: value.slice(), holder: 0 };

    const start = this.bodyStart;
    const bodyRoom = start < 0 ? 0 : this.inode.raw.length - start - 4;
    const blockRoom = fs.geo.blockSize - BLOCK_HEADER;
    const place = (): boolean => {
      if (spaceFor([...body, next]) <= bodyRoom) body.push(next);
      else if (index !== INLINE_INDEX && spaceFor([...block, next]) <= blockRoom) block.push(next);
      else return false;
      return true;
    };
    if (!place()) {
      if (!(fs.geo.incompat & INCOMPAT.EA_INODE) || index === INLINE_INDEX) fail(ENOSPC);
      next.holder = fs.values.create(value, this.inode);
      if (!place()) fail(ENOSPC);
    }
    this.store(body, block);
    if (old && old.holder !== 0) fs.values.release(old.holder, old.value.length, this.inode);
    fs.addCompat(COMPAT.EXT_ATTR);
  }

  remove(index: number, name: ByteString): void {
    const old = this.find(index, name);
    if (!old) return fail(ENODATA);
    const now = this.load();
    this.store(now.body.filter((a) => a !== old), now.block.filter((a) => a !== old));
    if (old.holder !== 0) this.inode.fs.values.release(old.holder, old.value.length, this.inode);
  }

  /** The inode goes away: let go of everything outside of it. */
  removeAll(): void {
    const { body, block } = this.load();
    const { inode } = this;
    if (inode.xattrBlock !== 0) this.leaveBlock();
    for (const a of [...body, ...block]) if (a.holder !== 0) inode.fs.values.release(a.holder, a.value.length, inode);
    this.cached = null;
  }

  private store(body: Attribute[], block: Attribute[]): void {
    const { inode } = this;
    inode.touch();
    const start = this.bodyStart;
    if (start >= 0) {
      const area = inode.raw.subarray(start + 4);
      if (body.length > 0) {
        inode.view.setUint32(start, XATTR_MAGIC, true);
        encode(area, 0, body, inode.fs.geo.seed, false);
      } else {
        inode.raw.fill(0, start);
      }
    }
    const before = this.load().block;
    const changed = block.length !== before.length || block.some((a, i) => a !== before[i]);
    if (changed) this.storeBlock(block.sort(compare));
    this.cached = { body, block };
  }

  private storeBlock(list: Attribute[]): void {
    const { inode } = this;
    const { fs } = inode;
    if (list.length === 0) return this.leaveBlock();
    const content = new Uint8Array(fs.geo.blockSize);
    const v = new DataView(content.buffer);
    const hash = encode(content.subarray(BLOCK_HEADER), BLOCK_HEADER, list, fs.geo.seed, true);
    v.setUint32(0, XATTR_MAGIC, true);
    v.setUint32(4, 1, true);
    v.setUint32(8, 1, true);
    v.setUint32(12, hash, true);

    const twin = this.findTwin(hash, content);
    if (twin) {
      fs.store.change(twin);
      twin.view.setUint32(4, twin.view.getUint32(4, true) + 1, true);
      this.leaveBlock();
      inode.addClusters(1);
      inode.xattrBlock = twin.nr;
      return;
    }
    if (inode.xattrBlock !== 0) {
      const own = this.readBlock(inode.xattrBlock);
      if (own.view.getUint32(4, true) === 1) {
        fs.store.change(own);
        own.data.set(content);
        this.remember(hash, own.nr);
        return;
      }
      this.leaveBlock();
    }
    const b = inode.allocateMeta(inode.goalNear());
    b.data.set(content);
    b.seal = (x) => sealBlock(x, fs);
    inode.xattrBlock = b.nr;
    this.remember(hash, b.nr);
  }

  /** Another block with the same content that can be shared. */
  private findTwin(hash: number, content: Uint8Array): Block | null {
    const { fs } = this.inode;
    const nr = fs.sharedXattrs.get(hash);
    if (nr === undefined || nr === this.inode.xattrBlock) return null;
    // The number is only a hint. By now the block can be anything, so only trust it while it is known as what it was.
    const b = fs.store.peek(nr);
    if (!b || !b.checked || b.view.getUint32(0, true) !== XATTR_MAGIC || b.view.getUint32(12, true) !== hash) return null;
    const refs = b.view.getUint32(4, true);
    if (refs === 0 || refs >= SHARE_LIMIT) return null;
    for (let i = 8; i < content.length; i++) {
      if (i === 16) i = 20;
      if (content[i] !== b.data[i]) return null;
    }
    return b;
  }

  /** Stop using the attribute block. */
  private leaveBlock(): void {
    const { inode } = this;
    const nr = inode.xattrBlock;
    if (nr === 0) return;
    const b = this.readBlock(nr);
    const refs = b.view.getUint32(4, true);
    inode.xattrBlock = 0;
    if (refs > 1) {
      inode.fs.store.change(b);
      b.view.setUint32(4, refs - 1, true);
      inode.addClusters(-1);
    } else {
      inode.releaseMeta(nr);
    }
  }
}

function blockChecksum(b: Block, seed: number): number {
  let c = crc32cU32(crc32cU32(seed, b.nr % 2 ** 32), Math.floor(b.nr / 2 ** 32));
  c = crc32c(c, b.data, 0, 16);
  return crc32c(crc32cZeros(c, 4), b.data, 20);
}

function sealBlock(b: Block, fs: { geo: { checksums: boolean; seed: number } }): void {
  if (fs.geo.checksums) b.view.setInt32(16, blockChecksum(b, fs.geo.seed), true);
}
