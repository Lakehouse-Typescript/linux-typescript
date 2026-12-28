/** Tar archives (pax interchange format, ustar, GNU long names): reading them piece by piece, unpacking them into a filesystem, writing them. */
import { isDir, isReg, makeDev, devMajor, devMinor, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG } from '../fs/vfs.ts';
import type { Inode, Owner } from '../fs/vfs.ts';
import { writePages } from '../fs/regular.ts';
import { KernelBuf } from '../kernel/iobuf.ts';
import { concat, cString, fromBytes, toBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { CONFIG_ATTRIBUTE } from './config.ts';

const BLOCK = 512;
const SECOND = 1_000_000_000n;
/** Names, links and attributes of one entry. */
const MAX_META = 1 << 24;

/** One file in an archive. */
export interface TarEntry {
  name: ByteString;
  /** Permission bits. */
  mode: number;
  uid: number;
  gid: number;
  /** Bytes of content. */
  size: number;
  /** Nanoseconds since 1970. */
  mtime: bigint;
  /** As in ustar: '0' file, '1' hard link, '2' symbolic link, '3' and '4' devices, '5' directory, '6' FIFO. */
  type: string;
  link: ByteString;
  rdev: number;
  xattrs: Map<ByteString, Uint8Array>;
}

/** Gets the entries of an archive in order. */
export interface TarSink {
  entry(e: TarEntry): void;
  /** Content of the last entry. The array is only valid during the call. */
  data(bytes: Uint8Array): void;
  /** The last entry is complete. */
  done(): void;
}

/** GNU tar extends octal fields with signed big-endian integers. */
function integer(b: Uint8Array): number | bigint {
  if (b[0]! & 0x80) {
    let n = b[0] === 0xff ? -1n : BigInt(b[0]! & 0x7f);
    for (const x of b.subarray(1)) n = n * 256n + BigInt(x);
    return n;
  }
  const text = cString(b).trim();
  return text === '' ? 0 : parseInt(text, 8);
}
const number = (b: Uint8Array): number => Number(integer(b));

function parsePax(b: Uint8Array, into: Map<string, Uint8Array>): void {
  let at = 0;
  while (at < b.length) {
    const space = b.indexOf(0x20, at);
    if (space < 0) return;
    const length = parseInt(fromBytes(b.subarray(at, space)), 10);
    if (!(length > 0)) return;
    const record = b.subarray(space + 1, at + length - 1);
    const eq = record.indexOf(0x3d);
    if (eq > 0) into.set(fromBytes(record.subarray(0, eq)), record.slice(eq + 1));
    at += length;
  }
}

function paxTime(b: Uint8Array): bigint {
  const [whole, part = ''] = fromBytes(b).split('.');
  const ns = BigInt(whole!) * SECOND;
  const rest = BigInt(part.slice(0, 9).padEnd(9, '0'));
  return whole!.startsWith('-') ? ns - rest : ns + rest;
}

function hasGoodSum(h: Uint8Array): boolean {
  let sum = 8 * 32;
  for (let i = 0; i < BLOCK; i++) if (i < 148 || i >= 156) sum += h[i]!;
  return sum === number(h.subarray(148, 156));
}

/** Looks like the beginning of a tar archive? */
export function isTar(head: Uint8Array): boolean {
  return head.length >= BLOCK && head[0] !== 0 && hasGoodSum(head.subarray(0, BLOCK));
}

export class TarReader {
  private readonly sink: TarSink;
  private readonly header = new Uint8Array(BLOCK);
  private have = 0;
  /** What is left of the current content, and of the zeros after it. */
  private left = 0;
  private padding = 0;
  /** Content that belongs to the reader itself: long names and attributes. */
  private meta: { type: string; data: Uint8Array } | null = null;
  private inEntry = false;
  private readonly always = new Map<string, Uint8Array>();
  private once = new Map<string, Uint8Array>();
  private longName: ByteString | null = null;
  private longLink: ByteString | null = null;
  /** Bytes seen so far. */
  position = 0;

  constructor(sink: TarSink) {
    this.sink = sink;
  }

  write(chunk: Uint8Array): void {
    for (let at = 0; at < chunk.length; ) {
      const rest = chunk.length - at;
      let n: number;
      if (this.left > 0) {
        n = Math.min(rest, this.left);
        const piece = chunk.subarray(at, at + n);
        if (this.meta) this.meta.data.set(piece, this.meta.data.length - this.left);
        else this.sink.data(piece);
        this.left -= n;
        this.position += n;
        if (this.left === 0) this.finish();
      } else if (this.padding > 0) {
        n = Math.min(rest, this.padding);
        this.padding -= n;
        this.position += n;
      } else {
        n = Math.min(rest, BLOCK - this.have);
        this.header.set(chunk.subarray(at, at + n), this.have);
        this.have += n;
        this.position += n;
        if (this.have === BLOCK) {
          this.have = 0;
          this.begin(this.header);
        }
      }
      at += n;
    }
  }
  end(): void {
    if (this.left > 0 || this.have > 0) throw new Error('the tar archive ends too early');
  }

  private begin(h: Uint8Array): void {
    // Two empty blocks mark the end, but archives may be put together with something in between.
    if (h.every((x) => x === 0)) return;
    if (!hasGoodSum(h)) throw new Error('this is no tar archive, or it is damaged');
    const type = h[156] === 0 ? '0' : String.fromCharCode(h[156]!);
    const own = type === 'x' || type === 'g' || type === 'L' || type === 'K';
    const pax = (key: string): Uint8Array | undefined => this.once.get(key) ?? this.always.get(key);
    const sizeText = own ? undefined : pax('size');
    const size = sizeText ? Number(fromBytes(sizeText)) : number(h.subarray(124, 136));
    if (!Number.isSafeInteger(size) || size < 0) throw new Error('invalid file size in tar archive');
    if (own) {
      if (size > MAX_META) throw new Error('the tar archive has a name that is too long');
      this.meta = { type, data: new Uint8Array(size) };
      this.expect(size);
      return;
    }
    if (type === 'S' || pax('GNU.sparse.major') || pax('GNU.sparse.map')) throw new Error('tar archives with sparse files of GNU tar are not supported');
    const field = (from: number, length: number): ByteString => cString(h.subarray(from, from + length));
    let name = field(0, 100);
    if (fromBytes(h.subarray(257, 262)) === 'ustar' && h[262] === 0 && h[345] !== 0) name = `${field(345, 155)}/${name}`;
    const text = (key: string, fallback: ByteString): ByteString => {
      const v = pax(key);
      return v ? fromBytes(v) : fallback;
    };
    const id = (key: string, from: number): number => Number(text(key, String(number(h.subarray(from, from + 8)))));
    const xattrs = new Map<ByteString, Uint8Array>();
    for (const map of [this.always, this.once]) for (const [k, v] of map) if (k.startsWith('SCHILY.xattr.')) xattrs.set(k.slice(13), v);
    const time = pax('mtime');
    const entry: TarEntry = {
      name: this.longName ?? text('path', name),
      mode: number(h.subarray(100, 108)) & 0o7777,
      uid: id('uid', 108),
      gid: id('gid', 116),
      size,
      mtime: time ? paxTime(time) : BigInt(integer(h.subarray(136, 148))) * SECOND,
      type,
      link: this.longLink ?? text('linkpath', field(157, 100)),
      rdev: makeDev(number(h.subarray(329, 337)), number(h.subarray(337, 345))),
      xattrs,
    };
    this.longName = this.longLink = null;
    this.once = new Map();
    this.inEntry = true;
    this.sink.entry(entry);
    this.expect(size);
  }
  private expect(size: number): void {
    this.left = size;
    this.padding = (BLOCK - (size % BLOCK)) % BLOCK;
    if (size === 0) this.finish();
  }
  private finish(): void {
    const { meta } = this;
    if (meta) {
      this.meta = null;
      const { data } = meta;
      if (meta.type === 'x') parsePax(data, this.once);
      else if (meta.type === 'g') parsePax(data, this.always);
      else if (meta.type === 'L') this.longName = cString(data);
      else this.longLink = cString(data);
    } else if (this.inEntry) {
      this.inEntry = false;
      this.sink.done();
    }
  }
}

// ---------------------------------------------------------------------------
// Unpacking
// ---------------------------------------------------------------------------

export interface TarOptions {
  /** Leave out this many leading parts of each name. */
  strip?: number;
  /** Container image layers mark deleted names with ".wh." files. */
  whiteouts?: boolean;
}

/**
 * Puts the entries of an archive into a filesystem, straight into its inodes.
 * Links in the archive are never followed, so nothing lands outside of `root`.
 */
export class TarUnpacker implements TarSink {
  private readonly root: Inode;
  private readonly strip: number;
  private readonly whiteouts: boolean;
  /** Directories in use. They stay pinned, so that each has only one object. */
  private readonly dirs = new Map<string, Inode>();
  /** Filling a directory changes its times, so they are set at the end. */
  private readonly times = new Map<Inode, bigint>();
  /** Paths added by this layer, and any attributes it supplied for directories. */
  private readonly fresh = new Map<ByteString, Set<ByteString> | null>();
  private file: Inode | null = null;
  private at = 0;
  private after: (() => void) | null = null;
  /** Entries so far. */
  count = 0;

  constructor(root: Inode, options: TarOptions = {}) {
    this.root = root;
    this.strip = options.strip ?? 0;
    this.whiteouts = options.whiteouts ?? false;
    root.pin();
    this.dirs.set('', root);
  }

  private parts(name: ByteString): ByteString[] {
    return name.split('/').filter((p) => p !== '' && p !== '.' && p !== '..').slice(this.strip);
  }
  /** The directory with this path. What is in the way of a new one goes. */
  private dir(path: ByteString[], make: boolean): Inode | null {
    const key = path.join('/');
    const known = this.dirs.get(key);
    if (known) return known;
    const last = path[path.length - 1]!;
    const parent = this.dir(path.slice(0, -1), make);
    if (!parent) return null;
    let next = parent.lookup(last);
    if (next && !isDir(next.mode)) {
      if (!make) return null;
      parent.unlink(last, next);
      next = null;
    }
    if (!next) {
      if (!make) return null;
      next = parent.mkdir(last, 0o755, { uid: 0, gid: 0 });
    }
    next.pin();
    this.dirs.set(key, next);
    return next;
  }
  private remember(key: ByteString, h: TarEntry): void {
    this.fresh.set(key, h.type === '5' && h.xattrs.size ? new Set(h.xattrs.keys()) : null);
    // Archives can omit the directory entries leading to a new file.
    for (let end = key.lastIndexOf('/'); end > 0; end = key.lastIndexOf('/', end - 1)) {
      const parent = key.slice(0, end);
      if (this.fresh.has(parent)) break;
      this.fresh.set(parent, null);
    }
  }
  private clear(dir: Inode, prefix: ByteString, whiteout: boolean): void {
    const names: ByteString[] = [];
    dir.iterate(2, (name) => names.push(name) > 0);
    for (const name of names) this.remove(dir, prefix + name, name, whiteout);
  }
  private remove(dir: Inode, path: ByteString, name: ByteString, whiteout: boolean, victim?: Inode): void {
    const attrs = whiteout ? this.fresh.get(path) : undefined;
    if (attrs !== undefined) {
      // Every new directory is pinned. New files need no lookup at all.
      const kept = this.dirs.get(path);
      if (!kept) return;
      // Keep the new children and attributes, even if the directory itself was reused.
      this.clear(kept, path + '/', true);
      for (const key of kept.listXattr()) if (!attrs?.has(key)) kept.removeXattr(key);
      if (!this.times.has(kept)) {
        // Without a directory header, use the defaults of a newly created parent.
        const now = BigInt(Date.now()) * 1_000_000n;
        kept.setAttributes({ mode: 0o755, uid: 0, gid: 0, atime: now, mtime: now });
      }
      return;
    }
    const old = victim ?? dir.lookup(name);
    if (!old) return;
    old.pin();
    try {
      if (!isDir(old.mode)) return dir.unlink(name, old);
      this.clear(old, path + '/', false);
      dir.rmdir(name, old);
      if (this.dirs.delete(path)) {
        this.times.delete(old);
        old.unpin();
      }
    } finally {
      old.unpin();
    }
  }

  entry(h: TarEntry): void {
    const path = this.parts(h.name);
    const own: Owner = { uid: h.uid, gid: h.gid };
    const last = path[path.length - 1];
    this.count++;
    if (last === undefined) {
      if (h.type === '5') {
        this.root.setAttributes({ mode: h.mode, ...own });
        // The builder supplies the disk configuration after the last layer.
        for (const [name, value] of h.xattrs) if (name !== CONFIG_ATTRIBUTE) this.root.setXattr(name, value, 0);
        this.times.set(this.root, h.mtime);
      }
      return;
    }
    const key = path.join('/');
    const dir = this.dir(path.slice(0, -1), true)!;
    if (this.whiteouts && last.startsWith('.wh.')) {
      const prefix = key.slice(0, key.length - last.length);
      if (last === '.wh..wh..opq') {
        this.clear(dir, prefix, true);
      } else {
        const name = last.slice(4);
        this.remove(dir, prefix + name, name, true);
      }
      return;
    }
    const before = dir.lookup(last);
    const keeps = before !== null && h.type === '5' && isDir(before.mode);
    if (before && !keeps) this.remove(dir, key, last, false, before);
    if (this.whiteouts) this.remember(key, h);
    let made: Inode;
    switch (h.type) {
      case '5':
        made = this.dir(path, true)!;
        this.times.set(made, h.mtime);
        break;
      case '2':
        made = dir.symlink(last, h.link, own);
        break;
      case '1': {
        const to = this.parts(h.link);
        const name = to.pop();
        const target = name === undefined ? null : (this.dir(to, false)?.lookup(name) ?? null);
        if (target) dir.link(last, target);
        return;
      }
      case '3':
      case '4':
        made = dir.create(last, (h.type === '3' ? S_IFCHR : S_IFBLK) | h.mode, own, h.rdev);
        break;
      case '6':
        made = dir.create(last, S_IFIFO | h.mode, own, 0);
        break;
      default:
        made = dir.create(last, S_IFREG | h.mode, own, 0);
        this.file = made;
        this.at = 0;
    }
    made.pin();
    this.after = () => {
      for (const [name, value] of h.xattrs) made.setXattr(name, value, 0);
      // Umask and set-id rules do not apply here.
      made.setAttributes({ ...own, ...(h.type === '2' ? {} : { mode: h.mode }), atime: h.mtime, mtime: h.mtime });
      made.unpin();
    };
  }
  data(bytes: Uint8Array): void {
    if (!this.file) return;
    const buf = new KernelBuf(bytes);
    while (buf.left > 0) this.at += writePages(this.file, buf, this.at);
  }
  done(): void {
    this.after?.();
    this.after = this.file = null;
  }

  /** Call this after the last entry. */
  finish(): void {
    for (const [dir, mtime] of this.times) dir.setAttributes({ atime: mtime, mtime });
    for (const dir of this.dirs.values()) dir.unpin();
    this.dirs.clear();
    this.times.clear();
    this.fresh.clear();
  }
}

/** Unpack a whole archive. Returns the number of entries. */
export function unpackTar(archive: Uint8Array, root: Inode, options: TarOptions = {}): number {
  const unpacker = new TarUnpacker(root, options);
  const reader = new TarReader(unpacker);
  reader.write(archive);
  reader.end();
  unpacker.finish();
  return unpacker.count;
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

/** One file for a new archive. */
export interface TarFile {
  name: ByteString;
  data?: Uint8Array;
  /** Permission bits, or a whole st_mode for something that is no regular file. */
  mode?: number;
  uid?: number;
  gid?: number;
  /** Bytes of content that follow separately, when there is no `data`. */
  size?: number;
  mtime?: bigint;
  link?: ByteString;
  /** The link is a hard link. */
  hard?: boolean;
  rdev?: number;
  xattrs?: Map<ByteString, Uint8Array>;
}

const TYPES: Record<number, string> = { [S_IFDIR]: '5', [S_IFLNK]: '2', [S_IFCHR]: '3', [S_IFBLK]: '4', [S_IFIFO]: '6' };

/** The blocks before the content of an entry. What ustar cannot say goes into a pax record. */
export function tarHeader(f: TarFile): Uint8Array {
  const mode = f.mode ?? 0o644;
  const type = f.hard ? '1' : (TYPES[mode & S_IFMT] ?? '0');
  const size = type === '0' ? (f.data?.length ?? f.size ?? 0) : 0;
  const name = type === '5' && !f.name.endsWith('/') ? `${f.name}/` : f.name;
  const link = f.link ?? '';
  const mtime = f.mtime ?? 0n;
  const pax: [string, Uint8Array][] = [];
  const cut = name.length <= 100 ? 0 : name.indexOf('/', name.length - 101) + 1;
  const fits = name.length <= 100 || (cut > 0 && cut <= 156 && name.length > cut);
  if (!fits) pax.push(['path', toBytes(name)]);
  if (link.length > 100) pax.push(['linkpath', toBytes(link)]);
  if (size >= 8 ** 11) pax.push(['size', toBytes(String(size))]);
  for (const id of ['uid', 'gid'] as const) if ((f[id] ?? 0) >= 8 ** 7) pax.push([id, toBytes(String(f[id]))]);
  if (mtime < 0n || mtime % SECOND !== 0n || mtime / SECOND >= 8n ** 11n) {
    // A negative fraction of a second needs the sign even when the whole part is zero.
    const magnitude = mtime < 0n ? -mtime : mtime;
    const fraction = magnitude % SECOND;
    const digits = fraction ? '.' + String(fraction).padStart(9, '0') : '';
    pax.push(['mtime', toBytes(`${mtime < 0n ? '-' : ''}${magnitude / SECOND}${digits}`)]);
  }
  for (const [key, value] of f.xattrs ?? []) pax.push([`SCHILY.xattr.${key}`, value]);
  const header = (kind: string, title: string, length: number): Uint8Array => {
    const h = new Uint8Array(BLOCK);
    const text = (at: number, s: ByteString, most: number): void => h.set(toBytes(s.slice(0, most)), at);
    const octal = (at: number, width: number, n: number): void => text(at, (n < 8 ** (width - 1) ? n : 0).toString(8).padStart(width - 1, '0'), width);
    const own = kind === 'x';
    const split = own || !fits ? 0 : cut;
    text(0, title.slice(split), 100);
    if (split > 0) text(345, title.slice(0, split - 1), 155);
    octal(100, 8, own ? 0o644 : mode & 0o7777);
    octal(108, 8, own ? 0 : (f.uid ?? 0));
    octal(116, 8, own ? 0 : (f.gid ?? 0));
    octal(124, 12, length);
    octal(136, 12, mtime > 0n ? Number(mtime / SECOND) : 0);
    text(156, kind, 1);
    if (!own) text(157, link, 100);
    text(257, 'ustar\x0000', 8);
    octal(329, 8, kind === '3' || kind === '4' ? devMajor(f.rdev ?? 0) : 0);
    octal(337, 8, kind === '3' || kind === '4' ? devMinor(f.rdev ?? 0) : 0);
    text(148, '        ', 8);
    text(148, `${h.reduce((n, x) => n + x, 0).toString(8).padStart(6, '0')}\0 `, 8);
    return h;
  };
  const main = header(type, name, size);
  if (pax.length === 0) return main;
  const records = concat(pax.map(([key, value]) => {
    const rest = key.length + value.length + 3;
    let length = rest + String(rest).length;
    if (rest + String(length).length !== length) length = rest + String(length).length;
    return concat([toBytes(`${length} ${key}=`), value, toBytes('\n')]);
  }));
  return concat([header('x', 'PaxHeader', records.length), records, tarPadding(records.length), main]);
}
/** The zeros after content of this size. */
export function tarPadding(size: number): Uint8Array {
  return new Uint8Array((BLOCK - (size % BLOCK)) % BLOCK);
}
export const tarEnd = (): Uint8Array => new Uint8Array(BLOCK * 2);

/** A complete archive. */
export function packTar(files: Iterable<TarFile>): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const f of files) {
    parts.push(tarHeader(f));
    if (f.data && (!f.mode || (f.mode & S_IFMT) === 0 || isReg(f.mode))) parts.push(f.data, tarPadding(f.data.length));
  }
  parts.push(tarEnd());
  return concat(parts);
}
