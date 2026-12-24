/** Unpack a tar archive (pax interchange format, ustar, GNU long names) into a filesystem. */
import { S_IFBLK, S_IFCHR, S_IFIFO, S_IFREG, isDir, makeDev } from '../fs/vfs.ts';
import type { Inode } from '../fs/vfs.ts';
import { writePages } from '../fs/regular.ts';
import { KernelBuf } from '../kernel/iobuf.ts';
import { cString, fromBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';

const BLOCK = 512;

export interface TarOptions {
  /** Leave out this many leading parts of each name. */
  strip?: number;
  /** Container image layers mark deleted names with ".wh." files. */
  whiteouts?: boolean;
}

interface Header {
  name: ByteString;
  mode: number;
  uid: number;
  gid: number;
  size: number;
  mtime: bigint;
  type: string;
  link: ByteString;
  rdev: number;
  xattrs: Map<ByteString, Uint8Array>;
}

/** Octal text, or a big-endian binary number when the first bit is set. */
function number(b: Uint8Array): number {
  if (b[0]! & 0x80) {
    let n = b[0]! & 0x7f;
    for (const x of b.subarray(1)) n = n * 256 + x;
    return n;
  }
  const text = cString(b).trim();
  return text === '' ? 0 : parseInt(text, 8);
}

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
  const ns = BigInt(whole!) * 1000000000n;
  const rest = BigInt(part.slice(0, 9).padEnd(9, '0'));
  return whole!.startsWith('-') ? ns - rest : ns + rest;
}

function* entries(archive: Uint8Array): Generator<{ header: Header; data: Uint8Array }> {
  const always = new Map<string, Uint8Array>();
  let once = new Map<string, Uint8Array>();
  let longName: ByteString | null = null;
  let longLink: ByteString | null = null;
  for (let at = 0; at + BLOCK <= archive.length; ) {
    const h = archive.subarray(at, at + BLOCK);
    at += BLOCK;
    if (h.every((x) => x === 0)) continue;
    const type = h[156] === 0 ? '0' : String.fromCharCode(h[156]!);
    const pax = (key: string): Uint8Array | undefined => once.get(key) ?? always.get(key);
    const sizeText = type === 'x' || type === 'g' ? undefined : pax('size');
    const size = sizeText ? Number(fromBytes(sizeText)) : number(h.subarray(124, 136));
    const data = archive.subarray(at, at + size);
    at += Math.ceil(size / BLOCK) * BLOCK;
    if (type === 'x') {
      parsePax(data, once);
      continue;
    }
    if (type === 'g') {
      parsePax(data, always);
      continue;
    }
    if (type === 'L') {
      longName = cString(data);
      continue;
    }
    if (type === 'K') {
      longLink = cString(data);
      continue;
    }
    const field = (from: number, length: number): ByteString => cString(h.subarray(from, from + length));
    let name = field(0, 100);
    if (fromBytes(h.subarray(257, 262)) === 'ustar' && h[262] === 0 && h[345] !== 0) name = `${field(345, 155)}/${name}`;
    const text = (key: string, fallback: ByteString): ByteString => {
      const v = pax(key);
      return v ? fromBytes(v) : fallback;
    };
    const id = (key: string, from: number): number => Number(text(key, String(number(h.subarray(from, from + 8)))));
    const xattrs = new Map<ByteString, Uint8Array>();
    for (const map of [always, once]) for (const [k, v] of map) if (k.startsWith('SCHILY.xattr.')) xattrs.set(k.slice(13), v);
    const time = pax('mtime');
    const header: Header = {
      name: longName ?? text('path', name),
      mode: number(h.subarray(100, 108)) & 0o7777,
      uid: id('uid', 108),
      gid: id('gid', 116),
      size,
      mtime: time ? paxTime(time) : BigInt(number(h.subarray(136, 148))) * 1000000000n,
      type,
      link: longLink ?? text('linkpath', field(157, 100)),
      rdev: makeDev(number(h.subarray(329, 337)), number(h.subarray(337, 345))),
      xattrs,
    };
    longName = longLink = null;
    once = new Map();
    yield { header, data };
  }
}

function removeAll(dir: Inode, name: ByteString, victim: Inode): void {
  if (!isDir(victim.mode)) return dir.unlink(name, victim);
  clear(victim);
  dir.rmdir(name, victim);
}
function clear(dir: Inode): void {
  const names: ByteString[] = [];
  dir.iterate(2, (name) => names.push(name) > 0);
  for (const n of names) removeAll(dir, n, dir.lookup(n)!);
}

/** Returns the number of entries. Links in the archive are never followed, so nothing lands outside of `root`. */
export function unpackTar(archive: Uint8Array, root: Inode, options: TarOptions = {}): number {
  const { strip = 0, whiteouts = false } = options;
  const parts = (name: ByteString): ByteString[] => name.split('/').filter((p) => p !== '' && p !== '.' && p !== '..').slice(strip);
  const nobody = { uid: 0, gid: 0 };
  const find = (path: ByteString[], make: boolean): Inode | null => {
    let at = root;
    for (const p of path) {
      let next = at.lookup(p);
      if (next && make && !isDir(next.mode)) {
        at.unlink(p, next);
        next = null;
      }
      if (!next) {
        if (!make) return null;
        next = at.mkdir(p, 0o755, nobody);
      }
      at = next;
    }
    return at;
  };
  let count = 0;
  // Filling a directory changes its times, so they are set at the end.
  const times: [Inode, bigint][] = [];
  for (const { header: h, data } of entries(archive)) {
    const path = parts(h.name);
    const own = { uid: h.uid, gid: h.gid };
    const last = path.pop();
    count++;
    if (last === undefined) {
      if (h.type === '5') {
        root.setAttributes({ mode: h.mode, ...own });
        times.push([root, h.mtime]);
      }
      continue;
    }
    const dir = find(path, true)!;
    if (whiteouts && last.startsWith('.wh.')) {
      if (last === '.wh..wh..opq') clear(dir);
      else {
        const gone = dir.lookup(last.slice(4));
        if (gone) removeAll(dir, last.slice(4), gone);
      }
      continue;
    }
    const before = dir.lookup(last);
    if (before && !(h.type === '5' && isDir(before.mode))) removeAll(dir, last, before);
    let made: Inode;
    switch (h.type) {
      case '5':
        made = before && isDir(before.mode) ? before : dir.mkdir(last, h.mode, own);
        times.push([made, h.mtime]);
        break;
      case '2':
        made = dir.symlink(last, h.link, own);
        break;
      case '1': {
        const target = find(parts(h.link), false);
        if (target) dir.link(last, target);
        continue;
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
        made.pin();
        writePages(made, new KernelBuf(data), 0);
        made.unpin();
    }
    for (const [name, value] of h.xattrs) made.setXattr(name, value, 0);
    // Umask and set-id rules do not apply here.
    made.setAttributes({ ...own, ...(h.type === '2' ? {} : { mode: h.mode }), atime: h.mtime, mtime: h.mtime });
  }
  for (const [dir, mtime] of times) dir.setAttributes({ atime: mtime, mtime });
  return count;
}


/** One file for a new archive. */
export interface TarFile {
  name: string;
  data: Uint8Array;
  mode?: number;
}
/** A plain ustar archive of regular files. */
export function packTar(files: Iterable<TarFile>): Uint8Array {
  const parts: Uint8Array[] = [];
  let length = 0;
  const add = (b: Uint8Array): void => {
    parts.push(b);
    length += b.length;
  };
  for (const f of files) {
    const h = new Uint8Array(BLOCK);
    const text = (at: number, s: string): void => h.set(new TextEncoder().encode(s), at);
    const octal = (at: number, size: number, n: number): void => text(at, n.toString(8).padStart(size - 1, '0'));
    const cut = f.name.length <= 100 ? 0 : f.name.indexOf('/', f.name.length - 101) + 1;
    text(0, f.name.slice(cut));
    if (cut > 0) text(345, f.name.slice(0, cut - 1));
    octal(100, 8, f.mode ?? 0o644);
    octal(108, 8, 0);
    octal(116, 8, 0);
    octal(124, 12, f.data.length);
    octal(136, 12, 0);
    text(156, '0');
    text(257, 'ustar\x0000');
    text(148, '        ');
    text(148, `${h.reduce((n, x) => n + x, 0).toString(8).padStart(6, '0')}\0 `);
    add(h);
    add(f.data);
    add(new Uint8Array((BLOCK - (f.data.length % BLOCK)) % BLOCK));
  }
  add(new Uint8Array(BLOCK * 2));
  const out = new Uint8Array(length);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}
