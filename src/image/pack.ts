/** The opposite of unpacking: a directory as a tar archive. */
import { isDir, isLink, isReg, S_IFMT, S_IFSOCK } from '../fs/vfs.ts';
import type { Inode } from '../fs/vfs.ts';
import { readPages } from '../fs/regular.ts';
import { KernelBuf } from '../kernel/iobuf.ts';
import type { ByteString } from '../lib/bytes.ts';
import { CONFIG_ATTRIBUTE } from './config.ts';
import { tarEnd, tarHeader, tarPadding } from './tar.ts';

const PIECE = 1 << 18;

/** Disk configuration lives on the root or in a separate marked file. Skip that file altogether. */
export function archiveAttributes(mode: number, names: ByteString[], read: (key: ByteString) => Uint8Array): Map<ByteString, Uint8Array> | null {
  if (isReg(mode) && names.includes(CONFIG_ATTRIBUTE)) return null;
  const xattrs = new Map<ByteString, Uint8Array>();
  for (const key of names) if (key !== CONFIG_ATTRIBUTE) xattrs.set(key, read(key));
  return xattrs;
}

export function namesIn(dir: Inode): ByteString[] {
  const out: ByteString[] = [];
  let at = 2;
  for (let more = true; more; ) {
    more = false;
    dir.iterate(at, (name, _ino, _type, next) => {
      out.push(name);
      at = next;
      return (more = true);
    });
  }
  return out;
}

/** Everything in a directory of one filesystem, piece by piece. The pieces are only valid until the next one. */
export function* packTree(root: Inode): Generator<Uint8Array> {
  /** Files with more than one name, by the first. */
  const links = new Map<Inode, ByteString>();
  const room = new Uint8Array(PIECE);
  const add = function* (inode: Inode, name: ByteString): Generator<Uint8Array> {
    const { mode, uid, gid, mtime, rdev, size } = inode;
    if ((mode & S_IFMT) === S_IFSOCK) return;
    const own = { name, mode, uid, gid, mtime, rdev };
    const first = links.get(inode);
    if (first !== undefined) return yield tarHeader({ ...own, link: first, hard: true });
    const xattrs = archiveAttributes(mode, inode.listXattr(), (key) => inode.getXattr(key));
    if (xattrs === null) return;
    if (inode.nlink > 1 && !isDir(mode)) {
      // As long as it is pinned, the same file is the same object.
      inode.pin();
      links.set(inode, name);
    }
    yield tarHeader({ ...own, xattrs, size, link: isLink(mode) ? inode.readlink() : '' });
    if (isReg(mode)) {
      for (let at = 0; at < size; ) {
        const n = readPages(inode, new KernelBuf(room.subarray(0, Math.min(PIECE, size - at))), at);
        // Somebody made it shorter in the meantime. The archive has to go on as it was announced.
        const piece = n > 0 ? room.subarray(0, n) : room.subarray(0, Math.min(PIECE, size - at)).fill(0);
        yield piece;
        at += piece.length;
      }
      yield tarPadding(size);
    }
    if (!isDir(mode)) return;
    for (const child of namesIn(inode)) {
      const next = inode.lookup(child);
      if (!next) continue;
      next.pin();
      try {
        yield* add(next, name === '.' ? `./${child}` : `${name}/${child}`);
      } finally {
        next.unpin();
      }
    }
  };
  try {
    yield* add(root, '.');
  } finally {
    for (const inode of links.keys()) inode.unpin();
  }
  yield tarEnd();
}
