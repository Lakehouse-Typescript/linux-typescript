/** Access to the files of a running machine from outside. Everything goes through the kernel, so programs see it at once. */
import { dirType, isDir, isLink, isReg, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK } from '../fs/vfs.ts';
import type { Inode } from '../fs/vfs.ts';
import { walk } from '../fs/walk.ts';
import type { Place } from '../fs/walk.ts';
import { kernelError } from '../error.ts';
import { ENOENT, Errno } from '../kernel/errno.ts';
import { makeDirectories, readWhole, writeWhole } from '../kernel/outside.ts';
import type { Task } from '../kernel/task.ts';
import { settle } from '../kernel/wait.ts';
import type { Blocking } from '../kernel/wait.ts';
import { concat, decodeText, encodeText } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { tarEnd, tarHeader, tarPadding, TarReader } from '../image/tar.ts';
import type { TarEntry } from '../image/tar.ts';
import type { FileBackend, FileEntry, FileStat, FileType, WriteOptions } from './backend.ts';

const TYPES: Record<number, FileType> = {
  [S_IFREG]: 'file', [S_IFDIR]: 'directory', [S_IFLNK]: 'symlink', [S_IFIFO]: 'fifo', [S_IFSOCK]: 'socket', [S_IFCHR]: 'char', [S_IFBLK]: 'block',
};
const date = (ns: bigint): Date => new Date(Number(ns / 1000000n));

function describe(place: Place): FileStat {
  const { inode } = place.dentry;
  const owner = place.mount.ownerOf(inode);
  return {
    type: TYPES[inode.mode & S_IFMT] ?? 'file', size: inode.size, mode: inode.mode & 0o7777, uid: owner.uid, gid: owner.gid,
    inode: inode.ino, links: inode.nlink, modified: date(inode.mtime), accessed: date(inode.atime), changed: date(inode.ctime),
  };
}
function names(dir: Inode): { name: ByteString; type: number }[] {
  const out: { name: ByteString; type: number }[] = [];
  let at = 2;
  for (let more = true; more; ) {
    more = false;
    dir.iterate(at, (name, _ino, type, next) => {
      out.push({ name, type });
      at = next;
      return (more = true);
    });
  }
  return out;
}
/** What has this name, itself and not what it links to. */
function find(t: Task, path: ByteString): Place | null {
  try {
    return walk(t, path, { follow: false });
  } catch (e) {
    if (e instanceof Errno && e.errno === ENOENT) return null;
    throw e;
  }
}
const join = (dir: ByteString, name: ByteString): ByteString => (dir.endsWith('/') ? dir + name : `${dir}/${name}`);
const parent = (path: ByteString): ByteString => path.replace(/\/*[^/]+\/*$/, '') || '/';

/** Runs a routine in the kernel. */
type Work = <T>(name: string, routine: (t: Task) => Blocking<T>) => Promise<T>;

export class MachineFiles implements FileBackend {
  private readonly work: Work;

  constructor(work: Work) {
    this.work = work;
  }

  private async run<T>(path: string, fn: (t: Task, path: ByteString) => Blocking<T>): Promise<T> {
    const name = encodeText(path.startsWith('/') ? path : `/${path}`);
    try {
      return await this.work('files', (t) => fn(t, name));
    } catch (e) {
      throw e instanceof Errno ? kernelError(e.errno, path) : e;
    }
  }

  read(path: string, offset: number, length: number): Promise<Uint8Array> {
    return this.run(path, (t, p) => readWhole(t, p, offset, length));
  }
  write(path: string, data: Uint8Array, options: WriteOptions): Promise<void> {
    return this.run(path, function* (t, p) {
      try {
        yield* writeWhole(t, p, data, options.mode, options.append);
      } catch (e) {
        if (!(e instanceof Errno) || e.errno !== ENOENT) throw e;
        makeDirectories(t, parent(p));
        yield* writeWhole(t, p, data, options.mode, options.append);
      }
    });
  }
  stat(path: string, follow: boolean): Promise<FileStat> {
    return this.run(path, function* (t, p) {
      return describe(walk(t, p, { follow }));
    });
  }
  list(path: string): Promise<FileEntry[]> {
    return this.run(path, function* (t, p) {
      const out: FileEntry[] = [];
      // Opening it checks that it is a directory.
      const file = yield* settle(t.kernel.files.open(t, p, 0o200000, 0));
      try {
        for (const { name } of names(file.inode)) {
          try {
            out.push({ name: decodeText(name), ...describe(walk(t, join(p, name), { follow: false })) });
          } catch (e) {
            // Gone in the meantime, as things in /proc do.
            if (!(e instanceof Errno)) throw e;
          }
        }
      } finally {
        file.drop();
      }
      return out.sort((a, b) => (a.name < b.name ? -1 : 1));
    });
  }
  mkdir(path: string, mode: number): Promise<void> {
    return this.run(path, function* (t, p) {
      makeDirectories(t, p, mode);
    });
  }
  remove(path: string, recursive: boolean): Promise<void> {
    return this.run(path, function* (t, p) {
      const { files } = t.kernel;
      const gone = (at: ByteString, type: number): void => {
        if (type !== S_IFDIR >>> 12) return files.unlink(t, at, {});
        if (recursive) for (const e of names(walk(t, at, { follow: false }).dentry.inode)) gone(join(at, e.name), e.type);
        files.rmdir(t, at, {});
      };
      const { mode } = walk(t, p.replace(/(?<=.)\/+$/, ''), { follow: false }).dentry.inode;
      gone(p, dirType(mode));
    });
  }
  rename(from: string, to: string): Promise<void> {
    return this.run(from, function* (t, p) {
      t.kernel.files.rename(t, p, encodeText(to.startsWith('/') ? to : `/${to}`), {}, {}, 0);
    });
  }
  symlink(target: string, path: string): Promise<void> {
    return this.run(path, function* (t, p) {
      t.kernel.files.symlink(t, encodeText(target), p, {});
    });
  }
  readlink(path: string): Promise<string> {
    return this.run(path, function* (t, p) {
      return decodeText(walk(t, p, { follow: false }).dentry.inode.readlink());
    });
  }
  chmod(path: string, mode: number): Promise<void> {
    return this.run(path, function* (t, p) {
      t.kernel.files.chmod(t, walk(t, p), mode);
    });
  }
  chown(path: string, uid: number, gid: number): Promise<void> {
    return this.run(path, function* (t, p) {
      t.kernel.files.chown(t, walk(t, p), uid, gid);
    });
  }

  unpack(archive: Uint8Array, path: string): Promise<number> {
    const entries: { e: TarEntry; data: Uint8Array[] }[] = [];
    // The archive is in memory as a whole, so its parts can be used later.
    const reader = new TarReader({ entry: (e) => void entries.push({ e, data: [] }), data: (b) => void entries.at(-1)!.data.push(b), done: () => {} });
    try {
      reader.write(archive);
      reader.end();
    } catch (e) {
      return Promise.reject(e as Error);
    }
    return this.run(path, function* (t, base) {
      const { files } = t.kernel;
      makeDirectories(t, base);
      const inside = (name: ByteString): ByteString => name.split('/').reduce((at, x) => (x === '' || x === '.' || x === '..' ? at : join(at, x)), base);
      const times: [ByteString, bigint][] = [];
      for (const { e, data } of entries) {
        const at = inside(e.name);
        if (at !== base) makeDirectories(t, parent(at));
        const before = find(t, at);
        if (e.type === '5') {
          if (!before || !isDir(before.dentry.inode.mode)) {
            if (before) files.unlink(t, at, {});
            files.mkdir(t, at, e.mode, {});
          }
          times.push([at, e.mtime]);
        } else {
          if (before) files.unlink(t, at, {});
          if (e.type === '1') {
            files.link(t, walk(t, inside(e.link), { follow: false }), at, {});
            continue;
          }
          if (e.type === '2') files.symlink(t, e.link, at, {});
          else if (e.type === '3' || e.type === '4' || e.type === '6') files.mknod(t, at, { 3: S_IFCHR, 4: S_IFBLK, 6: S_IFIFO }[e.type]! | e.mode, e.rdev, {});
          else yield* writeWhole(t, at, data.length === 1 ? data[0]! : concat(data), 0o600);
        }
        const place = walk(t, at, { follow: false });
        for (const [name, value] of e.xattrs) files.setXattr(t, place, name, value, 0);
        files.chown(t, place, e.uid, e.gid);
        if (e.type !== '2') files.chmod(t, place, e.mode);
        if (e.type !== '5') files.utimes(t, place, e.mtime, e.mtime);
      }
      for (const [at, mtime] of times) files.utimes(t, walk(t, at), mtime, mtime);
      return entries.length;
    });
  }
  pack(path: string): Promise<Uint8Array> {
    return this.run(path, function* (t, p) {
      const parts: Uint8Array[] = [];
      const seen = new Map<Inode, ByteString>();
      const add = function* (at: ByteString, name: ByteString): Blocking<void> {
        const { inode } = walk(t, at, { follow: name === '.' }).dentry;
        const { mode, uid, gid, mtime, rdev } = inode;
        if ((mode & S_IFMT) === S_IFSOCK) return;
        const own = { name, mode, uid, gid, mtime, rdev };
        const first = seen.get(inode);
        if (first !== undefined) return void parts.push(tarHeader({ ...own, link: first, hard: true }));
        if (inode.nlink > 1 && !isDir(mode)) seen.set(inode, name);
        if (isReg(mode)) {
          const data = yield* readWhole(t, at);
          parts.push(tarHeader({ ...own, size: data.length }), data, tarPadding(data.length));
        } else {
          parts.push(tarHeader({ ...own, link: isLink(mode) ? inode.readlink() : '' }));
        }
        if (!isDir(mode)) return;
        for (const e of names(inode)) yield* add(join(at, e.name), name === '.' ? e.name : `${name}/${e.name}`);
      };
      yield* add(p, '.');
      parts.push(tarEnd());
      return concat(parts);
    });
  }
}
