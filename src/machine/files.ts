/** Access to the files of a running machine from outside. Everything goes through the kernel, so programs see it at once. */
import { dirType, isDir, isLink, isReg, O_APPEND, O_CREAT, O_DIRECTORY, O_EXCL, O_NONBLOCK, O_RDONLY, O_TRUNC, O_WRONLY, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK } from '../fs/vfs.ts';
import type { Inode, OpenFile } from '../fs/vfs.ts';
import { PathRef } from '../fs/mount.ts';
import type { DirectoryFile } from '../fs/regular.ts';
import { walk, walkSlot } from '../fs/walk.ts';
import type { Place } from '../fs/walk.ts';
import { kernelError, LinuxError } from '../error.ts';
import { KernelBuf } from '../kernel/iobuf.ts';
import { EBADF, EINVAL, EIO, ENOENT, EOPNOTSUPP, Errno, fail } from '../kernel/errno.ts';
import { makeDirectories, patiently, readWhole, writeWhole } from '../kernel/outside.ts';
import type { Task } from '../kernel/task.ts';
import type { Blocking } from '../kernel/wait.ts';
import { concat, decodeText, encodeText } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { archiveAttributes } from '../image/pack.ts';
import { tarEnd, tarHeader, tarPadding, TarReader } from '../image/tar.ts';
import type { TarEntry } from '../image/tar.ts';
import type { FileBackend, FileEntry, FileStat, FileType, WriteOptions } from './backend.ts';

const TYPES: Record<number, FileType> = {
  [S_IFREG]: 'file', [S_IFDIR]: 'directory', [S_IFLNK]: 'symlink', [S_IFIFO]: 'fifo', [S_IFSOCK]: 'socket', [S_IFCHR]: 'char', [S_IFBLK]: 'block',
};
const date = (ns: bigint): Date => new Date(Number(ns / 1000000n));

function attributesOf(t: Task, place: Place): Map<ByteString, Uint8Array> | null | undefined {
  const { files } = t.kernel;
  let keys: ByteString[];
  try {
    keys = files.listXattr(t, place, 65536);
  } catch (e) {
    // A FUSE server can serve files without supporting extended attributes.
    if (e instanceof Errno && e.errno === EOPNOTSUPP) return;
    throw e;
  }
  if (keys.length) return archiveAttributes(place.dentry.inode.mode, keys, (key) => files.getXattr(t, place, key, 65536));
}

function describe(t: Task, path: ByteString, follow: boolean): FileStat {
  const place = walk(t, path, { follow });
  const { inode } = place.dentry;
  inode.examine();
  const owner = place.mount.ownerOf(inode);
  return {
    type: TYPES[inode.mode & S_IFMT] ?? 'file', size: inode.size, mode: inode.mode & 0o7777, uid: owner.uid, gid: owner.gid,
    inode: inode.ino, links: inode.nlink, modified: date(inode.mtime), accessed: date(inode.atime), changed: date(inode.ctime),
  };
}
interface Entry {
  name: ByteString;
  type: number;
}
/** What is in a directory. Opening it checks that it is one. */
function* names(t: Task, path: ByteString): Blocking<Entry[]> {
  const file = (yield* patiently(t, () => t.kernel.files.open(t, path, O_DIRECTORY, 0))) as DirectoryFile;
  const out: Entry[] = [];
  try {
    for (;;) {
      const more = yield* patiently(t, () => {
        let seen = false;
        file.list(0, (name, _ino, type) => {
          // A batch can contain just the two dot entries, or a whole directory.
          seen = true;
          if (name !== '.' && name !== '..') out.push({ name, type });
          return true;
        });
        return seen;
      });
      if (!more) return out;
    }
  } finally {
    file.drop();
  }
}
/** What has this name, itself and not what it links to. */
function* find(t: Task, path: ByteString): Blocking<Place | null> {
  try {
    return yield* patiently(t, () => walk(t, path, { follow: false }));
  } catch (e) {
    if (e instanceof Errno && e.errno === ENOENT) return null;
    throw e;
  }
}
const join = (dir: ByteString, name: ByteString): ByteString => (dir.endsWith('/') ? dir + name : `${dir}/${name}`);
const parent = (path: ByteString): ByteString => path.replace(/\/*[^/]+\/*$/, '') || '/';

interface Replacement {
  base: PathRef;
  temporary: ByteString;
  target: ByteString;
}

/** Keep both names relative to the same directory, even if it moves. */
function* replacementFor(t: Task, path: ByteString): Blocking<Replacement> {
  const { dir, name, mustBeDir } = yield* patiently(t, () => walkSlot(t, path, { later: true }));
  const temporary = '.write-' + Array.from(t.kernel.host.random(16), (n) => n.toString(16).padStart(2, '0')).join('');
  return { base: new PathRef(dir.mount, dir.dentry), temporary, target: mustBeDir ? name + '/' : name };
}

function* finishReplacement(t: Task, stage: Replacement, inode: Inode, commit: boolean): Blocking<void> {
  const { base, temporary, target } = stage;
  const { files } = t.kernel;
  // A guest may have moved the staged file and reused its old name.
  const ours = () => base.dentry.child(temporary)?.inode === inode;
  const discard = () => patiently(t, () => {
    if (ours()) files.unlink(t, temporary, { base });
  });
  if (!commit) return yield* discard();
  try {
    yield* patiently(t, () => {
      if (!ours()) fail(ENOENT);
      files.rename(t, temporary, target, { base }, { base }, 0);
    });
  } catch (e) {
    yield* discard();
    throw e;
  }
}

/** Runs a routine in the kernel. */
type Work = <T>(name: string, routine: (t: Task) => Blocking<T>) => Promise<T>;

export class MachineFiles implements FileBackend {
  private readonly work: Work;
  private next = 1;
  private stopping = false;
  private readonly closing = new Set<Promise<void>>();
  private readonly streams = new Map<number, { file: OpenFile; replacement?: Replacement; at: number }>();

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

  openStream(path: string, offset: number, write: (WriteOptions & { atomic?: boolean }) | null): Promise<number> {
    const { streams } = this;
    const id = this.next++;
    // Shutdown may have collected the open files while this request was queued.
    const check = (): void => {
      if (this.stopping) throw new LinuxError('SHUT_DOWN', 'the machine is shutting down');
    };
    return this.run(path, function* (t, p) {
      check();
      if (write) yield* makeDirectories(t, parent(p));
      const replacement = write?.atomic ? yield* replacementFor(t, p) : undefined;
      const flags = write ? O_WRONLY | O_CREAT | (write.append ? O_APPEND : O_TRUNC) | (replacement ? O_EXCL : 0) : O_RDONLY;
      try {
        const file = yield* patiently(t, () => {
          check();
          return t.kernel.files.open(t, replacement?.temporary ?? p, flags | O_NONBLOCK, write?.mode ?? 0o644, { base: replacement?.base });
        });
        if (!isReg(file.inode.mode)) {
          file.drop();
          return fail(EINVAL);
        }
        streams.set(id, { file, replacement, at: offset });
        return id;
      } catch (e) {
        replacement?.base.release();
        throw e;
      }
    });
  }

  readChunk(id: number, length: number): Promise<Uint8Array> {
    const stream = this.streams.get(id);
    return this.run('read', function* (t) {
      if (!stream) return fail(EBADF);
      const buf = new KernelBuf(new Uint8Array(length));
      const n = yield* patiently(t, () => stream.file.read(t, buf, stream.at, false));
      if (n < 0) fail(-n);
      stream.at += n;
      return n === length ? buf.bytes : buf.bytes.slice(0, n);
    });
  }

  writeChunk(id: number, bytes: Uint8Array): Promise<void> {
    const stream = this.streams.get(id);
    return this.run('write', function* (t) {
      if (!stream) return fail(EBADF);
      const buf = new KernelBuf(bytes);
      while (buf.left) {
        const n = yield* patiently(t, () => stream.file.write(t, buf, stream.at, false));
        if (n <= 0) fail(-n || EIO);
        stream.at += n;
      }
      t.kernel.filesystems.touched(stream.file, true);
    });
  }

  /** The kernel can also stop by itself. */
  forgetStreams(): void {
    this.streams.clear();
  }

  async closeStreams(): Promise<void> {
    this.stopping = true;
    const pending = [...this.closing];
    for (const id of this.streams.keys()) pending.push(this.closeStream(id, false));
    await Promise.allSettled(pending);
  }

  async closeStream(id: number, commit: boolean): Promise<void> {
    const stream = this.streams.get(id);
    if (!stream && commit && this.stopping) throw new LinuxError('SHUT_DOWN', 'the machine is shutting down');
    this.streams.delete(id);
    const closing = this.run('close', function* (t) {
      if (!stream) return;
      const { file, replacement } = stream;
      const { inode } = file;
      try {
        file.drop();
        if (replacement) yield* finishReplacement(t, replacement, inode, commit);
      } finally {
        replacement?.base.release();
      }
    });
    this.closing.add(closing);
    try {
      await closing;
    } finally {
      this.closing.delete(closing);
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
        yield* makeDirectories(t, parent(p));
        yield* writeWhole(t, p, data, options.mode, options.append);
      }
    });
  }
  stat(path: string, follow: boolean): Promise<FileStat> {
    return this.run(path, (t, p) => patiently(t, () => describe(t, p, follow)));
  }
  list(path: string): Promise<FileEntry[]> {
    return this.run(path, function* (t, p) {
      const out: FileEntry[] = [];
      for (const { name } of yield* names(t, p)) {
        try {
          out.push({ name: decodeText(name), ...(yield* patiently(t, () => describe(t, join(p, name), false))) });
        } catch (e) {
          // Gone in the meantime, as things in /proc do.
          if (!(e instanceof Errno)) throw e;
        }
      }
      return out.sort((a, b) => (a.name < b.name ? -1 : 1));
    });
  }
  mkdir(path: string, mode: number): Promise<void> {
    return this.run(path, (t, p) => makeDirectories(t, p, mode));
  }
  remove(path: string, recursive: boolean): Promise<void> {
    return this.run(path, function* (t, p) {
      const { files } = t.kernel;
      const gone = function* (at: ByteString, type: number): Blocking<void> {
        if (type !== S_IFDIR >>> 12) return yield* patiently(t, () => files.unlink(t, at, {}));
        if (recursive) for (const e of yield* names(t, at)) yield* gone(join(at, e.name), e.type);
        yield* patiently(t, () => files.rmdir(t, at, {}));
      };
      const mode = yield* patiently(t, () => walk(t, p.replace(/(?<=.)\/+$/, ''), { follow: false }).dentry.inode.mode);
      yield* gone(p, dirType(mode));
    });
  }
  rename(from: string, to: string): Promise<void> {
    return this.run(from, (t, p) => patiently(t, () => t.kernel.files.rename(t, p, encodeText(to.startsWith('/') ? to : `/${to}`), {}, {}, 0)));
  }
  symlink(target: string, path: string): Promise<void> {
    return this.run(path, (t, p) => patiently(t, () => t.kernel.files.symlink(t, encodeText(target), p, {})));
  }
  readlink(path: string): Promise<string> {
    return this.run(path, (t, p) => patiently(t, () => decodeText(walk(t, p, { follow: false }).dentry.inode.readlink())));
  }
  chmod(path: string, mode: number): Promise<void> {
    return this.run(path, (t, p) => patiently(t, () => t.kernel.files.chmod(t, walk(t, p), mode)));
  }
  chown(path: string, uid: number, gid: number): Promise<void> {
    return this.run(path, (t, p) => patiently(t, () => t.kernel.files.chown(t, walk(t, p), uid, gid)));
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
      yield* makeDirectories(t, base);
      const inside = (name: ByteString): ByteString => name.split('/').reduce((at, x) => (x === '' || x === '.' || x === '..' ? at : join(at, x)), base);
      const times: [ByteString, bigint][] = [];
      for (const { e, data } of entries) {
        const at = inside(e.name);
        if (at !== base) yield* makeDirectories(t, parent(at));
        const before = yield* find(t, at);
        const change = (how: (place: Place) => void): Blocking<void> => patiently(t, () => how(walk(t, at, { follow: false })));
        const remove = (): Blocking<void> => patiently(t, () => files.unlink(t, at, {}));
        if (e.type === '5') {
          if (!before || !isDir(before.dentry.inode.mode)) {
            if (before) yield* remove();
            yield* patiently(t, () => files.mkdir(t, at, e.mode, {}));
          }
          times.push([at, e.mtime]);
        } else {
          if (before) yield* remove();
          if (e.type === '1') {
            yield* patiently(t, () => files.link(t, walk(t, inside(e.link), { follow: false }), at, {}));
            continue;
          }
          const special = { 3: S_IFCHR, 4: S_IFBLK, 6: S_IFIFO }[e.type];
          if (e.type === '2') yield* patiently(t, () => files.symlink(t, e.link, at, {}));
          else if (special) yield* patiently(t, () => void files.mknod(t, at, special | e.mode, e.rdev, {}));
          else yield* writeWhole(t, at, data.length === 1 ? data[0]! : concat(data), 0o600);
        }
        // Changing the owner clears file capabilities.
        yield* change((p) => files.chown(t, p, e.uid, e.gid));
        for (const [name, value] of e.xattrs) yield* change((p) => files.setXattr(t, p, name, value, 0));
        if (e.type !== '2') yield* change((p) => files.chmod(t, p, e.mode));
        if (e.type !== '5') yield* change((p) => files.utimes(t, p, e.mtime, e.mtime));
      }
      for (const [at, mtime] of times) yield* patiently(t, () => files.utimes(t, walk(t, at), mtime, mtime));
      return entries.length;
    });
  }
  pack(path: string): Promise<Uint8Array> {
    return this.run(path, function* (t, p) {
      const parts: Uint8Array[] = [];
      const seen = new Map<Inode, ByteString>();
      const add = function* (at: ByteString, name: ByteString): Blocking<void> {
        const entry = yield* patiently(t, () => {
          const place = walk(t, at, { follow: name === '.' });
          const { inode } = place.dentry;
          inode.examine();
          if ((inode.mode & S_IFMT) === S_IFSOCK) return null;
          const first = seen.get(inode);
          const xattrs = first === undefined ? attributesOf(t, place) : undefined;
          if (xattrs === null) return null;
          return { inode, first, xattrs, link: isLink(inode.mode) ? inode.readlink() : '' };
        });
        if (!entry) return;
        const { inode, first, xattrs, link } = entry;
        const { mode, uid, gid, mtime, rdev } = inode;
        const own = { name, mode, uid, gid, mtime, rdev, xattrs };
        if (first !== undefined) return void parts.push(tarHeader({ ...own, link: first, hard: true }));
        if (inode.nlink > 1 && !isDir(mode)) {
          inode.pin();
          seen.set(inode, name);
        }
        if (isReg(mode)) {
          const data = yield* readWhole(t, at);
          parts.push(tarHeader({ ...own, size: data.length }), data, tarPadding(data.length));
        } else {
          parts.push(tarHeader({ ...own, link }));
        }
        if (!isDir(mode)) return;
        for (const e of yield* names(t, at)) yield* add(join(at, e.name), name === '.' ? e.name : `${name}/${e.name}`);
      };
      try {
        yield* add(p, '.');
      } finally {
        for (const inode of seen.keys()) inode.unpin();
      }
      parts.push(tarEnd());
      return concat(parts);
    });
  }
}
