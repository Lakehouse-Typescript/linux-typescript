/** Open regular files, directories and O_PATH handles. */
import { PAGE_SIZE } from '../cpu/layout.ts';
import type { TaskContext } from '../kernel/context.ts';
import { EBADF, EFBIG, EINVAL, EISDIR, ENXIO, Errno, ETXTBSY, fail } from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import { RLIMIT_FSIZE } from '../kernel/limits.ts';
import { SIGXFSZ } from '../kernel/signals.ts';
import type { Task } from '../kernel/task.ts';
import type { Maybe } from '../kernel/wait.ts';
import type { ByteString } from '../lib/bytes.ts';
import { MS_SYNCHRONOUS, ownerOfFile } from './mount.ts';
import {
  O_APPEND,
  O_DIRECT,
  O_DSYNC,
  OpenFile,
  SEEK_CUR,
  SEEK_DATA,
  SEEK_END,
  SEEK_HOLE,
  SEEK_SET,
} from './vfs.ts';
import type { Inode, Mappable, Path } from './vfs.ts';

const writerCount = Symbol('writers');

/** Writable descriptions of a file. Negative while it is being executed or must not be written. */
export function writersOf(inode: Inode): number {
  return (inode.attached.get(writerCount) as number | undefined) ?? 0;
}
export function countWriter(inode: Inode, by: number): void {
  if (by === 0) return;
  const n = writersOf(inode) + by;
  if (n === 0) inode.attached.delete(writerCount);
  else inode.attached.set(writerCount, n);
}

const ZEROS = new Uint8Array(PAGE_SIZE);

/** Read through the page cache. */
export function readPages(inode: Inode, buf: IoBuf, at: number): number {
  const cache = inode.pages!;
  const { phys } = cache;
  let done = 0;
  while (buf.left > 0) {
    const pos = at + done;
    const within = pos % PAGE_SIZE;
    const n = Math.min(buf.left, inode.size - pos, PAGE_SIZE - within);
    if (n <= 0) break;
    const index = Math.floor(pos / PAGE_SIZE);
    const cached = cache.peek(index);
    let got: number;
    let frame = -1;
    try {
      if (cached === undefined && cache.permanent && !cache.isSwapped(index)) {
        // A hole in a file that lives in memory stays one.
        got = buf.put(n === PAGE_SIZE ? ZEROS : ZEROS.subarray(0, n));
      } else {
        frame = cached ?? cache.load(index);
        // The copy may run into a page fault that evicts cached pages.
        phys.get(frame);
        const start = frame * PAGE_SIZE + within;
        got = buf.put(phys.u8.subarray(start, start + n));
      }
    } catch (e) {
      if (done > 0) break;
      throw e;
    } finally {
      if (frame >= 0) phys.put(frame);
    }
    done += got;
    if (got < n) break;
  }
  return done;
}

/** Write through the page cache. The caller has checked limits and permissions. */
export function writePages(inode: Inode, buf: IoBuf, at: number): number {
  const cache = inode.pages!;
  const { phys } = cache;
  let done = 0;
  while (buf.left > 0) {
    const pos = at + done;
    const within = pos % PAGE_SIZE;
    const n = Math.min(buf.left, PAGE_SIZE - within);
    const index = Math.floor(pos / PAGE_SIZE);
    let got: number;
    try {
      inode.prepareWrite(pos, n);
      const whole = within === 0 && (n === PAGE_SIZE || pos + n >= inode.size);
      const skippedRead = whole && !cache.has(index);
      const frame = whole || index * PAGE_SIZE >= inode.size ? cache.fresh(index) : cache.load(index);
      phys.get(frame);
      try {
        const start = frame * PAGE_SIZE + within;
        got = buf.take(phys.u8.subarray(start, start + n));
        if (got < n && skippedRead && !cache.permanent && pos + got < inode.size) {
          // The source faulted after a prefix. Only now do we need the old tail.
          const old = new Uint8Array(PAGE_SIZE);
          cache.inode.readPage(index, old);
          phys.u8.set(old.subarray(got), start + got);
        }
      } catch (e) {
        // Never expose an incomplete page if the copy or the tail read failed.
        if (skippedRead) cache.drop(index, index + 1);
        throw e;
      } finally {
        phys.put(frame);
      }
      phys.onWrite?.(frame);
      cache.markDirty(index);
    } catch (e) {
      if (done > 0 && e instanceof Errno) break;
      throw e;
    }
    done += got;
    if (at + done > inode.size) inode.size = at + done;
    if (got < n) break;
  }
  return done;
}

export function checkSeek(position: number, limit: number): number {
  if (!(position >= 0)) return fail(EINVAL);
  if (position > limit) return fail(EINVAL);
  return position;
}

/** What of a write fits below the largest size, of any file and of files of this process. */
export function withinLimits(task: TaskContext, inode: Inode, buf: IoBuf, at: number): IoBuf {
  let room = inode.sb.maxFileSize - at;
  const limit = task.limit(RLIMIT_FSIZE);
  if (limit < Infinity && at + buf.left > limit) {
    if (at >= limit) {
      task.raise(SIGXFSZ);
      fail(EFBIG);
    }
    room = Math.min(room, limit - at);
  }
  if (room <= 0) fail(EFBIG);
  return buf.left > room ? new Limited(buf, room) : buf;
}

export class RegularFile extends OpenFile {
  /** Shown in /proc/PID/maps and fd for files without a path. */
  title = '';
  override get label(): string {
    return this.title;
  }

  /** Memory files never had a name and can run while they are open for writing. */
  private readonly counts: boolean;

  constructor(inode: Inode, path: Path | null, flags: number) {
    super(inode, path, flags);
    this.counts = this.writable && path !== null;
    if (this.counts) countWriter(inode, 1);
  }
  override get seekable(): boolean {
    return true;
  }
  override get pollable(): boolean {
    return false;
  }
  override get direct(): boolean {
    return this.path !== null;
  }
  override get cached(): boolean {
    return (this.flags & O_DIRECT) === 0;
  }

  override read(task: TaskContext, buf: IoBuf, at: number): Maybe<number> {
    if (this.flags & O_DIRECT && at < this.inode.size) this.checkDirect(buf, at);
    const n = at >= this.inode.size ? 0 : readPages(this.inode, buf, at);
    // Reading at the end of the file counts as well.
    (task as Task).touchAtimeOf(this);
    return n;
  }
  private checkDirect(buf: IoBuf, at: number): void {
    if (this.inode.pages!.permanent) return;
    if (at % 512 !== 0 || !buf.aligned(512)) fail(EINVAL);
  }

  override write(task: TaskContext, buf: IoBuf, at: number): Maybe<number> {
    const { inode } = this;
    if (inode.swapping) fail(ETXTBSY);
    if (this.flags & O_APPEND) at = inode.size;
    if (this.flags & O_DIRECT) this.checkDirect(buf, at);
    if (buf.left === 0) return 0;
    const target = withinLimits(task, inode, buf, at);
    (task as Task).kernel.files.beforeWrite(task as Task, inode, ownerOfFile(this));
    const n = writePages(inode, target, at);
    if (n > 0) {
      inode.mtime = inode.ctime = task.kernel.realtime();
      inode.markDirty();
      if (this.flags & O_DSYNC || (this.path && (this.path.mount.flags & MS_SYNCHRONOUS) !== 0)) {
        inode.pages!.writeOut(Math.floor(at / PAGE_SIZE), Math.floor((at + n - 1) / PAGE_SIZE) + 1);
        inode.sync(true);
      }
    }
    return n;
  }

  override seek(_task: TaskContext, offset: number, whence: number): number {
    const { inode } = this;
    const max = inode.sb.maxFileSize;
    switch (whence) {
      case SEEK_SET:
        return (this.pos = checkSeek(offset, max));
      case SEEK_CUR:
        return (this.pos = checkSeek(this.pos + offset, max));
      case SEEK_END:
        return (this.pos = checkSeek(inode.size + offset, max));
      case SEEK_DATA:
      case SEEK_HOLE: {
        if (offset < 0 || offset >= inode.size) fail(ENXIO);
        // The filesystem only knows about what was written out.
        inode.pages!.writeOut();
        const at = inode.seekHole(offset, whence === SEEK_HOLE);
        if (at < 0) fail(ENXIO);
        return (this.pos = Math.min(at, inode.size));
      }
      default:
        return fail(EINVAL);
    }
  }

  override mappable(): Mappable {
    return { pages: this.inode.pages };
  }
  override sync(dataOnly: boolean): void {
    this.inode.pages!.writeOut();
    this.inode.sync(dataOnly);
  }
  protected override release(): void {
    if (this.counts) countWriter(this.inode, -1);
  }
}

/** At most `left` bytes of another buffer. */
export class Limited implements IoBuf {
  private readonly inner: IoBuf;
  left: number;
  constructor(inner: IoBuf, left: number) {
    this.inner = inner;
    this.left = left;
  }
  put(src: Uint8Array): number {
    const n = this.inner.put(src.length > this.left ? src.subarray(0, this.left) : src);
    this.left -= n;
    return n;
  }
  take(dst: Uint8Array): number {
    const n = this.inner.take(dst.length > this.left ? dst.subarray(0, this.left) : dst);
    this.left -= n;
    return n;
  }
  skip(n: number): void {
    this.inner.skip(n);
    this.left -= n;
  }
  putZeros(n: number): number {
    const done = this.inner.putZeros(Math.min(n, this.left));
    this.left -= done;
    return done;
  }
  takeAll(n = this.left): Uint8Array {
    const out = this.inner.takeAll(Math.min(n, this.left));
    this.left -= out.length;
    return out;
  }
  aligned(n: number): boolean {
    return this.left % n === 0 && this.inner.aligned(n);
  }
}

export type EntryEmit = (name: ByteString, ino: number, type: number, next: number) => boolean;

export class DirectoryFile extends OpenFile {
  /** Save and restore a directory position, even when it needs all 64 bits. */
  get position(): number | bigint {
    return this.pos;
  }
  set position(at: number | bigint) {
    this.pos = Number(at);
  }

  override get seekable(): boolean {
    return true;
  }
  override get pollable(): boolean {
    return false;
  }
  override read(): number {
    return fail(EISDIR);
  }
  override write(): number {
    return fail(EBADF);
  }
  override seek(_task: TaskContext, offset: number, whence: number): number {
    if (whence === SEEK_CUR) offset += this.pos;
    else if (whence === SEEK_END) offset += this.end ?? fail(EINVAL);
    else if (whence !== SEEK_SET) fail(EINVAL);
    if (offset < 0) fail(EINVAL);
    return (this.pos = Math.min(offset, 2 ** 53 - 1));
  }
  protected get end(): number | null {
    return this.inode.sb.directoryEnd;
  }
  /**
   * Entries from the current position on. Positions 0 and 1 are '.' and '..'.
   * `room` is how many bytes the caller has for them, for those who ask others for the entries.
   */
  list(parentIno: number, emit: EntryEmit, room?: number): void {
    this.each(this.inode.ino, parentIno, emit, (give) => this.inode.iterate(this.pos, give));
  }
  /** Give '.' and '..', then let `rest` go on from the current position. */
  protected each(ino: number, parentIno: number, emit: EntryEmit, rest: (give: EntryEmit) => void): void {
    let open = true;
    const give: EntryEmit = (name, ino, type, next) => {
      if (!open) return false;
      open = emit(name, ino, type, next);
      if (open) this.pos = next;
      return open;
    };
    if (this.path && (this.path.dentry as { gone?: boolean }).gone) return;
    if (this.pos === 0) give('.', ino, 4, 1);
    if (open && this.pos === 1) give('..', parentIno, 4, 2);
    if (open) rest(give);
  }
  override sync(dataOnly: boolean): void {
    this.inode.sync(dataOnly);
  }
}

/** Only names a file (O_PATH), no access to its content. */
export class PathFile extends OpenFile {
  override get pollable(): boolean {
    return false;
  }
}

