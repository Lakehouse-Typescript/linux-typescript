/** Open files and directories of a filesystem that a program serves. */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import type { TaskContext } from '../../kernel/context.ts';
import { CAP_FSETID } from '../../kernel/cred.ts';
import { EINTR, EINVAL, EIO, ENODEV, ENOSYS, ENOTTY, ENXIO, Errno, ESPIPE, fail } from '../../kernel/errno.ts';
import type { IoBuf } from '../../kernel/iobuf.ts';
import type { Task } from '../../kernel/task.ts';
import { POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, WaitQueue } from '../../kernel/wait.ts';
import type { Blocking } from '../../kernel/wait.ts';
import { fromBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { MS_SYNCHRONOUS } from '../mount.ts';
import { F_UNLCK } from '../locks.ts';
import { checkSeek, countWriter, DirectoryFile, withinLimits } from '../regular.ts';
import type { EntryEmit } from '../regular.ts';
import {
  O_APPEND, O_DIRECT, O_DSYNC, O_SYNC, OpenFile, SEEK_CUR, SEEK_DATA, SEEK_END, SEEK_HOLE, SEEK_SET,
} from '../vfs.ts';
import type { ForeignLock, Mappable, Path } from '../vfs.ts';
import {
  CAN, ENTRY_SIZE, FOPEN, FSYNC_DATA_ONLY, IOCTL_DIR, IOCTL_RETRY, LK_FLOCK, NOTHING, OP, POLL_SCHEDULE_NOTIFY, readEntry, READ_LOCKOWNER,
  RELEASE_FLOCK_UNLOCK, WRITE_KILL_SUIDGID, WRITE_LOCKOWNER,
} from './abi.ts';
import type { Ask, Request } from './connection.ts';
import { sentFlags } from './inode.ts';
import type { Arrived, FuseInode, Handle } from './inode.ts';
import type { FuseFs } from './filesystem.ts';

/** It was opened to be started. */
const RUNS = 0x20;
const READY = POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM;

const LAST_BYTE = 0x7fffffffffffffffn;

/** Large reads are split into requests for so many pages. */
const LARGEST = 32;

/** Kills the caller, or its errors. */
const GONE = -1;

export class FuseFile extends OpenFile {
  declare readonly inode: FuseInode;
  readonly handle: Handle;
  private readonly sb: FuseFs;
  /** What POLL calls it. */
  private readonly id: bigint;
  private readonly wake = new WaitQueue();
  private ready = READY;
  /** Somebody used flock(2) that the program looks after. */
  private flocked = false;

  // Reading ahead: the page after the last read, the newest window, and the page that brings the next one.
  private last = -1;
  private windowEnd = 0;
  private windowSize = 0;
  private trigger = -1;
  /** The largest window. */
  private most = 0;
  private random = false;

  constructor(inode: FuseInode, path: Path | null, flags: number, handle: Handle) {
    super(inode, path, flags);
    this.handle = handle;
    handle.taken = true;
    this.sb = inode.sb;
    this.id = this.sb.newFileId();
    countWriter(inode, this.weight);
    inode.files.add(this);
  }
  /** Nobody may write while it runs, see execve(2). */
  private get weight(): number {
    return this.flags & RUNS ? -1 : Number(this.writable);
  }
  get fh(): bigint {
    return this.handle.fh;
  }
  get sent(): number {
    return sentFlags(this.flags);
  }
  private opened(flag: number): boolean {
    return (this.handle.flags & flag) !== 0;
  }
  override get seekable(): boolean {
    return !this.opened(FOPEN.NONSEEKABLE | FOPEN.STREAM);
  }
  override get cached(): boolean {
    return !this.uncached;
  }
  override get direct(): boolean {
    return true;
  }
  private get uncached(): boolean {
    return this.opened(FOPEN.DIRECT_IO) || (this.flags & O_DIRECT) !== 0;
  }
  private need<T>(ask: Omit<Ask<T>, 'node'>): T {
    return this.sb.conn.need({ node: this.inode.node, ...ask });
  }

  // ---- reading

  override read(task: TaskContext, buf: IoBuf, at: number): Blocking<number> {
    return this.reading(task as Task, buf, at);
  }
  private *reading(t: Task, buf: IoBuf, at: number): Blocking<number> {
    const { inode } = this;
    if (inode.bad) fail(EIO);
    if (!this.seekable) at = this.opened(FOPEN.STREAM) ? 0 : this.pos;
    const n = this.uncached ? yield* this.readDirect(t, buf, at) : yield* this.readCached(t, buf, at);
    if (!this.seekable) this.pos += n;
    return n;
  }
  private *readDirect(t: Task, buf: IoBuf, at: number): Blocking<number> {
    const { inode, sb } = this;
    const most = sb.pagesPerRead * PAGE_SIZE;
    const owner = sb.lockOwner(t);
    if (inode.pages!.dirtyCount > 0) inode.pages!.writeOut();
    if (inode.hasWrites) yield* inode.writesDone(t);
    let done = 0;
    while (buf.left > 0) {
      const size = Math.min(buf.left, most);
      try {
        inode.staleAtime = true;
        const data = yield* sb.conn.request<Uint8Array>(t, {
          op: OP.READ, node: inode.node, body: sb.readBody(this.fh, at + done, size, READ_LOCKOWNER, this.sent, owner), reply: [0, size], take: (r) => r.raw(r.left),
        });
        const got = data.length > 0 ? buf.put(data) : 0;
        done += got;
        if (got < size) break;
      } catch (e) {
        if (done > 0 && e instanceof Errno) break;
        throw e;
      }
    }
    return done;
  }
  private *readCached(t: Task, buf: IoBuf, at: number): Blocking<number> {
    const { inode, sb } = this;
    const { kernel, conn } = sb;
    const pages = inode.pages!;
    if (at + buf.left > inode.size || conn.can(CAN.AUTO_INVAL_DATA)) yield* kernel.patiently(t, () => inode.refresh(this));
    const first = Math.floor(at / PAGE_SIZE);
    const end = Math.ceil(Math.min(at + buf.left, inode.size) / PAGE_SIZE);
    let done = 0;
    let lost = 0;
    while (buf.left > 0) {
      const pos = at + done;
      const n = Math.min(buf.left, inode.size - pos, PAGE_SIZE - (pos % PAGE_SIZE));
      if (n <= 0) break;
      const index = Math.floor(pos / PAGE_SIZE);
      if (index === this.trigger) yield* this.readAhead(t);
      const frame = pages.peek(index);
      if (frame === undefined) {
        const errno = yield* this.bring(t, index, first, end);
        if (errno !== 0) {
          if (done > 0) break;
          fail(errno);
        }
        // Somebody changes it all the time: take what comes.
        if (++lost > 3 && pages.peek(index) === undefined) return done + (yield* this.readDirect(t, buf, pos));
        continue;
      }
      lost = 0;
      const { phys } = pages;
      phys.get(frame);
      try {
        const got = buf.put(phys.page(frame).subarray(pos % PAGE_SIZE, (pos % PAGE_SIZE) + n));
        done += got;
        if (got < n) break;
      } catch (e) {
        if (done > 0 && e instanceof Errno) break;
        throw e;
      } finally {
        phys.put(frame);
      }
    }
    this.last = end;
    return done;
  }

  /** Get a page that is missing. [first, end) is what the caller reads. Returns an errno. */
  private *bring(t: Task, index: number, first: number, end: number): Blocking<number> {
    const { inode } = this;
    if (inode.hasWrites) yield* inode.writesDone(t);
    let r = inode.loading.get(index) ?? (yield* this.ask(t, index, first, end));
    let errno = yield* this.arrival(t, r);
    if (errno === GONE) return EINTR;
    // What came before or after it may be to blame.
    if (errno === EINTR || (errno !== 0 && r && r.ask.reply && (r.ask.reply as [number, number])[1] > PAGE_SIZE)) {
      if (this.sb.conn.dead) return errno;
      r = inode.fetch(this, index, index + 1, this.sb.conn.nameOf(t));
      errno = yield* this.arrival(t, r);
      if (errno === GONE) return EINTR;
    }
    return errno === 0 || this.sb.conn.dead ? errno : EIO;
  }
  private *arrival(t: Task, r: Request<Arrived> | null): Blocking<number> {
    if (!r) return 0;
    if (this.sb.conn.can(CAN.ASYNC_READ)) {
      if (!(yield* r.join(t))) return GONE;
    } else {
      yield* r.wait(t);
    }
    return r.errno;
  }
  private *ask(t: Task, index: number, first: number, end: number): Blocking<Request<Arrived> | null> {
    const { inode, sb } = this;
    const asker = sb.conn.nameOf(t);
    const count = end - first;
    const ahead = sb.pagesAhead;
    // A program that wants to see single pages gets asked for single pages.
    if (ahead === 0) return inode.fetch(this, index, index + 1, asker);
    const most = (this.most = Math.max(ahead, Math.min(count, LARGEST)));
    const follows = first === 0 || first === this.last || first === this.last - 1 || count > most;
    if (this.random || !follows) {
      this.trigger = -1;
      return inode.fetch(this, index, end, asker);
    }
    this.windowSize = Math.min(most, Math.max(most >> 3, 2 * 2 ** Math.ceil(Math.log2(count))));
    this.windowEnd = index + this.windowSize;
    this.trigger = first + count;
    const r = inode.fetch(this, index, this.windowEnd, asker);
    if (count >= this.windowSize) yield* this.readAhead(t);
    return r;
  }
  /** The next window, twice as large. Some programs do not want more than one READ at a time for a file. */
  private *readAhead(t: Task): Blocking<void> {
    const start = this.windowEnd;
    const whole = start + Math.min(2 * this.windowSize, this.most);
    const end = this.most === this.sb.pagesAhead && this.most >= 4 ? Math.floor(whole / 4) * 4 : whole;
    this.trigger = start;
    this.windowSize = end - start;
    this.windowEnd = end;
    const { inode } = this;
    const { conn } = this.sb;
    inode.fetch(this, start, end, conn.nameOf(t));
    if (conn.can(CAN.ASYNC_READ)) return;
    for (let i = start; i < end; i++) {
      const r = inode.loading.get(i);
      if (r && !(yield* r.join(t))) return;
    }
  }
  override expect(task: TaskContext, first: number, last: number): void {
    this.inode.fetch(this, first, last, this.sb.conn.nameOf(task as Task));
  }
  override advise(advice: number): void {
    this.random = advice === 1;
  }

  // ---- writing

  override write(task: TaskContext, buf: IoBuf, at: number): Blocking<number> {
    return this.writing(task as Task, buf, at, this.flags);
  }
  /** A single write can have flags of its own, see pwritev2(2). */
  private *writing(t: Task, buf: IoBuf, at: number, flags: number): Blocking<number> {
    const { inode, sb } = this;
    if (inode.bad) fail(EIO);
    if (!this.seekable) at = this.opened(FOPEN.STREAM) ? 0 : this.pos;
    else if (flags & O_APPEND) at = inode.size;
    if (buf.left === 0) return 0;
    const target = withinLimits(t, inode, buf, at);
    if (!this.uncached) yield* sb.kernel.patiently(t, () => inode.losePrivileges());
    const later = !this.uncached && inode.keepsWrites;
    const n = later ? yield* this.writeLater(t, target, at) : yield* this.writeThrough(t, target, at);
    if (!this.seekable) this.pos += n;
    if (n > 0 && (flags & O_DSYNC || (this.path && (this.path.mount.flags & MS_SYNCHRONOUS) !== 0))) {
      yield* sb.kernel.patiently(t, () => this.sync((flags & O_SYNC) !== O_SYNC));
    }
    return n;
  }
  /** Bytes of the caller. Null when there are none after something was done already. */
  private *takeSome(t: Task, buf: IoBuf, size: number, done: number): Blocking<Uint8Array | null> {
    const data = new Uint8Array(size);
    try {
      const got = yield* this.sb.kernel.patiently(t, () => buf.take(data));
      return got < size ? data.subarray(0, got) : data;
    } catch (e) {
      if (done > 0 && e instanceof Errno) return null;
      throw e;
    }
  }
  private *writeThrough(t: Task, buf: IoBuf, at: number): Blocking<number> {
    const { inode, sb } = this;
    const { conn } = sb;
    const direct = this.uncached;
    const joined = direct || conn.can(CAN.BIG_WRITES);
    if (direct && inode.pages!.dirtyCount > 0) inode.pages!.writeOut();
    if (inode.hasWrites) yield* inode.writesDone(t);
    let flags = direct ? WRITE_LOCKOWNER : 0;
    if ((direct || conn.can(CAN.HANDLE_KILLPRIV_V2)) && !t.capable(CAP_FSETID)) flags |= WRITE_KILL_SUIDGID;
    const owner = direct ? sb.lockOwner(t) : 0n;
    let done = 0;
    while (buf.left > 0) {
      const pos = at + done;
      const within = pos % PAGE_SIZE;
      const most = joined ? Math.min(conn.maxWrite, sb.pagesPerWrite * PAGE_SIZE - (direct ? 0 : within)) : PAGE_SIZE - within;
      const size = Math.min(buf.left, most);
      const data = yield* this.takeSome(t, buf, size, done);
      if (!data) break;
      let wrote: number;
      inode.writeBegins();
      try {
        wrote = yield* conn.request<number>(t, {
          op: OP.WRITE, node: inode.node, body: sb.writeBody(this.fh, pos, data.length, flags, this.sent, owner), data, reply: 8, take: (r) => r.u32(),
        });
        if (wrote > data.length) fail(EIO);
      } catch (e) {
        if (done > 0 && e instanceof Errno) break;
        throw e;
      } finally {
        inode.writeEnds();
      }
      inode.wrote(pos, data.subarray(0, wrote), !direct);
      // What did not get there is not in the file.
      if (wrote < data.length) inode.pages!.drop(Math.floor((pos + wrote) / PAGE_SIZE), Math.ceil((pos + data.length) / PAGE_SIZE));
      done += wrote;
      if (wrote < size) break;
    }
    return done;
  }
  /** Only into the cache, see FUSE_WRITEBACK_CACHE. */
  private *writeLater(t: Task, buf: IoBuf, at: number): Blocking<number> {
    const { inode, sb } = this;
    const pages = inode.pages!;
    const { phys } = pages;
    let done = 0;
    while (buf.left > 0) {
      const pos = at + done;
      const within = pos % PAGE_SIZE;
      const index = Math.floor(pos / PAGE_SIZE);
      const n = Math.min(buf.left, PAGE_SIZE - within);
      const whole = within === 0 && (n === PAGE_SIZE || pos + n >= inode.size);
      const data = yield* this.takeSome(t, buf, n, done);
      if (!data) break;
      while (!pages.has(index) && index * PAGE_SIZE < inode.size && !(whole && data.length === n)) {
        const errno = yield* this.bring(t, index, index, index + 1);
        if (errno !== 0) return done > 0 ? done : fail(errno);
      }
      const frame = pages.fresh(index);
      phys.u8.set(data, frame * PAGE_SIZE + within);
      phys.onWrite?.(frame);
      pages.markDirty(index);
      done += data.length;
      inode.size = Math.max(inode.size, pos + data.length);
      inode.mtime = inode.ctime = sb.kernel.realtime();
      inode.ownTimes = true;
      if (data.length < n) break;
    }
    return done;
  }

  override *copyTo(task: TaskContext, at: number, target: OpenFile, toAt: number, length: number): Blocking<number | null> {
    const t = task as Task;
    const { inode, sb } = this;
    const { conn } = sb;
    const to = target as FuseFile;
    if (conn.lacks(OP.COPY_FILE_RANGE)) return null;
    for (const f of [this, to]) {
      f.inode.pages!.writeOut();
      if (f.inode.hasWrites) yield* f.inode.writesDone(t);
    }
    yield* sb.kernel.patiently(t, () => to.inode.losePrivileges());
    for (const op of [OP.COPY_FILE_RANGE_64, OP.COPY_FILE_RANGE]) {
      if (conn.lacks(op)) continue;
      const wide = op === OP.COPY_FILE_RANGE_64;
      const size = wide ? length : Math.min(length, 0xfffff000);
      const body = new StructWriter(56).u64(this.fh).u64(at).u64(to.inode.node).u64(to.fh).u64(toAt).u64(size).bytes;
      const done = yield* conn.request<number>(t, { op, node: inode.node, body, reply: 8, take: (r) => (wide ? r.u64() : r.u32()), failed: (e) => (e === ENOSYS ? -1 : fail(e)) });
      if (done < 0) continue;
      if (done > size) fail(EIO);
      to.inode.changedElsewhere(toAt, done);
      return done;
    }
    return null;
  }

  override sync(dataOnly: boolean): void {
    const { inode } = this;
    const { conn } = this.sb;
    if (inode.bad) fail(EIO);
    inode.settle();
    const errno = conn.talk?.once(`lost ${inode.node}`, () => inode.takeError()) ?? 0;
    if (errno !== 0) fail(errno);
    if (conn.lacks(OP.FSYNC)) return;
    this.need<void>({
      op: OP.FSYNC, body: new StructWriter(16).u64(this.fh).u32(dataOnly ? FSYNC_DATA_ONLY : 0).bytes, failed: (e) => (e === ENOSYS ? undefined : fail(e)),
    });
  }
  override *flushing(task: TaskContext): Blocking<number> {
    const t = task as Task;
    const { inode, sb } = this;
    const { conn, kernel } = sb;
    if (inode.bad) return -EIO;
    inode.pages!.writeOut();
    if (inode.hasWrites) yield* inode.writesDone(t);
    const lost = inode.takeError();
    if (lost !== 0) return -lost;
    try {
      if (inode.ownTimes) yield* kernel.patiently(t, () => inode.sendTimes());
      if (this.opened(FOPEN.NOFLUSH) || conn.lacks(OP.FLUSH)) return 0;
      const body = new StructWriter(24).u64(this.fh).skip(8).u64(sb.lockOwner(t)).bytes;
      yield* conn.request<void>(t, { op: OP.FLUSH, node: inode.node, body, take: () => (inode.keepsWrites ? inode.noteChange() : undefined) }, t.dying);
      return 0;
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      return e.errno === ENOSYS ? 0 : -e.errno;
    }
  }
  protected override release(): void {
    const { inode, handle, sb } = this;
    countWriter(inode, -this.weight);
    sb.pollers.delete(this.id);
    if (this.writable) inode.pages!.writeOut();
    const owner = this.flocked ? sb.ownerId(this) : 0n;
    const body = new StructWriter(24).u64(this.fh).u32(this.sent).u32(this.flocked ? RELEASE_FLOCK_UNLOCK : 0).u64(owner).bytes;
    inode.afterWrites(() => {
      if (handle.known) sb.conn.post<void>({ op: OP.RELEASE, node: inode.node, body });
    });
    inode.files.delete(this);
  }

  // ---- everything else

  override seek(_task: TaskContext, offset: number, whence: number): number {
    const { inode } = this;
    const max = inode.sb.maxFileSize;
    if (!this.seekable) return fail(ESPIPE);
    switch (whence) {
      case SEEK_SET:
        return (this.pos = checkSeek(offset, max));
      case SEEK_CUR:
        return (this.pos = checkSeek(this.pos + offset, max));
      case SEEK_END:
        inode.refresh(this);
        return (this.pos = checkSeek(inode.size + offset, max));
      case SEEK_DATA:
      case SEEK_HOLE:
        return (this.pos = checkSeek(this.seekData(offset, whence), max));
      default:
        return fail(EINVAL);
    }
  }
  private seekData(offset: number, whence: number): number {
    const { inode, sb } = this;
    if (offset < 0) fail(ENXIO);
    if (!sb.conn.lacks(OP.LSEEK)) {
      inode.settle();
      const body = new StructWriter(24).u64(this.fh).u64(offset).u32(whence).bytes;
      const at = this.need({ op: OP.LSEEK, body, reply: 8, take: (r) => r.u64(), failed: (e) => (e === ENOSYS ? -1 : fail(e)) });
      if (at >= 0) return at;
    }
    inode.refresh(this);
    if (offset >= inode.size) fail(ENXIO);
    return whence === SEEK_DATA ? offset : inode.size;
  }

  override ioctl(task: TaskContext, request: number, arg: number): number {
    return control(this.inode, this.fh, 0, task, request, arg);
  }

  override mappable(_task: TaskContext, shared: boolean): Mappable {
    if (shared && this.opened(FOPEN.DIRECT_IO) && !this.sb.conn.can(CAN.DIRECT_IO_ALLOW_MMAP)) fail(ENODEV);
    return { pages: this.inode.pages };
  }

  override poll(): number {
    return this.ready;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.wake];
  }
  override askReady(task: TaskContext, events: number, waits: boolean): Blocking<void> | null {
    const { conn, pollers } = this.sb;
    this.news = false;
    if (conn.lacks(OP.POLL)) return null;
    waits ||= !this.wake.empty;
    if (waits) pollers.set(this.id, this);
    return this.asking(task as Task, new StructWriter(24).u64(this.fh).u64(this.id).u32(waits ? POLL_SCHEDULE_NOTIFY : 0).u32(events).bytes);
  }
  private *asking(t: Task, body: Uint8Array): Blocking<void> {
    this.ready = yield* this.sb.conn.request<number>(t, {
      op: OP.POLL, node: this.inode.node, body, reply: 8, take: (r) => r.u32(), failed: (e) => (e === ENOSYS ? READY : POLLERR),
    });
  }
  /** The program says that something happened. */
  notify(): void {
    this.news = true;
    this.wake.wakeAll();
  }

  override lockElsewhere(task: TaskContext, how: 'get' | 'set' | 'wait', want: ForeignLock): Blocking<ForeignLock | null> | null {
    if (!this.sb.conn.can(want.whole ? CAN.FLOCK_LOCKS : CAN.POSIX_LOCKS)) return null;
    if (want.whole) this.flocked = true;
    return this.locking(task as Task, how, want);
  }
  private *locking(t: Task, how: 'get' | 'set' | 'wait', want: ForeignLock): Blocking<ForeignLock | null> {
    const { inode, sb } = this;
    const { conn } = sb;
    const { type, start, end, whole } = want;
    const pid = how === 'get' || type === F_UNLCK ? 0 : t.process.pid.in(conn.pidns);
    const w = new StructWriter(48).u64(this.fh).u64(sb.ownerId(want.owner)).u64(start).u64(end === Infinity ? LAST_BYTE : BigInt(end) - 1n);
    const body = w.u32(type).u32(pid).u32(whole ? LK_FLOCK : 0).bytes;
    if (how !== 'get') {
      yield* conn.request<void>(t, { op: how === 'set' ? OP.SETLK : OP.SETLKW, node: inode.node, body });
      return null;
    }
    return yield* conn.request<ForeignLock | null>(t, {
      op: OP.GETLK,
      node: inode.node,
      body,
      reply: 24,
      take: (r) => {
        const [from, to, found, who] = [r.big(), r.big(), r.u32(), r.u32()];
        if (found === F_UNLCK) return null;
        if (found > F_UNLCK || from > to || to > LAST_BYTE) fail(EIO);
        const holder = conn.pidns.numbers.get(who)?.in(t.pidRef.ns) ?? 0;
        return { ...want, type: found, start: Number(from), end: to === LAST_BYTE ? Infinity : Number(to) + 1, pid: holder };
      },
    });
  }
}

/** ioctl(2): the number says how much goes in and out. */
function control(inode: FuseInode, fh: bigint, flags: number, task: TaskContext, request: number, arg: number): number {
  const command = request >>> 0;
  const size = (command >>> 16) & 0x3fff;
  const sent = command & 0x40000000 ? task.mem.read(arg, size).slice() : NOTHING;
  const answer = askControl(inode, fh, flags, command, arg, sent, command & 0x80000000 ? size : 0);
  if (answer.data.length > 0) task.mem.write(arg, answer.data);
  return answer.result;
}
export function askControl(inode: FuseInode, fh: bigint, flags: number, command: number, arg: number, sent: Uint8Array, room: number): { result: number; data: Uint8Array } {
  const body = new StructWriter(32).u64(fh).u32(flags).u32(command).u64(arg).u32(sent.length).u32(room).bytes;
  return inode.sb.conn.need({
    op: OP.IOCTL,
    node: inode.node,
    body,
    data: sent,
    reply: [16, 16 + room],
    take: (r) => {
      const result = r.i32();
      if (r.u32() & IOCTL_RETRY) fail(EIO);
      r.skip(8);
      return { result, data: r.raw(r.left) };
    },
    failed: (e) => fail(e === ENOSYS ? ENOTTY : e),
  });
}

interface ListEntry {
  ino: number;
  type: number;
  name: ByteString;
  /** Where the list goes on. */
  next: bigint;
}

/** The entries in an answer to READDIR, up to the first one that makes no sense. With `plus` each comes with what LOOKUP would say. */
export function readList(data: Uint8Array, plus?: (r: StructReader, name: ByteString) => void): ListEntry[] {
  const list: ListEntry[] = [];
  const extra = plus ? ENTRY_SIZE : 0;
  for (let at = 0; at + extra + 24 <= data.length; ) {
    const r = new StructReader(data.subarray(at + extra));
    const ino = r.u64();
    const next = r.big();
    const length = r.u32();
    const type = r.u32();
    const name = length > r.left ? null : fromBytes(r.raw(length));
    if (length === 0 || length > 1024 || name?.includes('/')) {
      if (list.length === 0) fail(EIO);
      break;
    }
    if (name === null) break;
    list.push({ ino, type, name, next });
    plus?.(new StructReader(data.subarray(at, at + extra)), name);
    at += extra + Math.ceil((24 + length) / 8) * 8;
  }
  return list;
}

export class FuseDirectory extends DirectoryFile {
  declare readonly inode: FuseInode;
  private readonly handle: Handle;
  /** Positions are 64 bits long here: what those really were that a number cannot hold. */
  private readonly exact = new Map<number, bigint>();
  private at = 0n;

  constructor(inode: FuseInode, path: Path, flags: number, handle: Handle) {
    super(inode, path, flags);
    this.handle = handle;
    handle.taken = true;
  }
  override get position(): bigint {
    return Number(this.at) === this.pos ? this.at : (this.exact.get(this.pos) ?? BigInt(this.pos));
  }
  override set position(at: number | bigint) {
    this.at = BigInt(at);
    this.pos = Number(at);
  }
  override seek(_task: TaskContext, offset: number, whence: number, exact = BigInt(offset)): number {
    let at = BigInt.asIntN(64, exact);
    if (whence === SEEK_CUR) at += this.position;
    else if (whence !== SEEK_SET && whence !== SEEK_END) fail(EINVAL);
    if (at < 0n || at >= 1n << 63n) fail(EINVAL);
    this.position = at;
    return this.at as unknown as number;
  }
  override list(_parentIno: number, emit: EntryEmit, room = 32768): void {
    const { inode } = this;
    const { conn } = inode.sb;
    if (inode.bad) fail(EIO);
    if (inode.removed) return;
    const at = this.position;
    const kept = (this.handle.flags & FOPEN.CACHE_DIR) !== 0;
    const list = (kept && this.fromCache(at)) || this.ask(at, Math.max(4096, Math.min(room, conn.maxPages * PAGE_SIZE)), kept);
    for (const e of list) {
      const next = Number(e.next);
      if (!Number.isSafeInteger(next)) this.exact.set(next, e.next);
      if (!emit(e.name, e.ino, e.type, e.next as unknown as number)) return;
      this.position = e.next;
    }
  }
  private fromCache(at: bigint): ListEntry[] | null {
    const { listing } = this.inode;
    if (!listing?.whole) return null;
    if (at === 0n) return listing.entries;
    const i = listing.entries.findIndex((e) => e.next === at);
    return i < 0 ? null : listing.entries.slice(i + 1);
  }
  private ask(at: bigint, size: number, keep: boolean): ListEntry[] {
    const { inode } = this;
    const { sb } = inode;
    const { conn } = sb;
    const plus = conn.can(CAN.DO_READDIRPLUS) && (at === 0n || !conn.can(CAN.READDIRPLUS_AUTO));
    return conn.need({
      op: plus ? OP.READDIRPLUS : OP.READDIR,
      node: inode.node,
      body: sb.readBody(this.handle.fh, at, size, 0, sentFlags(this.flags)),
      reply: [0, size],
      take: (r, q) => {
        const list = readList(r.raw(r.left), plus ? (entry, name) => sb.learnName(inode, name, readEntry(entry), q) : undefined);
        inode.staleAtime = true;
        if (keep) this.keep(at, list, q.version);
        return list;
      },
    });
  }
  /** Programs can allow to keep what they listed. */
  private keep(at: bigint, list: ListEntry[], version: number): void {
    const { inode } = this;
    if (at === 0n) inode.listing = { entries: [], end: 0n, whole: false, version };
    const { listing } = inode;
    if (!listing || listing.whole || listing.end !== at) return;
    if (list.length === 0) listing.whole = true;
    listing.entries.push(...list);
    listing.end = list.at(-1)?.next ?? at;
  }
  override sync(dataOnly: boolean): void {
    const { conn } = this.inode.sb;
    if (conn.lacks(OP.FSYNCDIR)) return;
    conn.need<void>({
      op: OP.FSYNCDIR, node: this.inode.node, body: new StructWriter(16).u64(this.handle.fh).u32(dataOnly ? FSYNC_DATA_ONLY : 0).bytes,
      failed: (e) => (e === ENOSYS ? undefined : fail(e)),
    });
  }
  override ioctl(task: TaskContext, request: number, arg: number): number {
    return control(this.inode, this.handle.fh, IOCTL_DIR, task, request, arg);
  }
  protected override release(): void {
    const { inode, handle } = this;
    if (!handle.known) return;
    const body = new StructWriter(24).u64(handle.fh).u32(sentFlags(this.flags)).bytes;
    inode.sb.conn.post<void>({ op: OP.RELEASEDIR, node: inode.node, body });
  }
}

