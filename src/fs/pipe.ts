/** Pipes and FIFOs, see pipe(7) and fifo(7). */
import type { TaskContext } from '../kernel/context.ts';
import { CAP_SYS_ADMIN, CAP_SYS_RESOURCE } from '../kernel/cred.ts';
import { EAGAIN, EBUSY, EFAULT, EINVAL, ENFILE, ENOTTY, ENXIO, EPERM, EPIPE, fail, RESTART_IF_ALLOWED } from '../kernel/errno.ts';
import { IoBuf } from '../kernel/iobuf.ts';
import { SIGPIPE } from '../kernel/signals.ts';
import { after, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, settle, WaitQueue } from '../kernel/wait.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import { Queue } from '../lib/queue.ts';
import type { PhysMem } from '../mm/phys.ts';
import { HiddenInode } from './anon.ts';
import type { HiddenFs } from './anon.ts';
import { O_ACCMODE, O_DIRECT, O_RDONLY, O_RDWR, O_WRONLY, OpenFile, S_IFIFO } from './vfs.ts';
import type { Inode, Path } from './vfs.ts';

const SLOT = 4096;
export const PIPE_BUF = 4096;
const DEFAULT_SLOTS = 16;
export const FIONREAD = 0x541b;

interface Slot {
  bytes: Uint8Array;
  start: number;
  end: number;
  /** Packet mode: a read never goes past it. */
  packet: boolean;
  /** Writes do not add to it. */
  closed: boolean;
  /** Whose page it is, when it belongs to a program or a file that may still change it. */
  lender: PhysMem | null;
  frame: number;
}

const spare: Uint8Array[] = [];

/** A destination may inspect more bytes than it accepts, or fail after taking them. */
class PipeInput extends IoBuf {
  private readonly slots: Queue<Slot>;
  private index = 0;
  private offset = 0;
  override left: number;

  constructor(slots: Queue<Slot>, length: number) {
    super();
    this.slots = slots;
    this.left = length;
  }
  override put(): never {
    return fail(EINVAL);
  }
  override take(dst: Uint8Array): number {
    return this.advance(dst.length, dst);
  }
  override skip(n: number): void {
    this.advance(n);
  }
  private advance(n: number, dst?: Uint8Array): number {
    const length = Math.min(n, this.left);
    let done = 0;
    while (done < length) {
      const s = this.slots.at(this.index)!;
      const start = s.start + this.offset;
      const part = Math.min(s.end - start, length - done);
      if (dst) dst.set(s.bytes.subarray(start, start + part), done);
      done += part;
      if (start + part === s.end) {
        this.index++;
        this.offset = 0;
      } else this.offset += part;
    }
    this.left -= done;
    return done;
  }
}

export class Pipe {
  private readonly slots = new Queue<Slot>();
  private bytes = 0;
  private limit: number;
  /** A splice to a file may sleep with the first pages still in use. */
  splicing: WaitQueue | null = null;
  /** Open ends. */
  readers = 0;
  writers = 0;
  /** Counts opens, so that a waiting open notices a partner that came and went. */
  readerOpens = 0;
  writerOpens = 0;
  readonly dataQueue = new WaitQueue();
  readonly roomQueue = new WaitQueue();
  readonly openQueue = new WaitQueue();

  private readonly quota: PipeQuota;
  private readonly owner: number;

  constructor(quota: PipeQuota, owner: number, slots: number) {
    this.quota = quota;
    this.owner = owner;
    this.limit = slots;
    quota.add(owner, slots);
  }
  /** Both ends are closed. */
  end(): void {
    while (this.slots.length > 0) this.dropFirst();
    this.bytes = 0;
    this.quota.add(this.owner, -this.limit);
  }
  get size(): number {
    return this.bytes;
  }
  get capacity(): number {
    return this.limit * SLOT;
  }
  get empty(): boolean {
    return this.slots.length === 0;
  }
  get full(): boolean {
    return this.slots.length >= this.limit;
  }

  /** Places for pages. */
  get free(): number {
    return Math.max(0, this.limit - this.slots.length);
  }

  /** The last page, if it has room for what a write of n bytes leaves after whole pages. */
  private tail(n: number): Slot | null {
    const last = this.slots.at(-1);
    const rest = n % SLOT;
    return last && rest > 0 && !last.closed && last.end + rest <= SLOT ? last : null;
  }
  /** Whether some of a write of n bytes can be done now. */
  fits(n: number): boolean {
    return !this.full || this.tail(n) !== null;
  }

  /** Move as much as fits. What does not fill a page goes to the last one, at the begin of a write. */
  push(buf: IoBuf, packet: boolean, begins = true): number {
    let done = 0;
    let slot = begins ? this.tail(buf.left) : null;
    while (buf.left > 0) {
      const fresh = slot === null;
      if (fresh && this.full) break;
      const s: Slot = slot ?? { bytes: spare.pop() ?? new Uint8Array(SLOT), start: 0, end: 0, packet, closed: packet, lender: null, frame: 0 };
      const want = fresh ? Math.min(buf.left, SLOT) : buf.left % SLOT;
      try {
        // A chunk that ends in bad memory does not count at all.
        if (buf.take(s.bytes.subarray(s.end, s.end + want)) < want) fail(EFAULT);
      } catch (e) {
        if (fresh) spare.push(s.bytes);
        if (done > 0) break;
        throw e;
      }
      s.end += want;
      if (fresh) this.slots.push(s);
      done += want;
      slot = null;
    }
    if (done > 0) this.hasMore(done);
    return done;
  }
  private hasMore(n: number): void {
    this.bytes += n;
    this.dataQueue.wake(POLLIN | POLLRDNORM);
  }
  private hasRoom(): void {
    if (!this.full) this.roomQueue.wake(POLLOUT | POLLWRNORM);
  }

  /** Take a page as it is. One use of the frame comes with it. */
  lend(lender: PhysMem, frame: number, start: number, end: number): void {
    this.slots.push({ bytes: lender.page(frame), start, end, packet: false, closed: true, lender, frame });
    this.hasMore(end - start);
  }
  /** Take bytes of something that has no pages, at most one page of them. */
  add(bytes: Uint8Array): void {
    const own = spare.pop() ?? new Uint8Array(SLOT);
    own.set(bytes);
    this.slots.push({ bytes: own, start: 0, end: bytes.length, packet: false, closed: true, lender: null, frame: 0 });
    this.hasMore(bytes.length);
  }
  /** Move or copy up to `length` bytes to another pipe, without looking at them. */
  give(to: Pipe, length: number, keep: boolean): number {
    let done = 0;
    for (let i = 0; done < length && i < this.slots.length && !to.full; ) {
      const s = this.slots.at(i)!;
      const n = Math.min(length - done, s.end - s.start);
      done += n;
      if (!keep && s.end - s.start === n) {
        this.slots.shift();
        to.slots.push(s);
        continue;
      }
      if (s.lender) {
        s.lender.get(s.frame);
        to.slots.push({ ...s, end: s.start + n });
      } else {
        const bytes = spare.pop() ?? new Uint8Array(SLOT);
        bytes.set(s.bytes.subarray(s.start, s.start + n));
        to.slots.push({ ...s, bytes, start: 0, end: n, closed: true });
      }
      if (keep) i++;
      else s.start += n;
    }
    if (!keep) this.bytes -= done;
    if (done > 0) to.hasMore(done);
    if (done > 0 && !keep) this.hasRoom();
    return done;
  }

  /** Commit only the prefix the other file wrote. Keep packet boundaries and page loans on failure. */
  *forward(length: number, write: (src: IoBuf) => Maybe<number>): Blocking<number> {
    const result = write(new PipeInput(this.slots, length));
    if (typeof result === 'number') return this.accept(result);
    const waiting = new WaitQueue();
    this.splicing = waiting;
    try {
      return this.accept(yield* result);
    } finally {
      this.splicing = null;
      waiting.wakeAll();
    }
  }
  private accept(n: number): number {
    for (let left = n; left > 0; ) {
      const s = this.slots.first!;
      const part = Math.min(left, s.end - s.start);
      this.consume(s, part);
      left -= part;
    }
    if (n > 0) this.hasRoom();
    return n;
  }

  private consume(s: Slot, n: number): void {
    this.bytes -= n;
    s.start += n;
    if (s.start === s.end) this.dropFirst();
  }

  private dropFirst(): void {
    const s = this.slots.shift()!;
    if (s.lender) s.lender.put(s.frame);
    else if (spare.length < 64) spare.push(s.bytes);
  }

  /** `packets`: a packet ends the read, and what is left of it is lost. */
  pull(buf: IoBuf, packets = true): number {
    let done = 0;
    while (buf.left > 0 && this.slots.length > 0) {
      const s = this.slots.first!;
      const want = Math.min(buf.left, s.end - s.start);
      let got: number;
      try {
        got = buf.put(s.bytes.subarray(s.start, s.start + want));
        if (got < want) fail(EFAULT);
      } catch (e) {
        if (done > 0) break;
        throw e;
      }
      done += got;
      const packet = packets && s.packet;
      this.consume(s, packet ? s.end - s.start : got);
      if (packet) break;
    }
    if (done > 0) this.hasRoom();
    return done;
  }

  /** F_SETPIPE_SZ */
  resize(t: TaskContext, bytes: number): number {
    if (bytes > 2 ** 31) fail(EINVAL);
    const slots = 2 ** Math.ceil(Math.log2(Math.max(1, Math.ceil(bytes / SLOT))));
    if (slots > this.limit && !this.quota.mayGrow(t, this.owner, slots, slots - this.limit)) fail(EPERM);
    if (slots < this.slots.length) fail(EBUSY);
    this.quota.add(this.owner, slots - this.limit);
    this.limit = slots;
    this.roomQueue.wakeAll(POLLOUT | POLLWRNORM);
    return this.capacity;
  }
}

/** How much room every user has in pipes, with the limits of pipe(7). */
export class PipeQuota {
  /** In /proc/sys/fs, sizes in bytes and pages. */
  maxSize = 1048576;
  soft = 16384;
  hard = 0;
  private readonly pages = new Map<number, number>();

  add(user: number, pages: number): void {
    const n = (this.pages.get(user) ?? 0) + pages;
    if (n > 0) this.pages.set(user, n);
    else this.pages.delete(user);
  }
  private static unlimited(t: TaskContext): boolean {
    return t.capable(CAP_SYS_RESOURCE) || t.capable(CAP_SYS_ADMIN);
  }
  create(t: TaskContext): Pipe {
    const user = t.cred.uid;
    let slots = DEFAULT_SLOTS;
    if (slots * SLOT > this.maxSize && !t.capable(CAP_SYS_RESOURCE)) slots = Math.floor(this.maxSize / SLOT);
    const have = this.pages.get(user) ?? 0;
    if (this.soft > 0 && have + slots > this.soft && !PipeQuota.unlimited(t)) slots = Math.min(slots, 2);
    if (this.hard > 0 && have + slots > this.hard && !PipeQuota.unlimited(t)) fail(ENFILE);
    return new Pipe(this, user, slots);
  }
  mayGrow(t: TaskContext, user: number, slots: number, more: number): boolean {
    if (slots * SLOT > this.maxSize && !t.capable(CAP_SYS_RESOURCE)) return false;
    const all = (this.pages.get(user) ?? 0) + more;
    return !((this.soft > 0 && all > this.soft) || (this.hard > 0 && all > this.hard)) || PipeQuota.unlimited(t);
  }
}

/** One end of a pipe, or an opened FIFO. */
export class PipeFile extends OpenFile {
  readonly pipe: Pipe;
  private readonly named: boolean;
  /** Writers seen when a reader opened a FIFO: before the first one arrives there is no hang-up. */
  private readonly opensBefore: number;

  constructor(inode: Inode, path: Path | null, flags: number, pipe: Pipe) {
    super(inode, path, flags);
    this.pipe = pipe;
    this.named = path !== null;
    if (this.readable) {
      pipe.readers++;
      pipe.readerOpens++;
    }
    if (this.writable) {
      pipe.writers++;
      pipe.writerOpens++;
    }
    this.opensBefore = this.named && pipe.writers === 0 ? pipe.writerOpens : -1;
    pipe.openQueue.wakeAll();
  }

  override get label(): string {
    return this.named ? '' : `pipe:[${this.inode.ino}]`;
  }

  /** A close in another thread must not free the pipe while a control call waits. */
  private *afterSplice(t: TaskContext, resume: () => Maybe<number>): Blocking<number> {
    this.hold();
    try {
      while (this.pipe.splicing) {
        if ((yield* t.sleep(this.pipe.splicing)) === 'signal') return -RESTART_IF_ALLOWED;
      }
      return yield* settle(resume());
    } finally {
      this.drop();
    }
  }
  resize(t: TaskContext, bytes: number): Maybe<number> {
    if (this.pipe.splicing) return this.afterSplice(t, () => this.pipe.resize(t, bytes));
    return this.pipe.resize(t, bytes);
  }

  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    return this.receive(task, buf, nonBlocking || this.nonBlocking, true);
  }
  /** See Pipe.pull for `packets`. */
  receive(task: TaskContext, buf: IoBuf, nonBlocking: boolean, packets: boolean): Maybe<number> {
    const { pipe } = this;
    if (buf.left === 0) return 0;
    if (!pipe.empty && !pipe.splicing) return this.took(task, pipe.pull(buf, packets));
    if (pipe.empty && pipe.writers === 0) return 0;
    if (pipe.empty && nonBlocking) return fail(EAGAIN);
    return after(this.waitForData(task, nonBlocking), (n) => n > 0 ? this.took(task, pipe.pull(buf, packets)) : n);
  }
  private took(task: TaskContext, n: number): number {
    this.inode.atime = task.kernel.realtime();
    return n;
  }
  /** Bytes available once any earlier splice has finished. */
  *waitForData(task: TaskContext, nonBlocking: boolean): Blocking<number> {
    const { pipe } = this;
    while (pipe.splicing || pipe.empty) {
      if (pipe.empty && pipe.writers === 0) return 0;
      if (pipe.empty && nonBlocking) return fail(EAGAIN);
      if ((yield* task.sleep(pipe.splicing ?? pipe.dataQueue)) === 'signal') return -RESTART_IF_ALLOWED;
    }
    return pipe.size;
  }

  override write(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    const { pipe } = this;
    const total = buf.left;
    if (total === 0) return 0;
    if (pipe.splicing) return this.afterSplice(task, () => this.write(task, buf, _at, nonBlocking));
    if (pipe.readers === 0) return this.broken(task);
    const packet = (this.flags & O_DIRECT) !== 0;
    this.inode.mtime = this.inode.ctime = task.kernel.realtime();
    const wait = !(nonBlocking || this.nonBlocking);
    let n = 0;
    if (pipe.fits(total)) {
      n = pipe.push(buf, packet);
      if (n === total || !wait || !pipe.full) return n;
    } else if (!wait) {
      return fail(EAGAIN);
    }
    return this.waitForRoom(task, buf, total, packet, n);
  }
  private broken(task: TaskContext, done = 0): number {
    task.raise(SIGPIPE);
    return done || fail(EPIPE);
  }
  private *waitForRoom(task: TaskContext, buf: IoBuf, total: number, packet: boolean, done: number): Blocking<number> {
    const { pipe } = this;
    while (done < total) {
      if (pipe.readers === 0) return this.broken(task, done);
      if (!pipe.full && !pipe.splicing) {
        try {
          done += pipe.push(buf, packet, false);
        } catch (e) {
          if (done === 0) throw e;
          break;
        }
        continue;
      }
      if ((yield* task.sleep(pipe.splicing ?? pipe.roomQueue)) === 'signal') return done > 0 ? done : -RESTART_IF_ALLOWED;
    }
    return done;
  }

  override poll(): number {
    const { pipe } = this;
    let mask = 0;
    if (this.readable) {
      if (!pipe.empty) mask |= POLLIN | POLLRDNORM;
      if (pipe.writers === 0 && pipe.writerOpens !== this.opensBefore) mask |= POLLHUP;
    }
    if (this.writable) {
      if (!pipe.full) mask |= POLLOUT | POLLWRNORM;
      if (pipe.readers === 0) mask |= POLLERR;
    }
    return mask;
  }
  override announces(): boolean {
    return true;
  }
  override pollQueues(): readonly WaitQueue[] {
    const { dataQueue, roomQueue } = this.pipe;
    const mode = this.flags & O_ACCMODE;
    return mode === O_RDONLY ? [dataQueue] : mode === O_WRONLY ? [roomQueue] : [dataQueue, roomQueue];
  }
  override ioctl(task: TaskContext, request: number, arg: number): Maybe<number> {
    if (request !== FIONREAD) return fail(ENOTTY);
    if (this.pipe.splicing) return this.afterSplice(task, () => this.ioctl(task, request, arg));
    task.mem.writeU32(arg, this.pipe.size);
    return 0;
  }

  protected override release(): void {
    const { pipe } = this;
    if (this.readable) pipe.readers--;
    if (this.writable) pipe.writers--;
    if (pipe.readers === 0) pipe.roomQueue.wakeAll();
    if (pipe.writers === 0) pipe.dataQueue.wakeAll();
    if (pipe.readers > 0 || pipe.writers > 0) return;
    // The content of a FIFO is gone when nobody has it open.
    if (this.named) this.inode.attached.delete(fifoPipe);
    pipe.end();
  }
}

const fifoPipe = Symbol('pipe of a FIFO');

/** pipe2(2) */
export function makePipe(t: TaskContext, fs: HiddenFs, quota: PipeQuota, flags: number): [PipeFile, PipeFile] {
  const pipe = quota.create(t);
  const inode = new HiddenInode(fs, S_IFIFO | 0o600, t.kernel.realtime());
  inode.uid = t.cred.fsuid;
  inode.gid = t.cred.fsgid;
  // For those who open it again through /proc/PID/fd.
  inode.attached.set(fifoPipe, pipe);
  const read = new PipeFile(inode, null, O_RDONLY | (flags & ~O_DIRECT), pipe);
  const write = new PipeFile(inode, null, O_WRONLY | flags, pipe);
  return [read, write];
}

/** Opening a FIFO waits for the other side, see fifo(7). Pipes without a name, as in /dev/fd, open at once. */
export function openFifo(task: TaskContext, inode: Inode, path: Path, flags: number, quota: PipeQuota): Maybe<PipeFile> {
  if (inode instanceof HiddenInode) return new PipeFile(inode, null, flags, inode.attached.get(fifoPipe) as Pipe);
  let pipe = inode.attached.get(fifoPipe) as Pipe | undefined;
  if (!pipe) inode.attached.set(fifoPipe, (pipe = quota.create(task)));
  const mode = flags & O_ACCMODE;
  if (mode === O_WRONLY && pipe.readers === 0 && flags & 0o4000) {
    if (pipe.writers === 0) {
      inode.attached.delete(fifoPipe);
      pipe.end();
    }
    fail(ENXIO);
  }
  const file = new PipeFile(inode, path, flags, pipe);
  if (mode === O_RDWR || flags & 0o4000) return file;
  if (mode === O_RDONLY ? pipe.writers > 0 : pipe.readers > 0) return file;
  return waitForPartner(task, file, mode === O_RDONLY);
}

function* waitForPartner(task: TaskContext, file: PipeFile, reading: boolean): Blocking<PipeFile> {
  const { pipe } = file;
  const before = reading ? pipe.writerOpens : pipe.readerOpens;
  while ((reading ? pipe.writerOpens : pipe.readerOpens) === before) {
    if ((yield* task.sleep(pipe.openQueue)) === 'signal') {
      file.drop();
      fail(RESTART_IF_ALLOWED);
    }
  }
  return file;
}
