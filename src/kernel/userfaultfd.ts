/** userfaultfd(2): a program fills in the memory of another one, or its own, page by page. */
import { PAGE_SIZE, TASK_SIZE } from '../cpu/layout.ts';
import { AnonFile, FixedInode } from '../fs/anon.ts';
import { MemFs } from '../fs/tmpfs.ts';
import { OpenFile, O_CLOEXEC, O_NONBLOCK, O_RDONLY } from '../fs/vfs.ts';
import type { Inode, Path } from '../fs/vfs.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import type { AddressSpace } from '../mm/address-space.ts';
import type { Vma } from '../mm/vma.ts';
import { PROT_WRITE } from '../mm/vma.ts';
import { WATCH_MINOR, WATCH_MISSING, WATCH_WRITES } from '../mm/watch.ts';
import type { PageWatcher, WatchedChange, WatchedFault } from '../mm/watch.ts';
import type { TaskContext } from './context.ts';
import { CAP_SYS_PTRACE } from './cred.ts';
import { EAGAIN, EBUSY, EINVAL, ENOENT, ENOMEM, EPERM, Errno, ESRCH, fail, RESTART_IF_ALLOWED } from './errno.ts';
import type { IoBuf } from './iobuf.ts';
import type { Kernel } from './kernel.ts';
import type { Task } from './task.ts';
import { POLLERR, POLLIN, WaitQueue } from './wait.ts';
import type { Blocking, Maybe } from './wait.ts';

const USER_MODE_ONLY = 1;
const API = 0xaa;
const FEATURE = {
  EVENT_FORK: 0x2, EVENT_REMAP: 0x4, EVENT_REMOVE: 0x8, EVENT_UNMAP: 0x40, SIGBUS: 0x80, THREAD_ID: 0x100, EXACT_ADDRESS: 0x800,
  WP_UNPOPULATED: 0x2000, WP_ASYNC: 0x8000,
} as const;
const ALL_FEATURES = 0x1ffff;
const EVENT = { PAGEFAULT: 0x12, FORK: 0x13, REMAP: 0x14, REMOVE: 0x15, UNMAP: 0x16 } as const;
const MESSAGE_SIZE = 32;

const IOC = {
  REGISTER: 0xc020aa00, UNREGISTER: 0x8010aa01, WAKE: 0x8010aa02, COPY: 0xc028aa03, ZEROPAGE: 0xc020aa04, MOVE: 0xc028aa05,
  WRITEPROTECT: 0xc018aa06, CONTINUE: 0xc020aa07, POISON: 0xc020aa08, API: 0xc018aa3f,
} as const;
const IOC_NEW = 0xaa00;
/** Bit n stands for the ioctl with number n. */
const GENERAL_IOCTLS = (1n << 63n) | 3n;
const RANGE_IOCTLS = 0x13c;
const CAN_PROTECT = 0x40;
const CAN_CONTINUE = 0x80;

/** The same bit in the mode of every ioctl that provides pages. */
const DONT_WAKE = 1;
const PROTECTED = 2;
const ALLOW_HOLES = 2;

/** A thread that waits for a page. */
interface Stuck {
  readonly fault: WatchedFault;
  readonly tid: number;
  told: boolean;
  done: boolean;
  readonly queue: WaitQueue;
}
/** News that is not about a fault. Whoever caused it waits until it was read. */
interface News {
  readonly message: Uint8Array | null;
  readonly child: Userfault | null;
  read: boolean;
  readonly queue: WaitQueue;
}

/** Watches one address space. */
export class Userfault implements PageWatcher {
  readonly kernel: Kernel;
  readonly space: AddressSpace;
  readonly servesKernel: boolean;
  features = 0;
  ready = false;
  /** The file is closed, nobody will answer any more. */
  private closed = false;
  private stuck: Stuck[] = [];
  private news: News[] = [];
  /** Changes that the reader does not know about yet. */
  private unknownChanges = 0;
  readonly readers = new WaitQueue();
  /** open(2) flags of the file, which a child's file gets as well. */
  flags: number;

  constructor(kernel: Kernel, space: AddressSpace, flags: number, servesKernel: boolean) {
    this.kernel = kernel;
    this.space = space;
    this.flags = flags;
    this.servesKernel = servesKernel;
    kernel.watchers.add(this);
  }

  // ---- PageWatcher
  private has(feature: number): boolean {
    return (this.features & feature) !== 0;
  }
  get onlySignals(): boolean {
    return this.has(FEATURE.SIGBUS);
  }
  get liftsAlone(): boolean {
    return this.has(FEATURE.WP_ASYNC);
  }
  get hearsMoves(): boolean {
    return this.has(FEATURE.EVENT_REMAP);
  }
  get hearsUnmaps(): boolean {
    return this.has(FEATURE.EVENT_UNMAP);
  }
  get hearsRemovals(): boolean {
    return this.has(FEATURE.EVENT_REMOVE);
  }
  forChild(space: AddressSpace): Userfault | null {
    if (!this.has(FEATURE.EVENT_FORK)) return null;
    const child = new Userfault(this.kernel, space, this.flags, this.servesKernel);
    child.features = this.features;
    child.ready = true;
    // Nobody may ever open it.
    space.onDestroy.push(() => child.closed || this.kernel.watchers.delete(child));
    return child;
  }

  // ---- the side of the program that is watched

  get gone(): boolean {
    return this.space.users === 0;
  }
  /** Sleep until somebody did something about the page. The access is tried again then, whatever that was. */
  *wait(t: Task, fault: WatchedFault, killableOnly: boolean): Blocking<void> {
    const s: Stuck = { fault, tid: t.pidRef.in(t.pidRef.ns), told: false, done: false, queue: new WaitQueue() };
    this.stuck.push(s);
    this.readers.wakeAll(POLLIN);
    while (!s.done && !this.closed) if ((yield* t.sleep(s.queue, { killable: killableOnly })) === 'signal') break;
    this.stuck = this.stuck.filter((o) => o !== s);
  }
  *tell(t: Task, news: Omit<News, 'read' | 'queue'>): Blocking<void> {
    if (this.closed) return news.child?.close();
    const n: News = { ...news, read: false, queue: new WaitQueue() };
    this.news.push(n);
    this.unknownChanges++;
    this.readers.wakeAll(POLLIN);
    while (!n.read && !this.closed) if ((yield* t.sleep(n.queue, { killable: true })) === 'signal') break;
    this.unknownChanges--;
    if (n.read) return;
    this.news = this.news.filter((o) => o !== n);
    n.child?.close();
  }
  /** madvise(2) is about to take pages away. */
  tellRemoval(t: Task, start: number, end: number): Blocking<void> {
    return this.tell(t, { message: message(EVENT.REMOVE, [start, end]), child: null });
  }

  /** Threads that wait for something in the range try again. */
  wake(start: number, end: number): void {
    for (const s of this.stuck) {
      if (s.fault.address < start || s.fault.address >= end) continue;
      s.done = true;
      s.queue.wakeAll();
    }
  }
  close(): void {
    this.closed = true;
    this.kernel.watchers.delete(this);
    if (!this.gone) this.space.unwatch(0, TASK_SIZE, this);
    for (const s of this.stuck) s.queue.wakeAll();
    for (const n of this.news) n.queue.wakeAll();
  }

  // ---- the side of the watcher

  get pending(): boolean {
    return this.news.length > 0 || this.stuck.some((s) => !s.told);
  }
  /** The next message, or null. */
  next(t: Task): Uint8Array | null {
    const s = this.stuck.find((o) => !o.told);
    if (s) {
      s.told = true;
      const { address, flags } = s.fault;
      const at = this.has(FEATURE.EXACT_ADDRESS) ? address : address - (address % PAGE_SIZE);
      return message(EVENT.PAGEFAULT, [flags, at, this.has(FEATURE.THREAD_ID) ? s.tid : 0]);
    }
    const n = this.news[0];
    if (!n) return null;
    let bytes = n.message;
    if (n.child) {
      const file = new UserfaultFile(n.child);
      bytes = message(EVENT.FORK, [t.files.install(file, (this.flags & O_CLOEXEC) !== 0)]);
    }
    this.news.shift();
    n.read = true;
    n.queue.wakeAll();
    return bytes;
  }
  info(): string {
    const waiting = this.stuck.filter((s) => !s.told).length;
    const state = this.ready ? 0x80000000 + this.features : 0;
    return `pending:\t${waiting}\ntotal:\t${this.stuck.length}\nAPI:\t${API.toString(16)}:${state.toString(16)}:80000000000001ff\n`;
  }

  /** The handshake that has to come first. */
  start(t: Task, arg: number): number {
    const r = new StructReader(t.mem.read(arg, 24));
    const refuse = (errno: number): never => {
      t.mem.zero(arg, 24);
      return fail(errno);
    };
    if (this.ready) refuse(EINVAL);
    const version = r.u64();
    const wanted = r.u64();
    if (version !== API || wanted > ALL_FEATURES) refuse(EINVAL);
    if (wanted & FEATURE.EVENT_FORK && !t.capable(CAP_SYS_PTRACE)) refuse(EPERM);
    this.features = wanted | (wanted & FEATURE.WP_ASYNC ? FEATURE.WP_UNPOPULATED : 0);
    this.ready = true;
    t.mem.write(arg, new StructWriter(24).u64(API).u64(ALL_FEATURES).u64(GENERAL_IOCTLS).bytes);
    return 0;
  }

  register(t: Task, arg: number): number {
    const r = new StructReader(t.mem.read(arg, 24));
    const { start, end } = range(r.u64(), r.u64());
    const mode = r.u64();
    if (mode === 0 || mode > 7) fail(EINVAL);
    if (this.gone) fail(ENOMEM);
    const list = this.compatible(start, end, this.liftsAlone && mode === WATCH_WRITES, (mode & WATCH_MINOR) !== 0);
    for (const v of list) {
      if (!(v.maxProt & PROT_WRITE)) fail(EPERM);
      if (v.watcher && v.watcher !== this) fail(EBUSY);
    }
    this.space.watch(start, end, this, mode);
    t.mem.writeU64(arg + 24, RANGE_IOCTLS | (mode & WATCH_WRITES ? CAN_PROTECT : 0) | (mode & WATCH_MINOR ? CAN_CONTINUE : 0));
    return 0;
  }
  unregister(t: Task, arg: number): number {
    const { start, end } = readRange(t, arg);
    if (this.gone) fail(ENOMEM);
    const list = this.compatible(start, end, this.liftsAlone, false);
    if (list.some((v) => v.watcher && v.watcher !== this)) fail(EINVAL);
    for (const v of list) if (v.watched & WATCH_MISSING) this.wake(Math.max(start, v.start), Math.min(end, v.end));
    this.space.unwatch(start, end, this);
    return 0;
  }
  /** The mappings in a range, if all are of a kind that can be watched. */
  private compatible(start: number, end: number, any: boolean, shared: boolean): Vma[] {
    const list = this.space.overlapping(start, end);
    if (list.length === 0) fail(EINVAL);
    if (!any && list.some((v) => !(isShared(v) || (v.pages === null && !shared && !v.droppable && !v.label.startsWith('[v'))))) fail(EINVAL);
    return list;
  }

  /** Requests about pages are refused while there is news that the watcher does not know. */
  private current(t: Task, arg: number, resultAt: number): void {
    if (this.unknownChanges === 0) return;
    if (resultAt > 0) t.mem.writeU64(arg + resultAt, -EAGAIN);
    fail(EAGAIN);
  }
  /** The mapping that all of a range lies in. */
  private target(start: number, end: number): Vma {
    const v = this.space.find(start);
    return v?.watcher && end <= v.end ? v : fail(ENOENT);
  }
  /** Do something with every page, tell how far that went, and wake whoever waits for these pages. */
  private pages(t: Task, field: number, start: number, end: number, quiet: boolean, each: (page: number) => void, check: () => void): number {
    let done = 0;
    let error = 0;
    try {
      check();
      for (; start + done < end; done += PAGE_SIZE) each(start + done);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      error = e.errno;
    }
    t.mem.writeU64(field, done > 0 ? done : -error);
    if (done === 0) return -error;
    if (!quiet) this.wake(start, start + done);
    return error === 0 ? 0 : -EAGAIN;
  }

  copy(t: Task, arg: number): number {
    this.current(t, arg, 32);
    const r = new StructReader(t.mem.read(arg, 32));
    const to = r.u64();
    const from = r.u64();
    const length = r.u64();
    const mode = r.u64();
    const { start, end } = range(to, length);
    if (from + length > 2 ** 63 || mode > 3) fail(EINVAL);
    if (this.gone) fail(ESRCH);
    const protect = (mode & PROTECTED) !== 0;
    let v!: Vma;
    // What the source needs from other watchers has to be there before anything is changed.
    t.mem.expect(from, length);
    return this.pages(t, arg + 32, start, end, (mode & DONT_WAKE) !== 0, (page) => this.space.provide(v, page, t.mem.read(from + page - start, PAGE_SIZE), protect), () => {
      v = this.target(start, end);
      if (protect && !(v.watched & WATCH_WRITES)) fail(EINVAL);
    });
  }
  zero(t: Task, arg: number): number {
    const { start, end, mode } = this.simple(t, arg, DONT_WAKE);
    let v!: Vma;
    return this.pages(t, arg + 24, start, end, mode !== 0, (page) => this.space.provide(v, page, null, false), () => (v = this.target(start, end)));
  }
  continue(t: Task, arg: number): number {
    const { start, end, mode } = this.simple(t, arg, DONT_WAKE | PROTECTED);
    const protect = (mode & PROTECTED) !== 0;
    let v!: Vma;
    return this.pages(t, arg + 24, start, end, (mode & DONT_WAKE) !== 0, (page) => this.space.reveal(v, page, protect), () => {
      v = this.target(start, end);
      if (!isShared(v) || (protect && !(v.watched & WATCH_WRITES))) fail(EINVAL);
    });
  }
  poison(t: Task, arg: number): number {
    const { start, end, mode } = this.simple(t, arg, DONT_WAKE);
    return this.pages(t, arg + 24, start, end, mode !== 0, (page) => this.space.poison(page), () => void this.target(start, end));
  }
  /** Requests that consist of a range, a mode and room for the result. */
  private simple(t: Task, arg: number, known: number): { start: number; end: number; mode: number } {
    this.current(t, arg, 24);
    const r = new StructReader(t.mem.read(arg, 24));
    const span = range(r.u64(), r.u64());
    const mode = r.u64();
    if (mode > 3 || mode & ~known) fail(EINVAL);
    if (this.gone) fail(ESRCH);
    return { ...span, mode };
  }

  move(t: Task, arg: number): number {
    this.current(t, arg, 32);
    if (t.space !== this.space) fail(EINVAL);
    const r = new StructReader(t.mem.read(arg, 32));
    const to = r.u64();
    const from = r.u64();
    const length = r.u64();
    const mode = r.u64();
    const { start, end } = range(to, length);
    range(from, length);
    if (mode > 3) fail(EINVAL);
    const { space } = this;
    let v!: Vma;
    const each = (page: number): void => {
      if (!space.transplant(from + page - start, v, page) && !(mode & ALLOW_HOLES)) fail(ENOENT);
    };
    return this.pages(t, arg + 32, start, end, (mode & DONT_WAKE) !== 0, each, () => {
      const source = space.find(from);
      if (!source || from + length > source.end) return fail(EINVAL);
      const target = space.find(start);
      if (!target?.watcher || end > target.end) return fail(EINVAL);
      const plain = (m: Vma): boolean => m.pages === null && !m.shared && (m.prot & PROT_WRITE) !== 0;
      if (!plain(source) || !plain(target) || source.prot !== target.prot || source.locked !== target.locked) fail(EINVAL);
      v = target;
    });
  }

  protectWrites(t: Task, arg: number): number {
    if (this.unknownChanges > 0) fail(EAGAIN);
    const r = new StructReader(t.mem.read(arg, 24));
    const { start, end } = range(r.u64(), r.u64());
    const mode = r.u64();
    if (mode >= 3) fail(EINVAL);
    if (this.gone) fail(ESRCH);
    const list = this.space.overlapping(start, end);
    if (!this.space.covers(start, end) || list.some((v) => !(v.watched & WATCH_WRITES))) fail(ENOENT);
    if (mode === 1) {
      this.space.protectWrites(start, end, this.has(FEATURE.WP_UNPOPULATED));
    } else {
      this.space.permitWrites(start, end);
      if (mode === 0) this.wake(start, end);
    }
    return 0;
  }
  wakeRange(t: Task, arg: number): number {
    const { start, end } = readRange(t, arg);
    this.wake(start, end);
    return 0;
  }
}

const message = (event: number, values: number[]): Uint8Array => {
  const w = new StructWriter(MESSAGE_SIZE).u8(event).skip(7);
  for (const v of values) w.u64(v);
  return w.bytes;
};
/** Memory of tmpfs, memfd_create or MAP_SHARED | MAP_ANONYMOUS. Segments of System V count as something else. */
const isShared = (v: Vma): boolean => v.pages?.inode.sb instanceof MemFs && v.pages.permanent && !v.segment;

function range(start: number, length: number): { start: number; end: number } {
  if (start % PAGE_SIZE !== 0 || length % PAGE_SIZE !== 0 || length === 0 || start + length > TASK_SIZE) fail(EINVAL);
  return { start, end: start + length };
}
function readRange(t: Task, arg: number): { start: number; end: number } {
  const r = new StructReader(t.mem.read(arg, 16));
  return range(r.u64(), r.u64());
}

export class UserfaultFile extends AnonFile {
  private readonly watcher: Userfault;
  constructor(watcher: Userfault) {
    const { filesystems } = watcher.kernel;
    super(new FixedInode(filesystems.anonFs, 0o600, watcher.kernel.realtime()), '[userfaultfd]', O_RDONLY | (watcher.flags & O_NONBLOCK));
    this.watcher = watcher;
  }
  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    const { watcher } = this;
    if (!watcher.ready || buf.left < MESSAGE_SIZE) fail(EINVAL);
    const t = task as Task;
    const some = (): number => {
      let done = 0;
      while (buf.left >= MESSAGE_SIZE) {
        const m = watcher.next(t);
        if (!m) break;
        done += buf.put(m);
      }
      return done;
    };
    const now = some();
    if (now > 0) return now;
    if (nonBlocking || this.nonBlocking) return fail(EAGAIN);
    return (function* (): Blocking<number> {
      for (;;) {
        if ((yield* t.sleep(watcher.readers, { exclusive: true })) === 'signal') return -RESTART_IF_ALLOWED;
        const n = some();
        if (n > 0) return n;
      }
    })();
  }
  /** Meant for non-blocking use: another thread may be faster between poll and read. */
  override poll(): number {
    if (!this.watcher.ready || !this.nonBlocking) return POLLERR;
    return this.watcher.pending ? POLLIN : 0;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.watcher.readers];
  }
  override ioctl(task: TaskContext, request: number, arg: number): number {
    const t = task as Task;
    const w = this.watcher;
    if (request === IOC.API) return w.start(t, arg);
    if (!w.ready) fail(EINVAL);
    switch (request) {
      case IOC.REGISTER: return w.register(t, arg);
      case IOC.UNREGISTER: return w.unregister(t, arg);
      case IOC.WAKE: return w.wakeRange(t, arg);
      case IOC.COPY: return w.copy(t, arg);
      case IOC.ZEROPAGE: return w.zero(t, arg);
      case IOC.MOVE: return w.move(t, arg);
      case IOC.WRITEPROTECT: return w.protectWrites(t, arg);
      case IOC.CONTINUE: return w.continue(t, arg);
      case IOC.POISON: return w.poison(t, arg);
      default: return fail(EINVAL);
    }
  }
  override fdInfo(): string {
    return this.watcher.info();
  }
  protected override release(): void {
    this.watcher.close();
  }
}

function open(t: Task, flags: number): number {
  if (flags & ~(O_CLOEXEC | O_NONBLOCK | USER_MODE_ONLY)) fail(EINVAL);
  const watcher = new Userfault(t.kernel, t.space!, flags & (O_CLOEXEC | O_NONBLOCK), !(flags & USER_MODE_ONLY));
  const file = new UserfaultFile(watcher);
  try {
    return t.files.install(file, (flags & O_CLOEXEC) !== 0);
  } catch (e) {
    file.drop();
    throw e;
  }
}
export function userfaultfd(t: Task, flags: number): number {
  // Holding up the kernel is a tool for attacks, so not everybody may do it.
  if (!(flags & USER_MODE_ONLY) && !t.kernel.settings.unprivilegedUserfaultfd && !t.capable(CAP_SYS_PTRACE)) fail(EPERM);
  return open(t, flags);
}

/** /dev/userfaultfd: whoever may open it may do that too. */
export class UserfaultDevice extends OpenFile {
  constructor(inode: Inode, path: Path, flags: number) {
    super(inode, path, flags);
  }
  override get pollable(): boolean {
    return false;
  }
  override ioctl(task: TaskContext, request: number, arg: number): number {
    return request === IOC_NEW ? open(task as Task, arg) : fail(EINVAL);
  }
}

/** Tell watchers what a system call did to the mappings they watch, and wait until they know. */
export function* reportChanges(t: Task, changes: readonly WatchedChange[]): Blocking<void> {
  for (const c of changes) {
    const watcher = c.watcher as Userfault;
    if (c.kind === 'fork') yield* watcher.tell(t, { message: null, child: c.child as Userfault });
    else yield* watcher.tell(t, { message: c.kind === 'move' ? message(EVENT.REMAP, [c.from, c.to, c.length]) : message(EVENT.UNMAP, [c.start, c.end]), child: null });
  }
}
