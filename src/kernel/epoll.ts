/** epoll(7) */
import { AnonFile } from '../fs/anon.ts';
import type { OpenFile } from '../fs/vfs.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import type { TaskContext } from './context.ts';
import { CAP_NET_ADMIN } from './cred.ts';
import { EEXIST, EFAULT, EINTR, EINVAL, ELOOP, ENOENT, EPERM, fail } from './errno.ts';
import type { Kernel } from './kernel.ts';
import type { Task } from './task.ts';
import { POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDNORM, WaitQueue } from './wait.ts';
import type { Blocking, Waiter } from './wait.ts';

export const EPOLL_CTL_ADD = 1;
export const EPOLL_CTL_DEL = 2;
export const EPOLL_CTL_MOD = 3;
const EPOLLEXCLUSIVE = 1 << 28;
const EPOLLWAKEUP = 1 << 29;
const EPOLLONESHOT = 1 << 30;
const EPOLLET = 1 << 31;
const EVENTS = 0xffff;
const ALWAYS = POLLERR | POLLHUP;
const EXCLUSIVE_EVENTS = EPOLLEXCLUSIVE | EPOLLWAKEUP | EPOLLET | POLLIN | POLLOUT | ALWAYS;
/** Epoll files inside epoll files may go this deep. */
const MAX_DEPTH = 5;
const EVENT_SIZE = 16;
/** See ioctl_eventpoll(2). */
const EPIOCSPARAMS = 0x40088a01;
const EPIOCGPARAMS = 0x80088a02;
/** More packets at once than this are for administrators. */
const POLL_WEIGHT = 64;

class Interest implements Waiter {
  readonly fd: number;
  readonly file: OpenFile;
  readonly owner: EpollFile;
  events: number;
  data: bigint;
  /** Queues it waits on, so that it can leave them. */
  queues: readonly WaitQueue[] = [];
  /** Links in the ready queue, so closing a file need not search for it. */
  previous: Interest | null = null;
  next: Interest | null = null;
  constructor(owner: EpollFile, fd: number, file: OpenFile, events: number, data: bigint) {
    this.owner = owner;
    this.fd = fd;
    this.file = file;
    // A zero mask still reports errors and hangups. Only a fired one-shot has no events.
    this.events = events | ALWAYS;
    this.data = data;
  }
  notify(events: number): boolean {
    // The mask may be 0 for "unknown". Anything else that is not asked for can be skipped.
    if ((this.events & EVENTS) === 0) return false;
    if (events !== 0 && (events & this.events) === 0) return false;
    // With EPOLLEXCLUSIVE the event is only used up when somebody hears about it.
    return this.owner.mark(this, 'wake');
  }
}

/** Interests in a file, so that they end with it. */
const watchers = Symbol('epoll interests');
type Watched = OpenFile & { [watchers]?: Set<Interest> };

export class EpollFile extends AnonFile {
  private readonly kernel: Kernel;
  private readonly interests = new Map<number, Map<OpenFile, Interest>>();
  /** Only epoll watches affect nesting. Different descriptors can name the same child. */
  private readonly nested = new Set<Interest>();
  private first: Interest | null = null;
  private last: Interest | null = null;
  private readonly record = new StructWriter(EVENT_SIZE);
  private readonly queue = new WaitQueue();
  private closing = false;
  /** How to wait for the network actively. Kept for those who ask: here packets come by themselves. */
  private polling = { usecs: 0, budget: 0, prefer: 0 };

  constructor(kernel: Kernel, flags: number) {
    super(kernel.filesystems.anonInode, '[eventpoll]', flags);
    this.kernel = kernel;
  }

  private listed(i: Interest): boolean {
    return i === this.first || i.previous !== null;
  }
  private append(i: Interest): void {
    i.previous = this.last;
    if (this.last) this.last.next = i;
    else this.first = i;
    this.last = i;
  }
  private unlink(i: Interest): void {
    if (i.previous) i.previous.next = i.next;
    else this.first = i.next;
    if (i.next) i.next.previous = i.previous;
    else this.last = i.previous;
    i.previous = i.next = null;
  }

  /** The file of an interest may have something to report. */
  mark(i: Interest, source: 'wake' | 'check'): boolean {
    if (this.closing) return false;
    const heard = !this.queue.empty;
    // An edge-triggered parent may have consumed its event while ours is still queued.
    if (!this.listed(i)) this.append(i);
    else if (source === 'check') return heard;
    this.queue.wake(POLLIN | POLLRDNORM, 1);
    return heard;
  }

  /** Count files on the longest path, visiting shared branches only once per check. */
  private depth(direction: 'up' | 'down', stop: EpollFile, known = new Map<EpollFile, number>()): number {
    if (this === stop) fail(ELOOP);
    const cached = known.get(this);
    if (cached !== undefined) return cached;
    const links = direction === 'up' ? (this as Watched)[watchers] : this.nested;
    if (!links?.size) return 1;
    let most = 1;
    for (const i of links) {
      const next = direction === 'up' ? i.owner : i.file as EpollFile;
      most = Math.max(most, 1 + next.depth(direction, stop, known));
    }
    known.set(this, most);
    return most;
  }

  /** epoll_ctl(2). Not null when a file has to ask first whether it is ready. */
  control(t: Task, op: number, fd: number, file: OpenFile, event: { events: number; data: bigint } | null): Blocking<void> | null {
    if (file === this) fail(EINVAL);
    if (!file.pollable) fail(EPERM);
    const have = this.interests.get(fd)?.get(file);
    switch (op) {
      case EPOLL_CTL_ADD: {
        const { events, data } = event!;
        if (events & EPOLLEXCLUSIVE && (file instanceof EpollFile || events & ~EXCLUSIVE_EVENTS)) fail(EINVAL);
        if (have) fail(EEXIST);
        // The new link can join two existing chains, in either construction order.
        if (file instanceof EpollFile && this.depth('up', file) + file.depth('down', this) > MAX_DEPTH) fail(ELOOP);
        const i = new Interest(this, fd, file, events, data);
        let files = this.interests.get(fd);
        if (!files) this.interests.set(fd, (files = new Map()));
        files.set(file, i);
        if (file instanceof EpollFile) this.nested.add(i);
        ((file as Watched)[watchers] ??= new Set()).add(i);
        i.queues = file.pollQueues(t);
        for (const q of i.queues) q.add(i, (events & EPOLLEXCLUSIVE) !== 0);
        return this.check(t, i);
      }
      case EPOLL_CTL_MOD: {
        const { events, data } = event!;
        if (events & EPOLLEXCLUSIVE) fail(EINVAL);
        const i = have ?? fail(ENOENT);
        if (i.events & EPOLLEXCLUSIVE) fail(EINVAL);
        i.events = events | ALWAYS;
        i.data = data;
        return this.check(t, i);
      }
      case EPOLL_CTL_DEL:
        this.forget(have ?? fail(ENOENT));
        return null;
      default:
        return fail(EINVAL);
    }
  }
  private check(t: Task, i: Interest): Blocking<void> | null {
    const look = (): void => {
      if (i.events && (i.file.poll(t) & i.events & EVENTS)) this.mark(i, 'check');
    };
    const inquiry = this.inquiry(t, i);
    if (!inquiry) {
      look();
      return null;
    }
    return (function* () {
      yield* inquiry;
      look();
    })();
  }
  private inquiry(t: Task, i: Interest): Blocking<unknown> | null {
    return i.file.askReady?.(t, i.events & EVENTS, true) ?? null;
  }
  /** Some files have to ask others before they know whether they are ready. */
  private *inquire(t: Task, most: number): Blocking<void> {
    // A reply can take long enough for other tasks to change the queue.
    const pending: Interest[] = [];
    for (let i = this.first; i && most > 0; i = i.next, most--) {
      if (i.file.askReady) pending.push(i);
    }
    for (const i of pending) {
      const inquiry = this.listed(i) ? this.inquiry(t, i) : null;
      if (!inquiry) continue;
      i.file.hold();
      try {
        yield* inquiry;
      } finally {
        i.file.drop();
      }
    }
  }
  override askReady(task: TaskContext): Blocking<void> | null {
    return this.kernel.servedByPrograms > 0 && this.first ? this.inquire(task as Task, Infinity) : null;
  }
  forget(i: Interest): void {
    for (const q of i.queues) q.remove(i);
    const files = this.interests.get(i.fd);
    files?.delete(i.file);
    if (files?.size === 0) this.interests.delete(i.fd);
    if (i.file instanceof EpollFile) this.nested.delete(i);
    (i.file as Watched)[watchers]?.delete(i);
    // An outstanding readiness check may still return after removal.
    i.events = 0;
    if (this.listed(i)) this.unlink(i);
  }
  /** A file is closed for good: it leaves all interest lists. */
  static fileClosed(file: OpenFile): void {
    const set = (file as Watched)[watchers];
    if (set) for (const i of [...set]) i.owner.forget(i);
  }

  /** A null address means poll the epoll file. Address zero is a user pointer. */
  private collect(t: Task, addr: number | null, max: number): number {
    // Stop at the original tail. A level-triggered file can only appear once per wait.
    const last = this.last;
    let n = 0;
    while (this.first && n < max) {
      const i = this.first;
      const events = i.file.poll(t) & i.events & EVENTS;
      if (!events) {
        this.unlink(i);
      } else {
        if (addr === null) return 1;
        const bytes = this.record.at(0).u32(events).u32(0).u64(i.data).bytes;
        // Leave the first unsent event at the head for the next wait.
        if (t.mem.writeSome(addr + n * EVENT_SIZE, bytes) !== EVENT_SIZE) {
          if (n === 0) fail(EFAULT);
          break;
        }
        n++;
        this.unlink(i);
        if (i.events & EPOLLONESHOT) i.events &= ~EVENTS;
        else if (!(i.events & EPOLLET)) this.append(i);
      }
      if (i === last) break;
    }
    return n;
  }

  *wait(t: Task, addr: number, max: number, deadline: number): Blocking<number> {
    for (;;) {
      if (this.kernel.servedByPrograms > 0) yield* this.inquire(t, max);
      const n = this.collect(t, addr, max);
      if (n > 0) return n;
      if (deadline <= this.kernel.now()) return 0;
      const why = yield* t.sleep(this.queue, { deadline, exclusive: true });
      if (why === 'signal') {
        // Pass a wake-up on that this thread will not use.
        if (this.first) this.queue.wake(POLLIN | POLLRDNORM, 1);
        return -EINTR;
      }
    }
  }

  override ioctl(task: TaskContext, request: number, arg: number): number {
    if (request === EPIOCGPARAMS) {
      const { usecs, budget, prefer } = this.polling;
      task.mem.write(arg, new StructWriter(8).u32(usecs).u16(budget).u8(prefer).bytes);
      return 0;
    }
    if (request !== EPIOCSPARAMS) return fail(EINVAL);
    const r = new StructReader(task.mem.read(arg, 8));
    const [usecs, budget, prefer, rest] = [r.u32(), r.u16(), r.u8(), r.u8()];
    if (rest !== 0 || usecs > 0x7fffffff || prefer > 1) fail(EINVAL);
    if (budget > POLL_WEIGHT && !task.capable(CAP_NET_ADMIN)) fail(EPERM);
    this.polling = { usecs, budget, prefer };
    return 0;
  }
  override poll(task: TaskContext): number {
    return this.collect(task as Task, null, 1) > 0 ? POLLIN | POLLRDNORM : 0;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.queue];
  }
  override fdInfo(): string {
    let out = '';
    for (const files of this.interests.values()) {
      for (const i of files.values()) {
        out += `tfd: ${String(i.fd).padStart(8)} events: ${(i.events >>> 0).toString(16).padStart(8)} data: ${i.data.toString(16).padStart(16)}  pos:${i.file.pos} ino:${i.file.inode.ino.toString(16)} sdev:${i.file.inode.sb.dev.toString(16)}\n`;
      }
    }
    return out;
  }
  protected override release(): void {
    this.closing = true;
    for (const files of [...this.interests.values()]) for (const i of [...files.values()]) this.forget(i);
  }
}
