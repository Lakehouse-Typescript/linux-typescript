/** epoll(7) */
import { AnonFile } from '../fs/anon.ts';
import type { OpenFile } from '../fs/vfs.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import type { TaskContext } from './context.ts';
import { CAP_NET_ADMIN } from './cred.ts';
import { EEXIST, EFAULT, EINTR, EINVAL, ELOOP, ENOENT, EPERM, fail } from './errno.ts';
import type { Kernel } from './kernel.ts';
import type { Task } from './task.ts';
import { POLLERR, POLLHUP, POLLIN, POLLRDNORM, WaitQueue } from './wait.ts';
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
  /** In the list of files to look at. */
  listed = false;
  constructor(owner: EpollFile, fd: number, file: OpenFile, events: number, data: bigint) {
    this.owner = owner;
    this.fd = fd;
    this.file = file;
    this.events = events;
    this.data = data;
  }
  notify(events: number): boolean {
    // The mask may be 0 for "unknown". Anything else that is not asked for can be skipped.
    if ((this.events & EVENTS) === 0) return false;
    if (events !== 0 && (events & (this.events | ALWAYS)) === 0) return false;
    // With EPOLLEXCLUSIVE the event is only used up when somebody hears about it.
    return this.owner.mark(this);
  }
}

/** Interests in a file, so that they end with it. */
const watchers = Symbol('epoll interests');
type Watched = OpenFile & { [watchers]?: Set<Interest> };

export class EpollFile extends AnonFile {
  private readonly kernel: Kernel;
  private readonly interests = new Map<number, Map<OpenFile, Interest>>();
  private ready: Interest[] = [];
  private readonly queue = new WaitQueue();
  private closing = false;
  /** How to wait for the network actively. Kept for those who ask: here packets come by themselves. */
  private polling = { usecs: 0, budget: 0, prefer: 0 };

  constructor(kernel: Kernel, flags: number) {
    super(kernel.filesystems.anonInode, '[eventpoll]', flags);
    this.kernel = kernel;
  }

  /** The file of an interest may have something to report. */
  mark(i: Interest): boolean {
    if (this.closing) return false;
    const heard = !this.queue.empty;
    if (i.listed) return heard;
    i.listed = true;
    this.ready.push(i);
    this.queue.wake(POLLIN | POLLRDNORM, 1);
    return heard;
  }

  private depth(seen: number): number {
    if (seen > MAX_DEPTH) return seen;
    let most = seen;
    for (const files of this.interests.values()) {
      for (const f of files.keys()) if (f instanceof EpollFile) most = Math.max(most, f.depth(seen + 1));
    }
    return most;
  }
  private reaches(target: EpollFile): boolean {
    if (this === target) return true;
    for (const files of this.interests.values()) for (const f of files.keys()) if (f instanceof EpollFile && f.reaches(target)) return true;
    return false;
  }

  /** epoll_ctl(2). Not null when a file has to ask first whether it is ready. */
  control(t: Task, op: number, fd: number, file: OpenFile, event: { events: number; data: bigint } | null): Blocking<void> | null {
    if (file === this) fail(EINVAL);
    if (!file.pollable) fail(EPERM);
    const have = this.interests.get(fd)?.get(file);
    switch (op) {
      case EPOLL_CTL_ADD: {
        if (have) fail(EEXIST);
        const { events, data } = event!;
        if (events & EPOLLEXCLUSIVE) {
          if (file instanceof EpollFile) fail(EINVAL);
          if (events & ~(EPOLLEXCLUSIVE | EPOLLWAKEUP | EPOLLET | EVENTS)) fail(EINVAL);
        }
        if (file instanceof EpollFile) {
          if (file.reaches(this)) fail(ELOOP);
          if (file.depth(1) >= MAX_DEPTH) fail(ELOOP);
        }
        const i = new Interest(this, fd, file, events, data);
        let files = this.interests.get(fd);
        if (!files) this.interests.set(fd, (files = new Map()));
        files.set(file, i);
        ((file as Watched)[watchers] ??= new Set()).add(i);
        i.queues = file.pollQueues(t);
        for (const q of i.queues) q.add(i, (events & EPOLLEXCLUSIVE) !== 0);
        return this.check(t, i);
      }
      case EPOLL_CTL_MOD: {
        const i = have ?? fail(ENOENT);
        const { events, data } = event!;
        if (events & EPOLLEXCLUSIVE || i.events & EPOLLEXCLUSIVE) fail(EINVAL);
        i.events = events;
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
      if (i.file.poll(t) & (i.events | ALWAYS) & EVENTS && (i.events & EVENTS) !== 0) this.mark(i);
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
    return i.file.askReady?.(t, (i.events | ALWAYS) & EVENTS, true) ?? null;
  }
  /** Some files have to ask others before they know whether they are ready. */
  private *inquire(t: Task, most: number): Blocking<void> {
    for (const i of this.ready.slice(0, most)) {
      const inquiry = i.listed ? this.inquiry(t, i) : null;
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
    return this.kernel.servedByPrograms > 0 && this.ready.length > 0 ? this.inquire(task as Task, this.ready.length) : null;
  }
  forget(i: Interest): void {
    for (const q of i.queues) q.remove(i);
    const files = this.interests.get(i.fd);
    files?.delete(i.file);
    if (files?.size === 0) this.interests.delete(i.fd);
    (i.file as Watched)[watchers]?.delete(i);
    if (i.listed) {
      i.listed = false;
      this.ready = this.ready.filter((r) => r !== i);
    }
  }
  /** A file is closed for good: it leaves all interest lists. */
  static fileClosed(file: OpenFile): void {
    const set = (file as Watched)[watchers];
    if (set) for (const i of [...set]) i.owner.forget(i);
  }

  /** Look at the listed files and report up to `max` events. */
  private collect(t: Task, addr: number, max: number): number {
    if (this.ready.length === 0) return 0;
    const list = this.ready;
    this.ready = [];
    const again: Interest[] = [];
    let n = 0;
    let index = 0;
    try {
      for (; index < list.length && n < max; index++) {
        const i = list[index]!;
        i.listed = false;
        const events = i.file.poll(t) & (i.events | ALWAYS) & EVENTS;
        if (events === 0 || (i.events & EVENTS) === 0) continue;
        if (addr !== 0) {
          const bytes = new StructWriter(EVENT_SIZE).u32(events).u32(0).u64(i.data).bytes;
          if (t.mem.writeSome(addr + n * EVENT_SIZE, bytes) !== EVENT_SIZE) {
            again.push(i);
            if (n === 0) fail(EFAULT);
            break;
          }
        }
        n++;
        if (addr === 0) again.push(i);
        else if (i.events & EPOLLONESHOT) i.events &= ~EVENTS;
        else if (!(i.events & EPOLLET)) again.push(i);
      }
    } finally {
      // Files not looked at stay in front, level triggered ones go to the end.
      const rest = [...list.slice(index).filter((i) => i.listed), ...again];
      for (const i of rest) i.listed = true;
      const added = this.ready;
      this.ready = [...rest, ...added.filter((i) => !rest.includes(i))];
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
        if (this.ready.length > 0) this.queue.wake(POLLIN | POLLRDNORM, 1);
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
    return this.collect(task as Task, 0, 1) > 0 ? POLLIN | POLLRDNORM : 0;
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
