/**
 * Blocking in a kernel that runs on one JavaScript thread.
 *
 * A kernel routine that may have to wait is a generator. It yields while the
 * thread sleeps, and the scheduler resumes it after a wake-up. Between two
 * yields nothing else runs, so "check, then sleep" has no lost wake-ups and the
 * kernel needs no locks for anything that does not span a sleep.
 */
export type Blocking<T> = Generator<undefined, T, undefined>;

/** A routine that usually finishes at once, and only sometimes has to wait. */
export type Maybe<T> = T | Blocking<T>;

export type WakeReason = 'event' | 'timeout' | 'signal';

export function isBlocking<T>(v: Maybe<T>): v is Blocking<T> {
  return typeof v === 'object' && v !== null && typeof (v as Blocking<T>).next === 'function' && Symbol.iterator in (v as object);
}

/** `yield* settle(x)` gives the value of a Maybe. */
export function* settle<T>(v: Maybe<T>): Blocking<T> {
  return isBlocking(v) ? yield* v : v;
}

/** Do something with the result, now or when it is there. */
export function after<T, U>(v: Maybe<T>, fn: (v: T) => U): Maybe<U> {
  if (!isBlocking(v)) return fn(v);
  return (function* () {
    return fn(yield* v);
  })();
}

/** Someone who wants to hear about events on a queue: a sleeping thread, or an epoll entry. */
export interface Waiter {
  /**
   * `events` is a poll mask describing what happened, or 0 when unknown.
   * Return true if this wake-up was used by someone who waited exclusively.
   */
  notify(events: number, queue: WaitQueue): boolean;
}

/** Goes with the poll events of a wake that a result of io_uring caused, so that two rings do not wake each other forever. */
export const FROM_RING = 0x10000;

/** A list of waiters. Any object that can become ready owns one. */
export class WaitQueue {
  /** Woken from the last to the first. Whoever came last also leaves first most of the time, which costs nothing here. */
  private readonly normal: Waiter[] = [];
  private readonly exclusive: Waiter[] = [];

  get empty(): boolean {
    return this.normal.length === 0 && this.exclusive.length === 0;
  }

  /** Exclusive waiters are woken one per event, in order, after all others. */
  add(waiter: Waiter, exclusive = false): void {
    (exclusive ? this.exclusive : this.normal).push(waiter);
  }

  remove(waiter: Waiter): void {
    let i = this.normal.lastIndexOf(waiter);
    if (i >= 0) {
      this.normal.splice(i, 1);
      return;
    }
    i = this.exclusive.indexOf(waiter);
    if (i >= 0) this.exclusive.splice(i, 1);
  }

  /** Wake everyone who waits normally, and up to `exclusive` of those who wait exclusively. */
  wake(events = 0, exclusive = 1): void {
    if (this.empty) return;
    // Copies, because waking may remove entries.
    const normal = this.normal.slice();
    const others = this.exclusive.slice();
    for (let i = normal.length - 1; i >= 0; i--) normal[i]!.notify(events, this);
    let left = exclusive;
    for (const w of others) {
      if (left <= 0) break;
      if (w.notify(events, this)) left--;
    }
  }

  wakeAll(events = 0): void {
    this.wake(events, Infinity);
  }
}

/** Something that changes now and then. poll(2) tells who watches the file that shows it. */
export class Changes {
  readonly queue = new WaitQueue();
  version = 0;
  happened(): void {
    this.version++;
    this.queue.wakeAll(POLLERR | POLLPRI);
  }
}

export interface SleepOptions {
  /** Give up at this point of the monotonic clock (nanoseconds). */
  deadline?: number;
  /** Do not wake up for signals. Only for waits that are certain to end soon. */
  uninterruptible?: boolean;
  /** Wake up only for a signal that ends the thread. */
  killable?: boolean;
  exclusive?: boolean;
}

/** The part of a thread that lets it wait. */
export interface Sleeper {
  /**
   * Sleep until one of the queues is woken, the deadline passes or a signal is
   * pending. Always check the condition again after 'event'.
   */
  sleep(queues: WaitQueue | readonly WaitQueue[], options?: SleepOptions): Blocking<WakeReason>;
}

export const NO_QUEUES: readonly WaitQueue[] = [];

// Poll masks, see poll(2).
export const POLLIN = 0x1;
export const POLLPRI = 0x2;
export const POLLOUT = 0x4;
export const POLLERR = 0x8;
export const POLLHUP = 0x10;
export const POLLNVAL = 0x20;
export const POLLRDNORM = 0x40;
export const POLLRDBAND = 0x80;
export const POLLWRNORM = 0x100;
export const POLLWRBAND = 0x200;
export const POLLMSG = 0x400;
export const POLLRDHUP = 0x2000;
