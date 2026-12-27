/** eventfd(2), signalfd(2) and timerfd_create(2). */
import { AnonFile } from '../fs/anon.ts';
import { StructWriter } from '../lib/struct.ts';
import type { TaskContext } from './context.ts';
import { EAGAIN, ECANCELED, EFAULT, EINVAL, ENOTTY, Errno, fail, RESTART_IF_ALLOWED } from './errno.ts';
import type { IoBuf } from './iobuf.ts';
import type { Kernel } from './kernel.ts';
import type { Timer } from './services.ts';
import { lowestSignal, SI_TIMER, UNBLOCKABLE } from './signals.ts';
import type { SigInfo, SigSet } from './signals.ts';
import type { Task } from './task.ts';
import { steadyClock } from './timers.ts';
import { POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, WaitQueue } from './wait.ts';
import type { Blocking, Maybe } from './wait.ts';

const MAX = 0xfffffffffffffffen;

export class EventFile extends AnonFile {
  private count: bigint;
  private readonly semaphore: boolean;
  private readonly queue = new WaitQueue();

  constructor(kernel: Kernel, initial: number, semaphore: boolean, flags: number) {
    super(kernel.filesystems.anonInode, '[eventfd]', flags);
    this.count = BigInt(initial);
    this.semaphore = semaphore;
  }

  private take(buf: IoBuf): number {
    const value = this.semaphore ? 1n : this.count;
    this.count -= value;
    this.queue.wakeAll(POLLOUT | POLLWRNORM);
    return buf.put(new StructWriter(8).u64(value).bytes);
  }
  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    if (buf.left < 8) fail(EINVAL);
    if (this.count > 0n) return this.take(buf);
    if (nonBlocking || this.nonBlocking) return fail(EAGAIN);
    const self = this;
    return (function* (): Blocking<number> {
      while (self.count === 0n) if ((yield* task.sleep(self.queue)) === 'signal') return -RESTART_IF_ALLOWED;
      return self.take(buf);
    })();
  }
  /** Add from inside the kernel. `mark` goes to those who wait, with the poll events. */
  signal(n = 1, mark = 0): void {
    const next = this.count + BigInt(n);
    this.count = next > MAX ? MAX + 1n : next;
    this.queue.wakeAll(POLLIN | POLLRDNORM | mark);
  }
  override write(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    if (buf.left < 8) fail(EINVAL);
    const value = new DataView(buf.takeAll(8).buffer).getBigUint64(0, true);
    if (value > MAX) fail(EINVAL);
    const put = (): number => {
      this.count += value;
      if (value > 0n) this.queue.wakeAll(POLLIN | POLLRDNORM);
      return 8;
    };
    const fits = (): boolean => this.count + value <= MAX;
    if (fits()) return put();
    if (nonBlocking || this.nonBlocking) return fail(EAGAIN);
    const { queue } = this;
    return (function* (): Blocking<number> {
      while (!fits()) if ((yield* task.sleep(queue)) === 'signal') return -RESTART_IF_ALLOWED;
      return put();
    })();
  }
  override poll(): number {
    let mask = 0;
    if (this.count > 0n) mask |= POLLIN;
    if (this.count < MAX) mask |= POLLOUT;
    if (this.count > MAX) mask |= POLLERR;
    return mask;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.queue];
  }
  override fdInfo(): string {
    return `eventfd-count: ${this.count.toString(16).padStart(16)}\neventfd-id: ${this.inode.ino}\neventfd-semaphore: ${this.semaphore ? 1 : 0}\n`;
  }
}

/** Reads give the pending signals of whoever reads. */
export class SignalFile extends AnonFile {
  private mask: SigSet;
  private record: StructWriter | null = null;
  constructor(kernel: Kernel, mask: SigSet, flags: number) {
    super(kernel.filesystems.anonInode, '[signalfd]', flags);
    this.mask = mask & ~UNBLOCKABLE;
  }
  setMask(mask: SigSet): void {
    this.mask = mask & ~UNBLOCKABLE;
  }
  private next(t: Task): SigInfo | null {
    for (const pending of [t.pending, t.process.pending]) {
      const n = lowestSignal(pending.set & this.mask);
      if (n > 0) {
        const info = pending.take(n);
        info.onDequeue?.(info);
        return t.kernel.processes.translateInfo(t, info);
      }
    }
    return null;
  }
  private encode(i: SigInfo): Uint8Array {
    const w = (this.record ??= new StructWriter(128)).at(0).u32(i.signo).u32(i.errno ?? 0).u32(i.code).u32(i.pid ?? 0).u32(i.uid ?? 0).u32(i.fd ?? 0);
    const value = i.value ?? 0n;
    const timer = i.code === SI_TIMER;
    w.u32(timer ? (i.timerId ?? 0) : 0).u32(i.band ?? 0).u32(i.overrun ?? 0).u32(0).u32(i.status ?? 0).u32(Number(BigInt.asUintN(32, value)));
    return w.u64(value).u64(i.utime ?? 0).u64(i.stime ?? 0).u64(i.addr ?? 0).u16(0).skip(2).u32(i.syscall ?? 0).u64(0).u32(i.arch ?? 0).bytes;
  }
  private give(t: Task, buf: IoBuf): number {
    let done = 0;
    while (buf.left >= 128) {
      const info = this.next(t);
      if (!info) break;
      // Linux consumes the faulting signal, but counts only whole records and stops there.
      const record = this.encode(info);
      try {
        if (buf.put(record) !== record.length) fail(EFAULT);
      } catch (e) {
        if (done > 0 && e instanceof Errno && e.errno === EFAULT) break;
        throw e;
      }
      done += record.length;
    }
    return done;
  }
  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    const t = task as Task;
    if (buf.left < 128) fail(EINVAL);
    const n = this.give(t, buf);
    if (n > 0) return n;
    if (nonBlocking || this.nonBlocking) return fail(EAGAIN);
    const self = this;
    return (function* (): Blocking<number> {
      for (;;) {
        if ((yield* t.sleep([t.signalQueue, t.process.signalQueue])) === 'signal') return -RESTART_IF_ALLOWED;
        const got = self.give(t, buf);
        if (got > 0) return got;
      }
    })();
  }
  override poll(task: TaskContext): number {
    const t = task as Task;
    return (t.pending.set | t.process.pending.set) & this.mask ? POLLIN | POLLRDNORM : 0;
  }
  /** Whose signals count depends on who asks. */
  override pollQueues(task?: TaskContext): readonly WaitQueue[] {
    const t = task as Task | undefined;
    return t ? [t.signalQueue, t.process.signalQueue] : [];
  }
  override fdInfo(): string {
    return `sigmask:\t${this.mask.toString(16).padStart(16, '0')}\n`;
  }
}

export const TFD_TIMER_ABSTIME = 1;
export const TFD_TIMER_CANCEL_ON_SET = 2;

/** A clock that programs can name: how it reads now, and when it will show a time. */
export interface NamedClock {
  now(): bigint;
  /** Point of the monotonic clock at which this clock shows `at`. */
  when(at: bigint): number;
  settable: boolean;
}

export class TimerFile extends AnonFile {
  private readonly kernel: Kernel;
  private readonly named: NamedClock;
  /** See ClockTimer. */
  private clock: NamedClock;
  readonly clockId: number;
  private timer: Timer | null = null;
  /** Time of the clock when it goes off next, or null when it is off. */
  private expires: bigint | null = null;
  private interval = 0n;
  private ticks = 0n;
  private settings = 0;
  private cancelled = false;
  private readonly queue = new WaitQueue();
  private readonly clockSet = (): void => {
    if (this.settings & TFD_TIMER_CANCEL_ON_SET && this.settings & TFD_TIMER_ABSTIME && this.expires !== null) {
      this.cancelled = true;
      this.queue.wakeAll(POLLIN | POLLRDNORM);
    }
    this.plan();
  };

  constructor(kernel: Kernel, clockId: number, clock: NamedClock, flags: number) {
    super(kernel.filesystems.anonInode, '[timerfd]', flags);
    this.kernel = kernel;
    this.clockId = clockId;
    this.named = this.clock = clock;
    if (clock.settable) kernel.clock.onSet.add(this.clockSet);
  }

  /** Count the expirations up to now. */
  private update(): void {
    if (this.expires === null) return;
    const now = this.clock.now();
    if (now < this.expires) return;
    if (this.interval === 0n) {
      this.ticks++;
      this.expires = null;
    } else {
      const n = (now - this.expires) / this.interval + 1n;
      this.ticks += n;
      this.expires += n * this.interval;
    }
  }
  private plan(): void {
    this.timer?.cancel();
    this.timer = null;
    if (this.expires === null) return;
    this.timer = this.kernel.addTimer(this.clock.when(this.expires), () => {
      this.timer = null;
      const before = this.ticks;
      this.update();
      if (this.ticks !== before) this.queue.wakeAll(POLLIN | POLLRDNORM);
      // An interval timer is only started again once someone took the count.
      if (this.ticks === before) this.plan();
    });
  }

  get(): { interval: bigint; left: bigint } {
    this.update();
    if (this.expires === null) return { interval: this.interval, left: 0n };
    const left = this.expires - this.clock.now();
    return { interval: this.interval, left: left > 0n ? left : 1n };
  }
  set(flags: number, value: bigint, interval: bigint): { interval: bigint; left: bigint } {
    const old = this.get();
    this.settings = flags;
    this.ticks = 0n;
    this.cancelled = false;
    this.interval = value === 0n ? 0n : interval;
    this.clock = this.named.settable && !(flags & TFD_TIMER_ABSTIME) ? steadyClock(this.kernel) : this.named;
    this.expires = value === 0n ? null : flags & TFD_TIMER_ABSTIME ? value : this.clock.now() + value;
    this.plan();
    return old;
  }

  private take(buf: IoBuf): number {
    if (this.cancelled) {
      this.cancelled = false;
      fail(ECANCELED);
    }
    const n = this.ticks;
    this.ticks = 0n;
    if (this.timer === null) this.plan();
    return buf.put(new StructWriter(8).u64(n).bytes);
  }
  private get due(): boolean {
    this.update();
    return this.ticks > 0n || this.cancelled;
  }
  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    if (buf.left < 8) fail(EINVAL);
    if (this.due) return this.take(buf);
    if (nonBlocking || this.nonBlocking) return fail(EAGAIN);
    const self = this;
    return (function* (): Blocking<number> {
      while (!self.due) if ((yield* task.sleep(self.queue)) === 'signal') return -RESTART_IF_ALLOWED;
      return self.take(buf);
    })();
  }
  override poll(): number {
    return this.due ? POLLIN | POLLRDNORM : 0;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.queue];
  }
  override ioctl(task: TaskContext, request: number, arg: number): number {
    if (request !== 0x40085400) return fail(ENOTTY); // TFD_IOC_SET_TICKS
    const n = task.mem.readBig(arg);
    if (n === 0n) fail(EINVAL);
    this.ticks = n;
    this.queue.wakeAll(POLLIN | POLLRDNORM);
    return 0;
  }
  override fdInfo(): string {
    const { interval, left } = this.get();
    const show = (n: bigint): string => `(${n / 1000000000n}, ${n % 1000000000n})`;
    return `clockid: ${this.clockId}\nticks: ${this.ticks}\nsettime flags: 0${this.settings.toString(8)}\nit_value: ${show(left)}\nit_interval: ${show(interval)}\n`;
  }
  protected override release(): void {
    this.timer?.cancel();
    this.kernel.clock.onSet.delete(this.clockSet);
  }
}
