/** Clocks by number, interval timers and POSIX timers: clock_gettime(2), setitimer(2), timer_create(2). */
import type { NamedClock } from './eventfd.ts';
import { EINVAL, fail } from './errno.ts';
import type { Kernel } from './kernel.ts';
import { RLIMIT_CPU } from './limits.ts';
import type { Timer } from './services.ts';
import { SI_KERNEL, SI_TIMER, SIGALRM, SIGKILL, SIGPROF, SIGVTALRM, SIGXCPU } from './signals.ts';
import type { SigInfo } from './signals.ts';
import type { Process, Task } from './task.ts';

export const CLOCK_REALTIME = 0;
export const CLOCK_MONOTONIC = 1;
export const CLOCK_PROCESS_CPUTIME_ID = 2;
export const CLOCK_THREAD_CPUTIME_ID = 3;
export const CLOCK_MONOTONIC_RAW = 4;
export const CLOCK_REALTIME_COARSE = 5;
export const CLOCK_MONOTONIC_COARSE = 6;
export const CLOCK_BOOTTIME = 7;
export const CLOCK_REALTIME_ALARM = 8;
export const CLOCK_BOOTTIME_ALARM = 9;
export const CLOCK_TAI = 11;

export const ITIMER_REAL = 0;
export const ITIMER_VIRTUAL = 1;
export const ITIMER_PROF = 2;

/** The least time between two looks at a clock that only runs while its process does. */
const CPU_CHECK = 1_000_000;

export interface CpuClock extends NamedClock {
  /** Runs only while a program runs, so timers have to look at it again and again. */
  cpu: true;
}
export type AnyClock = NamedClock & { cpu?: boolean };

/** User and system time so far, including the piece that is running right now. */
function cpuClock(kernel: Kernel, read: () => number): CpuClock {
  return {
    cpu: true,
    settable: false,
    now: () => BigInt(Math.floor(read())),
    when: (at) => kernel.now() + Math.max(CPU_CHECK, Number(at) - read()),
  };
}
export const taskCpu = (t: Task): number => t.usage.utime + t.usage.stime + t.kernel.runningTime(t);
export function processCpu(p: Process): number {
  let n = p.pastUsage.utime + p.pastUsage.stime;
  for (const t of p.tasks) n += taskCpu(t);
  return n;
}

/** Counts on evenly, whoever sets a clock. */
export function steadyClock(kernel: Kernel, offset = 0): AnyClock {
  return { settable: false, now: () => BigInt(kernel.now() + offset), when: (at) => Number(at) - offset };
}

/** The clock that a program means by `id`, or null if there is none. */
export function findClock(t: Task, id: number): AnyClock | null {
  const { kernel } = t;
  const real: AnyClock = {
    settable: true,
    now: () => kernel.realtime(),
    when: (at) => kernel.clock.fromRealtime(at),
  };
  switch (id) {
    case CLOCK_REALTIME:
    case CLOCK_REALTIME_COARSE:
    case CLOCK_REALTIME_ALARM:
      return real;
    case CLOCK_TAI: {
      const ahead = BigInt(kernel.clock.tai) * 1000000000n;
      return { settable: true, now: () => kernel.realtime() + ahead, when: (at) => kernel.clock.fromRealtime(at - ahead) };
    }
    case CLOCK_MONOTONIC:
    case CLOCK_MONOTONIC_RAW:
    case CLOCK_MONOTONIC_COARSE:
      return steadyClock(kernel, t.ns.time.monotonic);
    case CLOCK_BOOTTIME:
    case CLOCK_BOOTTIME_ALARM:
      return steadyClock(kernel, t.ns.time.boottime);
    case CLOCK_PROCESS_CPUTIME_ID:
      return cpuClock(kernel, () => processCpu(t.process));
    case CLOCK_THREAD_CPUTIME_ID:
      return cpuClock(kernel, () => taskCpu(t));
  }
  if (id >= 0) return null;
  // The CPU time of another process or thread, see clock_getcpuclockid(3).
  const nr = ~(id >> 3);
  const which = id & 3;
  if (which === 3) return null;
  const pid = nr === 0 ? null : t.pidRef.ns.numbers.get(nr);
  if (id & 4) {
    const other = nr === 0 ? t : pid?.task;
    if (!other || other.process !== t.process) return null;
    return cpuClock(kernel, () => (which === 1 ? other.usage.utime : taskCpu(other)));
  }
  const p = nr === 0 ? t.process : pid?.process;
  if (!p) return null;
  return cpuClock(kernel, () => (which === 1 ? p.usage().utime : processCpu(p)));
}

const SHORTEST_PERIOD = 20_000;

/** Something that goes off at a time of a clock, once or again and again. */
export class ClockTimer {
  private readonly kernel: Kernel;
  private readonly named: AnyClock;
  /** The one it goes by: setting a clock only matters to those that wait for a time of it. */
  private clock: AnyClock;
  private readonly expired: (times: bigint) => void;
  private timer: Timer | null = null;
  private at: bigint | null = null;
  interval = 0n;
  /** After it went off it waits for resume(), because nobody would notice more expirations before that. */
  private readonly parks: boolean;
  private parked = false;
  private readonly moved = (): void => {
    if (!this.parked) this.plan();
  };

  constructor(kernel: Kernel, clock: AnyClock, expired: (times: bigint) => void, parks = false) {
    this.parks = parks;
    this.kernel = kernel;
    this.named = this.clock = clock;
    this.expired = expired;
    if (clock.settable) kernel.clock.onSet.add(this.moved);
  }
  /** Time until it goes off, 0 when it is off. */
  get left(): bigint {
    if (this.at === null) return 0n;
    const d = this.at - this.clock.now();
    if (d > 0n) return d;
    return this.parked ? this.interval - (-d % this.interval) : 1n;
  }
  set(value: bigint, interval: bigint, absolute: boolean): void {
    this.interval = interval;
    this.parked = false;
    this.clock = this.named.settable && !absolute ? steadyClock(this.kernel) : this.named;
    this.at = value === 0n ? null : absolute ? value : this.clock.now() + value;
    this.plan();
  }
  private plan(again = false): void {
    this.timer?.cancel();
    this.timer = null;
    if (this.at === null) return;
    // An interval of some nanoseconds must leave time for the programs. Nothing gets lost, the expirations are counted.
    const soonest = again ? this.kernel.now() + SHORTEST_PERIOD : 0;
    this.timer = this.kernel.addTimer(Math.max(soonest, this.clock.when(this.at)), () => this.fire());
  }
  /** Go on after parking. Returns the number of expirations in the meantime. */
  resume(): bigint {
    if (!this.parked) return 0n;
    this.parked = false;
    const now = this.clock.now();
    let times = 0n;
    if (this.at !== null && now >= this.at) {
      times = (now - this.at) / this.interval + 1n;
      this.at += times * this.interval;
    }
    this.plan(true);
    return times;
  }
  private fire(): void {
    this.timer = null;
    const at = this.at!;
    const now = this.clock.now();
    if (now >= at) {
      let times = 1n;
      if (this.interval > 0n) {
        times = (now - at) / this.interval + 1n;
        this.at = at + times * this.interval;
        this.parked = this.parks;
      } else {
        this.at = null;
      }
      this.expired(times);
    }
    if (this.timer === null && !this.parked) this.plan(true);
  }
  stop(): void {
    this.timer?.cancel();
    this.timer = null;
    this.at = null;
    this.kernel.clock.onSet.delete(this.moved);
  }
}

export interface PosixTimer {
  id: number;
  clockId: number;
  timer: ClockTimer;
  /** Expirations since the signal was queued, and what the last delivered signal reported. */
  missed: number;
  overrun: number;
  notify: number;
  signo: number;
  value: bigint;
  target: Task | null;
  queued: SigInfo | null;
}

/** The timers of a process. A child of fork starts without any, exec keeps only the interval timers. */
export class ProcessTimers {
  private readonly process: Process;
  private readonly kernel: Kernel;
  private readonly interval: (ClockTimer | null)[] = [null, null, null];
  readonly posix = new Map<number, PosixTimer>();
  private lastId = 0;
  private cpuLimit: ClockTimer | null = null;

  constructor(process: Process) {
    this.process = process;
    this.kernel = process.kernel;
  }
  static of(p: Process): ProcessTimers {
    return (p.timers ??= new ProcessTimers(p));
  }

  private intervalTimer(which: number): ClockTimer {
    let timer = this.interval[which] ?? null;
    if (timer) return timer;
    const p = this.process;
    const clock: AnyClock =
      which === ITIMER_REAL
        ? steadyClock(this.kernel)
        : cpuClock(this.kernel, () => (which === ITIMER_VIRTUAL ? p.usage().utime : processCpu(p)));
    const signo = [SIGALRM, SIGVTALRM, SIGPROF][which]!;
    timer = new ClockTimer(this.kernel, clock, () => this.kernel.signals.sendToProcess(p, { signo, code: SI_KERNEL }));
    this.interval[which] = timer;
    return timer;
  }
  getInterval(which: number): { left: bigint; interval: bigint } {
    const t = this.interval[which];
    return t ? { left: t.left, interval: t.left === 0n ? 0n : t.interval } : { left: 0n, interval: 0n };
  }
  setInterval(which: number, value: bigint, interval: bigint): { left: bigint; interval: bigint } {
    const old = this.getInterval(which);
    this.intervalTimer(which).set(value, interval, false);
    return old;
  }

  // ---- timer_create

  create(clock: AnyClock, clockId: number, notify: number, signo: number, value: bigint | null, target: Task | null): PosixTimer {
    const id = this.lastId++;
    const timer = new ClockTimer(this.kernel, clock, (times) => this.fired(p, times), true);
    const p: PosixTimer = { id, clockId, timer, missed: 0, overrun: 0, notify, signo, value: value ?? BigInt(id), target, queued: null };
    this.posix.set(id, p);
    return p;
  }
  private fired(p: PosixTimer, times: bigint): void {
    if (p.notify === 1) return void p.timer.resume(); // SIGEV_NONE
    const more = Number(times);
    if (p.queued) {
      p.missed = Math.min(0x7fffffff, p.missed + more);
      return;
    }
    p.missed = Math.min(0x7fffffff, more - 1);
    const info: SigInfo = {
      signo: p.signo,
      code: SI_TIMER,
      timerId: p.id,
      value: p.value,
      onDequeue: (i) => {
        p.overrun = i.overrun = Math.min(0x7fffffff, p.missed + Number(p.timer.resume()));
        p.missed = 0;
        p.queued = null;
      },
    };
    p.queued = info;
    const ok = p.target ? this.kernel.signals.sendToTask(p.target, info) : this.kernel.signals.sendToProcess(this.process, info);
    if (ok && this.isPending(p, info)) return;
    p.queued = null;
    p.timer.resume();
  }
  /** A signal that is ignored or already pending never gets dequeued. */
  private isPending(p: PosixTimer, info: SigInfo): boolean {
    const queue = p.target ? p.target.pending : this.process.pending;
    for (let i = 0; i < queue.count; i++) if (queue.peek(i) === info) return true;
    return false;
  }
  get(id: number): PosixTimer {
    return this.posix.get(id) ?? fail(EINVAL);
  }
  remove(id: number): void {
    this.get(id).timer.stop();
    this.posix.delete(id);
  }

  // ---- RLIMIT_CPU

  /** Seconds of CPU time after which SIGXCPU, and later SIGKILL, are sent. */
  watchCpuLimit(): void {
    const p = this.process;
    const { soft, hard } = p.limits[RLIMIT_CPU]!;
    this.cpuLimit?.stop();
    this.cpuLimit = null;
    if (soft === Infinity && hard === Infinity) return;
    let next = BigInt(Math.min(soft, hard)) * 1000000000n;
    if (next === 0n) next = 1n;
    const clock = cpuClock(this.kernel, () => processCpu(p));
    const timer = new ClockTimer(this.kernel, clock, () => {
      const used = clock.now();
      if (hard !== Infinity && used >= BigInt(hard) * 1000000000n) {
        this.kernel.signals.sendToProcess(p, { signo: SIGKILL, code: SI_KERNEL }, true);
        return;
      }
      this.kernel.signals.sendToProcess(p, { signo: SIGXCPU, code: SI_KERNEL });
      timer.set(used + 1000000000n, 0n, true);
    });
    timer.set(next, 0n, true);
    this.cpuLimit = timer;
  }

  /** exec(2) deletes POSIX timers. */
  onExec(): void {
    for (const id of [...this.posix.keys()]) this.remove(id);
  }
  stopAll(): void {
    this.onExec();
    for (const t of this.interval) t?.stop();
    this.cpuLimit?.stop();
  }
}
