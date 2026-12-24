/** Kernel services for tests that talk to real programs: the clock is the one of this machine. */
import { randomBytes } from 'node:crypto';
import { UserNamespace } from '../../../src/kernel/cred.ts';
import type { KernelServices, Timer } from '../../../src/kernel/services.ts';
import { isBlocking } from '../../../src/kernel/wait.ts';
import type { Blocking, Maybe, SleepOptions, Waiter, WaitQueue, WakeReason } from '../../../src/kernel/wait.ts';
import { PhysMem } from '../../../src/mm/phys.ts';

interface Alarm {
  deadline: number;
  fn: () => void;
  dead: boolean;
}
export interface Signalled {
  signalled: boolean;
  readonly signalQueue: WaitQueue;
}

export class RealKernel implements KernelServices {
  readonly phys = new PhysMem(16);
  readonly initUserns = new UserNamespace(null, 0, 0, 0xeffffffd);
  private readonly start = process.hrtime.bigint() - 1_000_000_000n;
  private alarms: Alarm[] = [];
  private work: (() => void)[] = [];
  private awake: NodeJS.Timeout | null = null;
  private lastSleep: { reason: WakeReason | null; whenOver: (() => void) | null } | null = null;
  private running = false;

  now(): number {
    return Number(process.hrtime.bigint() - this.start);
  }
  realtime(): bigint {
    return BigInt(Math.round((performance.timeOrigin + performance.now()) * 1e6));
  }
  addTimer(deadline: number, fn: () => void): Timer {
    const a: Alarm = { deadline, fn, dead: false };
    this.alarms.push(a);
    if (!this.running) this.plan();
    return { deadline, cancel: () => void (a.dead = true) };
  }
  defer(fn: () => void): void {
    this.work.push(fn);
    if (!this.running) setImmediate(() => this.run());
  }
  post(fn: () => void): void {
    this.defer(fn);
  }
  random(length: number): Uint8Array {
    return new Uint8Array(randomBytes(length));
  }
  log(_level: number, message: string): void {
    if (process.env.NET_LOG) console.error(message);
  }

  private plan(): void {
    if (this.awake) clearTimeout(this.awake);
    this.awake = null;
    let first = Infinity;
    for (const a of this.alarms) if (!a.dead && a.deadline < first) first = a.deadline;
    if (first === Infinity) return;
    this.awake = setTimeout(() => this.run(), Math.max(0, Math.ceil((first - this.now()) / 1e6)));
    // A connection in TIME_WAIT is no reason to stay. Programs that run keep the process alive.
    this.awake.unref();
  }
  /** Do all there is to do now. */
  run(): void {
    if (this.running) return;
    this.running = true;
    try {
      for (;;) {
        const w = this.work.shift();
        if (w) {
          w();
          continue;
        }
        const now = this.now();
        const due = this.alarms.filter((a) => !a.dead && a.deadline <= now).sort((a, b) => a.deadline - b.deadline)[0];
        if (!due) break;
        due.dead = true;
        due.fn();
      }
    } finally {
      this.running = false;
      this.alarms = this.alarms.filter((a) => !a.dead);
      this.plan();
    }
  }

  /** Run a routine and report its end. */
  drive<T>(routine: Maybe<T>, done: (value: T | undefined, error: unknown) => void): void {
    if (!isBlocking(routine)) return done(routine, undefined);
    const step = (): void => {
      let r: IteratorResult<undefined, T>;
      try {
        r = routine.next();
      } catch (e) {
        return done(undefined, e);
      }
      if (r.done) return done(r.value, undefined);
      const sleep = this.lastSleep!;
      if (sleep.reason) this.defer(step);
      else sleep.whenOver = () => this.defer(step);
    };
    step();
  }

  *sleep(task: Signalled, queues: WaitQueue | readonly WaitQueue[], options: SleepOptions = {}): Blocking<WakeReason> {
    if (!options.uninterruptible && task.signalled) return 'signal';
    const all = [...(Array.isArray(queues) ? (queues as readonly WaitQueue[]) : [queues as WaitQueue]), task.signalQueue];
    const sleep = { reason: null as WakeReason | null, whenOver: null as (() => void) | null };
    const end = (reason: WakeReason): boolean => {
      if (sleep.reason) return false;
      sleep.reason = reason;
      sleep.whenOver?.();
      return true;
    };
    const waiter: Waiter = { notify: (_events, queue) => end(queue === task.signalQueue ? 'signal' : 'event') };
    for (const q of all) q.add(waiter, options.exclusive === true && q !== task.signalQueue);
    const { deadline } = options;
    const timer = deadline !== undefined && deadline !== Infinity ? this.addTimer(deadline, () => end('timeout')) : null;
    this.lastSleep = sleep;
    try {
      yield;
    } finally {
      for (const q of all) q.remove(waiter);
      timer?.cancel();
    }
    return sleep.reason!;
  }
}
