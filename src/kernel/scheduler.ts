/**
 * Decides which thread runs next, see sched(7).
 *
 * There is one CPU. Deadline threads go first, the one with the nearest deadline
 * leading. Then real-time threads by priority. All others share what is left:
 * each collects run time divided by its weight, and the one with the least goes
 * next. Threads that wake up start close to the front, but cannot save up time
 * while they sleep.
 *
 * Real-time threads that never sleep would starve all others. So these are sure
 * to get a small part of every period, at the end if there was no room before:
 * what sched_rt_runtime_us leaves of sched_rt_period_us.
 */
import { Heap } from '../lib/heap.ts';
import { SCHED_DEADLINE, SCHED_FIFO, SCHED_IDLE, SCHED_RR } from './task.ts';
import type { Task } from './task.ts';

const US = 1e3;
const MS = 1e6;
/** How long a thread may run while others wait. */
export const FAIR_SLICE = 3 * MS;
/** How far behind a woken thread has to be to push the running one aside. */
const WAKE_MARGIN = 1 * MS;
/** Credit for a thread that slept. */
const SLEEP_CREDIT = 3 * MS;
export const RR_SLICE = 100 * MS;
const NICE_0 = 1024;

/** Each step of the nice value is worth about 10% CPU against its neighbour, that is a factor of 1.25. */
export function niceWeight(nice: number): number {
  return NICE_0 / 1.25 ** nice;
}
const IDLE_WEIGHT = 3;

export class Scheduler {
  private readonly fair = new Heap<Task>((a, b) => a.virtualTime < b.virtualTime);
  /** Real-time threads per priority, first come first served. */
  private readonly realtime: Task[][] = [];
  private realtimeCount = 0;
  private readonly deadlines = new Set<Task>();
  /** Virtual time of the fair threads, only moves forward. */
  private floor = 0;
  current: Task | null = null;
  /** Someone more important than `current` is ready. */
  preempt = false;
  switches = 0;
  /** The period in which the fair threads still have `shareLeft` to come. */
  private periodEnd = 0;
  private shareLeft = 0;
  /** It is their turn, before the real-time threads. */
  private rescue = false;

  static isRealtime(t: Task): boolean {
    return t.policy === SCHED_FIFO || t.policy === SCHED_RR;
  }

  get runnable(): number {
    return this.fair.size + this.realtimeCount + this.deadlines.size + (this.current?.state === 'runnable' ? 1 : 0);
  }
  /** Is anyone else ready? */
  get contended(): boolean {
    return this.fair.size + this.realtimeCount + this.deadlines.size > 0;
  }

  private weight(t: Task): number {
    return t.policy === SCHED_IDLE ? IDLE_WEIGHT : niceWeight(t.nice);
  }

  // ---- control groups: each divides its share between those of its members that are ready

  /** Is it ready to run? Then it counts in its group from now on. */
  count(t: Task): void {
    const level = t.cgroup.level;
    if (t.competing || !level.parent || Scheduler.isRealtime(t) || t.policy === SCHED_DEADLINE) return;
    t.competing = { level, weight: this.weight(t) };
    level.ready(t.competing.weight, true);
  }
  /** The opposite. Returns whether the thread is ready. */
  uncount(t: Task): boolean {
    const c = t.competing;
    t.competing = null;
    c?.level.ready(c.weight, false);
    return t.state === 'runnable';
  }
  /** The thread's group may run again. */
  unpark(t: Task): void {
    if (t.state === 'runnable' && t !== this.current) this.wake(t);
  }
  /** Take a thread aside when its group has to stand still. */
  private setAside(t: Task): boolean {
    if (!t.cgroup.stops(t)) return false;
    t.cgroup.parked.add(t);
    return true;
  }

  /** A thread became ready. */
  wake(t: Task): void {
    if (t === this.current) return;
    this.count(t);
    if (!t.queued && !Scheduler.isRealtime(t) && t.policy !== SCHED_DEADLINE) {
      t.virtualTime = Math.max(t.virtualTime, this.floor - SLEEP_CREDIT);
    }
    this.enqueue(t, false);
    if (this.current && this.beats(t, this.current)) this.preempt = true;
  }

  enqueue(t: Task, front: boolean): void {
    if (t.queued) return;
    t.queued = true;
    if (t.policy === SCHED_DEADLINE) {
      this.renew(t);
      this.deadlines.add(t);
    } else if (Scheduler.isRealtime(t)) {
      const line = (this.realtime[t.rtPriority] ??= []);
      if (front) line.unshift(t);
      else line.push(t);
      this.realtimeCount++;
    } else {
      this.fair.push(t);
      const now = t.kernel.now();
      if (now >= this.periodEnd) this.newPeriod(t, now);
    }
  }
  private newPeriod(t: Task, from: number): void {
    const { schedRtPeriod, schedRtRuntime } = t.kernel.settings;
    this.periodEnd = from + schedRtPeriod * US;
    this.shareLeft = schedRtRuntime < 0 ? 0 : (schedRtPeriod - schedRtRuntime) * US;
    this.rescue = false;
  }
  /** Do the fair threads wait for so long that they have to run now? */
  private starving(t: Task): boolean {
    if (this.fair.size === 0) return false;
    const now = t.kernel.now();
    if (now >= this.periodEnd) this.newPeriod(t, Math.max(this.periodEnd, now - US));
    return this.shareLeft > 0 && now >= this.periodEnd - this.shareLeft;
  }

  dequeue(t: Task): void {
    if (!t.queued) return;
    t.queued = false;
    if (this.deadlines.delete(t)) return;
    if (this.fair.has(t)) return this.fair.remove(t);
    for (const line of this.realtime) {
      const i = line?.indexOf(t) ?? -1;
      if (i < 0) continue;
      line!.splice(i, 1);
      this.realtimeCount--;
      return;
    }
  }

  /** Change scheduling parameters without losing the thread's place more than necessary. */
  change(t: Task, fn: () => void): void {
    const waiting = t.queued;
    if (waiting) this.dequeue(t);
    const ready = this.uncount(t);
    fn();
    t.sliceLeft = 0;
    if (ready) this.count(t);
    if (waiting) this.enqueue(t, false);
    this.preempt = true;
  }

  private renew(t: Task): void {
    const d = t.deadline;
    const now = t.kernel.now();
    if (now < d.due && d.left > 0) return;
    d.due = now + d.deadline;
    d.left = d.runtime;
  }

  private rank(t: Task): number {
    if (t.policy === SCHED_DEADLINE) return 1000;
    return Scheduler.isRealtime(t) ? t.rtPriority : 0;
  }

  private beats(a: Task, b: Task): boolean {
    const ra = this.rank(a);
    const rb = this.rank(b);
    if (ra !== rb) return ra > rb && !(this.rescue && rb === 0 && ra < 1000);
    if (ra === 1000) return a.deadline.due < b.deadline.due;
    if (ra > 0) return false;
    if (b.policy === SCHED_IDLE && a.policy !== SCHED_IDLE) return true;
    return a.virtualTime + WAKE_MARGIN < b.virtualTime;
  }

  /** Take the next thread off the queue. */
  pick(): Task | null {
    for (;;) {
      const t = this.first();
      if (!t || !t.cgroup.parent || !this.setAside(t)) return t;
    }
  }
  private first(): Task | null {
    if (this.deadlines.size > 0) {
      let best: Task | null = null;
      for (const t of this.deadlines) if (!best || t.deadline.due < best.deadline.due) best = t;
      this.deadlines.delete(best!);
      best!.queued = false;
      return best;
    }
    if (this.realtimeCount > 0 && !(this.rescue && this.fair.size > 0)) {
      this.rescue = false;
      for (let p = this.realtime.length - 1; p > 0; p--) {
        const t = this.realtime[p]?.shift();
        if (!t) continue;
        this.realtimeCount--;
        t.queued = false;
        return t;
      }
    }
    const t = this.fair.pop();
    if (!t) return null;
    t.queued = false;
    this.floor = Math.max(this.floor, t.virtualTime);
    return t;
  }

  /** `t` used the CPU for `ns`. Decides whether it has to let go. */
  charge(t: Task, ns: number): void {
    if (t.policy === SCHED_DEADLINE) {
      t.deadline.left -= ns;
      if (t.deadline.left <= 0) this.preempt = true;
    } else if (Scheduler.isRealtime(t)) {
      if (this.starving(t)) this.rescue = this.preempt = true;
      if (t.policy !== SCHED_RR) return;
      t.sliceLeft -= ns;
      if (t.sliceLeft <= 0 && (this.realtime[t.rtPriority]?.length ?? 0) > 0) this.preempt = true;
    } else {
      t.virtualTime += (ns * NICE_0) / (t.cgroup.parent ? this.weight(t) * t.cgroup.share : this.weight(t));
      t.sliceLeft -= ns;
      this.shareLeft -= ns;
      if (this.rescue && this.shareLeft <= 0) {
        this.rescue = false;
        if (this.realtimeCount > 0) this.preempt = true;
      }
      if (t.sliceLeft <= 0 && this.contended) this.preempt = true;
    }
  }

  /** `t` starts to run. */
  start(t: Task): void {
    this.current = t;
    this.preempt = false;
    if (t.sliceLeft <= 0) t.sliceLeft = t.policy === SCHED_RR ? RR_SLICE : FAIR_SLICE;
  }

  /** The current thread leaves the CPU. If it is still ready it goes back to the queue. */
  stop(t: Task): void {
    this.current = null;
    if (t.state !== 'runnable') {
      this.uncount(t);
      return;
    }
    // A preempted FIFO thread stays first in line, one that used up its slice or yielded goes last.
    const toEnd = this.yielded === t || (t.policy === SCHED_RR && t.sliceLeft <= 0);
    if (this.yielded === t) this.yielded = null;
    this.enqueue(t, Scheduler.isRealtime(t) && !toEnd);
  }

  /** sched_yield(2) */
  yield(t: Task): void {
    if (Scheduler.isRealtime(t)) {
      const line = this.realtime[t.rtPriority];
      if (!line || line.length === 0) return;
      t.sliceLeft = 0;
      this.yielded = t;
    } else {
      let last = t.virtualTime;
      for (const o of this.fair) last = Math.max(last, o.virtualTime);
      // Behind everyone who is ready now.
      t.virtualTime = this.fair.size > 0 ? last + 1 : t.virtualTime;
      t.sliceLeft = 0;
    }
    this.preempt = true;
  }
  /** A real-time thread that gave up its turn. */
  private yielded: Task | null = null;
}
