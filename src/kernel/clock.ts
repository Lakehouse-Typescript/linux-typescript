import { Heap } from '../lib/heap.ts';
import type { HeapItem } from '../lib/heap.ts';
import type { Timer } from './services.ts';

/** Where time comes from. Milliseconds with fractions, like performance.now() and Date.now(). */
export interface TimeSource {
  /** Milliseconds. Never goes back. */
  steady(): number;
  /** Milliseconds since 1970. */
  epoch(): number;
}

export class TimerEntry implements Timer, HeapItem {
  heapIndex = -1;
  readonly deadline: number;
  readonly fn: () => void;
  private readonly clock: Clock;
  constructor(clock: Clock, deadline: number, fn: () => void) {
    this.clock = clock;
    this.deadline = deadline;
    this.fn = fn;
  }
  cancel(): void {
    this.clock.forget(this);
  }
}

/** The clocks of clock_gettime(2) and everything that waits for them. */
export class Clock {
  private readonly source: TimeSource;
  private readonly bootSteady: number;
  /** CLOCK_REALTIME minus CLOCK_MONOTONIC. */
  private offset: bigint;
  private readonly timers = new Heap<TimerEntry>((a, b) => a.deadline < b.deadline);
  /** Seconds that TAI is ahead of UTC, set through adjtimex(2). */
  tai = 0;
  /** The wall clock was set. */
  readonly onSet = new Set<() => void>();

  constructor(source: TimeSource) {
    this.source = source;
    this.bootSteady = source.steady();
    this.offset = BigInt(Math.round(source.epoch() * 1000)) * 1000n;
  }

  /** Nanoseconds since boot. */
  now(): number {
    return Math.round((this.source.steady() - this.bootSteady) * 1e6);
  }
  realtime(): bigint {
    return this.offset + BigInt(this.now());
  }
  /** Nanoseconds since 1970 as the computer around this one has it, whatever was set here. */
  outside(): bigint {
    return BigInt(Math.round(this.source.epoch() * 1000)) * 1000n;
  }
  /** Realtime at boot. */
  get bootTime(): bigint {
    return this.offset;
  }
  setRealtime(ns: bigint): void {
    this.offset = ns - BigInt(this.now());
    for (const fn of [...this.onSet]) fn();
  }
  /** Point of the monotonic clock at which the wall clock will show `ns`. */
  fromRealtime(ns: bigint): number {
    return Number(ns - this.offset);
  }

  add(deadline: number, fn: () => void): Timer {
    const t = new TimerEntry(this, deadline, fn);
    this.timers.push(t);
    return t;
  }
  forget(t: TimerEntry): void {
    this.timers.remove(t);
  }
  /** When something is due next, or Infinity. */
  get next(): number {
    return this.timers.top?.deadline ?? Infinity;
  }
  /** Run what is due. */
  fire(now = this.now()): void {
    for (let t = this.timers.top; t && t.deadline <= now; t = this.timers.top) {
      this.timers.remove(t);
      t.fn();
    }
  }
}
