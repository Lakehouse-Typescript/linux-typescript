/** Clocks, sleeping and timers, see time(7). */
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { CAP_SYS_TIME, CAP_WAKE_ALARM } from '../cred.ts';
import { EINVAL, EOPNOTSUPP, EPERM, fail, RESTART_UNLESS_HANDLED, RESTART_WITH_BLOCK } from '../errno.ts';
import { SIGALRM, SIGMAX } from '../signals.ts';
import type { Task } from '../task.ts';
import {
  CLOCK_BOOTTIME_ALARM, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_REALTIME, CLOCK_REALTIME_ALARM, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID, findClock,
  ProcessTimers,
} from '../timers.ts';
import type { AnyClock } from '../timers.ts';
import type { Blocking, Maybe } from '../wait.ts';
import { NS, readTime, readTimeval, timeBytes, timevalBytes, writeTime } from './common.ts';
import type { Table } from './common.ts';

const TIMER_ABSTIME = 1;
const COARSE = 4_000_000n;

const clockArg = (t: Task, id: number): AnyClock => findClock(t, id) ?? fail(EINVAL);

function now(t: Task, id: number): bigint {
  const ns = clockArg(t, id).now();
  return id === CLOCK_REALTIME_COARSE || id === CLOCK_MONOTONIC_COARSE ? ns - (ns % COARSE) : ns;
}

/** Sleep until `until` on a clock. */
function* sleepUntil(t: Task, clock: AnyClock, until: bigint): Blocking<'done' | 'signal'> {
  let moved: (() => void) | null = null;
  // Setting the clock moves the end of a sleep that waits for a wall clock time.
  if (clock.settable) t.kernel.clock.onSet.add((moved = () => t.wake('event')));
  try {
    for (;;) {
      if (clock.now() >= until) return 'done';
      const deadline = Math.max(clock.when(until), t.kernel.now() + 1);
      if ((yield* t.sleep([], { deadline })) === 'signal') return 'signal';
    }
  } finally {
    if (moved) t.kernel.clock.onSet.delete(moved);
  }
}

function* sleepFor(t: Task, clock: AnyClock, until: bigint, left: number): Blocking<number> {
  if ((yield* sleepUntil(t, clock, until)) === 'done') return 0;
  if (left !== 0) {
    const rest = until - clock.now();
    writeTime(t.mem, left, rest > 0n ? rest : 0n);
  }
  t.resumeCall = () => sleepFor(t, clock, until, left);
  return -RESTART_WITH_BLOCK;
}

function nanosleep(t: Task, id: number, flags: number, request: number, left: number): Maybe<number> {
  const clock = clockArg(t, id);
  if (id === CLOCK_THREAD_CPUTIME_ID) fail(EINVAL);
  if (id === 4 || id === CLOCK_REALTIME_COARSE || id === CLOCK_MONOTONIC_COARSE) fail(EOPNOTSUPP);
  if ((id === CLOCK_REALTIME_ALARM || id === CLOCK_BOOTTIME_ALARM) && !t.capable(CAP_WAKE_ALARM)) fail(EPERM);
  const ns = readTime(t.mem, request);
  if (flags & TIMER_ABSTIME) {
    return (function* () {
      return (yield* sleepUntil(t, clock, ns)) === 'done' ? 0 : -RESTART_UNLESS_HANDLED;
    })();
  }
  if (ns === 0n) return 0;
  // Relative sleeps do not care when somebody sets the clock.
  const steady = clock.settable ? clockArg(t, CLOCK_MONOTONIC) : clock;
  return sleepFor(t, steady, steady.now() + ns, left);
}

// ---- interval timers

const intervalBytes = (v: { left: bigint; interval: bigint }): Uint8Array => {
  const out = new Uint8Array(32);
  // A timer that is about to fire still shows a little time.
  out.set(timevalBytes(v.interval));
  out.set(timevalBytes(v.left > 0n && v.left < 1000n ? 1000n : v.left), 16);
  return out;
};

// ---- timer_create

function timerCreate(t: Task, clockId: number, event: number, out: number): number {
  const clock = clockArg(t, clockId);
  if (clockId === CLOCK_REALTIME_COARSE || clockId === CLOCK_MONOTONIC_COARSE || clockId === 4) fail(EOPNOTSUPP);
  if ((clockId === CLOCK_REALTIME_ALARM || clockId === CLOCK_BOOTTIME_ALARM) && !t.capable(CAP_WAKE_ALARM)) fail(EPERM);
  let notify = 0;
  let signo = SIGALRM;
  let value: bigint | null = null;
  let target: Task | null = null;
  if (event !== 0) {
    const r = new StructReader(t.mem.read(event, 64));
    value = r.big();
    signo = r.i32();
    notify = r.i32();
    const tid = r.i32();
    if (notify !== 0 && notify !== 1 && notify !== 2 && notify !== 4) fail(EINVAL);
    if (notify !== 1 && (signo <= 0 || signo > SIGMAX)) fail(EINVAL);
    if (notify === 4) {
      target = t.pidRef.ns.numbers.get(tid)?.task ?? null;
      if (target?.process !== t.process) fail(EINVAL);
    }
  }
  const timers = ProcessTimers.of(t.process);
  const p = timers.create(clock, clockId, notify, signo, value, target);
  try {
    t.mem.writeU32(out, p.id);
  } catch (e) {
    timers.remove(p.id);
    throw e;
  }
  return 0;
}
const specBytes = (interval: bigint, left: bigint): Uint8Array => {
  const out = new Uint8Array(32);
  out.set(timeBytes(interval));
  out.set(timeBytes(left), 16);
  return out;
};

// ---- adjtimex

const TIMEX_SIZE = 208;
const ADJ = { OFFSET: 1, FREQUENCY: 2, MAXERROR: 4, ESTERROR: 8, STATUS: 0x10, TIMECONST: 0x20, TAI: 0x80, SETOFFSET: 0x100, MICRO: 0x1000, NANO: 0x2000, TICK: 0x4000 } as const;
const STA_NANO = 0x2000;
const STA_RONLY = 0xff00;
const discipline = { offset: 0, freq: 0, maxError: 16000000, estError: 16000000, status: 0x40, constant: 7, tick: 10000 };

function adjtimex(t: Task, addr: number): number {
  const raw = t.mem.read(addr, TIMEX_SIZE);
  const r = new StructReader(raw);
  const modes = r.u32();
  r.skip(4);
  const [offset, freq, maxError, esterror] = [r.i64(), r.i64(), r.i64(), r.i64()];
  const status = r.i32();
  r.skip(4);
  const constant = r.i64();
  r.skip(16);
  const setSeconds = r.i64();
  const setMicros = r.i64();
  const tick = r.i64();
  const d = discipline;
  const single = (modes & 0x8000) !== 0;
  let old = d.offset;
  if (single) {
    if (!(modes & 1)) fail(EINVAL);
    if (!(modes & 0x2000) && !t.capable(CAP_SYS_TIME)) fail(EPERM);
    if (!(modes & 0x2000)) d.offset = offset;
  } else if (modes !== 0) {
    if (!t.capable(CAP_SYS_TIME)) fail(EPERM);
    if (modes & ADJ.TICK && (tick < 9000 || tick > 11000)) fail(EINVAL);
    if (modes & ADJ.SETOFFSET) {
      const unit = modes & ADJ.NANO ? 1n : 1000n;
      const limit = modes & ADJ.NANO ? 1e9 : 1e6;
      if (setMicros < 0 || setMicros >= limit) fail(EINVAL);
      t.kernel.clock.setRealtime(t.kernel.realtime() + BigInt(setSeconds) * NS + BigInt(setMicros) * unit);
    }
    if (modes & ADJ.STATUS) d.status = (d.status & STA_RONLY) | (status & ~STA_RONLY);
    if (modes & ADJ.NANO) d.status |= STA_NANO;
    if (modes & ADJ.MICRO) d.status &= ~STA_NANO;
    if (modes & ADJ.FREQUENCY) d.freq = Math.max(-32768000, Math.min(32768000, freq));
    if (modes & ADJ.MAXERROR) d.maxError = maxError;
    if (modes & ADJ.ESTERROR) d.estError = esterror;
    if (modes & ADJ.TIMECONST) d.constant = Math.max(0, Math.min(10, constant + (d.status & STA_NANO ? 0 : 4)));
    if (modes & ADJ.TAI && constant >= 0) t.kernel.clock.tai = constant;
    if (modes & ADJ.OFFSET && d.status & 1) d.offset = offset;
    if (modes & ADJ.TICK) d.tick = tick;
    old = d.offset;
  }
  const real = t.kernel.realtime();
  const rest = real % NS;
  const w = new StructWriter(TIMEX_SIZE).u32(modes).u32(0).u64(old).u64(d.freq).u64(d.maxError).u64(d.estError).u32(d.status).u32(0).u64(d.constant);
  w.u64(1).u64(32768000).u64(real / NS).u64(d.status & STA_NANO ? rest : rest / 1000n).u64(d.tick);
  w.at(160).u32(t.kernel.clock.tai);
  t.mem.write(addr, w.bytes);
  return d.status & 0x40 ? 5 : 0; // TIME_ERROR while nobody keeps the clock in time
}

export const timeCalls: Table = {
  clock_gettime: (t, id, out) => {
    writeTime(t.mem, out, now(t, id | 0));
    return 0;
  },
  clock_settime: (t, id, value) => {
    if (!clockArg(t, id | 0).settable) fail((id | 0) < 0 || id === 2 || id === 3 ? EPERM : EINVAL);
    if ((id | 0) !== CLOCK_REALTIME) fail(EINVAL);
    const ns = readTime(t.mem, value);
    if (ns / NS > 8277292036n) fail(EINVAL);
    if (!t.capable(CAP_SYS_TIME)) fail(EPERM);
    t.kernel.clock.setRealtime(ns);
    return 0;
  },
  clock_getres: (t, id, out) => {
    clockArg(t, id | 0);
    const coarse = id === CLOCK_REALTIME_COARSE || id === CLOCK_MONOTONIC_COARSE;
    if (out !== 0) writeTime(t.mem, out, coarse ? COARSE : 1n);
    return 0;
  },
  clock_nanosleep: (t, id, flags, request, left) => nanosleep(t, id | 0, flags, request, left),
  nanosleep: (t, request, left) => nanosleep(t, CLOCK_MONOTONIC, 0, request, left),
  gettimeofday: (t, tv, tz) => {
    if (tv !== 0) t.mem.write(tv, timevalBytes(t.kernel.realtime()));
    if (tz !== 0) t.mem.write(tz, new Uint8Array(8));
    return 0;
  },
  settimeofday: (t, tv, tz) => {
    const ns = tv === 0 ? null : readTimeval(t.mem, tv);
    if (!t.capable(CAP_SYS_TIME)) fail(EPERM);
    if (tz !== 0) {
      const minutes = t.mem.readI32(tz);
      if (minutes > 15 * 60 || minutes < -15 * 60) fail(EINVAL);
    }
    if (ns !== null) t.kernel.clock.setRealtime(ns);
    return 0;
  },
  adjtimex: (t, addr) => adjtimex(t, addr),
  clock_adjtime: (t, id, addr) => ((id | 0) === CLOCK_REALTIME ? adjtimex(t, addr) : fail(findClock(t, id | 0) ? EOPNOTSUPP : EINVAL)),

  getitimer: (t, which, out) => {
    which |= 0;
    if (which < 0 || which > 2) fail(EINVAL);
    t.mem.write(out, intervalBytes(ProcessTimers.of(t.process).getInterval(which)));
    return 0;
  },
  setitimer: (t, which, next, old) => {
    which |= 0;
    const interval = next === 0 ? 0n : readTimeval(t.mem, next);
    const value = next === 0 ? 0n : readTimeval(t.mem, next + 16);
    if (which < 0 || which > 2) fail(EINVAL);
    const before = ProcessTimers.of(t.process).setInterval(which, value, interval);
    if (old !== 0) t.mem.write(old, intervalBytes(before));
    return 0;
  },
  timer_create: (t, clock, event, out) => timerCreate(t, clock | 0, event, out),
  timer_settime: (t, id, flags, next, old) => {
    if (next === 0) fail(EINVAL);
    const interval = readTime(t.mem, next);
    const value = readTime(t.mem, next + 16);
    const p = ProcessTimers.of(t.process).get(id | 0);
    const before = specBytes(p.timer.interval, p.timer.left);
    p.missed = p.overrun = 0;
    p.timer.set(value, interval, (flags & TIMER_ABSTIME) !== 0);
    if (old !== 0) t.mem.write(old, before);
    return 0;
  },
  timer_gettime: (t, id, out) => {
    const p = ProcessTimers.of(t.process).get(id | 0);
    t.mem.write(out, specBytes(p.timer.interval, p.timer.left));
    return 0;
  },
  timer_getoverrun: (t, id) => ProcessTimers.of(t.process).get(id | 0).overrun,
  timer_delete: (t, id) => {
    ProcessTimers.of(t.process).remove(id | 0);
    return 0;
  },
};

