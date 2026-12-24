/** futex(2) and its newer relatives. */
import { TASK_SIZE } from '../../cpu/layout.ts';
import { EFAULT, EINVAL, ENOSYS, fail } from '../errno.ts';
import { FUTEX_BITSET_MATCH_ANY } from '../futex.ts';
import type { Task } from '../task.ts';
import { CLOCK_MONOTONIC, CLOCK_REALTIME, findClock } from '../timers.ts';
import type { Maybe } from '../wait.ts';
import { deadlineAfter, readTime } from './common.ts';
import type { Table } from './common.ts';

const PRIVATE = 128;
const CLOCK_REALTIME_FLAG = 256;
const ANY = FUTEX_BITSET_MATCH_ANY;

function check(addr: number): number {
  if (addr % 4 !== 0) fail(EINVAL);
  if (addr < 0 || addr >= TASK_SIZE) fail(EFAULT);
  return addr;
}
/** The point in time of an absolute timeout. */
function absolute(t: Task, addr: number, clock: number): number {
  if (addr === 0) return Infinity;
  const ns = readTime(t.mem, addr);
  return ns > 1n << 62n ? Infinity : findClock(t, clock)!.when(ns);
}

function futex(t: Task, addr: number, op: number, value: number, timeout: number, addr2: number, value3: number): Maybe<number> {
  const { futexes } = t.kernel;
  const shared = !(op & PRIVATE);
  const realtime = (op & CLOCK_REALTIME_FLAG) !== 0;
  const cmd = op & ~(PRIVATE | CLOCK_REALTIME_FLAG);
  if (realtime && ![0, 9, 11, 13].includes(cmd)) fail(ENOSYS);
  const clock = realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
  switch (cmd) {
    case 0: // WAIT, with a relative timeout
      return futexes.wait(t, check(addr), value >>> 0, timeout === 0 ? Infinity : deadlineAfter(t, readTime(t.mem, timeout)), ANY, shared);
    case 1: // WAKE
      return futexes.wake(t, check(addr), Math.max(1, value | 0), ANY, shared);
    case 3: // REQUEUE
    case 4: // CMP_REQUEUE
      if ((value | 0) < 0 || (timeout | 0) < 0) fail(EINVAL);
      return futexes.requeue(t, check(addr), check(addr2), value | 0, timeout | 0, cmd === 4 ? value3 >>> 0 : null, shared, shared);
    case 5: // WAKE_OP
      return futexes.wakeOp(t, check(addr), check(addr2), value | 0, timeout | 0, value3, shared);
    case 6: // LOCK_PI measures against the wall clock
      return futexes.lockPi(t, check(addr), absolute(t, timeout, CLOCK_REALTIME), shared, false);
    case 7:
      return futexes.unlockPi(t, check(addr), shared);
    case 8:
      return futexes.lockPi(t, check(addr), Infinity, shared, true);
    case 9: // WAIT_BITSET
      if (value3 >>> 0 === 0) fail(EINVAL);
      return futexes.wait(t, check(addr), value >>> 0, absolute(t, timeout, clock), value3 >>> 0, shared);
    case 10: // WAKE_BITSET
      if (value3 >>> 0 === 0) fail(EINVAL);
      return futexes.wake(t, check(addr), Math.max(1, value | 0), value3 >>> 0, shared);
    case 11: // WAIT_REQUEUE_PI
      if (value3 >>> 0 === 0) fail(EINVAL);
      return futexes.waitRequeuePi(t, check(addr), value >>> 0, absolute(t, timeout, clock), value3 >>> 0, check(addr2), shared);
    case 12: // CMP_REQUEUE_PI
      return futexes.requeuePi(t, check(addr), check(addr2), value | 0, timeout | 0, value3 >>> 0, shared);
    case 13:
      return futexes.lockPi(t, check(addr), absolute(t, timeout, clock), shared, false);
    default:
      return fail(ENOSYS);
  }
}

/** Flags of the newer calls: size (only 32 bits exist) and whether the memory is private. */
function newFlags(flags: number): boolean {
  if (flags & ~(3 | PRIVATE) || (flags & 3) !== 2) fail(EINVAL);
  return !(flags & PRIVATE);
}

export const futexCalls: Table = {
  futex: (t, addr, op, value, timeout, addr2, value3) => futex(t, addr, op | 0, value, timeout, addr2, value3),
  futex_waitv: (t, list, count, flags, timeout, clock) => {
    if (flags !== 0 || count === 0 || count > 128 || list === 0) fail(EINVAL);
    if (timeout !== 0 && clock !== CLOCK_REALTIME && clock !== CLOCK_MONOTONIC) fail(EINVAL);
    const deadline = absolute(t, timeout, clock);
    const waits = [];
    for (let i = 0; i < count; i++) {
      const at = list + i * 24;
      const bits = t.mem.readU32(at + 16);
      if (t.mem.readU32(at + 20) !== 0) fail(EINVAL);
      const expected = t.mem.readU64(at);
      if (expected > 0xffffffff) fail(EINVAL);
      waits.push({ expected, addr: check(t.mem.readU64(at + 8)), shared: newFlags(bits) });
    }
    return t.kernel.futexes.waitMany(t, waits, deadline);
  },
  futex_wake: (t, addr, mask, count, flags) => {
    const shared = newFlags(flags);
    if (mask === 0) fail(EINVAL);
    return count === 0 ? 0 : t.kernel.futexes.wake(t, check(addr), count | 0, mask >>> 0, shared);
  },
  futex_wait: (t, addr, value, mask, flags, timeout, clock) => {
    const shared = newFlags(flags);
    if (mask === 0) fail(EINVAL);
    if (timeout !== 0 && clock !== CLOCK_REALTIME && clock !== CLOCK_MONOTONIC) fail(EINVAL);
    return t.kernel.futexes.wait(t, check(addr), value >>> 0, absolute(t, timeout, clock), mask >>> 0, shared);
  },
  futex_requeue: (t, list, flags, wake, move) => {
    if (flags !== 0 || list === 0) fail(EINVAL);
    const one = (at: number) => ({ expected: t.mem.readU64(at), addr: check(t.mem.readU64(at + 8)), shared: newFlags(t.mem.readU32(at + 16)) });
    const from = one(list);
    const to = one(list + 24);
    return t.kernel.futexes.requeue(t, from.addr, to.addr, wake | 0, move | 0, from.expected, from.shared, to.shared);
  },
};
