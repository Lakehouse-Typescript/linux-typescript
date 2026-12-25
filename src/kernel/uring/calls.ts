/** io_uring_setup(2), io_uring_enter(2) and io_uring_register(2). */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { CAP_SYS_ADMIN } from '../cred.ts';
import {
  EBADFD, EEXIST, EFAULT, EINTR, EINVAL, EOPNOTSUPP, EPERM, Errno, ETIME, fail,
} from '../errno.ts';
import type { Kernel } from '../kernel.ts';
import { readMask, useMask } from '../sys/common.ts';
import type { Table } from '../sys/common.ts';
import type { Task } from '../task.ts';
import { findClock } from '../timers.ts';
import type { Blocking, Maybe, WakeReason } from '../wait.ts';
import {
  ENTER_ABS_TIMER, ENTER_EXT_ARG, ENTER_EXT_ARG_REG, ENTER_GETEVENTS, ENTER_NO_IOWAIT, ENTER_REGISTERED_RING, ENTER_SQ_WAIT,
  ENTER_SQ_WAKEUP, FEATURES, MAX_CQ_ENTRIES, MAX_ENTRIES, SETUP_ALL, SETUP_ATTACH_WQ, SETUP_CLAMP, SETUP_COOP_TASKRUN, SETUP_CQE32, SETUP_CQE_MIXED, SETUP_CQSIZE,
  SETUP_DEFER_TASKRUN, SETUP_HYBRID_IOPOLL, SETUP_IOPOLL, SETUP_NO_MMAP, SETUP_R_DISABLED, SETUP_REGISTERED_FD_ONLY, SETUP_SINGLE_ISSUER,
  SETUP_SQ_AFF, SETUP_SQPOLL, SETUP_TASKRUN_FLAG,
} from './abi.ts';
import { pagesOfArea, UringFile } from './file.ts';
import { addRing, forgetRings, register, registeredRing } from './register.ts';
import { Ring, ringsOf } from './ring.ts';
import { KernelPages, ProgramPages, Rings } from './rings.ts';
import type { RingShape } from './rings.ts';

const PARAMS_SIZE = 120;
const powerOfTwo = (n: number): number => 2 ** Math.ceil(Math.log2(n));

/** How large the rings get for what the program asked for. */
export function shapeOf(sq: number, cq: number, setup: number): RingShape {
  const clamp = (setup & SETUP_CLAMP) !== 0;
  if (sq === 0) fail(EINVAL);
  if (sq > MAX_ENTRIES) sq = clamp ? MAX_ENTRIES : fail(EINVAL);
  const sqEntries = powerOfTwo(sq);
  let cqEntries = sqEntries * 2;
  if (setup & SETUP_CQSIZE) {
    if (cq === 0) fail(EINVAL);
    if (cq > MAX_CQ_ENTRIES) cq = clamp ? MAX_CQ_ENTRIES : fail(EINVAL);
    cqEntries = powerOfTwo(cq);
    if (cqEntries < sqEntries) fail(EINVAL);
  }
  return { setup, sqEntries, cqEntries };
}
export function ringMemory(kernel: Kernel, shape: RingShape): Rings {
  const sizes = Rings.sizes(shape);
  return new Rings(shape, new KernelPages(kernel, sizes.head, pagesOfArea), new KernelPages(kernel, sizes.entries, pagesOfArea));
}

/** kernel.io_uring_disabled, and the group that may use it anyway. */
function mayCreate(t: Task): boolean {
  const { ioUringDisabled, ioUringGroup } = t.kernel.settings;
  if (ioUringDisabled === 0) return true;
  if (ioUringDisabled === 2) return false;
  return t.cred.inGroup(ioUringGroup) || t.capable(CAP_SYS_ADMIN);
}

function checkSetup(flags: number): void {
  const has = (f: number): boolean => (flags & f) !== 0;
  if (flags & ~SETUP_ALL) fail(EINVAL);
  if (has(SETUP_SQ_AFF) && !has(SETUP_SQPOLL)) fail(EINVAL);
  if (has(SETUP_SQPOLL) && has(SETUP_COOP_TASKRUN | SETUP_TASKRUN_FLAG | SETUP_DEFER_TASKRUN)) fail(EINVAL);
  if (has(SETUP_TASKRUN_FLAG) && !has(SETUP_COOP_TASKRUN | SETUP_DEFER_TASKRUN)) fail(EINVAL);
  if (has(SETUP_DEFER_TASKRUN) && !has(SETUP_SINGLE_ISSUER)) fail(EINVAL);
  if (has(SETUP_REGISTERED_FD_ONLY) && !has(SETUP_NO_MMAP)) fail(EINVAL);
  if (has(SETUP_HYBRID_IOPOLL) && !has(SETUP_IOPOLL)) fail(EINVAL);
  if (has(SETUP_CQE_MIXED) && has(SETUP_CQE32)) fail(EINVAL);
}

function setup(t: Task, entries: number, at: number): number {
  const params = t.mem.read(at, PARAMS_SIZE);
  const r = new StructReader(params).at(4);
  const cq = r.u32();
  const flags = r.u32();
  const cpu = r.u32();
  const idle = r.u32();
  r.skip(4);
  const attach = r.i32();
  if (r.raw(12).some((v) => v !== 0)) fail(EINVAL);
  if (!mayCreate(t)) fail(EPERM);
  checkSetup(flags);
  if (flags & SETUP_SQ_AFF && cpu !== 0) fail(EINVAL);
  const shape = shapeOf(entries, cq, flags);
  if (flags & SETUP_ATTACH_WQ && !(t.files.get(attach) instanceof UringFile)) fail(EINVAL);

  const { kernel } = t;
  let rings: Rings;
  let users: [number, number] = [0, 0];
  if (flags & SETUP_NO_MMAP) {
    const sizes = Rings.sizes(shape);
    const v = new StructReader(params);
    users = [v.at(72).u64(), v.at(112).u64()];
    const area = (addr: number, size: number): ProgramPages => {
      if (addr === 0) fail(EFAULT);
      if (addr % PAGE_SIZE !== 0) fail(EINVAL);
      if (!t.space!.covers(addr, addr + Math.ceil(size / PAGE_SIZE) * PAGE_SIZE)) fail(EFAULT);
      return new ProgramPages(t.space!, addr, size);
    };
    rings = new Rings(shape, area(users[1], sizes.head), area(users[0], sizes.entries));
  } else {
    rings = ringMemory(kernel, shape);
  }
  const ring = new Ring(kernel, flags, rings);
  ring.idle = (idle || 1000) * 1e6;
  if (flags & SETUP_SINGLE_ISSUER && !(flags & SETUP_R_DISABLED)) ring.issuer = t;
  const file = new UringFile(kernel, ring);
  try {
    t.mem.write(at, new StructWriter(PARAMS_SIZE).raw(params).at(0).u32(shape.sqEntries).u32(shape.cqEntries).at(20).u32(FEATURES).at(40).raw(rings.offsets(...users)).bytes);
    if (flags & SETUP_REGISTERED_FD_ONLY) return addRing(t, file);
  } catch (e) {
    file.drop();
    throw e;
  }
  return t.files.install(file, true);
}

interface Waiting {
  /** Address and size of a signal mask. */
  mask: [addr: number, size: number];
  deadline: number;
  /** Until then it waits for all results that were asked for, afterwards one is enough. */
  gather: number;
}

/** What the last two arguments of io_uring_enter say. */
function waitArguments(t: Task, ring: Ring, flags: number, arg: number, size: number): Waiting {
  const { kernel } = t;
  if (!(flags & ENTER_EXT_ARG)) return { mask: [arg, size], deadline: Infinity, gather: 0 };
  const seconds = (r: StructReader): bigint => BigInt(r.i64()) * 1_000_000_000n + BigInt(r.i64());
  const until = (time: bigint): number => (flags & ENTER_ABS_TIMER ? findClock(t, ring.clock)!.when(time) : kernel.now() + Number(time));
  const gather = (micros: number): number => (micros === 0 ? 0 : kernel.now() + micros * 1000);
  if (flags & ENTER_EXT_ARG_REG) {
    const { region } = ring;
    if (size !== 64 || ring.setup & SETUP_IOPOLL) fail(EINVAL);
    if (!region?.forWaiting || arg % 8 !== 0 || arg < 0 || arg + 64 > region.memory.size) return fail(EFAULT);
    const r = new StructReader(region.memory.read(arg, 64));
    const time = seconds(r);
    const least = r.u32();
    const kind = r.u32();
    if (kind & ~1) fail(EINVAL);
    return { deadline: kind & 1 ? until(time) : Infinity, gather: gather(least), mask: [r.u64(), r.u32()] };
  }
  if (size !== 24) fail(EINVAL);
  const r = new StructReader(t.mem.read(arg, 24));
  const mask: [number, number] = [r.u64(), r.u32()];
  const least = r.u32();
  const time = r.u64();
  return { mask, gather: gather(least), deadline: time === 0 ? Infinity : until(seconds(new StructReader(t.mem.read(time, 16)))) };
}

function enter(t: Task, fd: number, count: number, least: number, flags: number, arg: number, size: number): Maybe<number> {
  if (flags & ~(ENTER_GETEVENTS | ENTER_SQ_WAKEUP | ENTER_SQ_WAIT | ENTER_EXT_ARG | ENTER_REGISTERED_RING | ENTER_ABS_TIMER | ENTER_EXT_ARG_REG | ENTER_NO_IOWAIT)) {
    fail(EINVAL);
  }
  const file = flags & ENTER_REGISTERED_RING ? (fd >= 0 && fd < 16 ? registeredRing(t, fd) : fail(EINVAL)) : t.files.get(fd);
  if (!(file instanceof UringFile)) return fail(EOPNOTSUPP);
  const { ring } = file;
  if (!ring.enabled) fail(EBADFD);
  let done = 0;
  if (ring.setup & SETUP_SQPOLL) {
    ring.watch(t);
    done = count;
  } else if (count > 0) {
    if (ring.issuer && ring.issuer !== t) fail(EEXIST);
    done = ring.submit(t, count);
    if (done !== count) return done;
  }
  if (!(flags & ENTER_GETEVENTS)) return done;
  file.hold();
  return (function* () {
    let result: number;
    try {
      result = yield* results(t, ring, least, flags, arg, size);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      result = -e.errno;
    } finally {
      file.drop();
    }
    return done > 0 ? done : result;
  })();
}

/** To wait for requests counts as waiting for input and output, if the program does not object. */
function* ringSleep(t: Task, ring: Ring, deadline: number, counts: boolean): Blocking<WakeReason> {
  const { kernel } = t;
  const one = counts && ring.active.size > 0 ? 1 : 0;
  kernel.ioWaits += one;
  try {
    return yield* t.sleep(ring.arrived, { deadline });
  } finally {
    kernel.ioWaits -= one;
  }
}

/** Wait until there are enough of them. */
function* results(t: Task, ring: Ring, least: number, flags: number, arg: number, size: number): Blocking<number> {
  if (ring.setup & SETUP_DEFER_TASKRUN && ring.issuer !== t) return -EEXIST;
  const w = waitArguments(t, ring, flags, arg, size);
  least = Math.min(least, ring.rings.shape.cqEntries);
  let gathering = w.gather !== 0;
  let first = true;
  let timersEnded = 0;
  for (;;) {
    ring.runWork();
    if (first) ({ timersEnded } = ring);
    ring.flush();
    const { ready } = ring.rings;
    if (ready >= least || ring.timersEnded !== timersEnded || (w.gather !== 0 && !gathering && ready > 0)) return 0;
    if (first && w.mask[0] !== 0) useMask(t, readMask(t, ...w.mask));
    first = false;
    const why = yield* ringSleep(t, ring, gathering ? w.gather : w.deadline, (flags & ENTER_NO_IOWAIT) === 0);
    if (why === 'signal') return ring.rings.ready > 0 ? 0 : -EINTR;
    if (why !== 'timeout') continue;
    if (!gathering || (w.deadline <= t.kernel.now() && ring.rings.ready === 0 && !ring.hasWork)) return ring.rings.ready > 0 ? 0 : -ETIME;
    gathering = false;
  }
}

export function leaveRings(t: Task): void {
  for (const ring of ringsOf(t)) ring.leave(t, [...t.process.tasks].every((o) => o === t));
  forgetRings(t);
}
export function dropRings(t: Task): void {
  for (const ring of ringsOf(t)) ring.drop(t);
  forgetRings(t);
}

export const uringCalls: Table = {
  io_uring_setup: (t, entries, params) => setup(t, entries >>> 0, params),
  io_uring_enter: (t, fd, count, least, flags, arg, size) => enter(t, fd | 0, count >>> 0, least >>> 0, flags >>> 0, arg, size),
  io_uring_register: (t, fd, op, arg, count) => register(t, fd | 0, op >>> 0, arg, count >>> 0),
};
