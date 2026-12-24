/** Semaphore sets: semget(2), semop(2), semctl(2). */
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { E2BIG, EAGAIN, EFBIG, EIDRM, EINTR, EINVAL, ENOSPC, ERANGE, fail } from '../errno.ts';
import type { Pid } from '../pid.ts';
import { deadlineAfter, readTime } from '../sys/common.ts';
import type { Task } from '../task.ts';
import { WaitQueue } from '../wait.ts';
import type { Blocking, Maybe, WakeReason } from '../wait.ts';
import type { IpcNamespace } from './namespace.ts';
import { IPC_INFO, IPC_NOWAIT, IPC_RMID, IPC_SET, IPC_STAT, IpcObject, seconds, showPid } from './table.ts';

const SEM_UNDO = 0o10000;
/** SEMVMX and SEMAEM */
const MAX_VALUE = 32767;
const [GETPID, GETVAL, GETALL, GETNCNT, GETZCNT, SETVAL, SETALL, SEM_STAT, SEM_INFO, SEM_STAT_ANY] = [11, 12, 13, 14, 15, 16, 17, 18, 19, 20];

interface Operation {
  num: number;
  by: number;
  flags: number;
}
interface Waiter {
  ops: Operation[];
  undo: UndoList | null;
  pid: Pid;
  queue: WaitQueue;
  /** Set when somebody else finished the call for the waiter. */
  result: number | null;
  /** The operation it cannot do. */
  stuck: Operation;
}

/** What a process takes back when it ends. Threads and CLONE_SYSVSEM share one. */
export class UndoList {
  users = 1;
  readonly sets = new Set<SemSet>();
}

export class SemSet extends IpcObject {
  readonly values: Int32Array;
  readonly pids: (Pid | null)[];
  readonly waiters: Waiter[] = [];
  readonly adjust = new Map<UndoList, Int32Array>();
  operated = 0;

  constructor(t: Task, key: number, count: number, mode: number) {
    super(t, key, mode);
    this.values = new Int32Array(count);
    this.pids = new Array<Pid | null>(count).fill(null);
  }

  /** Do all operations or none. Returns 0, an error number, or the operation that has to wait. */
  attempt(ops: readonly Operation[], undo: UndoList | null, pid: Pid): number | Operation {
    const before = this.values.slice();
    const marks = undo ? (this.adjust.get(undo)?.slice() ?? new Int32Array(this.values.length)) : null;
    const giveUp = <T>(why: T): T => {
      this.values.set(before);
      return why;
    };
    for (const op of ops) {
      const next = this.values[op.num]! + op.by;
      if (op.by === 0 ? next !== 0 : next < 0) return giveUp(op.flags & IPC_NOWAIT ? EAGAIN : op);
      if (next > MAX_VALUE) return giveUp(ERANGE);
      if (op.flags & SEM_UNDO && marks) {
        const mark = marks[op.num]! - op.by;
        if (mark < -MAX_VALUE - 1 || mark > MAX_VALUE) return giveUp(ERANGE);
        marks[op.num] = mark;
      }
      this.values[op.num] = next;
    }
    for (const op of ops) this.pids[op.num] = pid;
    if (undo && ops.some((op) => op.flags & SEM_UNDO)) {
      this.adjust.set(undo, marks!);
      undo.sets.add(this);
    }
    return 0;
  }

  /** Values changed: finish the calls that can go on now, first come first served. */
  settle(now: number): void {
    for (let i = 0; i < this.waiters.length; ) {
      const w = this.waiters[i]!;
      const r = this.attempt(w.ops, w.undo, w.pid);
      if (typeof r !== 'number') {
        w.stuck = r;
        i++;
        continue;
      }
      this.waiters.splice(i, 1);
      w.result = r;
      w.queue.wakeAll();
      if (r !== 0) continue;
      this.operated = now;
      // It may have changed values that somebody earlier in line waits for.
      if (w.ops.some((op) => op.by !== 0)) i = 0;
    }
  }
  forgetMarks(num: number): void {
    for (const marks of this.adjust.values()) marks[num] = 0;
  }
  struct(t: Task): Uint8Array {
    return this.writePerm(t, new StructWriter(88)).u64(this.operated).u64(this.changed).u64(this.values.length).bytes;
  }
}

export function semget(t: Task, key: number, count: number, flags: number): number {
  const ns = t.ns.ipc;
  const [perSet, total, , sets] = ns.sem as [number, number, number, number];
  if (count < 0 || count > perSet) fail(EINVAL);
  const before = ns.sems.size;
  const id = ns.sems.open(
    t, key, flags, sets,
    () => {
      if (count === 0) fail(EINVAL);
      if (ns.semCount + count > total) fail(ENOSPC);
      return new SemSet(t, key, count, flags);
    },
    (s) => {
      if (count > s.values.length) fail(EINVAL);
    },
  );
  if (ns.sems.size > before) ns.semCount += count;
  return id;
}

export function semop(t: Task, id: number, opsAt: number, count: number, timeoutAt: number): Maybe<number> {
  if (count < 1 || id < 0) fail(EINVAL);
  if (count > t.ns.ipc.sem[2]!) fail(E2BIG);
  const r = new StructReader(t.mem.read(opsAt, count * 6));
  const ops: Operation[] = Array.from({ length: count }, () => ({ num: r.u16(), by: (r.u16() << 16) >> 16, flags: r.u16() }));
  const timeout = timeoutAt === 0 ? null : readTime(t.mem, timeoutAt);
  const set = t.ns.ipc.sems.get(id);
  if (ops.some((op) => op.num >= set.values.length)) fail(EFBIG);
  set.demand(t, ops.some((op) => op.by !== 0) ? 2 : 4);
  const undo = ops.some((op) => op.flags & SEM_UNDO) ? (t.semUndo ??= new UndoList()) : null;
  const { pid } = t.process;
  const first = set.attempt(ops, undo, pid);
  if (first === 0) {
    set.operated = seconds(t);
    if (ops.some((op) => op.by !== 0)) set.settle(set.operated);
    return 0;
  }
  if (typeof first === 'number') return fail(first);
  const waiter: Waiter = { ops, undo, pid, queue: new WaitQueue(), result: null, stuck: first };
  set.waiters.push(waiter);
  return wait(t, set, waiter, timeout === null ? Infinity : deadlineAfter(t, timeout));
}

function* wait(t: Task, set: SemSet, w: Waiter, deadline: number): Blocking<number> {
  let why: WakeReason = 'event';
  while (w.result === null && why === 'event') why = yield* t.sleep(w.queue, { deadline });
  if (w.result !== null) return -w.result;
  const i = set.waiters.indexOf(w);
  if (i >= 0) set.waiters.splice(i, 1);
  return why === 'signal' ? -EINTR : -EAGAIN;
}

/** The last thread that shares the list is gone. */
export function applyUndo(t: Task): void {
  const undo = t.semUndo;
  t.semUndo = null;
  if (!undo || --undo.users > 0) return;
  const now = seconds(t);
  for (const set of undo.sets) {
    const marks = set.adjust.get(undo);
    set.adjust.delete(undo);
    if (!marks || set.removed) continue;
    let changed = false;
    marks.forEach((by, num) => {
      if (by === 0) return;
      set.values[num] = Math.min(MAX_VALUE, Math.max(0, set.values[num]! + by));
      set.pids[num] = t.process.pid;
      changed = true;
    });
    if (!changed) continue;
    set.operated = now;
    set.settle(now);
  }
}

export function removeSet(ns: IpcNamespace, set: SemSet): void {
  ns.sems.remove(set);
  ns.semCount -= set.values.length;
  for (const w of set.waiters.splice(0)) {
    w.result = EIDRM;
    w.queue.wakeAll();
  }
}

export function semctl(t: Task, id: number, num: number, cmd: number, arg: number): number {
  const ns = t.ns.ipc;
  if (id < 0) fail(EINVAL);
  switch (cmd) {
    case IPC_INFO:
    case SEM_INFO: {
      const [perSet, total, perCall, sets] = ns.sem as [number, number, number, number];
      const info = cmd === SEM_INFO;
      const all = ns.sems.all();
      const w = new StructWriter(40).u32(total).u32(sets).u32(total).u32(total).u32(perSet).u32(perCall).u32(perCall);
      t.mem.write(arg, w.u32(info ? all.length : 20).u32(MAX_VALUE).u32(info ? all.reduce((n, s) => n + s.values.length, 0) : MAX_VALUE).bytes);
      return ns.sems.highest;
    }
    case IPC_STAT:
    case SEM_STAT:
    case SEM_STAT_ANY: {
      const set = cmd === IPC_STAT ? ns.sems.get(id) : ns.sems.at(id);
      if (cmd !== SEM_STAT_ANY) set.demand(t, 4);
      t.mem.write(arg, set.struct(t));
      return cmd === IPC_STAT ? 0 : set.id;
    }
    case IPC_SET: {
      const bytes = t.mem.read(arg, 88);
      const set = ns.sems.get(id);
      set.demandOwner(t);
      set.setPerm(t, bytes);
      return 0;
    }
    case IPC_RMID: {
      const set = ns.sems.get(id);
      set.demandOwner(t);
      removeSet(ns, set);
      return 0;
    }
    case GETALL: {
      const set = ns.sems.get(id);
      set.demand(t, 4);
      const w = new StructWriter(set.values.length * 2);
      for (const v of set.values) w.u16(v);
      t.mem.write(arg, w.bytes);
      return 0;
    }
    case SETALL: {
      const set = ns.sems.get(id);
      set.demand(t, 2);
      const r = new StructReader(t.mem.read(arg, set.values.length * 2));
      const next = Array.from(set.values, () => r.u16());
      if (next.some((v) => v > MAX_VALUE)) fail(ERANGE);
      next.forEach((v, i) => {
        set.values[i] = v;
        set.pids[i] = t.process.pid;
        set.forgetMarks(i);
      });
      set.changed = seconds(t);
      set.settle(set.changed);
      return 0;
    }
    case GETPID:
    case GETVAL:
    case GETNCNT:
    case GETZCNT:
    case SETVAL: {
      const set = ns.sems.get(id);
      if (cmd === SETVAL && ((arg | 0) < 0 || (arg | 0) > MAX_VALUE)) fail(ERANGE);
      if (num < 0 || num >= set.values.length) fail(EINVAL);
      set.demand(t, cmd === SETVAL ? 2 : 4);
      if (cmd === GETVAL) return set.values[num]!;
      if (cmd === GETPID) return showPid(t, set.pids[num]!);
      if (cmd !== SETVAL) return set.waiters.filter((w) => w.stuck.num === num && (w.stuck.by === 0) === (cmd === GETZCNT)).length;
      set.values[num] = arg | 0;
      set.pids[num] = t.process.pid;
      set.forgetMarks(num);
      set.changed = seconds(t);
      set.settle(set.changed);
      return 0;
    }
    default:
      return fail(EINVAL);
  }
}

export function semTable(t: Task): string {
  const p = (v: string | number, n: number): string => String(v).padStart(n);
  const u = t.cred.userns;
  return (
    '       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n' +
    t.ns.ipc.sems.all().map((s) =>
      `${p(s.key | 0, 10)} ${p(s.id, 10)}  ${p(s.mode.toString(8), 4)} ${p(s.values.length, 10)} ${p(u.showUid(s.uid), 5)} ${p(u.showGid(s.gid), 5)} ` +
      `${p(u.showUid(s.cuid), 5)} ${p(u.showGid(s.cgid), 5)} ${p(s.operated, 10)} ${p(s.changed, 10)}\n`).join('')
  );
}
