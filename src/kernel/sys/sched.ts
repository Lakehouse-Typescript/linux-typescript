/** Scheduling parameters, see sched(7). */
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { CAP_SYS_NICE } from '../cred.ts';
import { E2BIG, EACCES, EINVAL, EPERM, ESRCH, fail } from '../errno.ts';
import { RLIMIT_NICE, RLIMIT_RTPRIO } from '../limits.ts';
import { RR_SLICE, FAIR_SLICE, Scheduler } from '../scheduler.ts';
import { SCHED_BATCH, SCHED_DEADLINE, SCHED_FIFO, SCHED_IDLE, SCHED_OTHER, SCHED_RR } from '../task.ts';
import type { Process, Task } from '../task.ts';
import { writeTime } from './common.ts';
import type { Table } from './common.ts';

const RESET_ON_FORK = 0x40000000;
const FLAG_RESET = 1;
const FLAG_KEEP_POLICY = 8;
const FLAG_KEEP_PARAMS = 16;
const FLAGS_ALL = 0x7f;

function taskArg(t: Task, pid: number): Task {
  if (pid < 0) fail(EINVAL);
  return pid === 0 ? t : t.kernel.processes.task(t, pid);
}
/** May `t` change how `target` is scheduled? */
function mayChange(t: Task, target: Task): boolean {
  const { euid } = t.cred;
  return euid === target.cred.uid || euid === target.cred.euid || t.capable(CAP_SYS_NICE, target.cred.userns);
}
const mayNice = (t: Task, nice: number): boolean => 20 - nice <= t.limit(RLIMIT_NICE) || t.capable(CAP_SYS_NICE);

interface Attributes {
  policy: number;
  resetOnFork: boolean;
  nice: number;
  priority: number;
  deadline?: { runtime: number; deadline: number; period: number; flags: number };
}

function setPolicy(t: Task, target: Task, a: Attributes): number {
  const { policy, priority } = a;
  const realtime = policy === SCHED_FIFO || policy === SCHED_RR;
  if (![SCHED_OTHER, SCHED_FIFO, SCHED_RR, SCHED_BATCH, SCHED_IDLE, SCHED_DEADLINE].includes(policy)) fail(EINVAL);
  if (priority < 0 || priority > 99 || realtime !== (priority !== 0)) fail(EINVAL);
  if (policy === SCHED_DEADLINE) {
    const d = a.deadline ?? fail(EINVAL);
    const period = d.period || d.deadline;
    if (d.runtime < 1024 || d.runtime > d.deadline || d.deadline > period) fail(EINVAL);
  }
  if (!t.capable(CAP_SYS_NICE)) {
    if (realtime) {
      const limit = target.limit(RLIMIT_RTPRIO);
      if (policy !== target.policy && limit === 0) fail(EPERM);
      if (priority > target.rtPriority && priority > limit) fail(EPERM);
    }
    if (policy === SCHED_DEADLINE) fail(EPERM);
    if (!realtime && a.nice < target.nice && !mayNice(target, a.nice)) fail(EPERM);
    if (target.policy === SCHED_IDLE && policy !== SCHED_IDLE && !mayNice(target, target.nice)) fail(EPERM);
    if (!mayChange(t, target)) fail(EPERM);
    if (target.resetOnFork && !a.resetOnFork) fail(EPERM);
  }
  t.kernel.scheduler.change(target, () => {
    target.policy = policy;
    target.rtPriority = priority;
    target.resetOnFork = a.resetOnFork;
    if (!realtime && policy !== SCHED_DEADLINE) target.nice = a.nice;
    if (a.deadline) {
      const { runtime, deadline, period, flags } = a.deadline;
      target.deadline = { runtime, deadline, period: period || deadline, flags, left: runtime, due: 0 };
    }
  });
  t.kernel.futexes.passOn(target);
  return 0;
}

function setScheduler(t: Task, pid: number, policy: number | null, param: number): number {
  if (param === 0 || pid < 0) fail(EINVAL);
  const priority = t.mem.readI32(param);
  const target = taskArg(t, pid);
  const reset = policy === null ? target.resetOnFork : (policy & RESET_ON_FORK) !== 0;
  const kind = policy === null ? target.policy : policy & ~RESET_ON_FORK;
  if (kind === SCHED_DEADLINE && policy !== null) fail(EINVAL);
  return setPolicy(t, target, { policy: kind, resetOnFork: reset, nice: target.nice, priority });
}

function setAttr(t: Task, pid: number, addr: number, flags: number): number {
  if (addr === 0 || pid < 0 || flags !== 0) fail(EINVAL);
  let size = t.mem.readU32(addr);
  if (size === 0) size = 48;
  const tooBig = (): never => {
    t.mem.writeU32(addr, 56);
    return fail(E2BIG);
  };
  if (size < 48 || size > 4096) tooBig();
  const raw = t.mem.read(addr, size);
  for (let i = 56; i < size; i++) if (raw[i] !== 0) tooBig();
  const r = new StructReader(raw).at(4);
  let policy = r.i32();
  const bits = r.u64();
  let nice = r.i32();
  let priority = r.u32();
  const [runtime, deadline, period] = [r.u64(), r.u64(), r.u64()];
  if (bits > FLAGS_ALL) fail(EINVAL);
  const target = taskArg(t, pid);
  if (bits & FLAG_KEEP_POLICY) ({ policy } = target);
  else if (policy < 0) fail(EINVAL);
  if (bits & FLAG_KEEP_PARAMS) {
    ({ nice } = target);
    priority = target.rtPriority;
  }
  nice = Math.max(-20, Math.min(19, nice));
  return setPolicy(t, target, {
    policy, resetOnFork: (bits & FLAG_RESET) !== 0, nice, priority,
    ...(policy === SCHED_DEADLINE ? { deadline: { runtime, deadline, period, flags: bits } } : {}),
  });
}

// ---- nice

function* priorityTargets(t: Task, which: number, who: number): Generator<Task> {
  const { processes } = t.kernel;
  const threads = function* (list: Iterable<Process>): Generator<Task> {
    for (const p of list) yield* p.tasks;
  };
  if (which === 0) {
    const one = who === 0 ? t : t.pidRef.ns.numbers.get(who)?.task;
    if (one) yield one;
  } else if (which === 1) {
    const group = who === 0 ? t.process.group : t.pidRef.ns.numbers.get(who);
    if (group) yield* threads(group.group);
  } else {
    const uid = who === 0 ? t.cred.uid : t.cred.userns.uidToHost(who);
    if (uid < 0) return;
    for (const o of threads(processes.all(t.pidRef.ns))) if (o.cred.uid === uid) yield o;
  }
}

function setPriority(t: Task, which: number, who: number, nice: number): number {
  if (which < 0 || which > 2) fail(EINVAL);
  nice = Math.max(-20, Math.min(19, nice));
  let error = ESRCH;
  for (const target of [...priorityTargets(t, which, who)]) {
    if (!mayChange(t, target)) {
      error = EPERM;
      continue;
    }
    if (nice < target.nice && !(20 - nice <= target.limit(RLIMIT_NICE) || t.capable(CAP_SYS_NICE))) {
      error = EACCES;
      continue;
    }
    if (error === ESRCH) error = 0;
    t.kernel.scheduler.change(target, () => (target.nice = nice));
    t.kernel.futexes.passOn(target);
  }
  return error === 0 ? 0 : fail(error);
}

// ---- I/O priorities

function ioTargets(t: Task, which: number, who: number): Task[] {
  if (which < 1 || which > 3) fail(EINVAL);
  const list = [...priorityTargets(t, which - 1, who)];
  return list.length > 0 ? list : fail(ESRCH);
}

/** Whether a thread may work with this priority for input and output. */
export function checkIoPriority(t: Task, value: number): void {
  const kind = value >> 13;
  const data = value & 0x1fff;
  if (kind < 0 || kind > 3) fail(EINVAL);
  if (kind === 1 && !t.capable(CAP_SYS_NICE) && !t.capable(21)) fail(EPERM);
  if (kind === 0 && (data & 7) !== 0) fail(EINVAL);
}

export const schedCalls: Table = {
  sched_yield: (t) => {
    t.kernel.scheduler.yield(t);
    return 0;
  },
  sched_setscheduler: (t, pid, policy, param) => ((policy | 0) < 0 ? fail(EINVAL) : setScheduler(t, pid | 0, policy | 0, param)),
  sched_setparam: (t, pid, param) => setScheduler(t, pid | 0, null, param),
  sched_getscheduler: (t, pid) => {
    const target = taskArg(t, pid | 0);
    return target.policy | (target.resetOnFork ? RESET_ON_FORK : 0);
  },
  sched_getparam: (t, pid, param) => {
    if (param === 0) fail(EINVAL);
    const target = taskArg(t, pid | 0);
    t.mem.writeU32(param, Scheduler.isRealtime(target) ? target.rtPriority : 0);
    return 0;
  },
  sched_setattr: (t, pid, attr, flags) => setAttr(t, pid | 0, attr, flags),
  sched_getattr: (t, pid, attr, size, flags) => {
    size >>>= 0;
    if (attr === 0 || (pid | 0) < 0 || size < 48 || size > 4096 || flags !== 0) fail(EINVAL);
    const o = taskArg(t, pid | 0);
    const deadline = o.policy === SCHED_DEADLINE;
    const w = new StructWriter(56).u32(Math.min(size, 56)).u32(o.policy).u64(o.resetOnFork ? FLAG_RESET : 0);
    w.u32(Scheduler.isRealtime(o) || deadline ? 0 : o.nice).u32(Scheduler.isRealtime(o) ? o.rtPriority : 0);
    w.u64(deadline ? o.deadline.runtime : 0).u64(deadline ? o.deadline.deadline : 0).u64(deadline ? o.deadline.period : 0).u32(0).u32(1024);
    t.mem.write(attr, w.bytes.subarray(0, Math.min(size, 56)));
    return 0;
  },
  sched_get_priority_max: (_t, policy) => (policy === SCHED_FIFO || policy === SCHED_RR ? 99 : [0, 3, 5, 6, 7].includes(policy | 0) ? 0 : fail(EINVAL)),
  sched_get_priority_min: (_t, policy) => (policy === SCHED_FIFO || policy === SCHED_RR ? 1 : [0, 3, 5, 6, 7].includes(policy | 0) ? 0 : fail(EINVAL)),
  sched_rr_get_interval: (t, pid, out) => {
    const target = taskArg(t, pid | 0);
    const slice = target.policy === SCHED_RR ? RR_SLICE : target.policy === SCHED_FIFO ? 0 : FAIR_SLICE;
    writeTime(t.mem, out, BigInt(slice));
    return 0;
  },
  // There is exactly one CPU.
  sched_setaffinity: (t, pid, size, mask) => {
    const target = taskArg(t, pid | 0);
    if (!mayChange(t, target)) fail(EPERM);
    size = Math.min(size, 128);
    const first = size > 0 ? t.mem.read(mask, size)[0]! : 0;
    return first & 1 ? 0 : fail(EINVAL);
  },
  sched_getaffinity: (t, pid, size, mask) => {
    if (size < 8 || size % 8 !== 0) fail(EINVAL);
    taskArg(t, pid | 0);
    t.mem.write(mask, new StructWriter(8).u64(1).bytes);
    return 8;
  },
  getcpu: (t, cpu, node) => {
    if (cpu !== 0) t.mem.writeU32(cpu, 0);
    if (node !== 0) t.mem.writeU32(node, 0);
    return 0;
  },
  setpriority: (t, which, who, nice) => setPriority(t, which | 0, who | 0, nice | 0),
  getpriority: (t, which, who) => {
    which |= 0;
    if (which < 0 || which > 2) fail(EINVAL);
    let best = -1;
    for (const o of priorityTargets(t, which, who | 0)) best = Math.max(best, 20 - o.nice);
    return best < 0 ? fail(ESRCH) : best;
  },
  ioprio_set: (t, which, who, value) => {
    checkIoPriority(t, (value |= 0));
    for (const o of ioTargets(t, which | 0, who | 0)) {
      if (!mayChange(t, o)) fail(EPERM);
      o.ioPriority = value;
    }
    return 0;
  },
  ioprio_get: (t, which, who) => {
    // Lower numbers are more important, and a class of 0 means what the nice value says.
    const effective = (o: Task): number => o.ioPriority || (o.policy === SCHED_IDLE ? 3 << 13 : (2 << 13) | Math.floor((o.nice + 20) / 5));
    const list = ioTargets(t, which | 0, who | 0);
    return Math.min(...list.map((o) => ((which | 0) === 1 ? o.ioPriority || 0 : effective(o))));
  },
};

