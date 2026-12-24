/** Signals: sigaction(2), kill(2), sigtimedwait(2) and the like. */
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { EAGAIN, EINTR, EINVAL, ENOMEM, EPERM, ESRCH, fail, RESTART_UNLESS_HANDLED } from '../errno.ts';
import { SS_AUTODISARM, SS_DISABLE, SS_ONSTACK } from '../signal-delivery.ts';
import {
  decodeSigInfo, defaultAction, encodeSigInfo, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SA_RESTART, SA_SIGINFO, SI_TKILL, SIG_DFL, SIG_IGN,
  sigBit, SIGINFO_SIZE, SIGKILL, SIGMAX, SIGSTOP, lowestSignal, UNBLOCKABLE,
} from '../signals.ts';
import type { SigInfo, SigSet } from '../signals.ts';
import type { Process, Task } from '../task.ts';
import type { Blocking } from '../wait.ts';
import { deadlineAfter, readMask, readTime } from './common.ts';
import type { Table } from './common.ts';

const SA_KNOWN = SA_NOCLDSTOP | SA_NOCLDWAIT | SA_SIGINFO | SA_ONSTACK | SA_RESTART | SA_NODEFER | SA_RESETHAND;

function sigaction(t: Task, signo: number, next: number, old: number, size: number): number {
  if (size !== 8 || signo < 1 || signo > SIGMAX) fail(EINVAL);
  const change = next === 0 ? null : new StructReader(t.mem.read(next, 24));
  if (change && (signo === SIGKILL || signo === SIGSTOP)) fail(EINVAL);
  const now = t.handlers.actions[signo]!;
  const before = { ...now };
  if (change) {
    now.handler = change.u64();
    now.flags = Number(change.big() & 0xffffffffn) & SA_KNOWN;
    now.mask = change.big() & ~UNBLOCKABLE;
    // Signals that became pointless while they were pending are forgotten.
    if (now.handler === SIG_IGN || (now.handler === SIG_DFL && defaultAction(signo) === 'ignore')) {
      t.process.pending.drop(sigBit(signo));
      for (const o of t.process.tasks) o.pending.drop(sigBit(signo));
    }
  }
  if (old !== 0) t.mem.write(old, new StructWriter(24).u64(before.handler).u64(before.flags >>> 0).u64(before.mask).bytes);
  return 0;
}

function sigprocmask(t: Task, how: number, next: number, old: number, size: number): number {
  if (size !== 8) fail(EINVAL);
  const before = t.blocked;
  if (next !== 0) {
    const mask = t.mem.readBig(next);
    if (how === 0) t.setBlocked(before | mask);
    else if (how === 1) t.setBlocked(before & ~mask);
    else if (how === 2) t.setBlocked(mask);
    else fail(EINVAL);
  }
  if (old !== 0) t.mem.writeU64(old, before);
  return 0;
}

/** Send to every process that a pid argument of kill(2) means. */
function kill(t: Task, pid: number, signo: number): number {
  if (signo < 0 || signo > SIGMAX) fail(EINVAL);
  const { signals, processes } = t.kernel;
  if (pid === -0x80000000) fail(ESRCH);
  let targets: Process[];
  if (pid > 0) {
    // Numbers of threads work as well, they stand for their process.
    const id = t.pidRef.ns.numbers.get(pid);
    const p = id?.process ?? id?.task?.process ?? fail(ESRCH);
    if (!signals.mayKill(t, p, signo)) fail(EPERM);
    if (signo !== 0) signals.sendToProcess(p, signals.userInfo(t, signo));
    return 0;
  }
  if (pid === -1) {
    targets = [...processes.all(t.pidRef.ns)].filter((p) => p !== t.process && p.pid.in(t.pidRef.ns) !== 1);
  } else {
    const group = pid === 0 ? t.process.group : t.pidRef.ns.numbers.get(-pid);
    targets = group ? [...group.group].filter((p) => p.pid.in(t.pidRef.ns) !== 0) : [];
  }
  if (targets.length === 0) fail(ESRCH);
  const able = targets.filter((p) => signals.mayKill(t, p, signo));
  // A signal to everybody does not say that nobody could get it.
  if (able.length === 0) return pid === -1 ? 0 : fail(EPERM);
  if (signo !== 0) signals.sendToGroup(able, signals.userInfo(t, signo));
  return 0;
}

/** The number of any thread leads to its process. */
function processOf(t: Task, nr: number): Process | null {
  const pid = t.pidRef.ns.numbers.get(nr);
  return pid?.process ?? pid?.task?.process ?? null;
}

function killThread(t: Task, tgid: number | null, tid: number, signo: number, info: SigInfo | null): number {
  if (tid <= 0 || (tgid !== null && tgid <= 0) || signo < 0 || signo > SIGMAX) fail(EINVAL);
  const pid = t.pidRef.ns.numbers.get(tid) ?? fail(ESRCH);
  const target = pid.task ?? pid.process?.leader ?? fail(ESRCH);
  if (tgid !== null && target.process.pid.in(t.pidRef.ns) !== tgid) fail(ESRCH);
  const { signals } = t.kernel;
  if (!signals.mayKill(t, target.process, signo)) fail(EPERM);
  if (signo === 0) return 0;
  return signals.sendToTask(target, info ?? signals.userInfo(t, signo, true)) ? 0 : fail(EAGAIN);
}

/** siginfo given by a program. Only the kernel may use codes from 0 on, unless a process writes to itself. */
function givenInfo(t: Task, addr: number, signo: number, toSelf: boolean): SigInfo {
  const info = decodeSigInfo(t.mem.read(addr, SIGINFO_SIZE));
  if ((info.code >= 0 || info.code === SI_TKILL) && !toSelf) fail(EPERM);
  if (signo < 0 || signo > SIGMAX) fail(EINVAL);
  if (info.signo !== signo) new DataView(info.raw!.buffer, info.raw!.byteOffset).setInt32(0, signo, true);
  return { ...info, signo };
}

function takePending(t: Task, wanted: SigSet): SigInfo | null {
  for (const queue of [t.pending, t.process.pending]) {
    const hit = lowestSignal(queue.set & wanted);
    if (hit === 0) continue;
    const info = queue.take(hit);
    info.onDequeue?.(info);
    return info;
  }
  return null;
}

function* sigtimedwait(t: Task, set: number, infoAt: number, timeout: number, size: number): Blocking<number> {
  const wanted = readMask(t, set, size) & ~UNBLOCKABLE;
  const wait = timeout === 0 ? null : readTime(t.mem, timeout);
  const deadline = wait === null ? Infinity : deadlineAfter(t, wait);
  let info = takePending(t, wanted);
  if (!info && wait !== 0n) {
    // While waiting, the wanted signals must not go to a handler.
    const before = t.blocked;
    const { signalQueue } = t.process;
    for (;;) {
      // Unblocked ones wake the thread like any other signal, so look at them first.
      t.blocked = before | wanted;
      const why = yield* t.sleep([t.signalQueue, signalQueue], { deadline });
      t.blocked = before;
      info = takePending(t, wanted);
      if (info || why === 'timeout') break;
      if (why === 'signal' || t.interrupted) {
        t.attention = true;
        return -EINTR;
      }
    }
    if (t.interrupted) t.attention = true;
  }
  if (!info) return -EAGAIN;
  if (infoAt !== 0) t.mem.write(infoAt, encodeSigInfo(t.kernel.processes.translateInfo(t, info)));
  return info.signo;
}

function sigaltstack(t: Task, next: number, old: number): number {
  const { signals } = t.kernel;
  const sp = t.x(2);
  const before = { ...t.altStack };
  const state = signals.altState(t, sp);
  if (next !== 0) {
    const r = new StructReader(t.mem.read(next, 24));
    const at = r.u64();
    const flags = r.u32();
    r.skip(4);
    const size = r.u64();
    if (signals.onAltStack(t, sp)) fail(EPERM);
    const mode = flags & ~SS_AUTODISARM;
    if (mode !== 0 && mode !== SS_ONSTACK && mode !== SS_DISABLE) fail(EINVAL);
    if (mode === SS_DISABLE) t.altStack = { sp: 0, size: 0, flags: SS_DISABLE };
    else {
      if (size < 2048) fail(ENOMEM);
      t.altStack = { sp: at, size, flags: flags & SS_AUTODISARM };
    }
  }
  if (old !== 0) {
    const w = new StructWriter(24).u64(before.sp).u32((state | (before.flags & SS_AUTODISARM)) >>> 0).skip(4).u64(before.size);
    t.mem.write(old, w.bytes);
  }
  return 0;
}

export const signalCalls: Table = {
  rt_sigaction: (t, signo, next, old, size) => sigaction(t, signo | 0, next, old, size),
  rt_sigprocmask: (t, how, next, old, size) => sigprocmask(t, how | 0, next, old, size),
  rt_sigpending: (t, set, size) => {
    if (size > 8) fail(EINVAL);
    const w = new StructWriter(8).u64((t.pending.set | t.process.pending.set) & t.blocked);
    t.mem.write(set, w.bytes.subarray(0, size));
    return 0;
  },
  rt_sigsuspend: (t, set, size) => {
    const mask = readMask(t, set, size);
    return (function* () {
      t.restoreMask ??= t.blocked;
      t.setBlocked(mask);
      while (!t.interrupted) yield* t.sleep([]);
      return -RESTART_UNLESS_HANDLED;
    })();
  },
  rt_sigtimedwait: (t, set, info, timeout, size) => sigtimedwait(t, set, info, timeout, size),
  rt_sigqueueinfo: (t, pid, signo, info) => {
    pid |= 0;
    const p = processOf(t, pid);
    const given = givenInfo(t, info, signo | 0, p === t.process);
    if (!p) return fail(ESRCH);
    const { signals } = t.kernel;
    if (!signals.mayKill(t, p, given.signo)) fail(EPERM);
    if (given.signo === 0) return 0;
    return signals.sendToProcess(p, given) ? 0 : fail(EAGAIN);
  },
  rt_tgsigqueueinfo: (t, tgid, tid, signo, info) => {
    if ((tid | 0) <= 0 || (tgid | 0) <= 0) fail(EINVAL);
    const target = t.pidRef.ns.numbers.get(tid | 0)?.task;
    return killThread(t, tgid | 0, tid | 0, signo | 0, givenInfo(t, info, signo | 0, target?.process === t.process));
  },
  rt_sigreturn: (t) => t.kernel.signals.leaveHandler(t),
  sigaltstack: (t, next, old) => sigaltstack(t, next, old),
  kill: (t, pid, signo) => kill(t, pid | 0, signo | 0),
  tkill: (t, tid, signo) => killThread(t, null, tid | 0, signo | 0, null),
  tgkill: (t, tgid, tid, signo) => killThread(t, tgid | 0, tid | 0, signo | 0, null),
  restart_syscall: (t) => {
    const again = t.resumeCall;
    t.resumeCall = null;
    return again ? again() : -EINTR;
  },
};

