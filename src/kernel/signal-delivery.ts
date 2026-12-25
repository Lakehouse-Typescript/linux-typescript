/** Sending signals and acting on them, see signal(7), sigaction(2), sigreturn(2). */
import { StructReader, StructWriter } from '../lib/struct.ts';
import { CAP_KILL } from './cred.ts';
import { EINTR, Errno, RESTART_IF_ALLOWED, RESTART_UNLESS_HANDLED, RESTART_WITH_BLOCK } from './errno.ts';
import type { Kernel } from './kernel.ts';
import { SCOPE_SIGNAL } from './landlock.ts';
import { RLIMIT_SIGPENDING } from './limits.ts';
import { NR } from './nr.ts';
import {
  CLD_CONTINUED,
  CLD_STOPPED,
  defaultAction,
  encodeSigInfo,
  lowestSignal,
  SA_NOCLDSTOP,
  SA_NODEFER,
  SA_ONSTACK,
  SA_RESETHAND,
  SA_RESTART,
  SI_KERNEL,
  SI_TKILL,
  SI_USER,
  SIG_DFL,
  SIG_IGN,
  sigBit,
  SIGCHLD,
  SIGCONT,
  SIGINFO_SIZE,
  SIGKILL,
  SIGRTMIN,
  SIGSEGV,
  sigSet,
  SIGSTOP,
  STOP_SIGNALS,
  SYNCHRONOUS,
} from './signals.ts';
import type { SigAction, SigInfo } from './signals.ts';
import type { Process, Task } from './task.ts';
import { POLLIN } from './wait.ts';
import type { Blocking, Maybe } from './wait.ts';

export const SS_ONSTACK = 1;
export const SS_DISABLE = 2;
export const SS_AUTODISARM = 0x80000000;

// struct ucontext of riscv64: flags, link, stack, mask, then the registers at a 16-byte boundary.
const UC_STACK = 16;
const UC_MASK = 40;
const UC_REGS = 176;
const UC_FPREGS = UC_REGS + 256;
const UC_SIZE = UC_FPREGS + 528;
const FRAME_SIZE = SIGINFO_SIZE + UC_SIZE;

const CONTINUE = sigBit(SIGCONT);
const KILL = sigBit(SIGKILL);

export class Signals {
  private readonly kernel: Kernel;

  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }

  // -------------------------------------------------------------------------
  // Sending
  // -------------------------------------------------------------------------

  /** May `from` send `sig` to the process? See kill(2). */
  mayKill(from: Task, to: Process, sig: number): boolean {
    if (from.process === to) return true;
    const a = from.cred;
    const b = to.leader.cred;
    if (a.domain && !a.domain.reaches(b.domain, SCOPE_SIGNAL)) return false;
    if (a.euid === b.suid || a.euid === b.uid || a.uid === b.suid || a.uid === b.uid) return true;
    if (sig === SIGCONT && from.process.session === to.session) return true;
    return a.capable(CAP_KILL, b.userns);
  }

  userInfo(from: Task, sig: number, thread = false): SigInfo {
    return { signo: sig, code: thread ? SI_TKILL : SI_USER, pid: from.pid, uid: from.cred.uid };
  }

  /** The signal would do nothing, so it is not even queued. */
  private pointless(t: Task, info: SigInfo, forced: boolean): boolean {
    const { signo } = info;
    // A tracer sees all signals, and blocked ones may get a handler before they are unblocked.
    if (t.tracing && signo !== SIGKILL) return false;
    if (t.blocked & sigBit(signo)) return false;
    const { handler } = t.handlers.actions[signo]!;
    const p = t.process;
    if (p.isInit && !forced && handler === SIG_DFL) {
      // An init process only gets signals it has a handler for, except SIGKILL and SIGSTOP from outside.
      const outside = info.code === SI_KERNEL || (info.pid !== undefined && !this.insideOf(info.pid, p));
      if (!(outside && (signo === SIGKILL || signo === SIGSTOP)) || p.pid.ns.parent === null) return true;
    }
    if (handler === SIG_IGN) return true;
    return handler === SIG_DFL && /ignore|continue/.test(defaultAction(signo));
  }

  private insideOf(pid: number, init: Process): boolean {
    const sender = this.kernel.initPidns.numbers.get(pid);
    return sender === undefined || sender.in(init.pid.ns) !== 0;
  }

  /** Job control happens when a signal is sent, not when it is delivered. */
  private jobControl(p: Process, signo: number): void {
    if (signo === SIGCONT || signo === SIGKILL) {
      p.pending.drop(STOP_SIGNALS);
      for (const t of p.tasks) t.pending.drop(STOP_SIGNALS);
      if (p.stopped || !p.stopReported) {
        const wasStopped = p.stopped;
        p.stopped = false;
        p.stopReported = true;
        p.stopNews = false;
        if (signo === SIGCONT && wasStopped) {
          p.continueNews = true;
          this.tellParent(p, CLD_CONTINUED, SIGCONT);
        }
        p.continueQueue.wakeAll();
      }
    } else if (sigBit(signo) & STOP_SIGNALS) {
      p.pending.drop(CONTINUE);
      for (const t of p.tasks) t.pending.drop(CONTINUE);
    }
  }

  private tooMany(t: Task, info: SigInfo): boolean {
    if (info.signo < SIGRTMIN || info.code === SI_KERNEL) return false;
    return t.pending.count + t.process.pending.count >= t.limit(RLIMIT_SIGPENDING);
  }

  /** Signal for any thread of a process. Returns false if the queue is full. */
  sendToProcess(p: Process, info: SigInfo, forced = false): boolean {
    if (p.zombie || p.tasks.size === 0) return true;
    this.jobControl(p, info.signo);
    const main = p.leader.exited ? [...p.tasks][0]! : p.leader;
    if (this.pointless(main, info, forced)) {
      p.signalQueue.wakeAll(POLLIN);
      return true;
    }
    if (this.tooMany(main, info)) return false;
    if (!p.pending.add(info)) return true;
    this.announce(p, info.signo);
    return true;
  }

  private announce(p: Process, signo: number): void {
    p.signalQueue.wakeAll(POLLIN);
    if (signo === SIGKILL) return this.endNow(p.leader, signo);
    // One thread that does not block it is enough. The first thread is the usual choice.
    const bit = sigBit(signo);
    const able = [p.leader, ...p.tasks].filter((t) => !t.exited && !(t.blocked & bit));
    const free = able.filter((t) => this.notices(t));
    const pick = free.find((t) => t === this.kernel.scheduler.current) ?? free.find((t) => t.state !== 'blocked') ?? free[0] ?? able[0];
    if (pick) this.tell(pick, signo);
    for (const t of p.tasks) if (t.blocked & bit) t.signalQueue.wakeAll(POLLIN);
  }

  /** Signal for one thread. */
  sendToTask(t: Task, info: SigInfo, forced = false): boolean {
    if (t.exited) return true;
    this.jobControl(t.process, info.signo);
    if (this.pointless(t, info, forced)) return true;
    if (this.tooMany(t, info)) return false;
    if (!t.pending.add(info)) return true;
    t.signalQueue.wakeAll(POLLIN);
    if (info.signo === SIGKILL) this.endNow(t, SIGKILL);
    else if (!(t.blocked & sigBit(info.signo))) this.tell(t, info.signo);
    return true;
  }

  /** A thread that stopped, or has a signal to look at already, hears about the next one later. */
  private notices(t: Task): boolean {
    return t === this.kernel.scheduler.current || (!t.attention && t.state !== 'stopped' && t.state !== 'traced');
  }
  private tell(t: Task, signo: number): void {
    const ends = t.handlers.actions[signo]!.handler === SIG_DFL && defaultAction(signo) === 'terminate';
    if (ends && !t.tracing && this.notices(t)) this.endNow(t, signo);
    else this.poke(t, false);
  }
  /** Nothing can come between such a signal and the end, not even a wait that signals do not interrupt. */
  private endNow(t: Task, signo: number): void {
    this.kernel.processes.exitGroup(t, signo);
    for (const o of t.process.tasks) this.poke(o, true);
  }

  /** For the kernel's own reasons, nothing can prevent it. */
  killNow(p: Process): void {
    this.sendToProcess(p, { signo: SIGKILL, code: SI_KERNEL }, true);
  }

  sendToGroup(members: Iterable<Process>, info: SigInfo): void {
    for (const p of [...members]) this.sendToProcess(p, { ...info });
  }

  private poke(t: Task, kill: boolean): void {
    t.attention = true;
    if (kill) {
      t.process.continueQueue.wakeAll();
      t.tracing?.release();
      if (t.cgroup.parked.delete(t)) this.kernel.scheduler.unpark(t);
    }
    t.wake('signal');
    if (t === this.kernel.scheduler.current) this.kernel.interruptUser();
  }

  /** The thread's own instruction failed. Blocking or ignoring does not help, the default action is taken then. */
  force(t: Task, info: SigInfo): void {
    const action = t.handlers.actions[info.signo]!;
    const bit = sigBit(info.signo);
    if (action.handler === SIG_IGN || t.blocked & bit) {
      action.handler = SIG_DFL;
      t.blocked &= ~bit;
    }
    t.pending.add(info);
    t.attention = true;
  }

  // -------------------------------------------------------------------------
  // Delivery, just before the thread returns to user mode
  // -------------------------------------------------------------------------

  /** Take the next signal that is not blocked. */
  private next(t: Task): SigInfo | null {
    const p = t.process;
    for (const queue of [t.pending, p.pending]) {
      const ready = queue.set & ~t.blocked;
      if (ready === 0n) continue;
      if (ready & KILL) return queue.take(SIGKILL);
      const sync = ready & SYNCHRONOUS;
      return queue.take(lowestSignal(sync !== 0n ? sync : ready));
    }
    return null;
  }

  /** Do everything that has to happen before user code runs again. */
  work(t: Task): Maybe<void> {
    t.attention = false;
    const p = t.process;
    if (!t.interrupted && !t.burdened && !p.stopped && p.stopReported && !p.exiting && !p.dump && !t.killedByExec && !t.tracing?.wantsStop) {
      return this.finishCall(t);
    }
    return this.slowWork(t);
  }

  private *slowWork(t: Task): Blocking<void> {
    const p = t.process;
    for (;;) {
      if (t.killedByExec && !p.exiting) return yield* this.kernel.processes.exitThread(t, 0);
      if (p.exiting) return yield* this.kernel.processes.exitThread(t, p.exitStatus);
      if (p.dump && p.dump.by !== t) {
        p.dump.queue.wakeAll();
        yield* t.park('stopped', p.continueQueue, () => p.exiting);
        continue;
      }
      if (t.burdened) {
        t.burdened = false;
        yield* t.cgroup.settle(t);
        continue;
      }
      if (t.tracing?.wantsStop) {
        yield* t.tracing.requestedStop(t);
        continue;
      }
      if ((p.stopped || !p.stopReported) && t.tracing?.passedStop !== p.stopCount) {
        yield* this.stopHere(t);
        continue;
      }
      let info = this.next(t);
      if (!info) return this.finishCall(t);
      info.onDequeue?.(info);
      let forced = false;
      if (t.tracing && info.signo !== SIGKILL) {
        const changed: SigInfo | null = yield* t.tracing.signalStop(t, info);
        if (!changed) continue;
        info = changed;
        if (t.blocked & sigBit(info.signo)) {
          this.sendToTask(t, info);
          continue;
        }
        forced = true;
      }
      const { signo } = info;
      const action = t.handlers.actions[signo]!;
      if (action.handler === SIG_IGN) continue;
      if (action.handler !== SIG_DFL && signo !== SIGKILL && signo !== SIGSTOP) {
        if (this.enterHandler(t, info, action)) continue;
        // No room for the frame.
        this.force(t, { signo: SIGSEGV, code: SI_KERNEL });
        if (signo === SIGSEGV) t.handlers.actions[SIGSEGV]!.handler = SIG_DFL;
        continue;
      }
      const what = defaultAction(signo);
      if (what === 'ignore' || what === 'continue') continue;
      if (p.isInit && signo !== SIGKILL && info.code !== SI_KERNEL && !forced) continue;
      if (what === 'stop') {
        if (signo !== SIGSTOP && this.kernel.processes.isOrphaned(p.group)) continue;
        this.beginStop(p, signo);
        continue;
      }
      let status = signo;
      if (what === 'core' && (yield* this.kernel.processes.dumpCore(t, info))) status |= 0x80;
      this.kernel.processes.exitGroup(t, status);
    }
  }

  /** All threads have to stop. */
  beginStop(p: Process, signo: number): void {
    p.stopReported = false;
    p.stopCount++;
    p.stopSignal = signo;
    p.continueNews = false;
    for (const t of p.tasks) this.poke(t, false);
  }

  /** Wait until the other threads stand still, for a core dump. */
  *quiet(t: Task): Blocking<void> {
    const p = t.process;
    const moving = (): Task[] => [...p.tasks].filter((o) => o !== t && !o.exited && o.state !== 'stopped' && o.state !== 'traced');
    for (const o of moving()) this.poke(o, false);
    while (moving().length > 0 && !t.dying) yield* t.sleep(p.dump!.queue, { killable: true });
  }

  /** Stop this thread until the process continues. The last one to stop tells the parent. */
  *stopHere(t: Task): Blocking<void> {
    const p = t.process;
    if (!p.stopReported && [...p.tasks].every((o) => o === t || o.exited || o.state === 'stopped' || o.state === 'traced')) {
      p.stopReported = true;
      p.stopped = true;
      p.stopNews = true;
      this.tellParent(p, CLD_STOPPED, p.stopSignal);
    }
    if (t.tracing) return yield* t.tracing.groupStop(t);
    yield* t.park('stopped', p.continueQueue, () => (!p.stopped && p.stopReported) || t.dying);
  }

  tellParent(p: Process, code: number, status: number): void {
    const { parent } = p;
    if (!parent) return;
    const action = parent.leader.handlers.actions[SIGCHLD]!;
    if (!(action.flags & SA_NOCLDSTOP)) {
      const u = p.usage();
      this.sendToProcess(parent, {
        signo: SIGCHLD,
        code,
        pid: p.pid.global,
        uid: p.leader.cred.uid,
        status,
        utime: Math.floor(u.utime / 1e7),
        stime: Math.floor(u.stime / 1e7),
      });
    }
    parent.childQueue.wakeAll();
  }

  /** The result of an interrupted system call, when no handler ran. */
  private finishCall(t: Task): void {
    if (t.syscallNr >= 0) {
      const r = t.x(10);
      if (r === -RESTART_IF_ALLOWED || r === -RESTART_UNLESS_HANDLED) this.rewind(t);
      else if (r === -RESTART_WITH_BLOCK) {
        t.setX(10, t.syscallArg0);
        t.setX(17, NR.restart_syscall);
        t.pc -= 4;
      }
      t.syscallNr = -1;
    }
    if (t.restoreMask !== null) {
      const mask = t.restoreMask;
      t.restoreMask = null;
      t.setBlocked(mask);
    }
  }

  private rewind(t: Task): void {
    t.setX(10, t.syscallArg0);
    t.pc -= 4;
  }

  /** Make the thread run its handler. False when the frame cannot be written. */
  private enterHandler(t: Task, info: SigInfo, action: SigAction): boolean {
    if (t.syscallNr >= 0) {
      const r = t.x(10);
      if (r === -RESTART_IF_ALLOWED && action.flags & SA_RESTART) this.rewind(t);
      else if (r === -RESTART_IF_ALLOWED || r === -RESTART_UNLESS_HANDLED || r === -RESTART_WITH_BLOCK) t.setX(10, -EINTR);
      t.syscallNr = -1;
    }
    const alt = t.altStack;
    const sp = t.x(2);
    const onAlt = this.onAltStack(t, sp);
    let top = sp;
    if (action.flags & SA_ONSTACK && !onAlt && !(alt.flags & SS_DISABLE)) top = alt.sp + alt.size;
    const frame = Math.floor((top - FRAME_SIZE) / 16) * 16;
    // Running over the end of the alternate stack must not go unnoticed.
    if (onAlt && !(alt.flags & SS_AUTODISARM) && frame < alt.sp) return false;

    const w = new StructWriter(FRAME_SIZE);
    w.raw(encodeSigInfo(this.kernel.processes.translateInfo(t, info)));
    const uc = SIGINFO_SIZE;
    w.at(uc + UC_STACK).u64(alt.sp).u32((alt.flags & SS_AUTODISARM) | this.altState(t, sp)).skip(4).u64(alt.size);
    w.at(uc + UC_MASK).u64(t.restoreMask ?? t.blocked);
    w.at(uc + UC_REGS).u64(t.pcBig);
    for (let i = 1; i < 32; i++) w.u64(t.xBig(i));
    w.at(uc + UC_FPREGS);
    for (let i = 0; i < 32; i++) w.u64(t.fBig(i));
    w.u32(t.fcsr);
    try {
      t.mem.write(frame, w.bytes);
    } catch (e) {
      if (e instanceof Errno) return false;
      throw e;
    }
    t.restoreMask = null;
    if (alt.flags & SS_AUTODISARM) t.altStack = { sp: 0, size: 0, flags: SS_DISABLE };
    t.setX(1, this.kernel.vdso.addressOf(t.space!, 'rt_sigreturn'));
    t.setX(2, frame);
    t.setX(10, info.signo);
    t.setX(11, frame);
    t.setX(12, frame + SIGINFO_SIZE);
    t.pc = action.handler;
    let mask = t.blocked | action.mask;
    if (!(action.flags & SA_NODEFER)) mask |= sigBit(info.signo);
    if (action.flags & SA_RESETHAND) action.handler = SIG_DFL;
    t.setBlocked(mask);
    t.tracing?.handlerEntered(t);
    return true;
  }

  onAltStack(t: Task, sp: number): boolean {
    const alt = t.altStack;
    return !(alt.flags & SS_DISABLE) && !(alt.flags & SS_AUTODISARM) && sp > alt.sp && sp <= alt.sp + alt.size;
  }
  altState(t: Task, sp: number): number {
    return t.altStack.flags & SS_DISABLE ? SS_DISABLE : this.onAltStack(t, sp) ? SS_ONSTACK : 0;
  }

  /** rt_sigreturn(2): the handler is done, put everything back. */
  leaveHandler(t: Task): number {
    const frame = t.x(2);
    let r: StructReader;
    try {
      if (frame % 16 !== 0) throw new Errno(EINTR);
      r = new StructReader(t.mem.read(frame + SIGINFO_SIZE, UC_SIZE));
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      this.force(t, { signo: SIGSEGV, code: SI_KERNEL });
      return 0;
    }
    const sp = r.at(UC_STACK).u64();
    const flags = r.u32();
    r.skip(4);
    const size = r.u64();
    const mask = r.at(UC_MASK).big();
    r.at(UC_REGS);
    const pc = r.i64();
    const regs: bigint[] = [0n];
    for (let i = 1; i < 32; i++) regs.push(r.big());
    for (let i = 1; i < 32; i++) t.setX(i, regs[i]!);
    r.at(UC_FPREGS);
    for (let i = 0; i < 32; i++) t.setF(i, r.big());
    t.fcsr = r.u32();
    t.pc = pc;
    t.syscallNr = -1;
    if (!this.onAltStack(t, t.x(2))) {
      t.altStack = flags & SS_DISABLE ? { sp: 0, size: 0, flags: SS_DISABLE } : { sp, size, flags: flags & SS_AUTODISARM };
    }
    t.setBlocked(mask);
    return t.x(10);
  }
}

export const JOB_SIGNALS = sigSet(SIGCONT) | STOP_SIGNALS;
