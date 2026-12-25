/** Watching and changing other threads, see ptrace(2). */
import { StructReader, StructWriter } from '../lib/struct.ts';
import { setUserDispatch } from './user-dispatch.ts';
import { CAP_SYS_PTRACE } from './cred.ts';
import { EINVAL, EIO, EPERM, ESRCH, fail } from './errno.ts';
import {
  CLD_TRAPPED, encodeSigInfo, decodeSigInfo, SA_NOCLDSTOP, SI_KERNEL, SI_USER, SIGCHLD, SIGKILL, SIGSTOP, SIGTRAP,
} from './signals.ts';
import type { SigInfo } from './signals.ts';
import type { Task } from './task.ts';
import { WaitQueue } from './wait.ts';
import type { Blocking } from './wait.ts';

const TRACEME = 0;
const PEEKTEXT = 1;
const PEEKDATA = 2;
const POKETEXT = 4;
const POKEDATA = 5;
const CONT = 7;
const KILL = 8;
const SINGLESTEP = 9;
const ATTACH = 16;
const DETACH = 17;
const SYSCALL = 24;
const SETOPTIONS = 0x4200;
const GETEVENTMSG = 0x4201;
const GETSIGINFO = 0x4202;
const SETSIGINFO = 0x4203;
const GETREGSET = 0x4204;
const SETREGSET = 0x4205;
const SEIZE = 0x4206;
const INTERRUPT = 0x4207;
const LISTEN = 0x4208;
const PEEKSIGINFO = 0x4209;
const GETSIGMASK = 0x420a;
const SETSIGMASK = 0x420b;
const GET_SYSCALL_INFO = 0x420e;
const SET_USER_DISPATCH = 0x4210;
const GET_USER_DISPATCH = 0x4211;

export const EVENT_FORK = 1;
export const EVENT_VFORK = 2;
export const EVENT_CLONE = 3;
const EVENT_EXEC = 4;
export const EVENT_VFORK_DONE = 5;
const EVENT_EXIT = 6;
const EVENT_SECCOMP = 7;
const EVENT_STOP = 128;
const O_TRACESYSGOOD = 1;
const O_EXITKILL = 1 << 20;
const O_ALL = 0xff | O_EXITKILL | (1 << 21);

const REGS_SIZE = 256;
const FPREGS_SIZE = 264;

/** May `t` look into `target`? See "Ptrace access mode checking" in ptrace(2). */
export function mayInspect(t: Task, target: Task, realIds = false): boolean {
  if (t.process === target.process) return true;
  const a = t.cred;
  const b = target.cred;
  if (a.domain && !a.domain.contains(b.domain)) return false;
  const uid = realIds ? a.uid : a.fsuid;
  const gid = realIds ? a.gid : a.fsgid;
  const same = uid === b.euid && uid === b.suid && uid === b.uid && gid === b.egid && gid === b.sgid && gid === b.gid;
  // A program that kept capabilities is out of reach for one that has fewer.
  const above = b.userns.isDescendantOf(a.userns) && (a.userns !== b.userns || (b.permitted & ~a.permitted) === 0n);
  return (same && above && target.space?.dumpable === 1) || t.capable(CAP_SYS_PTRACE, b.userns);
}

type SyscallWhere = 'none' | 'entry' | 'exit' | 'seccomp';

/** The state of a thread that is traced. */
export class Tracing {
  readonly tracer: Task;
  options = 0;
  readonly seized: boolean;
  /** What the tracer gets from wait(2), or null while the thread runs. */
  report: { status: number; info: SigInfo | null } | null = null;
  /** The tracer has not seen the report yet. */
  news = false;
  private readonly queue = new WaitQueue();
  private going = true;
  private listening = false;
  private message = 0;
  /** Signal that the tracer gave with its last request. */
  private inject = 0;
  /** How the thread was let go: until the next system call, for one instruction, ... */
  wantsSyscalls = false;
  singleStep = false;
  private where: SyscallWhere = 'none';
  private interrupted = false;
  /** Stop number of the process that the tracer let this thread out of. */
  passedStop = -1;
  private stopInfo: SigInfo | null = null;

  constructor(tracer: Task, seized: boolean) {
    this.tracer = tracer;
    this.seized = seized;
  }

  static attach(t: Task, tracer: Task, seized: boolean): Tracing {
    const tr = new Tracing(tracer, seized);
    t.tracing = tr;
    tracer.process.tracees.add(t);
    return tr;
  }
  private detach(t: Task): void {
    t.tracing = null;
    this.tracer.process.tracees.delete(t);
    this.report = null;
    this.going = true;
    this.queue.wakeAll();
    if (t.process.stopped) t.attention = true;
  }

  has(event: number): boolean {
    return (this.options & (1 << event)) !== 0;
  }
  get wantsStop(): boolean {
    return this.interrupted;
  }
  get wantsSyscallExit(): boolean {
    return this.wantsSyscalls;
  }
  get wantsSeccomp(): boolean {
    return this.has(EVENT_SECCOMP);
  }
  mayGainPrivileges(t: Task): boolean {
    return this.tracer.cred.capable(CAP_SYS_PTRACE, t.cred.userns);
  }

  /** A new thread that is traced from its first moment stops before it runs. */
  stopAtStart(t: Task): void {
    this.interrupted = true;
    t.attention = true;
  }

  // ---- stopping

  private *stop(t: Task, signo: number, event: number, info: SigInfo | null): Blocking<void> {
    if (t.dying) return;
    this.report = { status: (event << 16) | (signo << 8) | 0x7f, info };
    this.news = true;
    this.going = false;
    this.inject = 0;
    this.listening = false;
    const { process } = this.tracer;
    const action = process.leader.handlers.actions[SIGCHLD]!;
    if (!(action.flags & SA_NOCLDSTOP)) {
      t.kernel.signals.sendToProcess(process, { signo: SIGCHLD, code: CLD_TRAPPED, pid: t.tid, uid: t.cred.uid, status: signo });
    }
    process.childQueue.wakeAll();
    yield* t.park('traced', this.queue, () => this.going || t.dying);
    this.report = null;
  }
  /** SIGKILL, or the end of the process. */
  release(): void {
    this.queue.wakeAll();
  }

  *requestedStop(t: Task): Blocking<void> {
    this.interrupted = false;
    yield* this.stop(t, SIGTRAP, EVENT_STOP, { signo: SIGTRAP, code: (EVENT_STOP << 8) | SIGTRAP });
  }
  *signalStop(t: Task, info: SigInfo): Blocking<SigInfo | null> {
    this.stopInfo = info;
    yield* this.stop(t, info.signo, 0, info);
    if (t.dying || this.inject === 0) return null;
    const kept = this.stopInfo ?? info;
    if (this.inject === kept.signo) return kept;
    return { signo: this.inject, code: SI_USER, pid: this.tracer.pid, uid: this.tracer.cred.uid };
  }
  *groupStop(t: Task): Blocking<void> {
    const p = t.process;
    const stopNumber = p.stopCount;
    if (this.seized) yield* this.stop(t, p.stopSignal, EVENT_STOP, { signo: p.stopSignal, code: (EVENT_STOP << 8) | p.stopSignal });
    else yield* this.stop(t, p.stopSignal, 0, null);
    if (t.tracing !== this) return;
    if (this.listening) {
      this.listening = false;
      yield* t.park('stopped', p.continueQueue, () => !p.stopped || t.dying || this.interrupted);
      if (!t.dying) this.interrupted = true;
      return;
    }
    this.passedStop = stopNumber;
  }
  *syscallStop(t: Task, where: 'entry' | 'exit'): Blocking<void> {
    this.where = where;
    const signo = this.options & O_TRACESYSGOOD ? SIGTRAP | 0x80 : SIGTRAP;
    yield* this.stop(t, signo, 0, { signo: SIGTRAP, code: signo, pid: t.tid, uid: t.cred.uid });
    this.where = 'none';
    if (this.inject !== 0 && !t.dying) t.kernel.signals.sendToTask(t, { signo: this.inject, code: SI_USER, pid: this.tracer.pid, uid: this.tracer.cred.uid });
  }
  *event(t: Task, event: number, message: number): Blocking<void> {
    this.message = message;
    yield* this.stop(t, SIGTRAP, event, { signo: SIGTRAP, code: (event << 8) | SIGTRAP, pid: t.tid, uid: t.cred.uid });
  }
  *seccompStop(t: Task, data: number): Blocking<void> {
    this.where = 'seccomp';
    yield* this.event(t, EVENT_SECCOMP, data);
    this.where = 'none';
  }
  *exitStop(t: Task, status: number): Blocking<void> {
    if (!this.has(EVENT_EXIT) || t.dying) return;
    yield* this.event(t, EVENT_EXIT, status);
  }
  beforeExec(t: Task): void {
    this.message = t.pidRef.in(this.tracer.pidRef.ns);
  }
  *execStop(t: Task): Blocking<void> {
    if (this.has(EVENT_EXEC)) yield* this.event(t, EVENT_EXEC, this.message);
    else if (!this.seized) t.kernel.signals.sendToTask(t, { signo: SIGTRAP, code: SI_USER, pid: t.pid, uid: t.cred.uid });
  }

  handlerEntered(t: Task): void {
    if (this.singleStep) t.pending.add({ signo: SIGTRAP, code: SI_KERNEL });
  }
  stepped(): void {
    this.singleStep = false;
  }

  /** The tracer is gone. */
  tracerDied(t: Task): void {
    const kill = (this.options & O_EXITKILL) !== 0;
    this.detach(t);
    if (kill) t.kernel.signals.sendToProcess(t.process, { signo: SIGKILL, code: SI_KERNEL }, true);
  }
  threadGone(t: Task): void {
    if (t !== t.process.leader) {
      this.tracer.process.tracees.delete(t);
      this.tracer.process.endedTracees.push({ pid: t.pidRef, status: t.exitStatus, uid: t.cred.uid, tracer: this.tracer });
    }
    this.tracer.process.childQueue.wakeAll();
  }

  private go(signo: number): void {
    this.inject = signo;
    this.going = true;
    this.news = false;
    this.queue.wakeAll();
  }

  // ---- the system call

  static *request(t: Task, request: number, pid: number, addr: number, data: number): Blocking<number> {
    if (request === TRACEME) {
      const parent = t.process.parentTask ?? t.process.parent?.leader;
      if (t.tracing || !parent) fail(EPERM);
      Tracing.attach(t, parent!, false);
      return 0;
    }
    const target = t.pidRef.ns.numbers.get(pid)?.task ?? fail(ESRCH);
    if (request === ATTACH || request === SEIZE) {
      if (target.process === t.process || target.tracing || target.exited) fail(EPERM);
      if (!mayInspect(t, target, true)) fail(EPERM);
      if (request === SEIZE) {
        if (addr !== 0 || data & ~O_ALL) fail(EIO);
        Tracing.attach(target, t, true).options = data;
        t.kernel.processes.onEvent?.('ptrace', target, [t.tid, t.pid]);
        if (target.process.stopped) target.process.continueQueue.wakeAll();
        return 0;
      }
      Tracing.attach(target, t, false);
      t.kernel.processes.onEvent?.('ptrace', target, [t.tid, t.pid]);
      t.kernel.signals.sendToTask(target, { signo: SIGSTOP, code: SI_KERNEL }, true);
      return 0;
    }
    const tr = target.tracing;
    if (!tr || tr.tracer !== t) return fail(ESRCH);
    if (request === KILL) {
      t.kernel.signals.sendToTask(target, { signo: SIGKILL, code: SI_USER, pid: t.pid, uid: t.cred.uid }, true);
      return 0;
    }
    if (request === INTERRUPT) {
      if (!tr.seized) fail(EIO);
      if (tr.report) return 0;
      tr.interrupted = true;
      target.attention = true;
      target.wake('signal');
      target.process.continueQueue.wakeAll();
      return 0;
    }
    if (!tr.report || tr.going) return fail(ESRCH);
    const { mem } = t;
    const space = target.space ?? fail(ESRCH);
    switch (request) {
      case PEEKTEXT:
      case PEEKDATA: {
        const word = new Uint8Array(8);
        if (space.peek(addr, word) !== 8) fail(EIO);
        mem.write(data, word);
        return 0;
      }
      case POKETEXT:
      case POKEDATA: {
        const word = new StructWriter(8).u64(t.argBig(3)).bytes;
        return space.poke(addr, word) === 8 ? 0 : fail(EIO);
      }
      case CONT:
      case SYSCALL:
      case SINGLESTEP:
        if (data < 0 || data > 64) fail(EIO);
        tr.wantsSyscalls = request === SYSCALL;
        tr.singleStep = request === SINGLESTEP;
        tr.go(data);
        return 0;
      case DETACH: {
        if (data < 0 || data > 64) fail(EIO);
        tr.inject = data;
        tr.wantsSyscalls = tr.singleStep = false;
        tr.detach(target);
        t.kernel.processes.onEvent?.('ptrace', target, [0, 0]);
        return 0;
      }
      case LISTEN:
        if (!tr.seized || tr.report.status >>> 16 !== EVENT_STOP) fail(EIO);
        tr.listening = true;
        tr.go(0);
        return 0;
      case SETOPTIONS:
        if (data & ~O_ALL) fail(EINVAL);
        tr.options = data;
        return 0;
      case GETEVENTMSG:
        mem.writeU64(data, tr.message);
        return 0;
      case GETSIGINFO: {
        const info = tr.report.info ?? fail(EINVAL);
        mem.write(data, encodeSigInfo(t.kernel.processes.translateInfo(t, info)));
        return 0;
      }
      case SETSIGINFO:
        if (!tr.report.info) fail(EINVAL);
        tr.report.info = tr.stopInfo = decodeSigInfo(mem.read(data, 128));
        return 0;
      case GETREGSET:
      case SETREGSET: {
        const base = mem.readU64(data);
        const length = mem.readU64(data + 8);
        const size = addr === 1 ? REGS_SIZE : addr === 2 ? FPREGS_SIZE : fail(EINVAL);
        if (length % 8 !== 0) fail(EINVAL);
        const n = Math.min(length, size);
        if (request === GETREGSET) {
          mem.write(base, (addr === 1 ? readRegisters(target) : readFloatRegisters(target)).subarray(0, n));
        } else {
          const all = addr === 1 ? readRegisters(target) : readFloatRegisters(target);
          all.set(mem.read(base, n));
          if (addr === 1) writeRegisters(target, all);
          else writeFloatRegisters(target, all);
        }
        mem.writeU64(data + 8, n);
        return 0;
      }
      case PEEKSIGINFO: {
        const r = new StructReader(mem.read(addr, 16));
        const from = r.u64();
        const flags = r.u32();
        const max = r.i32();
        if (flags & ~1 || max < 0) fail(EINVAL);
        const queue = flags & 1 ? target.process.pending : target.pending;
        let n = 0;
        for (; n < max; n++) {
          const info = queue.peek(from + n);
          if (!info) break;
          mem.write(data + n * 128, encodeSigInfo(t.kernel.processes.translateInfo(t, info)));
        }
        return n;
      }
      case GETSIGMASK:
        if (addr !== 8) fail(EINVAL);
        mem.writeU64(data, target.restoreMask ?? target.blocked);
        return 0;
      case SETSIGMASK:
        if (addr !== 8) fail(EINVAL);
        target.setBlocked(mem.readBig(data));
        return 0;
      case GET_USER_DISPATCH: {
        if (addr !== 32) fail(EINVAL);
        const d = target.userDispatch;
        mem.write(data, new StructWriter(32).u64(d?.mode ?? 0).u64(d?.selector ?? 0).u64(d?.offset ?? 0).u64(d?.length ?? 0).bytes);
        return 0;
      }
      case SET_USER_DISPATCH: {
        if (addr !== 32) fail(EINVAL);
        const r = new StructReader(mem.read(data, 32));
        const [mode, selector, offset, length] = [r.u64(), r.u64(), r.u64(), r.u64()];
        return setUserDispatch(target, mode, offset, length, selector);
      }
      case GET_SYSCALL_INFO: {
        const w = new StructWriter(88);
        const op = tr.where === 'entry' ? 1 : tr.where === 'exit' ? 2 : tr.where === 'seccomp' ? 3 : 0;
        w.u8(op).skip(3).u32(0xc00000f3).u64(target.pcBig).u64(target.xBig(2));
        let size = 24;
        if (op === 1 || op === 3) {
          w.u64(target.syscallNr);
          for (let i = 0; i < 6; i++) w.u64(target.argBig(i));
          size = 80;
          if (op === 3) {
            w.u32(tr.message);
            size = 84;
          }
        } else if (op === 2) {
          const r = target.x(10);
          w.u64(r).u8(r < 0 && r >= -4095 ? 1 : 0);
          size = 33;
        }
        mem.write(data, w.bytes.subarray(0, Math.min(addr, size)));
        return size;
      }
      default:
        return fail(EIO);
    }
  }
}

/** struct user_regs_struct: pc, then x1 to x31. */
export function readRegisters(t: Task): Uint8Array {
  const w = new StructWriter(REGS_SIZE).u64(t.pcBig);
  for (let i = 1; i < 32; i++) w.u64(t.xBig(i));
  return w.bytes;
}
function writeRegisters(t: Task, b: Uint8Array): void {
  const r = new StructReader(b);
  t.pc = r.i64();
  for (let i = 1; i < 32; i++) t.setX(i, r.big());
}
export function readFloatRegisters(t: Task): Uint8Array {
  const w = new StructWriter(FPREGS_SIZE);
  for (let i = 0; i < 32; i++) w.u64(t.fBig(i));
  return w.u32(t.fcsr).bytes;
}
function writeFloatRegisters(t: Task, b: Uint8Array): void {
  const r = new StructReader(b);
  for (let i = 0; i < 32; i++) t.setF(i, r.big());
  t.fcsr = r.u32();
}
