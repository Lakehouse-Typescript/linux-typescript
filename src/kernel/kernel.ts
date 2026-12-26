import {
  EXIT_BREAK,
  EXIT_ECALL,
  EXIT_FAULT,
  EXIT_FUEL,
  EXIT_ILLEGAL,
  EXIT_STEP,
  PAGE_SIZE,
  STATE_FAULT_ADDR,
  STATE_FUEL,
} from '../cpu/layout.ts';
import type { MountNamespace } from '../fs/mount.ts';
import type { Access } from '../cpu/layout.ts';
import { createCpu } from '../cpu/cpu.ts';
import type { Cpu, CpuHost } from '../cpu/types.ts';
import type { Devices } from '../fs/devices.ts';
import type { FileOps } from '../fs/ops.ts';
import type { FileSystems } from '../fs/registry.ts';
import { getU64 } from '../lib/struct.ts';
import { redirect } from './user-dispatch.ts';
import { BUS_ADRERR, FAULT_LATER, FAULT_OOM, FAULT_WATCHED, SIGBUS as FAULT_BUS } from '../mm/address-space.ts';
import type { AddressSpace, Machine } from '../mm/address-space.ts';
import { PhysMem } from '../mm/phys.ts';
import { PageNeeded } from '../mm/watch.ts';
import type { LateStore, Patience, WatchedChange } from '../mm/watch.ts';
import { Accounting } from './acct.ts';
import type { Bpf } from './bpf/programs.ts';
import type { CgroupTree } from './cgroup.ts';
import { Keys } from './keys.ts';
import type { MqFsType } from './ipc/mqueue.ts';
import { Clock } from './clock.ts';
import type { TimeSource } from './clock.ts';
import type { UserNamespace } from './cred.ts';
import { EFAULT, EINTR, ENOSYS, Errno, fail } from './errno.ts';
import type { Futexes } from './futex.ts';
import type { PidNamespace } from './pid.ts';
import type { Outside } from './outside.ts';
import type { Processes } from './processes.ts';
import { Scheduler } from './scheduler.ts';
import type { KernelServices, Timer } from './services.ts';
import type { Settings } from './settings.ts';
import { Signals } from './signal-delivery.ts';
import {
  BUS_ADRALN,
  ILL_ILLOPC,
  SI_KERNEL,
  SIGBUS,
  SIGILL,
  SIGKILL,
  SIGSEGV,
  SIGTRAP,
  TRAP_BRKPT,
  TRAP_TRACE,
} from './signals.ts';
import type { SyscallHandler } from './syscall.ts';
import { AnswerNeeded, Talk } from './talk.ts';
import type { Question } from './talk.ts';
import type { Task } from './task.ts';
import { reportChanges } from './userfaultfd.ts';
import type { Userfault } from './userfaultfd.ts';
import type { Vdso } from './vdso.ts';
import { Changes, isBlocking, POLLIN, WaitQueue } from './wait.ts';
import type { Blocking, Maybe } from './wait.ts';

/** What the kernel needs from the program it is embedded in. */
export interface Host extends TimeSource {
  /** Run `fn` after the host had a chance to handle its own events. */
  soon(fn: () => void): void;
  /** Run `fn` after some milliseconds. Returns a way to cancel. */
  later(ms: number, fn: () => void): () => void;
  random(length: number): Uint8Array;
  log(line: string): void;
}

export interface KernelOptions {
  host: Host;
  /** Size of the machine's memory. */
  memoryMB?: number;
  interpretOnly?: boolean;
  /** Print kernel messages up to this level through host.log. */
  logLevel?: number;
}

export interface LogRecord {
  sequence: number;
  /** Microseconds since boot. */
  time: number;
  /** Facility and level as in syslog(2). */
  priority: number;
  text: string;
}

/** Time in the host's event loop goes to other things after this many milliseconds. */
const TURN_MS = 8;
/** Instructions a thread may run before the kernel looks around. */
const FUEL = 400_000;
/** Below this distance (nanoseconds) a host timer would be too coarse. */
const SPIN_NS = 1_500_000;

/** Callbacks may queue more work. Consume from the front without moving the rest each time. */
class WorkQueue {
  private items: ((() => void) | undefined)[] = [];
  private head = 0;

  get length(): number {
    return this.items.length - this.head;
  }
  push(fn: () => void): void {
    this.items.push(fn);
  }
  shift(): () => void {
    // Keep the backing array for work that keeps scheduling itself.
    if (this.items.length === 1) return this.items.pop()!;
    const fn = this.items[this.head]!;
    this.items[this.head++] = undefined;
    if (this.head === this.items.length) {
      this.items.length = this.head = 0;
    } else if (this.head >= 1024 && this.head * 2 >= this.items.length) {
      this.items = this.items.slice(this.head);
      this.head = 0;
    }
    return fn;
  }
}

export class Kernel implements KernelServices, Machine, CpuHost {
  readonly host: Host;
  readonly phys: PhysMem;
  readonly cpu: Cpu;
  readonly clock: Clock;
  readonly scheduler = new Scheduler();
  readonly signals = new Signals(this);
  /** Filled in by boot.ts, which knows all parts. */
  settings!: Settings;
  processes!: Processes;
  files!: FileOps;
  filesystems!: FileSystems;
  devices!: Devices;
  outside!: Outside;
  futexes!: Futexes;
  cgroups!: CgroupTree;
  bpf!: Bpf;
  messageQueues!: MqFsType;
  readonly keys = new Keys(this);
  readonly accounting = new Accounting(this);
  vdso!: Vdso;
  initUserns!: UserNamespace;
  initPidns!: PidNamespace;
  readonly mountNamespaces = new Map<number, MountNamespace>();

  activeSpace: AddressSpace | null = null;
  readonly zeroFrame: number;
  committed = 0;
  /** Everybody who answers page faults from user space. */
  readonly watchers = new Set<Userfault>();
  /** How many open devices and mounts there are for filesystems that programs serve. */
  servedByPrograms = 0;
  patience: Patience | null = null;
  /** Kernel work may have to wait for a program in the middle, and takes a slower path for that. */
  private get mayHaveToWait(): boolean {
    return this.servedByPrograms > 0 || this.watchers.size > 0;
  }

  /** By number. */
  readonly syscalls: (SyscallHandler<Task> | undefined)[] = [];

  private readonly cpuView: DataView;
  private readonly posted = new WorkQueue();
  private readonly deferred = new WorkQueue();
  private turnPlanned = false;
  private cancelAlarm: (() => void) | null = null;
  private running = false;
  /** Set when the machine was switched off. */
  halted = false;
  private readonly logLevel: number;
  readonly logRecords: LogRecord[] = [];
  private logSequence = 0;
  /** First record that syslog(2) and /proc/kmsg did not give yet, and first one after the last clear. */
  logTaken = 0;
  logCleared = 0;
  /** Woken by every new record: readers of /dev/kmsg and syslog(2). */
  readonly logQueue = new WaitQueue();
  /** New names of the machine, whatever the namespace. */
  readonly renamed = { hostname: new Changes(), domainname: new Changes() };
  /** Nanoseconds without work. */
  idleTime = 0;
  /** The part of the rest during which somebody waited for input or output, and how many do now. */
  ioWaitTime = 0;
  ioWaits = 0;
  private idleSince = 0;
  /** Nanoseconds in user and kernel mode, since boot. */
  userTime = 0;
  systemTime = 0;
  syscallCount = 0;
  /** Called before and after every system call when set, for strace-like output. */
  tracer: ((t: Task, nr: number, result: number | null) => void) | null = null;
  /** Load average, sampled every five seconds. */
  readonly load = [0, 0, 0];
  private nextInum = 0xf0000001;

  constructor(options: KernelOptions) {
    this.host = options.host;
    this.clock = new Clock(options.host);
    this.logLevel = options.logLevel ?? 0;
    this.phys = new PhysMem(options.memoryMB ?? 512);
    this.cpuView = this.phys.view;
    this.zeroFrame = this.phys.alloc();
    this.cpu = createCpu(this.phys.memory, this, { reserved: this.phys.first * PAGE_SIZE, interpretOnly: options.interpretOnly });
    this.phys.onFree = this.phys.onWrite = (frame) => {
      if (this.cpu.codeFrames[frame] !== 0) this.cpu.dropCode(frame);
    };
    this.phys.onDirty = (pages) => {
      const io = this.scheduler.current?.io;
      if (!io) return;
      if (pages > 0) io.writeBytes += pages * PAGE_SIZE;
      else io.cancelledWriteBytes -= pages * PAGE_SIZE;
    };
    this.idleSince = this.now();
    const sample = (): void => {
      const n = this.scheduler.runnable;
      [60, 300, 900].forEach((span, i) => {
        const keep = Math.exp(-5 / span);
        this.load[i] = this.load[i]! * keep + n * (1 - keep);
      });
      this.addTimer(this.now() + 5e9, sample);
    };
    this.addTimer(this.now() + 5e9, sample);
  }

  // -------------------------------------------------------------------------
  // Services
  // -------------------------------------------------------------------------

  currentTask(): Task | null {
    return this.scheduler.current;
  }
  now(): number {
    return this.clock.now();
  }
  realtime(): bigint {
    return this.clock.realtime();
  }
  addTimer(deadline: number, fn: () => void): Timer {
    const t = this.clock.add(deadline, fn);
    if (!this.running && !this.turnPlanned) this.sleepUntilNext();
    return t;
  }
  defer(fn: () => void): void {
    this.deferred.push(fn);
    this.start();
  }
  post(fn: () => void): void {
    this.posted.push(fn);
    this.start();
  }
  random(length: number): Uint8Array {
    return this.host.random(length);
  }
  log(level: number, message: string, facility = 0): void {
    this.logRecords.push({
      sequence: this.logSequence++,
      time: Math.floor(this.now() / 1000),
      priority: facility * 8 + level,
      text: message,
    });
    if (this.logRecords.length > 4096) this.logRecords.shift();
    if (level <= this.logLevel) this.host.log(message);
    this.logQueue.wakeAll(POLLIN);
  }
  /** Inode number for a new namespace. */
  newInum(): number {
    return this.nextInum++;
  }

  // -------------------------------------------------------------------------
  // Memory
  // -------------------------------------------------------------------------

  /** Overcommit policy, see /proc/sys/vm/overcommit_memory in proc(5). */
  get commitLimit(): number {
    const s = this.settings;
    const ofMemory = s.overcommitKbytes > 0 ? Math.floor(s.overcommitKbytes / 4) : Math.floor((this.phys.total * s.overcommitRatio) / 100);
    return ofMemory + this.phys.swap.total;
  }
  mayCommit(pages: number, _space: AddressSpace): boolean {
    const mode = this.settings.overcommitMemory;
    if (mode === 1) return true;
    if (mode === 0) return pages <= this.phys.total + this.phys.swap.total;
    return this.committed + pages <= this.commitLimit;
  }

  // -------------------------------------------------------------------------
  // The CPU asks
  // -------------------------------------------------------------------------

  pageFault(va: number, access: Access): boolean {
    const space = this.activeSpace;
    if (!space) return false;
    const there = this.servedByPrograms > 0 ? this.withPatience({ late: null, talk: new Talk(this.scheduler.current!) }, () => space.fault(va, access)) : space.fault(va, access);
    if (!there) return false;
    // Page after page could take a whole time slice, far above the limits of the group.
    if (!this.scheduler.current?.burdened) return true;
    space.faultSignal = FAULT_LATER;
    return false;
  }
  readTime(): bigint {
    return BigInt(Math.floor(this.now() / 100));
  }
  /** Make user code stop at the next check, because something came up for it. */
  interruptUser(): void {
    this.phys.i32[STATE_FUEL >>> 2] = 0;
  }

  // -------------------------------------------------------------------------
  // The main loop
  // -------------------------------------------------------------------------

  /** Make sure the loop runs soon. */
  start(): void {
    if (this.running || this.turnPlanned || this.halted) return;
    this.cancelAlarm?.();
    this.cancelAlarm = null;
    this.turnPlanned = true;
    this.host.soon(this.turn);
  }

  private readonly turn = (): void => {
    this.turnPlanned = false;
    if (this.halted) return;
    this.running = true;
    const begin = this.now();
    if (this.ioWaits > 0) this.ioWaitTime += begin - this.idleSince;
    else this.idleTime += begin - this.idleSince;
    const end = begin + TURN_MS * 1e6;
    let more = true;
    try {
      while (more && !this.halted) {
        this.housekeeping();
        const t = this.scheduler.pick();
        if (t) this.runThread(t);
        else if (this.posted.length === 0 && this.deferred.length === 0) more = this.clock.next - this.now() < SPIN_NS;
        if (this.now() >= end) break;
      }
    } finally {
      this.running = false;
      this.idleSince = this.now();
    }
    if (this.halted) return;
    if (more) this.start();
    else this.sleepUntilNext();
  };

  private housekeeping(): void {
    while (this.posted.length > 0) this.posted.shift()();
    if (this.clock.next <= this.now()) this.clock.fire();
    this.runDeferred();
  }
  private runDeferred(): void {
    // Work may add more work. A flood must not keep threads from running.
    for (let i = 0; i < 1000 && this.deferred.length > 0; i++) this.deferred.shift()();
  }

  private sleepUntilNext(): void {
    if (this.halted) return;
    this.cancelAlarm?.();
    this.cancelAlarm = null;
    const next = this.clock.next;
    if (next === Infinity) return;
    const ms = Math.max(0, (next - this.now()) / 1e6);
    this.cancelAlarm = this.host.later(Math.min(ms, 0x7fffffff), () => {
      this.cancelAlarm = null;
      this.start();
    });
  }

  /** reboot(2) or the end of the first process. */
  onPowerOff: ((kind: string) => void) | null = null;
  powerOff(kind: string): void {
    this.halt();
    this.onPowerOff?.(kind);
  }
  halt(): void {
    this.halted = true;
    this.cancelAlarm?.();
    this.cancelAlarm = null;
  }

  // -------------------------------------------------------------------------
  // One thread
  // -------------------------------------------------------------------------

  private runThread(t: Task): void {
    const { scheduler } = this;
    scheduler.start(t);
    if (this.interrupted !== t) {
      if (this.interrupted) this.interrupted.usage.involuntary++;
      scheduler.switches++;
    }
    if (t.space !== this.activeSpace && t.space) {
      this.activeSpace = t.space;
      this.cpu.setPageTable(t.space.root);
    }
    t.enterCpu(this.cpuView);
    this.phys.payer = t.cgroup.payer;
    try {
      this.advance(t);
    } finally {
      this.interrupted = t.state === 'runnable' ? t : null;
      if (!this.interrupted) t.usage.voluntary++;
      t.leaveCpu();
      this.phys.payer = 0;
      scheduler.stop(t);
    }
  }

  /** The last thread, if it could go on. That another one takes its place counts as an involuntary switch. */
  private interrupted: Task | null = null;
  /** When the current stretch of user or kernel time began. */
  private mark = 0;
  /** CPU time of a thread that is not in its usage yet. */
  runningTime(t: Task): number {
    return t === this.scheduler.current ? this.now() - this.mark : 0;
  }

  /** Run the thread until it sleeps, ends or has to make room. */
  private advance(t: Task): void {
    this.mark = this.now();
    t.usage.waited += this.mark - t.readySince;
    const chargeSystem = (): void => {
      const now = this.now();
      const spent = now - this.mark;
      t.usage.stime += spent;
      this.systemTime += spent;
      this.scheduler.charge(t, spent);
      t.cgroup.spend(spent, false);
      this.mark = now;
    };
    for (;;) {
      if (t.routine) {
        const done = this.resume(t);
        if (this.deferred.length > 0) this.runDeferred();
        if (!done || t.state === 'dead') return chargeSystem();
      }
      if (t.attention) {
        const r = this.mayHaveToWait ? this.patiently(t, () => this.signals.work(t), []) : this.signals.work(t);
        if (isBlocking(r)) {
          t.routine = r;
          continue;
        }
      }
      if (t.state !== 'runnable') return chargeSystem();
      chargeSystem();
      if (this.scheduler.preempt || this.posted.length > 0 || this.clock.next <= this.mark) return;

      const space = t.space!;
      space.faultSignal = 0;
      const reason = t.tracing?.singleStep ? this.cpu.step() : this.cpu.run(FUEL);
      const now = this.now();
      const spent = now - this.mark;
      t.usage.utime += spent;
      this.userTime += spent;
      this.scheduler.charge(t, spent);
      t.cgroup.spend(spent, true);
      this.mark = now;
      switch (reason) {
        case EXIT_ECALL:
          t.pc += 4;
          this.systemCall(t);
          break;
        case EXIT_FAULT:
          this.refusedFault(t);
          break;
        case EXIT_ILLEGAL:
          t.forceSignal({ signo: SIGILL, code: ILL_ILLOPC, addr: t.pcBig });
          break;
        case EXIT_BREAK:
          t.forceSignal({ signo: SIGTRAP, code: TRAP_BRKPT, addr: t.pcBig });
          break;
        case EXIT_STEP:
          t.tracing?.stepped();
          t.forceSignal({ signo: SIGTRAP, code: TRAP_TRACE, addr: t.pcBig });
          break;
        case EXIT_FUEL:
          break;
      }
      if (this.deferred.length > 0) this.runDeferred();
    }
  }

  /** Continue unfinished kernel work. False when the thread sleeps again. */
  private resume(t: Task): boolean {
    const routine = t.routine!;
    try {
      if (!routine.next().done) return false;
    } catch (e) {
      this.oops(e);
    }
    if (t.routine === routine) t.routine = null;
    return true;
  }

  private refusedFault(t: Task): void {
    const space = t.space!;
    if (space.faultSignal === FAULT_WATCHED) {
      const fault = space.waitsFor!;
      t.routine = fault instanceof AnswerNeeded ? this.awaitPage(t, fault.question) : (fault.watcher as Userfault).wait(t, fault, false);
      return;
    }
    if (space.faultSignal === FAULT_LATER) return;
    const addr = this.phys.view.getBigUint64(STATE_FAULT_ADDR, true);
    if (space.faultSignal === FAULT_OOM) {
      this.processes.outOfMemory(t);
      return;
    }
    if (space.faultSignal === 0) {
      // The processor did not even ask: a misaligned atomic, or an address outside of the program's half.
      const known = getU64(this.phys.view, STATE_FAULT_ADDR) < 2 ** 38;
      t.forceSignal(known ? { signo: SIGBUS, code: BUS_ADRALN, addr } : { signo: SIGSEGV, code: 1, addr });
      return;
    }
    t.forceSignal({ signo: space.faultSignal === FAULT_BUS ? SIGBUS : SIGSEGV, code: space.faultCode, addr });
  }

  /** A page of a file has to come from a program. The instruction runs again when it is there. */
  private *awaitPage(t: Task, question: Question): Blocking<void> {
    const addr = this.phys.view.getBigUint64(STATE_FAULT_ADDR, true);
    yield* question.wait(t);
    if (question.errno !== 0 && !t.dying) t.forceSignal({ signo: SIGBUS, code: BUS_ADRERR, addr });
    question.release();
  }

  // -------------------------------------------------------------------------
  // System calls
  // -------------------------------------------------------------------------

  private systemCall(t: Task): void {
    this.syscallCount++;
    const nr = t.x(17) | 0;
    t.syscallArg0 = t.xBig(10);
    // No such call. The number also stands for "not in a call" below.
    if (t.userDispatch !== null && redirect(t, nr)) return;
    if (nr === -1) return t.setX(10, -ENOSYS);
    t.syscallNr = nr;
    if (t.seccomp !== null || t.tracing?.wantsSyscalls === true) {
      t.routine = this.watchedCall(t);
      return;
    }
    const r = this.dispatch(t, nr);
    if (typeof r === 'number') this.finishCall(t, r);
    else t.routine = this.laterResult(t, r);
  }

  /** Run the handler. Errors become negative numbers, unless they come out of a sleeping routine. */
  dispatch(t: Task, nr: number): Maybe<number> {
    const handler = this.syscalls[nr];
    this.tracer?.(t, nr, null);
    if (handler === undefined) return -ENOSYS;
    if (this.mayHaveToWait) return this.patientCall(t, handler);
    try {
      return handler(t, t.x(10), t.x(11), t.x(12), t.x(13), t.x(14), t.x(15));
    } catch (e) {
      return this.errorResult(e);
    }
  }
  /** A call that may have to wait for others in the middle. Those who watch memory want to know what it changed. */
  private *patientCall(t: Task, handler: SyscallHandler<Task>): Blocking<number> {
    const changes: WatchedChange[] = [];
    let result: number;
    try {
      result = yield* this.patiently(t, () => handler(t, t.x(10), t.x(11), t.x(12), t.x(13), t.x(14), t.x(15)), changes);
    } catch (e) {
      result = this.errorResult(e);
    }
    if (changes.length > 0) yield* reportChanges(t, changes);
    return result;
  }

  /**
   * Do kernel work that uses pages which a watcher has to provide first, or
   * files that a program serves. What it reads is needed at the beginning, so
   * the work simply starts again when the page or the answer is there. What it
   * writes comes at the end and is stored after it.
   *
   * A routine that cannot begin again itself does single steps this way. What
   * changes in memory is then left for whoever called it (`changes` null).
   */
  *patiently<T>(t: Task, work: () => Maybe<T>, changes: WatchedChange[] | null = null): Blocking<T> {
    const space = t.space;
    const talk = new Talk(t);
    // Another thread may be the one that reads the news, so it must never find ours and wait for itself.
    const step = <R>(late: LateStore[], run: () => R): R => {
      try {
        return this.withPatience({ late, talk }, run);
      } finally {
        if (changes && space && space.changes.length > 0) changes.push(...space.changes.splice(0));
      }
    };
    try {
      for (;;) {
        const late: LateStore[] = [];
        try {
          let r = step(late, work);
          if (isBlocking(r)) {
            const routine = r;
            let s = step(late, () => routine.next());
            for (; !s.done; s = step(late, () => routine.next())) yield;
            r = s.value;
          }
          const value = r as T;
          for (const s of late) yield* this.storeLate(t, s, talk);
          return value;
        } catch (e) {
          yield* this.provide(t, talk, e);
        }
      }
    } finally {
      talk.end();
    }
  }
  private withPatience<T>(patience: Patience, work: () => T): T {
    const before = this.patience;
    this.patience = patience;
    try {
      return work();
    } finally {
      this.patience = before;
    }
  }
  private *storeLate(t: Task, s: LateStore, talk: Talk): Blocking<void> {
    while (s.space.users > 0) {
      try {
        return this.withPatience({ late: null, talk }, () => s.space.write(s.addr, s.bytes));
      } catch (e) {
        yield* this.provide(t, talk, e);
      }
    }
  }
  /** Get what the work stopped for. Real errors go on. */
  private *provide(t: Task, talk: Talk, e: unknown): Blocking<void> {
    if (e instanceof AnswerNeeded) {
      yield* e.question.wait(t);
      talk.answered(e.question);
    } else if (e instanceof PageNeeded) {
      yield* (e.fault.watcher as Userfault).wait(t, e.fault, true);
      if (t.dying) fail(EINTR);
    } else {
      throw e;
    }
    talk.again();
  }

  private errorResult(e: unknown): number {
    if (e instanceof Errno) return -e.errno;
    return this.oops(e);
  }
  /** A mistake in the kernel itself: say where, and end only the program that ran into it. */
  private oops(e: unknown): number {
    const t = this.scheduler.current;
    if (!t || this.settings.panicOnOops) throw e;
    this.log(0, `Oops: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}`);
    this.log(0, `CPU: 0 PID: ${t.tid} Comm: ${t.comm} call ${t.syscallNr}`);
    // Once more on the way out means that it cannot even be ended.
    if (t.process.isInit || t.oopsed) this.panic('Fatal exception');
    t.oopsed = true;
    t.forceSignal({ signo: SIGKILL, code: SI_KERNEL });
    return -EFAULT;
  }

  private *laterResult(t: Task, r: Blocking<number>): Blocking<void> {
    let result: number;
    try {
      result = yield* r;
    } catch (e) {
      result = this.errorResult(e);
    }
    this.finishCall(t, result);
  }

  private finishCall(t: Task, result: number): void {
    if (this.tracer) this.tracer(t, t.syscallNr, result);
    // exec and sigreturn load a whole new set of registers.
    if (t.syscallNr < 0) return;
    t.setX(10, result);
    if (t.restoreMask !== null || (result <= -512 && result >= -516)) t.attention = true;
    else if (!t.attention) t.syscallNr = -1;
  }

  /** A call that seccomp filters or a tracer looks at. */
  private *watchedCall(t: Task): Blocking<void> {
    let nr = t.syscallNr;
    if (t.tracing?.wantsSyscalls) {
      yield* t.tracing.syscallStop(t, 'entry');
      if (t.dying) return;
      nr = t.x(17) | 0;
      t.syscallNr = nr;
      t.syscallArg0 = t.xBig(10);
    }
    let result: number | null = null;
    if (t.seccomp) result = yield* t.seccomp.check(t, nr);
    if (result === null) {
      nr = t.syscallNr;
      const r = nr === -1 ? t.x(10) : this.dispatch(t, nr);
      try {
        result = typeof r === 'number' ? r : yield* r;
      } catch (e) {
        result = this.errorResult(e);
      }
    }
    const traced = t.tracing;
    this.finishCall(t, result);
    if (traced?.wantsSyscallExit && t.tracing === traced) yield* traced.syscallStop(t, 'exit');
  }

  /** The kernel gives up. */
  panic(message: string): void {
    this.log(0, `Kernel panic - not syncing: ${message}`);
    this.halt();
    this.onPanic?.(message);
  }
  onPanic: ((message: string) => void) | null = null;

  killEverything(): void {
    for (const p of this.processes.all()) this.signals.sendToProcess(p, { signo: SIGKILL, code: 0 }, true);
  }
}
