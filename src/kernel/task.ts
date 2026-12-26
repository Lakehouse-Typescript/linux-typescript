import type { Workload } from './workload.ts';
import { PAGE_SIZE, STATE, STATE_F, STATE_FFLAGS, STATE_FP_PRECISE, STATE_FRM, STATE_PC, STATE_RES_ADDR, STATE_SAVE_BYTES, STATE_X } from '../cpu/layout.ts';
import type { AddressSpace } from '../mm/address-space.ts';
import { PathRef } from '../fs/mount.ts';
import { NsFile } from '../fs/nsfs.ts';
import type { MountNode } from '../fs/mount.ts';
import type { Place } from '../fs/walk.ts';
import { O_NOATIME } from '../fs/vfs.ts';
import type { Inode, OpenFile, Owner } from '../fs/vfs.ts';
import type { HeapItem } from '../lib/heap.ts';
import { getI64, setU64 } from '../lib/struct.ts';
import type { ProcessIdentity, TaskContext } from './context.ts';
import type { Cred, UserNamespace } from './cred.ts';
import { EFAULT, fail } from './errno.ts';
import type { FdTable } from './files.ts';
import type { UserMemory } from './iobuf.ts';
import type { Kernel } from './kernel.ts';
import type { Limit } from './limits.ts';
import type { Namespaces } from './namespaces.ts';
import type { Pid } from './pid.ts';
import type { Timer } from './services.ts';
import { ALL_SIGNALS, PendingSignals, SI_KERNEL, SIG_DFL, SIGKILL, UNBLOCKABLE } from './signals.ts';
import type { SigAction, SigInfo, SigSet } from './signals.ts';
import type { Tracing } from './ptrace.ts';
import type { TaskKeys } from './keys.ts';
import type { UndoList } from './ipc/sem.ts';
import type { SeccompState } from './seccomp.ts';
import type { UserDispatch } from './user-dispatch.ts';
import type { Terminal } from '../tty/terminal.ts';
import type { Cgroup } from './cgroup.ts';
import type { ProcessTimers } from './timers.ts';
import { WaitQueue } from './wait.ts';
import type { Blocking, SleepOptions, WaitQueue as Queue, Waiter, WakeReason } from './wait.ts';
import type { NetNamespace } from '../net/namespace.ts';

/** Working directory, root and umask. Shared with CLONE_FS. */
export class FsContext {
  root: PathRef;
  cwd: PathRef;
  umask: number;
  users = 1;

  constructor(root: PathRef, cwd: PathRef, umask: number) {
    this.root = root;
    this.cwd = cwd;
    this.umask = umask;
  }
  copy(): FsContext {
    return new FsContext(this.root.copy(), this.cwd.copy(), this.umask);
  }
  setRoot(p: Place): void {
    const old = this.root;
    this.root = new PathRef(p.mount as MountNode, p.dentry);
    old.release();
  }
  setCwd(p: Place): void {
    const old = this.cwd;
    this.cwd = new PathRef(p.mount as MountNode, p.dentry);
    old.release();
  }
  hold(): this {
    this.users++;
    return this;
  }
  drop(): void {
    if (--this.users > 0) return;
    this.root.release();
    this.cwd.release();
  }
}

/** What each signal does. Shared with CLONE_SIGHAND. */
export class SignalHandlers {
  readonly actions: SigAction[] = [];
  constructor(from?: SignalHandlers) {
    for (let n = 0; n <= 64; n++) this.actions[n] = from ? { ...from.actions[n]! } : { handler: SIG_DFL, flags: 0, mask: 0n };
  }
}

export interface Usage {
  /** Nanoseconds. */
  utime: number;
  stime: number;
  minorFaults: number;
  majorFaults: number;
  voluntary: number;
  involuntary: number;
  readBlocks: number;
  writeBlocks: number;
  /** KiB */
  maxRss: number;
  /** Nanoseconds in the queue for the CPU. */
  waited: number;
}
/** Bytes and calls, for /proc/PID/io. */
export const noIo = () => ({ readChars: 0, writeChars: 0, readCalls: 0, writeCalls: 0, readBytes: 0, writeBytes: 0, cancelledWriteBytes: 0 });
export type IoCounts = ReturnType<typeof noIo>;
export function addIo(to: IoCounts, from: IoCounts): void {
  for (const k of Object.keys(to) as (keyof IoCounts)[]) to[k] += from[k];
}
export const noUsage = (): Usage => ({
  utime: 0,
  stime: 0,
  minorFaults: 0,
  majorFaults: 0,
  voluntary: 0,
  involuntary: 0,
  readBlocks: 0,
  writeBlocks: 0,
  maxRss: 0,
  waited: 0,
});
export function addUsage(to: Usage, from: Usage): void {
  to.utime += from.utime;
  to.waited += from.waited;
  to.stime += from.stime;
  to.minorFaults += from.minorFaults;
  to.majorFaults += from.majorFaults;
  to.voluntary += from.voluntary;
  to.involuntary += from.involuntary;
  to.readBlocks += from.readBlocks;
  to.writeBlocks += from.writeBlocks;
  to.maxRss = Math.max(to.maxRss, from.maxRss);
}

/** A thread group: what ps shows as one line. */
export class Process {
  readonly kernel: Kernel;
  readonly pid: Pid;
  /** Works for the owner of the machine. Programs do not see it. */
  hidden = false;
  workload?: Workload;
  readonly tasks = new Set<Task>();
  leader!: Task;
  parent: Process | null;
  /** The thread that created it, for __WNOTHREAD. */
  parentTask: Task | null = null;
  readonly children = new Set<Process>();
  /** Threads that a thread of this process traces. */
  readonly tracees = new Set<Task>();
  /** Traced threads that ended without being a process, for wait(2). */
  readonly endedTracees: { pid: Pid; status: number; uid: number; tracer: Task }[] = [];
  group: Pid;
  session: Pid;
  /** Controlling terminal. */
  terminal: Terminal | null = null;
  readonly pending = new PendingSignals();
  limits: Limit[];
  readonly startTime: number;
  /** Signal for the parent on exit, 0 for none. */
  exitSignal: number;

  /** All threads are on their way out, or gone. */
  exiting = false;
  /** Its threads. The first one is counted until somebody waited for the process. */
  get threads(): Task[] {
    return this.leader.exited && !this.reaped ? [this.leader, ...this.tasks] : [...this.tasks];
  }

  /** Status as wait(2) encodes it, valid when `exiting`. */
  exitStatus = 0;
  /** All threads are gone, waiting for the parent. */
  zombie = false;
  reaped = false;

  /** A stop signal is in effect. */
  stopped = false;
  stopSignal = 0;
  /** Counts stops, so that a traced thread knows which one it was let out of. */
  stopCount = 0;
  /** Threads that still have to stop. */
  stopReported = true;
  /** Not yet seen by wait(WUNTRACED), wait(WCONTINUED). */
  stopNews = false;
  continueNews = false;
  /** Threads of this process stopped for job control sleep here. */
  readonly continueQueue = new WaitQueue();

  /** Woken when a child changes state. */
  readonly childQueue = new WaitQueue();
  /** signalfd readers of process signals. */
  readonly signalQueue = new WaitQueue();
  /** Released when the process has execed or exited: ends the parent's vfork. */
  readonly vforkQueue = new WaitQueue();
  vforkDone = true;

  /** Of threads that are gone. */
  readonly pastUsage = noUsage();
  /** Of the same, and of children that were waited for. */
  readonly pastIo = noIo();
  /** Of threads that are gone: how long they lived, and how often they ran. */
  readonly past = { lived: 0, runs: 0 };
  /** It had more than one thread. */
  threaded = false;
  /** Of children that were waited for. */
  readonly childUsage = noUsage();
  /** prctl(PR_SET_CHILD_SUBREAPER) */
  subreaper = false;
  hasSubreaper = false;
  /** Did it ever exec? setpgid(2) cares. */
  execed = false;
  timers: ProcessTimers | null = null;
  oomScoreAdj = 0;
  oomScoreAdjMin = 0;
  /** autogroup and similar knobs of /proc/PID that only store a value */
  readonly notes = new Map<string, string>();
  coreDumping = false;
  /** Set while a thread writes the core dump. The others stand still. */
  dump: { by: Task; queue: WaitQueue } | null = null;
  /** ac_flag of the threads that are gone, see acct(5). */
  accountFlags = 0;

  constructor(kernel: Kernel, pid: Pid, parent: Process | null, group: Pid, session: Pid, limits: Limit[], exitSignal: number) {
    this.kernel = kernel;
    this.pid = pid;
    this.parent = parent;
    this.group = group;
    this.session = session;
    this.limits = limits;
    this.exitSignal = exitSignal;
    this.startTime = kernel.now();
    pid.process = this;
    group.group.add(this);
    session.session.add(this);
  }

  usage(): Usage {
    const u = { ...this.pastUsage };
    for (const t of this.tasks) addUsage(u, t.usage);
    return u;
  }
  io(): IoCounts {
    const sum = { ...this.pastIo };
    for (const t of this.tasks) addIo(sum, t.io);
    return sum;
  }
  get cpuTime(): number {
    const u = this.usage();
    return u.utime + u.stime;
  }
  /** Is this the init process of its pid namespace? */
  get isInit(): boolean {
    return this.pid.ns.init === this;
  }
}

export type TaskState = 'runnable' | 'sleeping' | 'blocked' | 'stopped' | 'traced' | 'zombie' | 'dead';

export const SCHED_OTHER = 0;
export const SCHED_FIFO = 1;
export const SCHED_RR = 2;
export const SCHED_BATCH = 3;
export const SCHED_IDLE = 5;
export const SCHED_DEADLINE = 6;
export const SCHED_EXT = 7;

export interface AltStack {
  sp: number;
  size: number;
  flags: number;
}

/** TASK_COMM_LEN without the NUL. */
export const MAX_NAME = 15;

/** A thread. */
export class Task implements TaskContext, HeapItem, Waiter {
  readonly kernel: Kernel;
  readonly pidRef: Pid;
  process: Process;
  readonly identity: ProcessIdentity;
  /** Null for a thread that is gone. */
  space: AddressSpace | null;
  fs: FsContext;
  files: FdTable;
  handlers: SignalHandlers;
  cred: Cred;
  ns: Namespaces;
  cgroup!: Cgroup;
  /** What it adds to the load of its group while it is ready to run. */
  competing: { level: Cgroup; weight: number } | null = null;
  /** Its group is over a limit, see Cgroup.settle. */
  burdened = false;
  comm: string;
  /** Ran into a mistake in the kernel. */
  oopsed = false;

  // ---- registers

  /** Registers while the thread is not on the CPU. */
  readonly saved = new Uint8Array(STATE_SAVE_BYTES);
  private readonly savedView = new DataView(this.saved.buffer);
  /** Where the registers are right now: in `saved`, or in the CPU. */
  private regs: DataView = this.savedView;
  private base = -STATE;

  // ---- scheduling

  state: TaskState = 'runnable';
  /** The unfinished kernel work of a thread that sleeps or was preempted in the kernel. */
  routine: Blocking<void> | null = null;
  heapIndex = -1;
  policy = SCHED_OTHER;
  nice = 0;
  rtPriority = 0;
  /** A more important thread waits for a lock of this one, which goes first in its place until then. See futex.ts. */
  standIn: Task | null = null;
  /** Whose scheduling parameters count. */
  get role(): Task {
    return this.standIn ?? this;
  }
  resetOnFork = false;
  /** Runtime scaled by weight: who has the least goes first. */
  virtualTime = 0;
  /** Of the round robin slice, nanoseconds. */
  sliceLeft = 0;
  deadline = { runtime: 0, deadline: 0, period: 0, flags: 0, left: 0, due: 0 };
  /** Position in the queue of equal real-time priority. */
  queued = false;
  /** A capability made a difference, for process accounting. */
  usedPrivilege = false;
  timerSlack = 50000;
  /** What prctl(PR_SET_TIMERSLACK, 0) goes back to: the value of the creating thread. */
  defaultSlack = 50000;
  readonly usage = noUsage();
  readonly io = noIo();
  /** Since when it is in the queue for the CPU. */
  readySince = 0;
  readonly startTime: number;
  ioPriority = 0;

  // ---- sleeping

  private wakeReason: WakeReason | null = null;
  private interruptible = false;
  /** Name of what it waits for, for /proc/PID/wchan and debugging. */
  waitingFor = '';

  // ---- signals

  readonly pending = new PendingSignals();
  blocked: SigSet = 0n;
  /** Mask to put back after sigsuspend, ppoll and the like. */
  restoreMask: SigSet | null = null;
  /** Woken when a signal for this thread arrives: sigtimedwait, signalfd. */
  readonly signalQueue = new WaitQueue();
  /** Something to do before the thread may go back to user mode. */
  attention = false;
  altStack: AltStack = { sp: 0, size: 0, flags: 2 };
  /** The system call that is being handled, or -1. */
  syscallNr = -1;
  /** First argument, which the result overwrites. */
  syscallArg0 = 0n;
  /** How to continue an interrupted call, see restart_syscall(2). */
  resumeCall: (() => number | Blocking<number>) | null = null;

  // ---- things that exec, exit and friends care about

  clearChildTid = 0;
  robustList = 0;
  robustListSize = 0;
  /** Exit status once the thread is dead. */
  exitStatus = 0;
  parentDeathSignal = 0;
  noNewPrivs = false;
  keepCaps = false;
  personality = 0;
  dumpable = 1;
  tracing: Tracing | null = null;
  /** Not for children, nor for other threads. */
  userDispatch: UserDispatch | null = null;
  seccomp: SeccompState | null = null;
  /** What semop(2) with SEM_UNDO takes back when the thread ends. */
  semUndo: UndoList | null = null;
  keys: TaskKeys = { thread: null, session: null, defaultRing: 0 };
  rseq = { addr: 0, length: 0, signature: 0 };
  childSetTid = 0;
  /** Descriptor owners, keyrings and other optional state. */
  readonly extra = new Map<symbol, unknown>();
  exited = false;
  ioFlusher = false;
  /** Another thread of the process called exec. Only this thread ends, not the process. */
  killedByExec = false;
  thpDisabled = false;

  constructor(
    kernel: Kernel,
    pid: Pid,
    process: Process,
    parts: { space: AddressSpace; fs: FsContext; files: FdTable; handlers: SignalHandlers; cred: Cred; ns: Namespaces; comm: string },
  ) {
    this.kernel = kernel;
    this.pidRef = pid;
    this.process = process;
    this.space = parts.space;
    this.fs = parts.fs;
    this.files = parts.files;
    this.handlers = parts.handlers;
    this.cred = parts.cred;
    this.ns = parts.ns;
    this.comm = parts.comm;
    this.startTime = kernel.now();
    this.identity = { pidSeenBy: (viewer) => process.pid.in((viewer as Task).pidRef.ns) };
    pid.task = this;
    process.tasks.add(this);
    this.clearReservation();
  }

  get tid(): number {
    return this.pidRef.global;
  }
  get pid(): number {
    return this.process.pid.global;
  }
  get netns(): NetNamespace {
    return this.ns.net;
  }
  get mem(): UserMemory {
    return this.space ?? fail(EFAULT);
  }
  setName(name: string): void {
    this.comm = name.slice(0, MAX_NAME);
    this.kernel.processes.onEvent?.('comm', this, [], this.comm);
  }

  // ---- registers

  /** The CPU loads this thread. */
  enterCpu(cpuView: DataView): void {
    this.kernel.cpu.loadState(this.saved);
    this.regs = cpuView;
    this.base = 0;
  }
  leaveCpu(): void {
    this.kernel.cpu.saveState(this.saved);
    this.regs = this.savedView;
    this.base = -STATE;
  }
  get onCpu(): boolean {
    return this.base === 0;
  }
  /** Register as a number (signed, exact below 2**53). */
  x(n: number): number {
    return getI64(this.regs, this.base + STATE_X + n * 8);
  }
  xBig(n: number): bigint {
    return this.regs.getBigUint64(this.base + STATE_X + n * 8, true);
  }
  setX(n: number, v: number | bigint): void {
    if (n !== 0) setU64(this.regs, this.base + STATE_X + n * 8, v);
  }
  fBig(n: number): bigint {
    return this.regs.getBigUint64(this.base + STATE_F + n * 8, true);
  }
  setF(n: number, v: bigint): void {
    this.regs.setBigUint64(this.base + STATE_F + n * 8, BigInt.asUintN(64, v), true);
  }
  get pc(): number {
    return getI64(this.regs, this.base + STATE_PC);
  }
  set pc(v: number) {
    setU64(this.regs, this.base + STATE_PC, v);
  }
  get pcBig(): bigint {
    return this.regs.getBigUint64(this.base + STATE_PC, true);
  }
  get fcsr(): number {
    return (this.regs.getUint32(this.base + STATE_FRM, true) << 5) | this.regs.getUint32(this.base + STATE_FFLAGS, true);
  }
  set fcsr(v: number) {
    this.regs.setUint32(this.base + STATE_FRM, (v >>> 5) & 7, true);
    this.regs.setUint32(this.base + STATE_FFLAGS, v & 31, true);
    // Fast floating point only knows how to round to nearest.
    const precise = this.regs.getUint32(this.base + STATE_FP_PRECISE, true) & 1;
    this.regs.setUint32(this.base + STATE_FP_PRECISE, precise | (v >>> 5 ? 2 : 0), true);
  }
  clearReservation(): void {
    this.regs.setBigInt64(this.base + STATE_RES_ADDR, -1n, true);
  }
  resetRegisters(): void {
    for (let i = 0; i < STATE_SAVE_BYTES; i++) this.regs.setUint8(this.base + STATE + i, 0);
    this.clearReservation();
  }
  /** Start as a copy of another thread's registers. */
  copyRegisters(from: Task): void {
    if (from.onCpu) this.kernel.cpu.saveState(this.saved);
    else this.saved.set(from.saved);
    this.clearReservation();
  }
  /** Argument n of the current system call without rounding. */
  argBig(n: number): bigint {
    return n === 0 ? this.syscallArg0 : this.xBig(10 + n);
  }

  // ---- rights and limits

  capable(cap: number, ns: UserNamespace = this.kernel.initUserns): boolean {
    return this.cred.capable(cap, ns) && (this.usedPrivilege = true);
  }
  /** Capability over a file: its owner has to exist in the caller's user namespace. */
  capableOver(cap: number, owner: Owner): boolean {
    return this.cred.capableOver(cap, owner) && (this.usedPrivilege = true);
  }
  limit(resource: number): number {
    return this.process.limits[resource]!.soft;
  }

  // ---- sleeping and waking

  private onlyKillable = false;
  *sleep(queues: Queue | readonly Queue[], options: SleepOptions = {}): Blocking<WakeReason> {
    const interruptible = options.uninterruptible !== true;
    if (interruptible && (options.killable ? this.dying : this.interrupted)) return 'signal';
    const list = queues instanceof WaitQueue ? [queues] : (queues as readonly Queue[]);
    this.wakeReason = null;
    this.interruptible = interruptible;
    this.onlyKillable = options.killable === true;
    for (const q of list) q.add(this, options.exclusive);
    const { deadline } = options;
    let timer: Timer | null = null;
    if (deadline !== undefined && deadline !== Infinity) timer = this.kernel.addTimer(deadline, () => this.wake('timeout'));
    this.state = interruptible && !options.killable ? 'sleeping' : 'blocked';
    try {
      yield;
    } finally {
      for (const q of list) q.remove(this);
      timer?.cancel();
      this.interruptible = false;
    }
    // A signal may come together with what the thread waited for. The caller
    // looks for that first, and hears about the signal when it goes back to sleep.
    return this.wakeReason === 'timeout' ? 'timeout' : 'event';
  }

  /** Waiter: a queue this thread sleeps on was woken. */
  notify(): boolean {
    return this.wake('event');
  }

  wake(reason: WakeReason): boolean {
    if (this.state !== 'sleeping' && this.state !== 'blocked') return false;
    if (reason === 'signal' && (!this.interruptible || (this.onlyKillable && !this.dying))) return false;
    this.wakeReason = reason;
    this.state = 'runnable';
    this.kernel.scheduler.wake(this);
    return true;
  }

  /** Stay out of the way until `release` is called, for job control and tracing. Not a sleep that signals end. */
  *park(state: 'stopped' | 'traced', queue: WaitQueue, until: () => boolean): Blocking<void> {
    const waiter: Waiter = {
      notify: () => {
        if (this.state !== state) return false;
        this.state = 'runnable';
        this.kernel.scheduler.wake(this);
        return true;
      },
    };
    queue.add(waiter);
    try {
      while (!until()) {
        this.state = state;
        yield;
      }
    } finally {
      queue.remove(waiter);
    }
  }

  // ---- signals

  /** A signal is waiting that would be handled, or the thread has to die. */
  get interrupted(): boolean {
    return ((this.pending.set | this.process.pending.set) & ~this.blocked) !== 0n;
  }
  setBlocked(mask: SigSet): void {
    this.blocked = mask & ALL_SIGNALS & ~UNBLOCKABLE;
    if (this.interrupted) this.attention = true;
  }
  findProcess(pid: number): ProcessIdentity | null {
    return this.pidRef.ns.numbers.get(pid)?.process?.leader.identity ?? null;
  }
  findNetns(how: 'pid' | 'fd', n: number): NetNamespace | null {
    if (how === 'pid') return this.pidRef.ns.numbers.get(n)?.process?.leader.ns.net ?? null;
    const f = this.files.peek(n);
    return f instanceof NsFile && f.target.kind === 'net' ? f.target.ns : null;
  }
  raise(signal: number): void {
    this.kernel.signals.sendToProcess(this.process, { signo: signal, code: SI_KERNEL });
  }
  /** Cannot be blocked or ignored: the thread caused it itself. */
  forceSignal(info: SigInfo): void {
    this.kernel.signals.force(this, info);
  }
  /** On its way out, whatever it does. */
  get dying(): boolean {
    return this.process.exiting || ((this.pending.set | this.process.pending.set) & (1n << BigInt(SIGKILL - 1))) !== 0n;
  }

  // ---- files

  createSocketFile(path: string): Inode {
    return this.kernel.files.createSocket(this, path);
  }
  findSocketFile(path: string): Inode {
    return this.kernel.files.findSocket(this, path);
  }
  touchAtime(place: Place): void {
    this.kernel.files.touchAtime(this, place);
  }
  /** The same for an open file, which can be without a name. */
  touchAtimeOf(file: OpenFile): void {
    if (!(file.flags & O_NOATIME)) this.kernel.files.touchAtime(this, (file.path as Place | null) ?? { mount: { flags: 0 }, dentry: file });
  }

  get memoryPages(): number {
    return this.space?.totalPages ?? 0;
  }
  get stackEnd(): number {
    return (this.space?.stackStart ?? 0) + PAGE_SIZE;
  }
}
