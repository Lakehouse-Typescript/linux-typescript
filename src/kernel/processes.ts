/** Creating, ending and waiting for processes: clone(2), _exit(2), wait(2). */
import { O_RDWR } from '../fs/vfs.ts';
import type { OpenFile } from '../fs/vfs.ts';
import type { AddressSpace } from '../mm/address-space.ts';
import { CAP_SYS_ADMIN, CAP_SYS_RESOURCE } from './cred.ts';
import type { Cgroup } from './cgroup.ts';
import type { Cred } from './cred.ts';
import { EAGAIN, EINVAL, EPERM, ESRCH, Errno, fail } from './errno.ts';
import { FdTable } from './files.ts';
import type { Kernel } from './kernel.ts';
import { RLIMIT_NOFILE, RLIMIT_NPROC, RLIMIT_STACK } from './limits.ts';
import type { Limit } from './limits.ts';
import type { Namespaces } from './namespaces.ts';
import { CLONE_NEWIPC, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER } from './namespaces.ts';
import { UndoList } from './ipc/sem.ts';
import { dropNamespaces, makeNamespaces, makeUserNamespace } from './nsproxy.ts';
import { Pid } from './pid.ts';
import type { PidNamespace } from './pid.ts';
import { PidFile } from './pidfd.ts';
import {
  CLD_DUMPED,
  CLD_EXITED,
  CLD_KILLED,
  SA_NOCLDWAIT,
  SI_KERNEL,
  SI_TIMER,
  SI_USER,
  SIG_IGN,
  SIGCHLD,
  SIGCONT,
  SIGHUP,
  SIGKILL,
  sigBit,
} from './signals.ts';
import type { SigInfo } from './signals.ts';
import { addIo, addUsage, FsContext, Process, SCHED_DEADLINE, SCHED_FIFO, SCHED_OTHER, SCHED_RR, SignalHandlers, Task } from './task.ts';
import { timesRun } from './taskstats.ts';
import type { Ending } from './taskstats.ts';
import { POLLIN } from './wait.ts';
import { WaitQueue } from './wait.ts';
import type { Blocking } from './wait.ts';

export const CLONE_VM = 0x100;
export const CLONE_FS = 0x200;
export const CLONE_FILES = 0x400;
export const CLONE_SIGHAND = 0x800;
export const CLONE_PIDFD = 0x1000;
export const CLONE_PTRACE = 0x2000;
export const CLONE_VFORK = 0x4000;
export const CLONE_PARENT = 0x8000;
export const CLONE_THREAD = 0x10000;
export const CLONE_SYSVSEM = 0x40000;
export const CLONE_SETTLS = 0x80000;
export const CLONE_PARENT_SETTID = 0x100000;
export const CLONE_CHILD_CLEARTID = 0x200000;
export const CLONE_DETACHED = 0x400000;
export const CLONE_UNTRACED = 0x800000;
export const CLONE_CHILD_SETTID = 0x1000000;
export const CLONE_IO = 0x80000000;
/** These two only exist in clone3 and do not fit into 32 bits. */
export const CLONE_CLEAR_SIGHAND = 0x100000000;
export const CLONE_INTO_CGROUP = 0x200000000;

export interface CloneRequest {
  /** CLONE_* bits, tested with `has`. */
  flags: number;
  exitSignal: number;
  stack: number;
  tls: number;
  parentTid: number;
  childTid: number;
  pidfd: number;
  setTid?: number[];
  /** Descriptor of a cgroup directory. */
  cgroup?: number;
}

const has = (flags: number, bit: number): boolean => Math.floor(flags / bit) % 2 === 1;

/** Wait status of a process that ended by itself, or by a signal. */
export const exitedStatus = (code: number): number => (code & 0xff) << 8;

/** What the process connector tells about, see net/netlink/connector.ts. */
export type ProcessEvent = 'answer' | 'fork' | 'exec' | 'uid' | 'gid' | 'sid' | 'ptrace' | 'comm' | 'coredump' | 'exit';

export class Processes {
  readonly kernel: Kernel;
  /** Threads per host uid. */
  private readonly perUser = new Map<number, number>();
  threads = 0;
  /** How many core dumps are on their way to a program. */
  pipedDumps = 0;
  /** Processes started since boot, for /proc/stat. */
  forks = 0;
  /** Guest processes including init and programs started from outside. */
  started = 0;
  exited = 0;
  /** Work that other subsystems do when a thread ends: semaphore undo, keyrings, ... */
  readonly onThreadExit: ((t: Task) => void)[] = [];
  readonly onProcessExit: ((p: Process) => void)[] = [];
  readonly onExec: ((t: Task) => void)[] = [];
  /** Only there while a program wants to know what threads used, when they end. */
  onStats: ((t: Task, end: Ending) => void) | null = null;
  /** Only there while a program listens. */
  onEvent: ((what: ProcessEvent, t: Task, numbers: number[], name?: string) => void) | null = null;
  /** unshare(CLONE_SYSVSEM): pending semaphore adjustments are applied. */
  onLeaveIpc: ((t: Task) => void) | null = null;
  /** The process behind an open /proc/PID directory. */
  pidOfDirectory: (file: OpenFile) => Pid | null = () => null;
  /** The first process ended. Decides what happens to the machine. */
  onInitExit: ((status: number) => void) | null = null;
  writeCore: ((t: Task, info: SigInfo) => Blocking<boolean>) | null = null;

  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }

  // -------------------------------------------------------------------------
  // Looking around
  // -------------------------------------------------------------------------

  *all(ns: PidNamespace = this.kernel.initPidns): Generator<Process> {
    for (const nr of [...ns.numbers.keys()].sort((a, b) => a - b)) {
      const p = ns.numbers.get(nr)?.process;
      if (p) yield p;
    }
  }
  /** The process with a number as `viewer` sees it, or fail with ESRCH. */
  process(viewer: Task, nr: number): Process {
    return this.kernelPid(viewer, nr)?.process ?? fail(ESRCH);
  }
  task(viewer: Task, nr: number): Task {
    return this.kernelPid(viewer, nr)?.task ?? fail(ESRCH);
  }
  kernelPid(viewer: Task, nr: number): Pid | undefined {
    return viewer.pidRef.ns.numbers.get(nr);
  }

  userThreads(uid: number): number {
    return this.perUser.get(uid) ?? 0;
  }
  private countUser(uid: number, by: number): void {
    const n = this.userThreads(uid) + by;
    if (n > 0) this.perUser.set(uid, n);
    else this.perUser.delete(uid);
  }
  /** The real uid of a thread changes. */
  moveUser(from: number, to: number): void {
    this.countUser(from, -1);
    this.countUser(to, 1);
  }

  /** No member's parent is in the same session but another group: nobody could continue it. See setpgid(2). */
  isOrphaned(group: Pid, without: Process | null = null): boolean {
    for (const p of group.group) {
      if (p === without || p.zombie || !p.parent) continue;
      if (p.parent.isInit && p.parent.pid.global === 1) continue;
      if (p.parent.group !== group && p.parent.session === p.session) return false;
    }
    return true;
  }

  /** Pid and uid in a siginfo as the receiver sees them. */
  translateInfo(t: Task, info: SigInfo): SigInfo {
    if (info.raw || info.pid === undefined || info.code === SI_TIMER) return info;
    const sender = this.kernel.initPidns.numbers.get(info.pid);
    const pid = info.code === SI_KERNEL ? 0 : (sender?.in(t.pidRef.ns) ?? (t.pidRef.ns === this.kernel.initPidns ? info.pid : 0));
    return { ...info, pid, uid: info.uid === undefined ? 0 : t.cred.userns.showUid(info.uid) };
  }

  // -------------------------------------------------------------------------
  // Creating
  // -------------------------------------------------------------------------

  private admit(t: Task, uid: number): void {
    if (this.threads >= this.kernel.settings.threadsMax) fail(EAGAIN);
    if (this.userThreads(uid) >= t.limit(RLIMIT_NPROC) && uid !== 0) {
      if (!t.capable(CAP_SYS_RESOURCE) && !t.capable(CAP_SYS_ADMIN)) fail(EAGAIN);
    }
  }

  private bindLimits(p: Process, space: AddressSpace, files: FdTable): void {
    space.stackLimit = () => p.limits[RLIMIT_STACK]!.soft;
    files.limit = () => Math.min(p.limits[RLIMIT_NOFILE]!.soft, this.kernel.settings.nrOpen);
  }

  /** The very first process. */
  createInit(space: AddressSpace, fs: FsContext, cred: Cred, ns: Namespaces, limits: Limit[]): Task {
    const t = this.begin({ pid: new Pid(this.kernel.initPidns), parent: null, space, fs, cred, ns, limits, comm: 'init', group: this.kernel.cgroups.root });
    this.kernel.initPidns.init = t.process;
    return t;
  }

  /** A process that is no copy of another one: the first, and what the owner of the machine starts. It leads a session. */
  begin(parts: { pid: Pid; parent: Process | null; space: AddressSpace; fs: FsContext; cred: Cred; ns: Namespaces; limits: Limit[]; comm: string; group: Cgroup; hidden?: boolean }): Task {
    const { pid, parent, space, fs, cred, ns, limits, comm, group, hidden = false } = parts;
    const p = new Process(this.kernel, pid, parent, pid, pid, limits, parent ? SIGCHLD : 0);
    const files = new FdTable();
    const { files: ops, filesystems } = this.kernel;
    files.onClose = (file, fd, table) => {
      filesystems.locks.closed(file, table);
      if (ops.notifier.notices.size > 0) ops.notifier.descriptorClosed(fd, table);
    };
    const t = new Task(this.kernel, pid, p, { space, fs, files, handlers: new SignalHandlers(), cred, ns, comm });
    p.leader = t;
    if (parent) {
      p.parentTask = parent.leader;
      parent.children.add(p);
    }
    this.bindLimits(p, space, files);
    p.hidden = hidden;
    if (!hidden) this.threads++;
    this.countUser(cred.uid, 1);
    group.add(t);
    return t;
  }

  /** clone(2), clone3(2), fork, vfork. Returns the child. */
  clone(t: Task, r: CloneRequest): Task {
    const { flags } = r;
    const want = (bit: number): boolean => has(flags, bit);
    if (want(CLONE_THREAD) && !want(CLONE_SIGHAND)) fail(EINVAL);
    if (want(CLONE_SIGHAND) && !want(CLONE_VM)) fail(EINVAL);
    if (want(CLONE_SIGHAND) && want(CLONE_CLEAR_SIGHAND)) fail(EINVAL);
    if (want(CLONE_FS) && (want(CLONE_NEWNS) || want(CLONE_NEWUSER))) fail(EINVAL);
    if (want(CLONE_THREAD) && (want(CLONE_NEWUSER) || want(CLONE_NEWPID) || t.ns.pidForChildren !== t.pidRef.ns)) fail(EINVAL);
    if (want(CLONE_SYSVSEM) && want(CLONE_NEWIPC)) fail(EINVAL);
    if (want(CLONE_PARENT) && t.process.isInit) fail(EINVAL);
    if (want(CLONE_VM) && want(CLONE_NEWPID) && want(CLONE_SIGHAND)) fail(EINVAL);
    if (r.exitSignal < 0 || r.exitSignal > 64) fail(EINVAL);

    const cred = want(CLONE_NEWUSER) ? makeUserNamespace(t) : t.cred;
    this.admit(t, cred.uid);
    const group = r.cgroup === undefined ? t.cgroup : this.kernel.cgroups.target(t, t.files.get(r.cgroup, true));
    group.admit();

    const thread = want(CLONE_THREAD);
    if (!thread) t.process.workload?.admit();
    const undo: (() => void)[] = [];
    try {
      const fs = want(CLONE_FS) ? t.fs.hold() : t.fs.copy();
      undo.push(() => fs.drop());
      const ns = makeNamespaces(t, flags, cred, fs, true);
      undo.push(() => dropNamespaces(ns));
      const files = want(CLONE_FILES) ? t.files.hold() : t.files.copy();
      undo.push(() => files.drop());
      const parentSpace = t.space!;
      const space = want(CLONE_VM) ? parentSpace.hold() : parentSpace.fork();
      undo.push(() => space.drop());
      const handlers = want(CLONE_SIGHAND) ? t.handlers : new SignalHandlers(want(CLONE_CLEAR_SIGHAND) ? undefined : t.handlers);
      if (want(CLONE_CLEAR_SIGHAND)) {
        t.handlers.actions.forEach((a, i) => {
          if (a.handler === SIG_IGN) handlers.actions[i]!.handler = SIG_IGN;
        });
      }
      const pid = new Pid(ns.pidForChildren, r.setTid);
      undo.push(() => pid.releaseIfUnused());
      // The last thing that can go wrong, so it comes before the child is visible to anybody.
      if (want(CLONE_PIDFD)) {
        const fd = t.files.install(new PidFile(t, pid, O_RDWR, thread), true);
        undo.push(() => void t.files.close(fd));
        t.mem.writeU32(r.pidfd, fd);
      }
      const parts = { space, fs, files, handlers, cred, ns, comm: t.comm };

      let p = t.process;
      if (!thread) {
        const parent = want(CLONE_PARENT) ? t.process.parent : t.process;
        p = new Process(this.kernel, pid, parent, t.process.group, t.process.session, t.process.limits.map((l) => ({ ...l })), want(CLONE_PARENT) ? t.process.exitSignal : r.exitSignal);
        p.terminal = t.process.terminal;
        p.parentTask = want(CLONE_PARENT) ? t.process.parentTask : t;
        p.hasSubreaper = t.process.hasSubreaper || t.process.subreaper;
        p.oomScoreAdj = t.process.oomScoreAdj;
        p.oomScoreAdjMin = t.process.oomScoreAdjMin;
        parent?.children.add(p);
        if (!pid.ns.init) pid.ns.init = p;
        t.process.workload?.add(p);
        this.forks++;
      }
      const child = new Task(this.kernel, pid, p, parts);
      if (thread) p.threaded = true;
      else {
        p.leader = child;
        if (!want(CLONE_VM)) this.bindLimits(p, space, files);
        else if (!want(CLONE_FILES)) files.limit = () => Math.min(p.limits[RLIMIT_NOFILE]!.soft, this.kernel.settings.nrOpen);
      }
      this.threads++;
      this.countUser(cred.uid, 1);

      child.copyRegisters(t);
      child.setX(10, 0);
      if (r.stack !== 0) child.setX(2, r.stack);
      if (want(CLONE_SETTLS)) child.setX(4, r.tls);
      child.blocked = t.blocked;
      child.altStack = want(CLONE_VM) && !want(CLONE_VFORK) ? { sp: 0, size: 0, flags: 2 } : { ...t.altStack };
      child.clearChildTid = want(CLONE_CHILD_CLEARTID) ? r.childTid : 0;
      child.noNewPrivs = t.noNewPrivs;
      child.keepCaps = t.keepCaps;
      child.personality = t.personality;
      child.timerSlack = child.defaultSlack = t.timerSlack;
      child.ioPriority = t.ioPriority;
      child.seccomp = t.seccomp?.inherit() ?? null;
      child.thpDisabled = t.thpDisabled;
      if (!want(CLONE_VM)) child.rseq = { ...t.rseq };
      this.inheritScheduling(t, child);
      group.add(child);
      this.kernel.keys.forked(t, child);
      if (want(CLONE_SYSVSEM)) {
        child.semUndo = t.semUndo ??= new UndoList();
        child.semUndo.users++;
      }

      // Too late to fail: a bad address only means that the number is not there.
      const tell = (mem: { writeU32(at: number, n: number): void }, at: number, nr: number): void => {
        try {
          mem.writeU32(at, nr);
        } catch (e) {
          if (!(e instanceof Errno)) throw e;
        }
      };
      if (want(CLONE_PARENT_SETTID)) tell(t.mem, r.parentTid, pid.in(t.pidRef.ns));
      if (want(CLONE_CHILD_SETTID)) tell(space, r.childTid, pid.own);
      if (want(CLONE_VFORK)) p.vforkDone = false;
      return child;
    } catch (e) {
      for (const fn of undo.reverse()) fn();
      throw e;
    }
  }

  private inheritScheduling(from: Task, to: Task): void {
    to.policy = from.policy;
    to.nice = from.nice;
    to.rtPriority = from.rtPriority;
    to.virtualTime = from.virtualTime;
    to.deadline = { ...from.deadline };
    if (!from.resetOnFork) return;
    if (from.policy === SCHED_FIFO || from.policy === SCHED_RR || from.policy === SCHED_DEADLINE) {
      to.policy = SCHED_OTHER;
      to.rtPriority = 0;
      to.nice = 0;
    } else if (to.nice < 0) {
      to.nice = 0;
    }
  }

  /** Let a new thread run for the first time. */
  launch(child: Task): void {
    if (!child.process.hidden && child === child.process.leader) this.started++;
    const parent = child.process.parentTask;
    this.onEvent?.('fork', parent ?? child, [child.tid, child.pid]);
    this.kernel.scheduler.enqueue(child, false);
  }

  // -------------------------------------------------------------------------
  // Ending
  // -------------------------------------------------------------------------

  /** exit_group(2), or death by signal: the whole process goes. */
  exitGroup(t: Task, status: number): void {
    const p = t.process;
    if (p.exiting) return;
    p.exiting = true;
    p.exitStatus = status;
    for (const o of p.tasks) {
      if (o === t) continue;
      o.pending.add({ signo: SIGKILL, code: SI_KERNEL });
      o.attention = true;
      o.wake('signal');
      o.tracing?.release();
    }
    p.continueQueue.wakeAll();
    t.attention = true;
  }

  /** End one thread. Called on its way back to user mode, never comes back. */
  *exitThread(t: Task, status: number): Blocking<void> {
    const p = t.process;
    if (t.tracing) yield* t.tracing.exitStop(t, status);
    t.exited = true;
    t.exitStatus = status;
    const killed = (status & 0x7f) !== 0 || (t.pending.set & sigBit(SIGKILL)) !== 0n;
    t.pending.clear();

    this.kernel.futexes.release(t);
    for (const fn of this.onThreadExit) fn(t);
    this.onEvent?.('exit', t, t === p.leader ? [status, p.exitSignal, ...this.parentIds(p)] : [status, -1, 0, 0]);
    const others = [...p.tasks].filter((o) => o !== t && !o.exited);
    const last = others.length === 0;
    if (last && !p.exiting) {
      p.exiting = true;
      p.exitStatus = status;
    }
    if (last) p.pastUsage.maxRss = Math.max(p.pastUsage.maxRss, (t.space?.peakRss ?? 0) * 4);
    this.kernel.accounting.ended(t, killed, last);
    this.onStats?.(t, { status, killed, last });
    // The last process of a pid namespace takes everybody else along.
    if (last && p.isInit && p.pid.ns.parent) {
      yield* this.emptyNamespace(t, p.pid.ns);
      this.kernel.accounting.stop(t, p.pid.ns);
    }

    const space = t.space!;
    p.pastUsage.minorFaults += last ? space.minorFaults : 0;
    p.pastUsage.majorFaults += last ? space.majorFaults : 0;
    if (this.kernel.servedByPrograms > 0 && t.files.users === 1) yield* t.files.closeSlowly(t, [...t.files].map(([fd]) => fd), true);
    t.files.drop();
    t.fs.drop();
    t.space = null;
    space.drop();
    this.finishVfork(p);
    dropNamespaces(t.ns);

    addUsage(p.pastUsage, t.usage);
    addIo(p.pastIo, t.io);
    p.past.lived += this.kernel.now() - t.startTime;
    p.past.runs += timesRun(t);
    p.tasks.delete(t);
    t.cgroup.remove(t);
    if (!p.hidden) this.threads--;
    this.countUser(t.cred.uid, -1);
    t.state = 'dead';
    t.pidRef.task = null;
    for (const child of [...p.children]) {
      if (child.parentTask === t && child.leader.parentDeathSignal) {
        this.kernel.signals.sendToProcess(child, { signo: child.leader.parentDeathSignal, code: SI_USER, pid: p.pid.global, uid: t.cred.uid });
      }
    }
    for (const traced of [...p.tracees]) {
      if (traced.tracing?.tracer !== t) continue;
      traced.tracing.tracerDied(traced);
      if (traced.process.zombie && traced === traced.process.leader && traced.process.parent !== p) this.tellExit(traced.process, traced);
    }
    if (last) this.processEnd(p, t);
    else {
      t.pidRef.exitQueue.wakeAll(POLLIN);
      t.pidRef.releaseIfUnused();
      // Someone may wait for the other threads to be gone (exec).
      p.continueQueue.wakeAll();
    }
    t.tracing?.threadGone(t);
  }

  /** The thread that started a process, or who took its place. */
  private parentIds(p: Process): [number, number] {
    const parent = p.parentTask?.exited ? p.parent?.leader : p.parentTask;
    return parent ? [parent.tid, parent.pid] : [0, 0];
  }

  finishVfork(p: Process): void {
    if (p.vforkDone) return;
    p.vforkDone = true;
    p.vforkQueue.wakeAll();
  }

  private *emptyNamespace(t: Task, ns: PidNamespace): Blocking<void> {
    ns.dead = true;
    for (const p of this.all(ns)) {
      if (p !== t.process) this.kernel.signals.sendToProcess(p, { signo: SIGKILL, code: SI_KERNEL }, true);
    }
    const others = (): boolean => [...this.all(ns)].some((p) => p !== t.process && !p.zombie);
    while (others()) {
      yield* t.sleep(t.process.childQueue, { uninterruptible: true, deadline: this.kernel.now() + 50e6 });
    }
    for (const p of [...this.all(ns)]) if (p !== t.process && p.zombie) this.reap(p);
  }

  private processEnd(p: Process, last: Task): void {
    p.zombie = true;
    if (!p.hidden) this.exited++;
    p.workload?.remove(p);
    p.timers?.stopAll();
    for (const fn of this.onProcessExit) fn(p);

    if (p.pid.global === 1) {
      this.onInitExit?.(p.exitStatus);
      if (this.kernel.halted) return;
    }
    if (p.session === p.pid) p.terminal?.sessionEnded(p);
    p.terminal = null;

    // Groups that nobody can continue any more.
    const groups = new Set([p.group]);
    for (const c of p.children) groups.add(c.group);
    const orphanedBefore = new Map([...groups].map((g) => [g, this.isOrphaned(g)]));

    const heir = this.heir(p);
    for (const c of [...p.children]) this.adopt(c, p, heir);

    for (const g of groups) {
      if (orphanedBefore.get(g) || !this.isOrphaned(g, p)) continue;
      if (![...g.group].some((m) => m !== p && m.stopped)) continue;
      const members = [...g.group].filter((m) => m !== p);
      this.kernel.signals.sendToGroup(members, { signo: SIGHUP, code: SI_KERNEL });
      this.kernel.signals.sendToGroup(members, { signo: SIGCONT, code: SI_KERNEL });
    }
    p.pid.exitQueue.wakeAll(POLLIN);
    this.tellExit(p, last);
  }

  /** Who takes over the children of `p`. */
  private heir(p: Process): Process | null {
    if (p.hasSubreaper) {
      for (let up = p.parent; up; up = up.parent) {
        if (up.pid.ns !== p.pid.ns) break;
        if (up.subreaper && !up.zombie) return up;
      }
    }
    const init = p.pid.ns.init;
    if (init && init !== p) return init;
    return p.pid.ns.parent?.init ?? null;
  }

  private adopt(c: Process, from: Process, to: Process | null): void {
    from.children.delete(c);
    c.parent = to;
    c.parentTask = to?.leader ?? null;
    if (!to) return;
    to.children.add(c);
    // Only SIGCHLD makes sense for a parent that did not create it.
    if (c.exitSignal !== 0) c.exitSignal = SIGCHLD;
    if (c.zombie) this.tellExit(c, c.leader);
  }

  private tellExit(p: Process, _last: Task): void {
    const { parent } = p;
    const tracedElsewhere = p.leader.tracing !== null && p.leader.tracing.tracer.process !== parent;
    if (!parent) return;
    if (tracedElsewhere) {
      p.leader.tracing!.tracer.process.childQueue.wakeAll();
      return;
    }
    const action = parent.leader.handlers.actions[SIGCHLD]!;
    const ignored = p.exitSignal === SIGCHLD && (action.handler === SIG_IGN || (action.flags & SA_NOCLDWAIT) !== 0);
    if (p.exitSignal !== 0 && !(ignored && action.handler === SIG_IGN)) {
      this.kernel.signals.sendToProcess(parent, this.exitInfo(p, p.exitSignal));
    }
    const traced = p.leader.tracing !== null;
    if ((ignored && !traced) || parent.pid.ns.dead) this.reap(p);
    parent.childQueue.wakeAll();
  }

  /** The tracer has seen the end of a process that somebody else created. Now its parent hears about it. */
  tracerSaw(p: Process): void {
    const { leader } = p;
    leader.tracing?.tracer.process.tracees.delete(leader);
    leader.tracing = null;
    this.tellExit(p, leader);
  }

  /** siginfo for the end of a process, for SIGCHLD and waitid(2). */
  exitInfo(p: Process, signo: number): SigInfo {
    const s = p.exitStatus;
    const killed = (s & 0x7f) !== 0;
    const u = p.usage();
    return {
      signo,
      code: killed ? (s & 0x80 ? CLD_DUMPED : CLD_KILLED) : CLD_EXITED,
      pid: p.pid.global,
      uid: p.leader.cred.uid,
      status: killed ? s & 0x7f : (s >>> 8) & 0xff,
      utime: Math.floor(u.utime / 1e7),
      stime: Math.floor(u.stime / 1e7),
    };
  }

  /** The last trace of a process disappears. */
  reap(p: Process, waited = false): void {
    if (p.reaped) return;
    p.reaped = true;
    const { parent } = p;
    if (parent) {
      // Only for those who asked, see RUSAGE_CHILDREN in getrusage(2).
      if (waited) {
        addUsage(parent.childUsage, p.usage());
        addIo(parent.pastIo, p.io());
        addUsage(parent.childUsage, p.childUsage);
      }
      parent.children.delete(p);
    }
    p.leader.tracing?.tracer.process.tracees.delete(p.leader);
    p.group.group.delete(p);
    p.session.session.delete(p);
    p.pid.process = null;
    p.pid.ended = { status: p.exitStatus, cgroup: p.leader.cgroup.id };
    if (p.pid.ns.init === p) p.pid.ns.init = null;
    for (const id of new Set([p.pid, p.group, p.session])) id.releaseIfUnused();
  }

  /** Move to another process group (and session). */
  setGroup(p: Process, group: Pid, session: Pid = p.session): void {
    const old = [p.group, p.session];
    p.group.group.delete(p);
    p.session.session.delete(p);
    p.group = group;
    p.session = session;
    group.group.add(p);
    session.session.add(p);
    for (const id of old) id.releaseIfUnused();
  }

  // -------------------------------------------------------------------------
  // Trouble
  // -------------------------------------------------------------------------

  /** All address spaces in use, each once. */
  spaces(): Set<AddressSpace> {
    const out = new Set<AddressSpace>();
    for (const p of this.all()) for (const t of p.tasks) if (t.space) out.add(t.space);
    return out;
  }

  /** Write a core file if limits and settings allow. */
  *dumpCore(t: Task, info: SigInfo): Blocking<boolean> {
    if (!this.writeCore || !t.space || t.process.coreDumping) return false;
    t.process.coreDumping = true;
    this.onEvent?.('coredump', t, this.parentIds(t.process));
    t.process.dump = { by: t, queue: new WaitQueue() };
    return yield* this.writeCore(t, info);
  }

  /** No frame is left. The process that uses the most memory has to go, see /proc/PID/oom_score in proc(5). */
  outOfMemory(t: Task): void {
    const victim = this.pickVictim([...this.all()]);
    if (!victim) {
      t.pending.add({ signo: SIGKILL, code: SI_KERNEL });
      t.attention = true;
      return;
    }
    this.kernel.log(3, `Out of memory: Killed process ${victim.pid.global} (${victim.leader.comm})`);
    this.kernel.signals.sendToProcess(victim, { signo: SIGKILL, code: SI_KERNEL }, true);
    // Let the victim end before the thread that ran into this tries again.
    if (victim !== t.process) this.kernel.scheduler.yield(t);
  }

  /** Points from 0 to 2000, higher goes first. */
  badness(p: Process): number {
    const space = [...p.tasks][0]?.space;
    if (!space || p.oomScoreAdj === -1000) return 0;
    const used = space.rss + space.swapped + space.tableBytes / 4096;
    return Math.max(1, Math.round((used * 1000) / (this.kernel.phys.total + this.kernel.phys.swap.total)) + p.oomScoreAdj);
  }
  pickVictim(among: Process[]): Process | null {
    let best: Process | null = null;
    let most = 0;
    for (const p of among) {
      if (p.zombie || p.exiting || (p.isInit && p.pid.global === 1)) continue;
      const points = this.badness(p);
      if (points > most) {
        most = points;
        best = p;
      }
    }
    return best;
  }

  /** setsid(2) and friends refuse in these cases. */
  static refuse(condition: boolean): void {
    if (condition) fail(EPERM);
  }
}
