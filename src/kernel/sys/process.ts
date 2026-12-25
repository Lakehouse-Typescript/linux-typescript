/** Processes: clone(2), execve(2), wait(2), prctl(2), pidfds and looking at others. */
import { TASK_SIZE } from '../../cpu/layout.ts';
import { isDir, O_NONBLOCK, O_RDWR } from '../../fs/vfs.ts';
import { fromBytes } from '../../lib/bytes.ts';
import { StructWriter } from '../../lib/struct.ts';
import { pageUp } from '../../mm/address-space.ts';
import type { Cred } from '../cred.ts';
import {
  CAP_LAST, CAP_SETPCAP, CAP_SYS_ADMIN, CAP_SYS_RESOURCE, capBit, CAPS_NONE, CAP_SYS_PTRACE,
} from '../cred.ts';
import {
  E2BIG, EACCES, EAGAIN, EBADF, ECHILD, EFAULT, EINVAL, EMFILE, ENOENT, EPERM, Errno, ESRCH, fail, RESTART_IF_ALLOWED,
} from '../errno.ts';
import { Exec } from '../exec.ts';
import { UserBuf } from '../iobuf.ts';
import {
  CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWTIME, CLONE_NEWUSER, CLONE_NEWUTS,
} from '../namespaces.ts';
import { changeNamespaces, makeNamespaces, makeUserNamespace, setNamespace } from '../nsproxy.ts';
import type { Pid } from '../pid.ts';
import { PidFile } from '../pidfd.ts';
import {
  CLONE_CLEAR_SIGHAND, CLONE_DETACHED, CLONE_FILES, CLONE_FS, CLONE_INTO_CGROUP, CLONE_PARENT_SETTID,
  CLONE_PIDFD, CLONE_PTRACE, CLONE_SIGHAND, CLONE_SYSVSEM, CLONE_THREAD, CLONE_UNTRACED, CLONE_VFORK, CLONE_VM, exitedStatus,
} from '../processes.ts';
import type { CloneRequest } from '../processes.ts';
import { EVENT_CLONE, EVENT_FORK, EVENT_VFORK, EVENT_VFORK_DONE, mayInspect, Tracing } from '../ptrace.ts';
import { NotifyFile, SECCOMP_ACTIONS, SeccompState } from '../seccomp.ts';
import {
  CLD_CONTINUED, CLD_DUMPED, CLD_EXITED, CLD_KILLED, CLD_STOPPED, CLD_TRAPPED, decodeSigInfo, SI_TKILL, SIGCHLD, SIGCONT, SIGINFO_SIZE, SIGSTOP,
  SI_USER,
} from '../signals.ts';
import type { SigInfo } from '../signals.ts';
import { noUsage } from '../task.ts';
import type { Process, Task, Usage } from '../task.ts';
import { reportChanges } from '../userfaultfd.ts';
import type { Blocking, Maybe } from '../wait.ts';
import { setUserDispatch } from '../user-dispatch.ts';
import { AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, baseOf, checkFlags, pathArg, readGrowing, readVecs, timevalBytes } from './common.ts';
import type { Table } from './common.ts';

const has = (flags: number, bit: number): boolean => Math.floor(flags / bit) % 2 === 1;

// ---------------------------------------------------------------------------
// clone
// ---------------------------------------------------------------------------

function* clone(t: Task, r: CloneRequest): Blocking<number> {
  const { kernel } = t;
  const { flags } = r;
  let event = has(flags, CLONE_VFORK) ? EVENT_VFORK : r.exitSignal === SIGCHLD ? EVENT_FORK : EVENT_CLONE;
  const { tracing } = t;
  if (has(flags, CLONE_UNTRACED) || !tracing?.has(event)) event = 0;
  const child = kernel.processes.clone(t, r);
  const nr = child.pidRef.in(t.pidRef.ns);
  if (tracing && (event !== 0 || has(flags, CLONE_PTRACE))) {
    const own = Tracing.attach(child, tracing.tracer, tracing.seized);
    own.options = tracing.options;
    if (tracing.seized) own.stopAtStart(child);
    else kernel.signals.sendToTask(child, { signo: SIGSTOP, code: SI_USER }, true);
  }
  const p = child.process;
  // Whoever watches the memory knows about the child before that touches it.
  if (t.space!.changes.length > 0) yield* reportChanges(t, t.space!.changes.splice(0));
  kernel.processes.launch(child);
  if (event !== 0 && t.tracing) yield* t.tracing.event(t, event, child.pidRef.in(t.tracing.tracer.pidRef.ns));
  if (has(flags, CLONE_VFORK)) {
    while (!p.vforkDone && !t.dying) yield* t.sleep(p.vforkQueue, { uninterruptible: !t.interrupted });
    if (event !== 0 && t.tracing?.has(EVENT_VFORK_DONE)) yield* t.tracing.event(t, EVENT_VFORK_DONE, nr);
  }
  return nr;
}

const CLONE3_FLAGS = CLONE_CLEAR_SIGHAND + CLONE_INTO_CGROUP + 0xffffff00;

function clone3(t: Task, addr: number, size: number): Maybe<number> {
  const r = readGrowing(t, addr, size, 64, 88, E2BIG);
  const flags = r.u64();
  const [pidfd, childTid, parentTid, exitSignal, stack, stackSize, tls, setTid, setTidCount, cgroup] = Array.from({ length: 10 }, () => r.u64()) as [
    number, number, number, number, number, number, number, number, number, number,
  ];
  if (flags > CLONE3_FLAGS + 0xff || flags % 256 & ~CLONE_NEWTIME) fail(EINVAL);
  if (has(flags, CLONE_DETACHED)) fail(EINVAL);
  if (exitSignal > 64 || ((has(flags, CLONE_THREAD) || has(flags, 0x8000)) && exitSignal !== 0)) fail(EINVAL);
  if ((stack === 0) !== (stackSize === 0)) fail(EINVAL);
  if (stack !== 0 && (stack > TASK_SIZE || stack + stackSize > TASK_SIZE)) fail(EINVAL);
  if (setTidCount > 32 || (setTid === 0) !== (setTidCount === 0)) fail(EINVAL);
  const wanted: number[] = [];
  for (let i = 0; i < setTidCount; i++) {
    const n = t.mem.readI32(setTid + i * 4);
    if (n <= 0) fail(EINVAL);
    wanted.push(n);
  }
  let ns = t.ns.pidForChildren;
  for (let i = 0; i < wanted.length; i++) {
    if (!t.capable(CAP_SYS_ADMIN, ns.userns) && !t.capable(40, ns.userns)) fail(EPERM);
    if (ns.parent) ns = ns.parent;
    else if (i + 1 < wanted.length) fail(EINVAL);
  }
  return clone(t, {
    flags, exitSignal, stack: stack === 0 ? 0 : stack + stackSize, tls, parentTid, childTid, pidfd,
    setTid: wanted, ...(has(flags, CLONE_INTO_CGROUP) ? { cgroup } : {}),
  });
}

// ---------------------------------------------------------------------------
// exec
// ---------------------------------------------------------------------------

/** A null-terminated list of strings. */
function readStrings(t: Task, addr: number): string[] {
  const out: string[] = [];
  if (addr === 0) return out;
  let total = 0;
  for (let i = 0; ; i++) {
    const p = t.mem.readU64(addr + i * 8);
    if (p === 0) return out;
    let s: string;
    try {
      s = t.mem.readString(p, 131072);
    } catch (e) {
      if (e instanceof Errno && e.errno === 36) return fail(E2BIG);
      throw e;
    }
    total += s.length + 9;
    if (total > 7 << 20) fail(E2BIG);
    out.push(s);
  }
}

const exec = new Exec();

function execve(t: Task, path: number, argv: number, envp: number): Maybe<number> {
  return exec.run(t, { path: pathArg(t, path), argv: readStrings(t, argv), envp: readStrings(t, envp) });
}
const AT_EXECVE_CHECK = 0x10000;
function execveat(t: Task, dirfd: number, addr: number, argv: number, envp: number, flags: number): Maybe<number> {
  checkFlags(flags, AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_EXECVE_CHECK);
  const path = pathArg(t, addr);
  const args = { argv: readStrings(t, argv), envp: readStrings(t, envp), checkOnly: (flags & AT_EXECVE_CHECK) !== 0 };
  if (path === '' && flags & AT_EMPTY_PATH) {
    const file = t.files.get(dirfd, true);
    if (isDir(file.inode.mode)) fail(EACCES);
    return exec.run(t, { path, file, ...args });
  }
  return exec.run(t, { path, base: baseOf(t, dirfd, path), follow: !(flags & AT_SYMLINK_NOFOLLOW), ...args });
}

// ---------------------------------------------------------------------------
// wait
// ---------------------------------------------------------------------------

const WNOHANG = 1;
const WUNTRACED = 2;
const WEXITED = 4;
const WCONTINUED = 8;
const WNOWAIT = 0x01000000;
const WNOTHREAD = 0x20000000;
const WALL = 0x40000000;
const WCLONE = 0x80000000;

interface News {
  /** As the caller sees it. */
  pid: number;
  /** Encoded as in wait(2). */
  status: number;
  code: number;
  uid: number;
  usage: Usage;
}

export function usageBytes(u: Usage): Uint8Array {
  const w = new StructWriter(144);
  w.raw(timevalBytes(BigInt(Math.floor(u.utime)))).raw(timevalBytes(BigInt(Math.floor(u.stime))));
  w.u64(u.maxRss).u64(0).u64(0).u64(0).u64(u.minorFaults).u64(u.majorFaults).u64(0).u64(u.readBlocks).u64(u.writeBlocks);
  w.u64(0).u64(0).u64(0).u64(u.voluntary).u64(u.involuntary);
  return w.bytes;
}

type Match = (pid: Pid, group: Pid) => boolean;

/** Look for something to report. Returns null when there is nothing yet, or fails with ECHILD. */
function look(t: Task, match: Match, options: number): News | null {
  const p = t.process;
  const keep = (options & WNOWAIT) !== 0;
  const ownOnly = (options & WNOTHREAD) !== 0;
  const ns = t.pidRef.ns;
  let any = false;

  const ended = (c: Process, seenByTracer: boolean): News => {
    const s = c.exitStatus;
    const usage = c.usage();
    const news: News = {
      pid: c.pid.in(ns), status: s, uid: c.leader.cred.uid, usage: maxOf(usage, c.childUsage),
      code: s & 0x7f ? (s & 0x80 ? CLD_DUMPED : CLD_KILLED) : CLD_EXITED,
    };
    if (!keep) {
      if (seenByTracer && c.parent !== p) t.kernel.processes.tracerSaw(c);
      else t.kernel.processes.reap(c, true);
    }
    return news;
  };

  for (const o of p.tracees) {
    const tr = o.tracing!;
    if (ownOnly && tr.tracer !== t) continue;
    if (!match(o.pidRef, o.process.group)) continue;
    const c = o.process;
    const leads = o === c.leader;
    any = true;
    if (leads && c.zombie) {
      if (options & WEXITED) return ended(c, true);
      continue;
    }
    if (tr.report && tr.news) {
      if (!keep) tr.news = false;
      const { status } = tr.report;
      return { pid: o.pidRef.in(ns), status, code: CLD_TRAPPED, uid: o.cred.uid, usage: { ...o.usage } };
    }
  }
  const gone = p.endedTracees.findIndex((e) => (!ownOnly || e.tracer === t) && match(e.pid, e.pid));
  if (gone >= 0) {
    any = true;
    if (options & WEXITED) {
      const e = p.endedTracees[gone]!;
      if (!keep) p.endedTracees.splice(gone, 1);
      return { pid: e.pid.in(ns), status: e.status, code: e.status & 0x7f ? CLD_KILLED : CLD_EXITED, uid: e.uid, usage: noUsage() };
    }
  }
  for (const c of p.children) {
    if (ownOnly && c.parentTask !== t) continue;
    if (!match(c.pid, c.group)) continue;
    // Children that do not send SIGCHLD are waited for separately.
    if (!(options & WALL) && (c.exitSignal !== SIGCHLD) !== ((options & WCLONE) !== 0)) continue;
    const tracer = c.leader.tracing?.tracer.process;
    if (tracer === p) continue; // seen above
    any = true;
    if (c.zombie) {
      // While somebody else traces it, only that one may see the end.
      if (options & WEXITED && !tracer) return ended(c, false);
      continue;
    }
    if (c.stopNews && c.stopped && options & WUNTRACED) {
      if (!keep) c.stopNews = false;
      return { pid: c.pid.in(ns), status: (c.stopSignal << 8) | 0x7f, code: CLD_STOPPED, uid: c.leader.cred.uid, usage: c.usage() };
    }
    if (c.continueNews && options & WCONTINUED) {
      if (!keep) c.continueNews = false;
      return { pid: c.pid.in(ns), status: 0xffff, code: CLD_CONTINUED, uid: c.leader.cred.uid, usage: c.usage() };
    }
  }
  return any ? null : fail(ECHILD);
}
function maxOf(a: Usage, b: Usage): Usage {
  return {
    ...a, utime: a.utime + b.utime, stime: a.stime + b.stime, minorFaults: a.minorFaults + b.minorFaults, majorFaults: a.majorFaults + b.majorFaults,
    voluntary: a.voluntary + b.voluntary, involuntary: a.involuntary + b.involuntary, maxRss: Math.max(a.maxRss, b.maxRss),
  };
}

function* waitFor(t: Task, match: Match, options: number, noWait: boolean): Blocking<News | null | number> {
  for (;;) {
    const news = look(t, match, options);
    if (news) return news;
    if (options & WNOHANG) return null;
    if (noWait) return -EAGAIN;
    if ((yield* t.sleep(t.process.childQueue)) === 'signal') return -RESTART_IF_ALLOWED;
  }
}

function* wait4(t: Task, pid: number, statusAt: number, options: number, usageAt: number): Blocking<number> {
  options >>>= 0;
  if (options & ~(WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WALL | WCLONE)) return -EINVAL;
  if (pid === -0x80000000) return -ESRCH;
  const { numbers } = t.pidRef.ns;
  let match: Match;
  if (pid === -1) match = () => true;
  else if (pid > 0) match = (p) => p === numbers.get(pid);
  else if (pid === 0) match = (_, group) => group === t.process.group;
  else match = (_, group) => group === numbers.get(-pid);
  const r = yield* waitFor(t, match, options | WEXITED, false);
  if (r === null) return 0;
  if (typeof r === 'number') return r;
  if (statusAt !== 0) t.mem.writeU32(statusAt, r.status);
  if (usageAt !== 0) t.mem.write(usageAt, usageBytes(r.usage));
  return r.pid;
}

function* waitid(t: Task, type: number, id: number, info: number, options: number, usageAt: number): Blocking<number> {
  options >>>= 0;
  if (options & ~(WNOHANG | WNOWAIT | WUNTRACED | WEXITED | WCONTINUED | WNOTHREAD | WALL | WCLONE)) return -EINVAL;
  if (!(options & (WEXITED | WUNTRACED | WCONTINUED))) return -EINVAL;
  const { numbers } = t.pidRef.ns;
  let match: Match;
  let noWait = false;
  switch (type) {
    case 0:
      match = () => true;
      break;
    case 1:
      if (id <= 0) return -EINVAL;
      match = (p) => p === numbers.get(id);
      break;
    case 2:
      if (id < 0) return -EINVAL;
      match = (_, group) => group === (id === 0 ? t.process.group : numbers.get(id));
      break;
    case 3: {
      if (id < 0) return -EINVAL;
      const f = t.files.get(id);
      if (!(f instanceof PidFile)) return -EBADF;
      noWait = (f.flags & O_NONBLOCK) !== 0;
      match = (p) => p === f.pid;
      break;
    }
    default:
      return -EINVAL;
  }
  const r = yield* waitFor(t, match, options, noWait);
  if (typeof r === 'number') return r;
  if (info !== 0) {
    const w = new StructWriter(SIGINFO_SIZE);
    if (r) {
      const s = r.status;
      const status = r.code === CLD_EXITED ? (s >>> 8) & 0xff : r.code === CLD_KILLED || r.code === CLD_DUMPED ? s & 0x7f : r.code === CLD_CONTINUED ? SIGCONT : s >>> 8;
      w.u32(SIGCHLD).u32(0).u32(r.code).skip(4).u32(r.pid).u32(t.cred.userns.showUid(r.uid)).u32(status);
    }
    // Only the documented fields are touched.
    t.mem.write(info, w.bytes.subarray(0, 28));
  }
  if (r && usageAt !== 0) t.mem.write(usageAt, usageBytes(r.usage));
  return 0;
}

// ---------------------------------------------------------------------------
// Groups and sessions
// ---------------------------------------------------------------------------

function setpgid(t: Task, pid: number, pgid: number): number {
  if (pgid < 0) fail(EINVAL);
  const me = t.process;
  const p = pid === 0 ? me : t.kernel.processes.process(t, pid);
  if (p !== me) {
    if (p.parent !== me) fail(ESRCH);
    if (p.session !== me.session) fail(EPERM);
    if (p.execed) fail(EACCES);
  }
  if (p.session === p.pid) fail(EPERM);
  const own = p.pid.in(t.pidRef.ns);
  const wanted = pgid === 0 ? own : pgid;
  const group = wanted === own ? p.pid : (t.pidRef.ns.numbers.get(wanted) ?? fail(EPERM));
  if (group !== p.pid && ![...group.group].some((m) => m.session === me.session)) fail(EPERM);
  if (group !== p.group) t.kernel.processes.setGroup(p, group);
  return 0;
}
function setsid(t: Task): number {
  const p = t.process;
  if (p.pid.group.size > 0 || p.pid.session.size > 0) fail(EPERM);
  t.kernel.processes.setGroup(p, p.pid, p.pid);
  t.kernel.processes.onEvent?.('sid', t, []);
  p.terminal = null;
  return p.pid.in(t.pidRef.ns);
}

// ---------------------------------------------------------------------------
// prctl
// ---------------------------------------------------------------------------

export const SECURE_ALL = 0xfff;
const KEEP_CAPS = 0x10;

/** Change credentials and forget what other processes may no longer look into. */
export function setCred(t: Task, change: Partial<Cred>): void {
  t.cred = t.cred.with(change);
}

function capAmbient(t: Task, what: number, cap: number, rest: number): number {
  const { cred } = t;
  if (what === 4) { // CLEAR_ALL
    if (cap !== 0 || rest !== 0) fail(EINVAL);
    setCred(t, { ambient: CAPS_NONE });
    return 0;
  }
  if (rest !== 0 || cap < 0 || cap > CAP_LAST) fail(EINVAL);
  const bit = capBit(cap);
  switch (what) {
    case 1: // IS_SET
      return cred.ambient & bit ? 1 : 0;
    case 2: // RAISE
      if (!(cred.permitted & cred.inheritable & bit) || cred.securebits & 0x40) fail(EPERM);
      setCred(t, { ambient: cred.ambient | bit });
      return 0;
    case 3: // LOWER
      setCred(t, { ambient: cred.ambient & ~bit });
      return 0;
    default:
      return fail(EINVAL);
  }
}

function setSecurebits(t: Task, bits: number): number {
  const old = t.cred.securebits;
  const locks = 0xaaa;
  if (bits & ~SECURE_ALL) fail(EPERM);
  if (((old & locks) >>> 1) & (old ^ bits) || old & locks & ~bits) fail(EPERM);
  if (!t.capable(CAP_SETPCAP, t.cred.userns)) fail(EPERM);
  setCred(t, { securebits: bits });
  return 0;
}

function setSeccomp(t: Task, mode: number, filter: number, flags: number): number {
  if (mode === 1) {
    if (filter !== 0 || flags !== 0) fail(EINVAL);
    if (t.seccomp && !t.seccomp.strict) fail(EINVAL);
    t.seccomp = new SeccompState(true, []);
    return 0;
  }
  if (mode !== 2) return fail(EINVAL);
  const TSYNC = 1;
  const LOG = 2;
  const NEW_LISTENER = 8;
  const TSYNC_ESRCH = 16;
  if (flags & ~0x3f) fail(EINVAL);
  if (flags & TSYNC && flags & NEW_LISTENER && !(flags & TSYNC_ESRCH)) fail(EINVAL);
  if (flags & 32 && !(flags & NEW_LISTENER)) fail(EINVAL);
  const length = t.mem.readU16(filter);
  const program = t.mem.readU64(filter + 8);
  if (length === 0 || length > 4096) fail(EINVAL);
  if (!t.noNewPrivs && !t.capable(CAP_SYS_ADMIN, t.cred.userns)) fail(EACCES);
  if (t.seccomp?.strict) fail(EINVAL);
  const raw = t.mem.read(program, length * 8);
  const listener = flags & NEW_LISTENER ? new NotifyFile(t.kernel) : null;
  const old = t.seccomp;
  let next: SeccompState;
  try {
    next = SeccompState.extend(old, raw, (flags & LOG) !== 0, false, listener);
  } catch (e) {
    listener?.drop();
    throw e;
  }
  if (flags & TSYNC) {
    for (const o of t.process.tasks) {
      if (o === t || o.exited) continue;
      const follows = o.seccomp === null || (!o.seccomp.strict && o.seccomp.isAncestorOf(old));
      if (!follows) return flags & TSYNC_ESRCH ? fail(ESRCH) : o.pidRef.in(t.pidRef.ns);
    }
    for (const o of t.process.tasks) {
      if (o.exited) continue;
      o.seccomp = next;
      if (t.noNewPrivs) o.noNewPrivs = true;
    }
  }
  t.seccomp = next;
  return listener ? t.files.install(listener, true) : 0;
}

const mdwe = Symbol('PR_SET_MDWE');

function prctl(t: Task, option: number, a: number, b: number, c: number, d: number): number {
  const { mem } = t;
  const zero = (...rest: number[]): void => {
    if (rest.some((x) => x !== 0)) fail(EINVAL);
  };
  const space = t.space!;
  switch (option) {
    case 1: // PDEATHSIG
      if (a < 0 || a > 64) fail(EINVAL);
      t.parentDeathSignal = a;
      return 0;
    case 2:
      mem.writeU32(a, t.parentDeathSignal);
      return 0;
    case 3: // DUMPABLE
      return space.dumpable;
    case 4:
      if (a !== 0 && a !== 1) fail(EINVAL);
      space.dumpable = a;
      return 0;
    case 7: // KEEPCAPS
      return t.cred.securebits & KEEP_CAPS ? 1 : 0;
    case 8:
      if (a < 0 || a > 1) fail(EINVAL);
      if (t.cred.securebits & 0x20) fail(EPERM);
      setCred(t, { securebits: a ? t.cred.securebits | KEEP_CAPS : t.cred.securebits & ~KEEP_CAPS });
      return 0;
    case 13: // TIMING
      return 0;
    case 14:
      return a === 0 ? 0 : fail(EINVAL);
    case 15: { // NAME
      const raw = new Uint8Array(16);
      const n = mem.readSome(a, raw);
      const end = raw.subarray(0, 15).indexOf(0);
      if (n < 15 && (end < 0 || end >= n)) fail(EFAULT);
      t.setName(fromBytes(raw.subarray(0, end < 0 ? 15 : end)));
      return 0;
    }
    case 16:
      mem.write(a, new StructWriter(16).str(t.comm, 16).bytes);
      return 0;
    case 21: // SECCOMP
      return t.seccomp?.mode ?? 0;
    case 22:
      return setSeccomp(t, a, b, 0);
    case 23: // CAPBSET
      if (a < 0 || a > CAP_LAST) fail(EINVAL);
      return t.cred.bounding & capBit(a) ? 1 : 0;
    case 24:
      if (!t.capable(CAP_SETPCAP, t.cred.userns)) fail(EPERM);
      if (a < 0 || a > CAP_LAST) fail(EINVAL);
      setCred(t, { bounding: t.cred.bounding & ~capBit(a) });
      return 0;
    case 27:
      return t.cred.securebits;
    case 28:
      return setSecurebits(t, a);
    case 29: // TIMERSLACK
      t.timerSlack = a <= 0 ? t.defaultSlack : a;
      return 0;
    case 30:
      return t.timerSlack;
    case 31:
    case 32: // PERF_EVENTS
      return 0;
    case 35:
      return setMemoryLayout(t, a, b, c, d);
    case 36: // CHILD_SUBREAPER
      t.process.subreaper = a !== 0;
      if (a !== 0) for (const child of t.process.children) markSubreaper(child);
      return 0;
    case 37:
      mem.writeU32(a, t.process.subreaper ? 1 : 0);
      return 0;
    case 38: // NO_NEW_PRIVS
      if (a !== 1) fail(EINVAL);
      zero(b, c, d);
      t.noNewPrivs = true;
      return 0;
    case 39:
      zero(a, b, c, d);
      return t.noNewPrivs ? 1 : 0;
    case 40: // TID_ADDRESS
      mem.writeU64(a, t.clearChildTid);
      return 0;
    case 41: // THP_DISABLE
      zero(b, c, d);
      t.thpDisabled = a !== 0;
      return 0;
    case 42:
      zero(a, b, c, d);
      return t.thpDisabled ? 1 : 0;
    case 47:
      return capAmbient(t, a, b, c | d);
    case 57: // IO_FLUSHER
      if (!t.capable(CAP_SYS_RESOURCE)) fail(EPERM);
      zero(b, c, d);
      if (a !== 0 && a !== 1) fail(EINVAL);
      t.ioFlusher = a === 1;
      return 0;
    case 58:
      if (!t.capable(CAP_SYS_RESOURCE)) fail(EPERM);
      zero(a, b, c, d);
      return t.ioFlusher ? 1 : 0;
    case 59: // SET_SYSCALL_USER_DISPATCH
      return setUserDispatch(t, a, b, c, d);
    case 65: { // MDWE
      zero(b, c, d);
      if (a & ~3 || a === 2) fail(EINVAL);
      const now = (t.extra.get(mdwe) as number | undefined) ?? 0;
      if (now && now !== a) fail(EPERM);
      t.extra.set(mdwe, a);
      return 0;
    }
    case 66:
      zero(a, b, c, d);
      return (t.extra.get(mdwe) as number | undefined) ?? 0;
    case 71: // RISCV_SET_ICACHE_FLUSH_CTX
      return a >= 0 && a <= 1 && b >= 0 && b <= 1 ? 0 : fail(EINVAL);
    case 0x53564d41: { // SET_VMA, ANON_NAME
      if (a !== 0) fail(EINVAL);
      let name = '';
      if (d !== 0) {
        try {
          name = mem.readString(d, 80);
        } catch (e) {
          return e instanceof Errno && e.errno === 36 ? fail(EINVAL) : fail(EFAULT);
        }
        if (/[^ -~]|[\\`$[\]]/.test(name)) fail(EINVAL);
      }
      if (b % 4096 !== 0) fail(EINVAL);
      const end = b + pageUp(c);
      if (c < 0 || end > TASK_SIZE) fail(EINVAL);
      if (end === b) return 0;
      space.update(b, end, (v) => {
        if (v.file && v.pages && !v.pages.permanent) fail(EBADF);
        v.label = d === 0 ? '' : `[anon:${name}]`;
      });
      return 0;
    }
    default:
      return fail(EINVAL);
  }
}
function markSubreaper(p: Process): void {
  p.hasSubreaper = true;
  for (const c of p.children) if (!c.hasSubreaper) markSubreaper(c);
}

function setMemoryLayout(t: Task, what: number, addr: number, size: number, rest: number): number {
  const space = t.space!;
  if (rest !== 0 || (size !== 0 && what !== 12 && what !== 14 && what !== 15)) fail(EINVAL);
  if (what === 15) { // MAP_SIZE
    t.mem.writeU32(addr, 104);
    return 0;
  }
  if (!t.capable(CAP_SYS_RESOURCE)) fail(EPERM);
  if (what === 12) { // AUXV
    if (size > 512) fail(EINVAL);
    const raw = t.mem.read(addr, size);
    const all = new Uint8Array(Math.max(space.auxv.length, size));
    all.set(raw);
    space.auxv = all;
    return 0;
  }
  if (what === 13) { // EXE_FILE
    const f = t.files.get(addr);
    f.hold();
    space.exe?.drop();
    space.exe = f;
    return 0;
  }
  if (addr < t.kernel.settings.mmapMinAddr || addr >= TASK_SIZE) fail(EINVAL);
  const fields = [null, 'codeStart', 'codeEnd', 'dataStart', 'dataEnd', 'stackStart', 'brkStart', 'brk', 'argStart', 'argEnd', 'envStart', 'envEnd'] as const;
  const field = fields[what];
  if (!field) return fail(EINVAL);
  if (!space.find(addr) && field !== 'brkStart' && field !== 'brk') fail(EINVAL);
  space[field] = addr;
  return 0;
}

// ---------------------------------------------------------------------------
// Namespaces
// ---------------------------------------------------------------------------

function unshare(t: Task, flags: number): number {
  flags >>>= 0;
  const known =
    CLONE_THREAD | CLONE_FS | CLONE_NEWNS | CLONE_SIGHAND | CLONE_VM | CLONE_FILES | CLONE_SYSVSEM | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET |
    CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWCGROUP | CLONE_NEWTIME;
  if (flags & ~known) fail(EINVAL);
  if (flags & CLONE_NEWUSER) flags |= CLONE_THREAD | CLONE_FS;
  if (flags & CLONE_VM) flags |= CLONE_SIGHAND;
  if (flags & CLONE_SIGHAND) flags |= CLONE_THREAD;
  if (flags & CLONE_NEWNS) flags |= CLONE_FS;
  if (flags & CLONE_THREAD && t.process.tasks.size > 1) fail(EINVAL);
  if (flags & CLONE_VM && t.space!.users > 1) fail(EINVAL);
  const spaces = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWCGROUP | CLONE_NEWTIME;
  const cred = flags & CLONE_NEWUSER ? makeUserNamespace(t) : t.cred;
  if (flags & CLONE_FS && t.fs.users > 1) {
    const own = t.fs.copy();
    t.fs.drop();
    t.fs = own;
  }
  if (flags & (spaces | CLONE_NEWUSER)) {
    const next = flags & spaces ? makeNamespaces(t, flags, cred, t.fs, false) : null;
    t.cred = cred;
    if (next) changeNamespaces(t, next);
  }
  if (flags & (CLONE_NEWIPC | CLONE_SYSVSEM)) t.kernel.processes.onLeaveIpc?.(t);
  if (flags & CLONE_FILES && t.files.users > 1) {
    if (t.files.size > t.kernel.settings.nrOpen) fail(EMFILE);
    const own = t.files.copy();
    own.limit = t.files.limit;
    t.files.drop();
    t.files = own;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// Other processes
// ---------------------------------------------------------------------------

function pidfdOpen(t: Task, nr: number, flags: number): number {
  const THREAD = 0o200; // PIDFD_THREAD is O_EXCL
  if (nr <= 0 || flags & ~(O_NONBLOCK | THREAD)) fail(EINVAL);
  const pid = t.pidRef.ns.numbers.get(nr) ?? fail(ESRCH);
  const thread = (flags & THREAD) !== 0;
  if (thread ? !pid.task : !pid.process) fail(pid.task ? ENOENT : ESRCH);
  return t.files.install(new PidFile(t, pid, O_RDWR | (flags & O_NONBLOCK), thread), true);
}

function pidfdSendSignal(t: Task, fd: number, signo: number, info: number, flags: number): number {
  if (flags & ~7 || flags & (flags - 1)) fail(EINVAL);
  const f = t.files.get(fd, true);
  const pid = f instanceof PidFile ? f.pid : (t.kernel.processes.pidOfDirectory(f) ?? fail(EBADF));
  const thread = flags & 1 || (flags === 0 && f instanceof PidFile && f.thread);
  if (signo < 0 || signo > 64) fail(EINVAL);
  if (!pid.numbers.some((n) => n.ns === t.pidRef.ns)) fail(EINVAL);
  const { signals } = t.kernel;
  let message: SigInfo = signals.userInfo(t, signo, Boolean(thread));
  if (info !== 0) {
    message = decodeSigInfo(t.mem.read(info, SIGINFO_SIZE));
    if (message.signo !== signo) fail(EINVAL);
    if (pid.process !== t.process && (message.code >= 0 || message.code === SI_TKILL)) fail(EPERM);
  }
  if (flags & 4) {
    const members = [...pid.group];
    if (members.length === 0) fail(ESRCH);
    const able = members.filter((m) => signals.mayKill(t, m, signo));
    if (able.length === 0) fail(EPERM);
    if (signo !== 0) signals.sendToGroup(able, message);
    return 0;
  }
  if (thread) {
    const target = pid.task ?? fail(ESRCH);
    if (!signals.mayKill(t, target.process, signo)) fail(EPERM);
    if (signo !== 0) signals.sendToTask(target, message);
    return 0;
  }
  const p = pid.process ?? fail(ESRCH);
  if (!signals.mayKill(t, p, signo)) fail(EPERM);
  if (signo !== 0) signals.sendToProcess(p, message);
  return 0;
}

function* processVm(t: Task, nr: number, local: number, localCount: number, remote: number, remoteCount: number, flags: number, write: boolean): Blocking<number> {
  if (flags !== 0) return -EINVAL;
  const mine = new UserBuf(t.mem, readVecs(t.mem, local, localCount));
  const theirs = readVecs(t.mem, remote, remoteCount);
  if (mine.left === 0 || theirs.length === 0) return 0;
  const target = t.pidRef.ns.numbers.get(nr)?.task ?? fail(ESRCH);
  if (!mayInspect(t, target, true)) return -EPERM;
  const space = target.space ?? fail(ESRCH);
  let done = 0;
  for (const v of theirs) {
    let at = v.addr;
    let left = v.length;
    while (left > 0 && mine.left > 0) {
      const part = new Uint8Array(space.beforeSecrets(at, Math.min(left, mine.left, 65536)));
      if (part.length === 0) return done > 0 ? done : -EFAULT;
      let n: number;
      if (write) {
        n = mine.take(part);
        const put = space.writeSome(at, part.subarray(0, n));
        done += put;
        if (put < n) return done > 0 ? done : -EFAULT;
      } else {
        n = space.readSome(at, part);
        const put = mine.put(part.subarray(0, n));
        done += put;
        if (put < part.length) return done > 0 ? done : -EFAULT;
      }
      at += n;
      left -= n;
    }
  }
  return done;
}

function kcmp(t: Task, a: number, b: number, type: number, x: number, y: number): number {
  const p = t.kernel.processes.task(t, a);
  const q = t.kernel.processes.task(t, b);
  if (!mayInspect(t, p, true) || !mayInspect(t, q, true)) fail(EPERM);
  const order = (m: object | null, n: object | null): number => (m === n ? 0 : rankOf(m) < rankOf(n) ? 1 : 2);
  switch (type) {
    case 0:
      return order(p.files.get(x, true), q.files.get(y, true));
    case 1:
      return order(p.space, q.space);
    case 2:
      return order(p.files, q.files);
    case 3:
      return order(p.fs, q.fs);
    case 4:
      return order(p.handlers, q.handlers);
    case 5:
    case 6:
      return 0;
    default:
      return fail(EINVAL);
  }
}
/** kcmp(2) promises an order without telling addresses. */
const ranks = new WeakMap<object, number>();
let lastRank = 0;
function rankOf(o: object | null): number {
  if (!o) return 0;
  let r = ranks.get(o);
  if (r === undefined) ranks.set(o, (r = ++lastRank));
  return r;
}

function rseq(t: Task, addr: number, length: number, flags: number, signature: number): number {
  const r = t.rseq;
  if (flags & 1) {
    if (flags !== 1) fail(EINVAL);
    if (r.addr !== addr || r.addr === 0) fail(EINVAL);
    if (r.length !== length) fail(EINVAL);
    if (r.signature !== signature) fail(EPERM);
    t.mem.writeU32(addr + 4, 0xffffffff);
    t.rseq = { addr: 0, length: 0, signature: 0 };
    return 0;
  }
  if (flags !== 0) fail(EINVAL);
  if (r.addr !== 0) {
    if (r.addr !== addr || r.length !== length) fail(EINVAL);
    return r.signature === signature ? fail(16) : fail(EPERM);
  }
  if (addr % 32 !== 0 || length < 32) fail(EINVAL);
  // There is one CPU, so the numbers never change. Nothing interrupts a sequence half way that would need an abort,
  // except a signal or another thread: kernel.ts looks at the descriptor then.
  t.mem.write(addr, new StructWriter(32).u32(0).u32(0).u64(0).u32(0).u32(0).u32(0).bytes);
  t.rseq = { addr, length, signature };
  return 0;
}

const MEMBARRIER_COMMANDS = 1 | 2 | 4 | 8 | 16 | 32 | 64 | 128 | 256 | 512;
const barriers = Symbol('membarrier');
function membarrier(t: Task, cmd: number, flags: number): number {
  const key = t.space as unknown as { [barriers]?: number };
  const have = key[barriers] ?? 0;
  if (flags !== 0 && !(cmd === 128 && flags === 1)) fail(EINVAL);
  switch (cmd) {
    case 0:
      return MEMBARRIER_COMMANDS;
    case 1:
    case 2:
      return 0;
    case 4:
    case 16:
    case 64:
    case 256:
      key[barriers] = have | cmd;
      return 0;
    case 8:
    case 32:
    case 128:
      return have & (cmd << 1) ? 0 : fail(EPERM);
    case 512:
      return have;
    default:
      return fail(EINVAL);
  }
}

export const processCalls: Table = {
  clone: (t, flags, stack, parentTid, tls, childTid) => {
    flags >>>= 0;
    if (flags & CLONE_PIDFD && flags & (CLONE_PARENT_SETTID | CLONE_DETACHED)) fail(EINVAL);
    return clone(t, { flags: flags - (flags % 256), exitSignal: flags % 256, stack, tls, parentTid, childTid, pidfd: parentTid });
  },
  clone3: (t, addr, size) => clone3(t, addr, size),
  execve: (t, path, argv, envp) => execve(t, path, argv, envp),
  execveat: (t, dirfd, path, argv, envp, flags) => execveat(t, dirfd | 0, path, argv, envp, flags),
  exit: (t, code) => endThread(t, exitedStatus(code)),
  exit_group: (t, code) => {
    t.kernel.processes.exitGroup(t, exitedStatus(code));
    t.syscallNr = -1;
    return 0;
  },
  wait4: (t, pid, status, options, usage) => wait4(t, pid | 0, status, options, usage),
  waitid: (t, type, id, info, options, usage) => waitid(t, type | 0, id | 0, info, options, usage),

  getpid: (t) => t.process.pid.in(t.pidRef.ns),
  gettid: (t) => t.pidRef.in(t.pidRef.ns),
  getppid: (t) => t.process.parent?.pid.in(t.pidRef.ns) ?? 0,
  getpgid: (t, pid) => (pid === 0 ? t.process : t.kernel.processes.process(t, pid | 0)).group.in(t.pidRef.ns),
  setpgid: (t, pid, pgid) => setpgid(t, pid | 0, pgid | 0),
  getsid: (t, pid) => (pid === 0 ? t.process : t.kernel.processes.process(t, pid | 0)).session.in(t.pidRef.ns),
  setsid: (t) => setsid(t),
  set_tid_address: (t, addr) => {
    t.clearChildTid = addr;
    return t.pidRef.in(t.pidRef.ns);
  },
  set_robust_list: (t, head, length) => {
    if (length !== 24) fail(EINVAL);
    t.robustList = head;
    t.robustListSize = length;
    return 0;
  },
  get_robust_list: (t, pid, head, length) => {
    const target = pid === 0 ? t : t.kernel.processes.task(t, pid | 0);
    if (!mayInspect(t, target, true) && !t.capable(CAP_SYS_PTRACE)) fail(EPERM);
    t.mem.writeU64(length, 24);
    t.mem.writeU64(head, target.robustList);
    return 0;
  },
  prctl: (t, option, a, b, c, d) => prctl(t, option | 0, a, b, c, d),
  personality: (t, value) => {
    const old = t.personality;
    if (value >>> 0 !== 0xffffffff) t.personality = value >>> 0;
    return old;
  },
  seccomp: (t, op, flags, addr) => {
    switch (op) {
      case 0:
        return flags === 0 && addr === 0 ? setSeccomp(t, 1, 0, 0) : fail(EINVAL);
      case 1:
        return setSeccomp(t, 2, addr, flags);
      case 2:
        if (flags !== 0) fail(EINVAL);
        return SECCOMP_ACTIONS.includes(t.mem.readU32(addr)) ? 0 : fail(95);
      case 3:
        if (flags !== 0) fail(EINVAL);
        t.mem.write(addr, new StructWriter(6).u16(80).u16(24).u16(64).bytes);
        return 0;
      default:
        return fail(EINVAL);
    }
  },
  unshare: (t, flags) => unshare(t, flags),
  setns: (t, fd, type) => setNamespace(t, fd | 0, type >>> 0),
  pidfd_open: (t, pid, flags) => pidfdOpen(t, pid | 0, flags >>> 0),
  pidfd_send_signal: (t, fd, signo, info, flags) => pidfdSendSignal(t, fd | 0, signo | 0, info, flags >>> 0),
  pidfd_getfd: (t, pidfd, fd, flags) => {
    if (flags !== 0) fail(EINVAL);
    const f = t.files.get(pidfd | 0);
    const target = f instanceof PidFile ? (f.pid.task ?? f.pid.process?.leader ?? fail(ESRCH)) : fail(EBADF);
    if (!mayInspect(t, target, true)) fail(EPERM);
    if (target.exited) fail(ESRCH);
    return t.files.install(target.files.get(fd | 0, true).hold(), true);
  },
  ptrace: (t, request, pid, addr, data) => Tracing.request(t, request | 0, pid | 0, addr, data),
  process_vm_readv: (t, pid, local, n, remote, m, flags) => processVm(t, pid | 0, local, n, remote, m, flags, false),
  process_vm_writev: (t, pid, local, n, remote, m, flags) => processVm(t, pid | 0, local, n, remote, m, flags, true),
  process_mrelease: (t, pidfd, flags) => {
    if (flags !== 0) fail(EINVAL);
    const f = t.files.get(pidfd | 0);
    const p = f instanceof PidFile ? (f.pid.process ?? fail(ESRCH)) : fail(EBADF);
    return p.exiting || p.leader.dying ? 0 : fail(EINVAL);
  },
  kcmp: (t, a, b, type, x, y) => kcmp(t, a | 0, b | 0, type | 0, x | 0, y | 0),
  rseq: (t, addr, length, flags, signature) => rseq(t, addr, length >>> 0, flags | 0, signature >>> 0),
  membarrier: (t, cmd, flags) => membarrier(t, cmd | 0, flags | 0),
};

function* endThread(t: Task, status: number): Blocking<number> {
  t.syscallNr = -1;
  yield* t.kernel.processes.exitThread(t, status);
  return 0;
}

