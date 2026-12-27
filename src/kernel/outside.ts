/**
 * What the owner of the machine does with it from outside: start programs and
 * talk to them, and run routines of the kernel, for example to read a file.
 */
import { Workload } from './workload.ts';
import type { ResourceUsage, WorkloadLimits } from './workload.ts';
import { DevPts, openSlave, PtyMaster } from '../tty/pty.ts';
import type { Pty } from '../tty/pty.ts';
import type { WinSize } from '../tty/termios.ts';
import { VEOF, ICANON } from '../tty/termios.ts';
import type { DentryNode } from '../fs/dentry.ts';
import { PathRef } from '../fs/mount.ts';
import { makePipe, PipeFile } from '../fs/pipe.ts';
import { RegularFile } from '../fs/regular.ts';
import { isDir, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY } from '../fs/vfs.ts';
import type { OpenFile } from '../fs/vfs.ts';
import { walk } from '../fs/walk.ts';
import type { ByteString } from '../lib/bytes.ts';
import { concat, fromBytes } from '../lib/bytes.ts';
import { Queue } from '../lib/queue.ts';
import { AddressSpace } from '../mm/address-space.ts';
import { Cgroup } from './cgroup.ts';
import { CAPS_NONE, Cred } from './cred.ts';
import { EACCES, EAGAIN, EEXIST, EINVAL, ENOENT, ENOTDIR, EPIPE, Errno, fail } from './errno.ts';
import { Exec } from './exec.ts';
import { KernelBuf } from './iobuf.ts';
import type { Kernel } from './kernel.ts';
import { defaultLimits } from './limits.ts';
import type { Namespaces } from './namespaces.ts';
import { holdNamespaces } from './nsproxy.ts';
import { Pid, PidNamespace } from './pid.ts';
import { exitedStatus } from './processes.ts';
import { SI_USER, SIG_IGN, sigBit, SIGCONT, SIGKILL, SIGRTMIN, SIGTERM, SIGUSR2 } from './signals.ts';
import type { FsContext, Process, Task } from './task.ts';
import { POLLERR, POLLHUP, POLLIN, settle, WaitQueue } from './wait.ts';
import type { Blocking, Maybe } from './wait.ts';

/** Bytes that move in one go. */
const PIECE = 65536;
/** Numbers of the kernel's own threads. No program can have one like that. */
const FIRST_WORKER = 2 ** 22;
const ALL_SIGNALS = 2n ** 64n - 1n;

export const DEFAULT_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

export interface ProgramSpec {
  argv: ByteString[];
  limits?: WorkloadLimits;
  /** NAME=value. HOME, PATH and TERM get a value when they are missing. */
  env: ByteString[];
  /** Made when it does not exist. */
  cwd: ByteString;
  /** "name", "name:group", numbers instead of names, or nothing for root. */
  user: ByteString;
  /** Size of a terminal that belongs to the program, null for pipes. */
  terminal: WinSize | null;
}

/** What the program tells. With a terminal, everything comes as stream 1. */
export interface ProgramEvents {
  /** It runs, or it could not be started: then `errno` is not 0, `what` says with which file, and nothing else follows. */
  started(pid: number, errno: number, what: ByteString): void;
  /** The array belongs to the receiver. */
  output(stream: 1 | 2, bytes: Uint8Array): void;
  /** Nothing more can come from this stream, or stream 0 is not read any more. */
  closed(stream: 0 | 1 | 2): void;
  /** So many bytes of input were passed on. */
  taken(bytes: number): void;
  /** Status as from wait(2). Children may still write. */
  exited(status: number, usage?: ResourceUsage): void;
  /** After `exited`, once everything that was written before that has been passed on. */
  settled(): void;
}

/** From outside into the machine. */
class Inlet {
  readonly queue = new WaitQueue();
  readonly chunks = new Queue<Uint8Array>();
  pending = 0;
  ended = false;
}
/** From the machine to the outside. */
class Outlet {
  readonly queue = new WaitQueue();
  readonly stream: 1 | 2;
  /** Bytes that may still be passed on before somebody asks for more. */
  window: number;
  pending = 0;
  settled = false;
  constructor(stream: 1 | 2, window: number) {
    this.stream = stream;
    this.window = window;
  }
}

/** A program that was started from outside. All methods are called on the kernel's side, see Kernel.post. */
export class Program {
  readonly process: Process;
  readonly events: ProgramEvents;
  readonly input = new Inlet();
  readonly outlets: Outlet[];
  over = false;
  /** It never ran, so there is nothing to tell about it. */
  failed = false;
  settled = false;
  pty: Pty | null = null;
  private readonly kernel: Kernel;

  constructor(kernel: Kernel, process: Process, events: ProgramEvents, outlets: Outlet[]) {
    this.kernel = kernel;
    this.process = process;
    this.events = events;
    this.outlets = outlets;
  }

  write(bytes: Uint8Array): void {
    if (bytes.length === 0 || this.failed || this.input.ended) return;
    this.input.pending += bytes.length;
    this.kernel.outside.io.pendingInputBytes += bytes.length;
    this.input.chunks.push(bytes);
    this.input.queue.wakeAll();
  }
  /** Nothing more to come. In a terminal this types the end-of-file character. */
  end(): void {
    this.input.ended = true;
    this.input.queue.wakeAll();
  }
  /** The outside can take so many more bytes. */
  more(stream: number, bytes: number): void {
    for (const o of this.outlets) {
      if (o.stream !== stream) continue;
      const taken = Math.min(bytes, o.pending);
      o.pending -= taken;
      this.kernel.outside.io.pendingOutputBytes -= taken;
      o.window += bytes;
      o.queue.wakeAll();
    }
  }
  resize(size: WinSize): void {
    this.pty?.terminal.resize(size);
  }
  /** For the program and everything in its process group. */
  signal(signo: number): void {
    if (this.over) return;
    const { signals } = this.kernel;
    signals.sendToGroup([...this.process.pid.group], { signo, code: SI_USER, pid: 0, uid: 0 });
    // A stopped program would not notice.
    if (signo !== SIGKILL && signo !== SIGCONT) return;
    signals.sendToGroup([...this.process.pid.group], { signo: SIGCONT, code: SI_USER, pid: 0, uid: 0 });
  }
}

/** A program that does something for the kernel. */
export interface Helper {
  readonly queue: WaitQueue;
  /** Why it could not be started. */
  errno: number;
  over: boolean;
}

/** What makes an init system switch the machine off. To many, SIGTERM means something else. */
function powerOffSignal(p: Process): number {
  const program = p.leader.space?.exe?.path?.dentry.name;
  // What systemd(1) calls SIGRTMIN+4: the C library keeps the first two for itself.
  if (program === 'systemd') return SIGRTMIN + 6;
  // A shell script in the place of init is run by the same file, but does not wait for this one.
  if (program === 'busybox' && (p.leader.blocked & sigBit(SIGUSR2) || p.leader.handlers.actions[SIGUSR2]!.handler > SIG_IGN)) return SIGUSR2;
  return SIGTERM;
}

/** Keep one small parsed account file per machine. Always read it again, even
 * when its size and timestamps match: a mount or its contents can change. */
class AccountTable {
  private text = '';
  private rows: string[][] = [];

  *read(t: Task, path: string): Blocking<string[][]> {
    let text: string;
    try {
      text = fromBytes(yield* readWhole(t, path));
    } catch (e) {
      if (e instanceof Errno) return [];
      throw e;
    }
    if (text === this.text) return this.rows;
    const rows = text.split('\n').filter((l) => l !== '' && !l.startsWith('#')).map((l) => l.split(':'));
    if (text.length <= PIECE) {
      this.text = text;
      this.rows = rows;
    }
    return rows;
  }
}

export class Outside {
  private readonly kernel: Kernel;
  private readonly workers: PidNamespace;
  private readonly passwd = new AccountTable();
  private readonly groups = new AccountTable();
  private readonly group: Cgroup;
  /** Workers have no memory of their own, this one is empty. */
  private space: AddressSpace | null = null;
  private readonly running = new Map<Process, Program>();
  private readonly helpers = new Map<Process, Helper>();
  /** Process 1 only waits, so programs can be its children. */
  quietInit = false;
  readonly io = { stdinBytesTotal: 0, stdoutBytesTotal: 0, stderrBytesTotal: 0, pendingInputBytes: 0, pendingOutputBytes: 0 };

  constructor(kernel: Kernel) {
    this.kernel = kernel;
    this.workers = new PidNamespace(null, kernel.newInum(), kernel.initUserns);
    this.workers.max = 2 * FIRST_WORKER;
    this.workers.last = FIRST_WORKER;
    this.group = new Cgroup(kernel.cgroups, null, '');
    kernel.processes.onProcessExit.push((p) => {
      const helper = this.helpers.get(p);
      if (helper) {
        this.helpers.delete(p);
        helper.over = true;
        helper.queue.wakeAll();
        kernel.defer(() => kernel.processes.reap(p));
      }
      const program = this.running.get(p);
      if (!program) return;
      this.running.delete(p);
      this.ended(program, p.exitStatus);
      kernel.defer(() => kernel.processes.reap(p));
    });
  }

  /** Whose view of files and names the outside shares. */
  private get host(): Task {
    const init = this.kernel.initPidns.init;
    const t = init && [...init.tasks].find((x) => !x.exited);
    return t ?? fail(EINVAL);
  }
  private begin(hidden: boolean, comm: string): Task {
    const { kernel } = this;
    const { host } = this;
    const space = hidden ? (this.space ??= new AddressSpace(kernel)).hold() : new AddressSpace(kernel);
    let pid: Pid;
    try {
      pid = new Pid(hidden ? this.workers : host.process.pid.ns);
    } catch (e) {
      space.drop();
      throw e;
    }
    const ns: Namespaces = holdNamespaces({ ...host.ns });
    const fs: FsContext = host.fs.copy();
    fs.umask = 0o022;
    const parent = hidden || !this.quietInit ? null : host.process;
    return kernel.processes.begin({ pid, parent, hidden, group: hidden ? this.group : kernel.cgroups.root, space, fs, ns, cred: new Cred(kernel.initUserns), limits: defaultLimits(), comm });
  }

  /** Run a routine in a thread of its own that programs do not see. */
  run<T>(name: string, routine: (t: Task) => Blocking<T>): Promise<T> {
    return new Promise((resolve, reject) => {
      this.kernel.post(() => {
        try {
          this.work(name, function* (t) {
            try {
              const value = yield* routine(t);
              resolve(value);
            } catch (e) {
              reject(e);
            }
          });
        } catch (e) {
          reject(e);
        }
      });
    });
  }
  /** The same for callers inside the kernel. The routine must not throw. */
  work(name: string, routine: (t: Task) => Blocking<void>): void {
    const { kernel } = this;
    const t = this.begin(true, name);
    t.blocked = ALL_SIGNALS;
    t.routine = (function* () {
      yield* routine(t);
      yield* kernel.processes.exitThread(t, 0);
      kernel.defer(() => kernel.processes.reap(t.process));
    })();
    kernel.processes.launch(t);
  }

  /** Start a program. `window` is how much output may be on the way before `more` is called. */
  start(spec: ProgramSpec, events: ProgramEvents, window: number): Program | null {
    // The first page table or PID can fail before there is a task to run launch().
    let t: Task;
    try {
      t = this.begin(false, 'init');
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      events.started(0, e.errno, spec.argv[0] ?? '');
      return null;
    }
    if (spec.limits) new Workload(t.process, spec.limits);
    const outlets = (spec.terminal ? [1 as const] : [1 as const, 2 as const]).map((n) => new Outlet(n, window));
    const program = new Program(this.kernel, t.process, events, outlets);
    t.routine = this.launch(t, spec, program);
    this.kernel.processes.launch(t);
    return program;
  }

  /** Start a program for the kernel, as root and where process 1 lives. It gets these files, under their numbers. */
  help(argv: ByteString[], files: [number, OpenFile][]): Helper {
    const { processes } = this.kernel;
    const t = this.begin(false, 'helper');
    const helper: Helper = { queue: new WaitQueue(), errno: 0, over: false };
    this.helpers.set(t.process, helper);
    for (const [fd, file] of files) t.files.install(file, false, fd);
    t.routine = (function* () {
      try {
        t.fs.setCwd(t.fs.root);
        yield* new Exec().run(t, { path: argv[0]!, argv, envp: [] });
      } catch (e) {
        if (!(e instanceof Errno)) throw e;
        helper.errno = e.errno;
        t.process.exiting = true;
        t.process.exitStatus = exitedStatus(127);
        yield* processes.exitThread(t, t.process.exitStatus);
      }
    })();
    processes.launch(t);
    return helper;
  }
  /** Is this such a program, or did one start it? */
  isHelper(p: Process): boolean {
    for (let at: Process | null = p; at; at = at.parent) if (this.helpers.has(at)) return true;
    return false;
  }

  /** Ask all programs to end, and make them do so after `grace` nanoseconds. Without a signal, each gets what it understands. */
  *stopAll(t: Task, signo: number | null, grace: number): Blocking<void> {
    const { kernel, quietInit } = this;
    const { processes, signals, initPidns } = kernel;
    const left = (): Process[] => [...processes.all(initPidns)].filter((p) => !p.zombie && !(quietInit && p.isInit));
    const send = (list: Process[], n: number, forced = false): void => {
      for (const p of list) signals.sendToProcess(p, { signo: n, code: SI_USER, pid: 0, uid: 0 }, forced);
    };
    // An init system knows best how to stop what it started.
    const first = quietInit ? left() : left().filter((p) => p.isInit);
    for (const p of first) send([p], signo ?? (p.isInit ? powerOffSignal(p) : SIGTERM));
    send(first, SIGCONT);
    const wait = function* (until: number): Blocking<void> {
      while (left().length > 0 && kernel.now() < until) yield* t.sleep([], { deadline: kernel.now() + 2e6 });
    };
    yield* wait(kernel.now() + grace);
    send(left().filter((p) => !p.isInit), SIGKILL, true);
    yield* wait(kernel.now() + 1e9);
  }

  private *launch(t: Task, spec: ProgramSpec, program: Program): Blocking<void> {
    let what = spec.argv[0] ?? '';
    try {
      if (what === '') fail(ENOENT);
      if (spec.cwd !== '/') {
        what = spec.cwd;
        yield* makeDirectories(t, spec.cwd);
        what = spec.argv[0]!;
      }
      const env = new Map(spec.env.map((e) => [e.split('=', 1)[0]!, e]));
      what = `user ${spec.user}`;
      const home = yield* this.become(t, spec.user);
      if (!env.has('PATH')) env.set('PATH', `PATH=${DEFAULT_PATH}`);
      if (!env.has('HOME')) env.set('HOME', `HOME=${home}`);
      if (spec.terminal && !env.has('TERM')) env.set('TERM', 'TERM=xterm');
      what = spec.cwd;
      yield* patiently(t, () => t.fs.setCwd(walk(t, spec.cwd)));
      what = spec.argv[0]!;
      const path = yield* patiently(t, () => findProgram(t, what, env.get('PATH')!.slice(5)));
      if (spec.terminal) this.giveTerminal(t, spec.terminal, program);
      else this.givePipes(t, program);
      yield* new Exec().run(t, { path, argv: spec.argv, envp: [...env.values()] });
      t.usedPrivilege = false;
      this.running.set(t.process, program);
      program.events.started(t.process.pid.in(this.host.pidRef.ns), 0, '');
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      program.over = program.failed = true;
      this.clearInput(program.input);
      program.events.started(0, e.errno, what);
      t.process.exiting = true;
      t.process.exitStatus = exitedStatus(e.errno === ENOENT ? 127 : 126);
      const { process } = t;
      yield* this.kernel.processes.exitThread(t, process.exitStatus);
      this.kernel.defer(() => this.kernel.processes.reap(process));
    }
  }

  /** Take on the identity of a user, as in "USER" of a container image. Returns the home directory. */
  private *become(t: Task, user: string): Blocking<string> {
    const [name = '', groupName] = user.split(':');
    const isNumber = (s: string): boolean => /^\d+$/.test(s);
    const users = yield* this.passwd.read(t, '/etc/passwd');
    const wanted = name === '' ? '0' : name;
    const entry = users.find((u) => u[0] === wanted) ?? users.find((u) => isNumber(wanted) && u[2] === wanted);
    if (!entry && !isNumber(wanted)) fail(EINVAL);
    const uid = entry ? Number(entry[2]) : Number(wanted);
    const groups = yield* this.groups.read(t, '/etc/group');
    let gid = entry ? Number(entry[3]) : 0;
    let more: number[] = [];
    if (groupName) {
      const g = groups.find((x) => x[0] === groupName);
      if (!g && !isNumber(groupName)) fail(EINVAL);
      gid = g ? Number(g[2]) : Number(groupName);
    } else if (entry) {
      more = groups.filter((g) => (g[3] ?? '').split(',').includes(entry[0]!)).map((g) => Number(g[2]));
    }
    if (uid !== 0 || gid !== 0 || more.length > 0) {
      const ids = { uid, euid: uid, suid: uid, fsuid: uid, gid, egid: gid, sgid: gid, fsgid: gid, groups: more };
      t.cred = t.cred.with(uid === 0 ? ids : { ...ids, permitted: CAPS_NONE, effective: CAPS_NONE });
      this.kernel.processes.moveUser(0, uid);
    }
    return entry?.[5] || '/';
  }

  private givePipes(t: Task, program: Program): void {
    const { filesystems } = this.kernel;
    const pipe = (): [OpenFile, OpenFile] => makePipe(t, filesystems.pipeFs, filesystems.pipes, 0);
    const [stdin, feed] = pipe();
    t.files.install(stdin, false);
    this.work('stdin', (w) => this.feed(w, feed, program));
    for (const outlet of program.outlets) {
      const [from, to] = pipe();
      t.files.install(to, false);
      this.work('stdout', (w) => this.drain(w, from, outlet, program));
    }
  }
  private giveTerminal(t: Task, size: WinSize, program: Program): void {
    const at = walk(t, '/dev/pts');
    const { sb } = at.mount;
    if (!(sb instanceof DevPts) || at.dentry !== at.mount.root) return fail(ENOENT);
    const pty = sb.open(t);
    pty.locked = false;
    pty.terminal.size = { ...size };
    program.pty = pty;
    const master = new PtyMaster(this.kernel, sb.ptmx, null, O_RDWR, pty);
    const slave = openSlave(t, pty, new PathRef(at.mount, (at.mount.root as DentryNode).child(String(pty.index))!), O_RDWR);
    for (let i = 0; i < 3; i++) t.files.install(i === 0 ? slave : slave.hold(), false);
    this.work('terminal', (w) => this.feed(w, master, program));
    this.work('terminal', (w) => this.drain(w, master.hold() as OpenFile, program.outlets[0]!, program));
  }

  /** Pass on what comes from outside. */
  private *feed(t: Task, file: OpenFile, program: Program): Blocking<void> {
    const { input, events } = program;
    const queues = [input.queue, ...file.pollQueues()];
    const unread = (): boolean => (file.poll(t) & (POLLERR | POLLHUP)) !== 0;
    let hinted = false;
    // Keep the cursor across partial writes and waits for room.
    let buf: KernelBuf | undefined;
    while (!unread()) {
      if (!buf) {
        const chunk = input.chunks.shift();
        const { pty } = program;
        if (chunk) buf = new KernelBuf(chunk);
        else if (input.ended && !pty) break;
        else if (input.ended && pty && !hinted && (pty.terminal.termios.lflag & ICANON)) {
          // Type the end-of-file character once on a canonical terminal.
          hinted = true;
          buf = new KernelBuf(Uint8Array.of(pty.terminal.termios.cc[VEOF]!));
        } else {
          yield* t.sleep(queues);
          continue;
        }
      }
      const before = buf.pos;
      try {
        yield* settle(file.write(t, buf, 0, true));
      } catch (e) {
        if (!(e instanceof Errno)) throw e;
        if (e.errno === EPIPE) break;
        if (e.errno !== EAGAIN) break;
        yield* t.sleep(queues);
        continue;
      }
      const n = buf.pos - before;
      if (buf.left === 0) buf = undefined;
      if (!hinted) {
        this.io.stdinBytesTotal += n;
        this.io.pendingInputBytes -= n;
        input.pending -= n;
        events.taken(n);
      }
    }
    this.clearInput(input);
    file.drop();
    if (!program.failed) events.closed(0);
  }

  private clearInput(input: Inlet): void {
    this.io.pendingInputBytes -= input.pending;
    input.pending = 0;
    input.ended = true;
    input.chunks.clear();
  }

  /** Pass on what programs write. */
  private *drain(t: Task, file: OpenFile, outlet: Outlet, program: Program): Blocking<void> {
    const queues = [outlet.queue, ...file.pollQueues()];
    const pipe = file instanceof PipeFile ? file.pipe : null;
    const terminal = pipe ? null : new Uint8Array(PIECE);
    for (;;) {
      if (outlet.window <= 0) {
        // Only more data needs credit. EOF and an idle inherited pipe can
        // finish the parent's output even when the last byte filled the window.
        const ready = file.poll(t);
        if (ready & POLLIN) {
          yield* t.sleep(outlet.queue);
          continue;
        }
        if (ready & POLLHUP) break;
      }
      // A nonblocking pipe read runs in this turn. Allocate just the bytes
      // available and pass the result straight to the caller.
      const limit = Math.min(PIECE, outlet.window);
      const room = pipe ? new Uint8Array(Math.min(limit, pipe.size)) : terminal!.subarray(0, limit);
      let n = -EAGAIN;
      if (room.length > 0) {
        try {
          n = yield* settle(file.read(t, new KernelBuf(room), 0, true));
        } catch (e) {
          if (!(e instanceof Errno)) throw e;
          if (e.errno !== EAGAIN) break;
        }
      } else if (pipe?.writers === 0) break;
      if (n === -EAGAIN) {
        if (program.over && !outlet.settled) {
          outlet.settled = true;
          this.checkSettled(program);
        }
        yield* t.sleep(queues);
        continue;
      }
      if (n <= 0) break;
      outlet.window -= n;
      outlet.pending += n;
      this.io.pendingOutputBytes += n;
      if (outlet.stream === 1) this.io.stdoutBytesTotal += n;
      else this.io.stderrBytesTotal += n;
      program.events.output(outlet.stream, pipe && n === room.length ? room : room.slice(0, n));
    }
    file.drop();
    if (program.failed) return;
    this.io.pendingOutputBytes -= outlet.pending;
    outlet.pending = 0;
    program.events.closed(outlet.stream);
    outlet.settled = true;
    this.checkSettled(program);
  }

  private ended(program: Program, status: number): void {
    program.over = true;
    program.events.exited(status, program.process.workload?.usage(this.kernel.now()));
    for (const o of program.outlets) o.queue.wakeAll();
    this.checkSettled(program);
  }
  private checkSettled(program: Program): void {
    if (!program.over || program.settled || !program.outlets.every((o) => o.settled)) return;
    program.settled = true;
    program.events.settled();
  }
}

/** Search in PATH, as shells do. */
function findProgram(t: Task, name: ByteString, path: ByteString): ByteString {
  if (name.includes('/')) return name;
  let denied = false;
  for (const dir of path.split(':')) {
    const candidate = `${dir === '' ? '.' : dir}/${name}`;
    try {
      const { inode } = walk(t, candidate).dentry;
      if ((inode.mode & 0o170000) !== 0o100000) continue;
      if (inode.mode & 0o111) return candidate;
      denied = true;
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      if (e.errno === EACCES) denied = true;
      else if (e.errno !== ENOENT && e.errno !== ENOTDIR) throw e;
    }
  }
  return fail(denied ? EACCES : ENOENT);
}

/** A single step with files. When a program serves them, that can take a while. */
export function patiently<T>(t: Task, work: () => Maybe<T>): Blocking<T> {
  return t.kernel.patiently(t, work);
}

/** A directory and all that lead to it. No error if it is there already. */
export function* makeDirectories(t: Task, path: ByteString, mode = 0o755): Blocking<void> {
  let at = path.startsWith('/') ? '/' : '';
  for (const part of path.split('/')) {
    if (part === '') continue;
    at += part;
    const dir = at;
    try {
      yield* patiently(t, () => t.kernel.files.mkdir(t, dir, mode, {}));
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      if (e.errno !== EEXIST && !(yield* leadsToDir(t, dir))) throw e;
    }
    at += '/';
  }
  if (!(yield* leadsToDir(t, path))) fail(ENOTDIR);
}
function leadsToDir(t: Task, path: ByteString): Blocking<boolean> {
  return patiently(t, () => isDir(walk(t, path).dentry.inode.mode));
}

/** The content of a file. */
export function* readWhole(t: Task, path: ByteString, offset = 0, length = Infinity): Blocking<Uint8Array> {
  const file = yield* patiently(t, () => t.kernel.files.open(t, path, O_RDONLY, 0));
  try {
    const parts: Uint8Array[] = [];
    for (let at = offset; length > 0; ) {
      // Probe EOF with one byte on regular files, including host files that
      // might have grown. Files in /proc can report zero size and still have data.
      const known = file.inode.size - at;
      const room = file instanceof RegularFile ? Math.max(1, known) : known > 0 ? known + 1 : PIECE;
      const buf = new KernelBuf(new Uint8Array(Math.min(length, room, 2 ** 24)));
      const n = yield* patiently(t, () => file.read(t, buf, at, false));
      if (n <= 0) break;
      parts.push(n === buf.bytes.length ? buf.bytes : buf.bytes.subarray(0, n));
      at += n;
      length -= n;
    }
    if (parts.length === 1 && parts[0]!.length === parts[0]!.buffer.byteLength) return parts[0]!;
    return concat(parts);
  } finally {
    file.drop();
  }
}

/** Replace the content of a file, or add to it. */
export function* writeWhole(t: Task, path: ByteString, data: Uint8Array, mode = 0o644, append = false): Blocking<void> {
  const file = yield* patiently(t, () => t.kernel.files.open(t, path, O_WRONLY | O_CREAT | (append ? 0 : O_TRUNC), mode));
  try {
    const buf = new KernelBuf(data);
    let at = append ? file.inode.size : 0;
    while (buf.left > 0) {
      const from = at;
      const n = yield* patiently(t, () => file.write(t, buf, from, false));
      if (n < 0) fail(-n);
      at += n;
    }
    t.kernel.filesystems.touched(file, true);
  } finally {
    file.drop();
  }
}
