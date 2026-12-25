/** Puts the parts of the kernel together and starts the first program. */
import { PAGE_SIZE } from '../cpu/layout.ts';
import { attachMount, MountNamespace, MS_RELATIME, PathRef } from '../fs/mount.ts';
import type { MountNode } from '../fs/mount.ts';
import { Notifier } from '../fs/inotify.ts';
import { FileOps } from '../fs/ops.ts';
import { ProcType } from '../fs/proc/index.ts';
import { Devices } from '../fs/devices.ts';
import { BpfFsType } from '../fs/bpffs.ts';
import { CgroupFsType } from '../fs/cgroupfs.ts';
import { FileSystems } from '../fs/registry.ts';
import { SysFsType } from '../fs/sysfs.ts';
import { MemFs, TmpFsType } from '../fs/tmpfs.ts';
import { makeDev, O_RDWR } from '../fs/vfs.ts';
import type { SuperBlock } from '../fs/vfs.ts';
import { walk } from '../fs/walk.ts';
import { NetNamespace } from '../net/namespace.ts';
import { NetStack } from '../net/stack.ts';
import { SecurityFsType } from './security.ts';
import { AddressSpace } from '../mm/address-space.ts';
import { Terminal, TerminalFile } from '../tty/terminal.ts';
import type { WinSize } from '../tty/termios.ts';
import { Bpf } from './bpf/programs.ts';
import { CgroupNamespace, CgroupTree } from './cgroup.ts';
import { CAPS_ALL, Cred, UserNamespace } from './cred.ts';
import { Errno } from './errno.ts';
import { Exec } from './exec.ts';
import { Futexes } from './futex.ts';
import { writeCore } from './coredump.ts';
import { MqFsType } from './ipc/mqueue.ts';
import { IpcNamespace } from './ipc/namespace.ts';
import { applyUndo } from './ipc/sem.ts';
import { Kernel } from './kernel.ts';
import type { KernelOptions } from './kernel.ts';
import { defaultLimits } from './limits.ts';
import { TimeNamespace, UtsNamespace } from './namespaces.ts';
import type { Namespaces } from './namespaces.ts';
import { DEFAULT_PATH, Outside } from './outside.ts';
import { PidNamespace } from './pid.ts';
import { exitedStatus, Processes } from './processes.ts';
import { Settings } from './settings.ts';
import { SIG_IGN, SIGCHLD } from './signals.ts';
import { stopAsync, sendIo } from './sys/fd.ts';
import { installSyscalls } from './sys/index.ts';
import { RELEASE, VERSION } from './sys/system.ts';
import { FsContext } from './task.ts';
import type { Task } from './task.ts';
import { ProcessTimers } from './timers.ts';
import { dropRings, leaveRings } from './uring/calls.ts';
import { Vdso } from './vdso.ts';
import { POLLIN, WaitQueue } from './wait.ts';
import type { Blocking } from './wait.ts';

export interface ConsoleOptions {
  /** Gets what programs write to the console. */
  output(bytes: Uint8Array): void;
  size?: WinSize;
}

export interface BootOptions extends KernelOptions {
  console?: ConsoleOptions;
}

export interface InitOptions {
  /** The first program. Without one, process 1 only waits, and everything else is started through Kernel.outside. */
  argv?: string[];
  env?: string[];
  cwd?: string;
  /** Mount /proc, /sys, /dev and friends before the program starts, unless it wants to do that itself. */
  mounts?: boolean;
  hostname?: string;
  /** The program runs, or this is why it does not. */
  started?: (errno: number) => void;
}

/** The kernel without any program. */
export function createKernel(options: BootOptions): Kernel {
  const kernel = new Kernel(options);
  kernel.settings = new Settings();
  // One percent of the memory, at about 1100 bytes for a marked file.
  kernel.settings.fanotifyUserMarks = Math.min(1048576, Math.max(8192, Math.floor((kernel.phys.total * PAGE_SIZE) / 100 / 1100)));
  kernel.initUserns = new UserNamespace(null, 0, 0, kernel.newInum());
  kernel.initPidns = new PidNamespace(null, kernel.newInum(), kernel.initUserns);
  kernel.log(5, `Linux version ${RELEASE} ${VERSION}`);
  kernel.cgroups = new CgroupTree(kernel);
  kernel.bpf = new Bpf(kernel);
  kernel.processes = new Processes(kernel);
  kernel.futexes = new Futexes();
  kernel.vdso = new Vdso();
  kernel.filesystems = new FileSystems(kernel);
  const notifier = new Notifier(kernel);
  kernel.files = new FileOps(kernel, notifier);
  kernel.devices = new Devices(kernel);
  kernel.filesystems.register(new ProcType(kernel));
  kernel.filesystems.register(new SysFsType(kernel));
  kernel.filesystems.register(new CgroupFsType(kernel));
  kernel.filesystems.register(new SecurityFsType(kernel));
  kernel.filesystems.register(new BpfFsType(kernel));
  kernel.filesystems.adopt(NetStack.of(kernel).sockfs);
  kernel.messageQueues = new MqFsType(kernel);
  kernel.filesystems.register(kernel.messageQueues);
  kernel.filesystems.onAsyncClosed = stopAsync;
  notifier.onNotice = (file, fd) => sendIo(file, fd, POLLIN);
  kernel.processes.onExec.push((t) => ProcessTimers.of(t.process).onExec());
  kernel.processes.onThreadExit.push(applyUndo, (t) => kernel.keys.threadEnded(t), leaveRings);
  kernel.processes.onProcessExit.push((p) => kernel.keys.processEnded(p));
  kernel.processes.onExec.push((t) => kernel.keys.executed(t), dropRings);
  kernel.processes.onLeaveIpc = applyUndo;
  kernel.processes.writeCore = writeCore;
  kernel.outside = new Outside(kernel);
  installSyscalls(kernel);
  if (options.console) kernel.devices.console = makeConsole(kernel, options.console);
  kernel.log(6, `Memory: ${kernel.phys.free * 4}K/${kernel.phys.total * 4}K available`);
  return kernel;
}

function makeConsole(kernel: Kernel, c: ConsoleOptions): Terminal {
  const port = { room: () => 65536, output: (b: Uint8Array) => c.output(b), roomQueue: new WaitQueue() };
  const terminal = new Terminal(kernel, port, makeDev(4, 64), 'ttyS0');
  if (c.size) terminal.size = { ...c.size };
  return terminal;
}

/** An empty filesystem in memory that can be the root. */
export function memoryRoot(kernel: Kernel): MemFs {
  // Files must not take all the memory away from the programs.
  const fs = new MemFs(new TmpFsType(kernel), kernel, { mode: 0o755, size: kernel.phys.total * PAGE_SIZE * 0.75 });
  fs.source = 'tmpfs';
  return fs;
}

/** What kernels and container tools mount before the first program looks. */
const STANDARD_MOUNTS: [type: string, target: string, options: string, flags: number][] = [
  ['proc', '/proc', '', 0xe],
  ['sysfs', '/sys', '', 0xe],
  ['devtmpfs', '/dev', '', 2],
  ['devpts', '/dev/pts', 'gid=5,mode=620,ptmxmode=666', 0xa],
  ['tmpfs', '/dev/shm', '', 6],
  ['securityfs', '/sys/kernel/security', '', 14],
  ['mqueue', '/dev/mqueue', '', 0xe],
  ['cgroup2', '/sys/fs/cgroup', '', 0xe],
  ['tmpfs', '/run', 'mode=755', 6],
];

/** Names below /dev that every program expects, for example the <(...) of bash. */
const DEV_LINKS = { fd: '/proc/self/fd', stdin: '/proc/self/fd/0', stdout: '/proc/self/fd/1', stderr: '/proc/self/fd/2', core: '/proc/kcore' };

function mountStandard(t: Task): void {
  const { filesystems } = t.kernel;
  for (const [type, target, options, flags] of STANDARD_MOUNTS) {
    if (!filesystems.types.has(type)) continue;
    try {
      if (target.startsWith('/dev/')) {
        const dev = walk(t, '/dev').dentry;
        const name = target.slice(5);
        if (!dev.child(name)) dev.adopt(name, dev.inode.mkdir(name, 0o755, { uid: 0, gid: 0 }));
      }
      const root = t.fs.root.dentry;
      // Images that hold just one program come without these.
      if (/^\/\w+$/.test(target) && !root.child(target.slice(1)) && !root.inode.sb.readOnly) t.kernel.files.mkdir(t, target, 0o755, {});
      const at = walk(t, target);
      if (at.dentry === at.mount.root && at.mount !== t.fs.root.mount) continue;
      attachMount(filesystems.mountOf(filesystems.open(t, type, type, options, false), flags | MS_RELATIME), at.mount, at.dentry);
      if (target === '/dev') for (const [name, to] of Object.entries(DEV_LINKS)) t.kernel.files.symlink(t, to, `/dev/${name}`, {});
    } catch (e) {
      // An image without this directory does not need it.
      if (!(e instanceof Errno)) throw e;
    }
  }
}

/** Start the first process on a root filesystem. The machine stops when it ends. */
export function startInit(kernel: Kernel, root: SuperBlock | ((t: Task) => SuperBlock), options: InitOptions = {}): Task {
  const { filesystems, initUserns } = kernel;
  // A mount below the visible root, so that pivot_root(2) has something to hang the new root on.
  const base = filesystems.mountOf(memoryRoot(kernel), MS_RELATIME);
  const mounts = new MountNamespace(kernel.newInum(), initUserns).register(kernel.mountNamespaces);
  mounts.setRoot(base);

  const time = new TimeNamespace(kernel.newInum(), initUserns);
  const ns: Namespaces = {
    mount: mounts,
    uts: new UtsNamespace(kernel.newInum(), initUserns, options.hostname ?? 'localhost', '(none)'),
    ipc: new IpcNamespace(kernel.newInum(), initUserns),
    net: new NetNamespace(kernel.newInum(), kernel, initUserns),
    cgroup: new CgroupNamespace(kernel.newInum(), initUserns, kernel.cgroups.root),
    time,
    timeForChildren: time,
    pidForChildren: kernel.initPidns,
  };
  const cred = new Cred(initUserns, { permitted: CAPS_ALL, effective: CAPS_ALL, bounding: CAPS_ALL });
  const space = new AddressSpace(kernel);
  const fs = new FsContext(new PathRef(base, base.root), new PathRef(base, base.root), 0o022);
  const t = kernel.processes.createInit(space, fs, cred, ns, defaultLimits());
  const top: MountNode = filesystems.mountOf(typeof root === 'function' ? root(t) : root, MS_RELATIME);
  attachMount(top, base, base.root);
  fs.setRoot({ mount: top, dentry: top.root });
  fs.setCwd({ mount: top, dentry: top.root });

  if (options.mounts !== false) mountStandard(t);
  const console = kernel.devices.console;
  if (console) {
    const node = kernel.devices.tree.root.lookup('console')!;
    let path: PathRef | null = null;
    try {
      const at = walk(t, '/dev/console');
      if (at.dentry.inode === node) path = new PathRef(at.mount, at.dentry);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
    }
    const file = new TerminalFile(node, path, O_RDWR, console, true);
    t.files.install(file, false);
    t.files.install(file.hold(), false);
    t.files.install(file.hold(), false);
    if (options.argv) console.attach(t.process);
  }
  if (options.argv) t.routine = run(t, options.argv, options);
  else {
    kernel.outside.quietInit = true;
    // Children that nobody asks for any more go away by themselves.
    t.handlers.actions[SIGCHLD]!.handler = SIG_IGN;
    t.blocked = 2n ** 64n - 1n;
    t.routine = pause(t);
  }
  kernel.processes.launch(t);
  return t;
}

function* pause(t: Task): Blocking<void> {
  for (;;) yield* t.sleep([]);
}

function* run(t: Task, argv: string[], options: InitOptions): Blocking<void> {
  const { env = ['HOME=/', 'TERM=linux', `PATH=${DEFAULT_PATH}`], cwd = '/' } = options;
  try {
    t.fs.setCwd(walk(t, cwd));
    yield* new Exec().run(t, { path: argv[0]!, argv, envp: env });
    options.started?.(0);
  } catch (e) {
    if (!(e instanceof Errno)) throw e;
    options.started?.(e.errno);
    t.kernel.log(3, `Failed to execute ${argv[0]} (error ${e.errno})`);
    t.process.exiting = true;
    t.process.exitStatus = exitedStatus(e.errno === 2 ? 127 : 126);
    yield* t.kernel.processes.exitThread(t, t.process.exitStatus);
  }
}
