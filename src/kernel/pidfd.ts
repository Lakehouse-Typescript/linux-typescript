/** Descriptors that refer to processes, see pidfd_open(2). */
import { AnonFile, HiddenInode } from '../fs/anon.ts';
import type { HiddenFs } from '../fs/anon.ts';
import { namespaceOf, openNamespace } from '../fs/nsfs.ts';
import { O_RDWR } from '../fs/vfs.ts';
import type { TaskContext } from './context.ts';
import { StructWriter } from '../lib/struct.ts';
import { EINVAL, ENOTTY, ESPIPE, ESRCH, fail } from './errno.ts';
import type { Pid } from './pid.ts';
import type { Task } from './task.ts';
import { POLLHUP, POLLIN, POLLRDNORM } from './wait.ts';
import type { WaitQueue } from './wait.ts';

const inodes = new WeakMap<Pid, HiddenInode>();
function inodeOf(fs: HiddenFs, pid: Pid, now: bigint): HiddenInode {
  let i = inodes.get(pid);
  if (!i) inodes.set(pid, (i = new HiddenInode(fs, 0o100700, now)));
  return i;
}

const NS_IOCTLS: Record<number, string> = {
  0xff01: 'cgroup', 0xff02: 'ipc', 0xff03: 'mnt', 0xff04: 'net', 0xff05: 'pid', 0xff06: 'pid_for_children', 0xff07: 'time', 0xff08: 'time_for_children',
  0xff09: 'user', 0xff0a: 'uts',
};

const INFO_SIZE = 64;
const INFO_PID = 1;
const INFO_CREDS = 2;
const INFO_CGROUP = 4;
const INFO_EXIT = 8;
const INFO_COREDUMP = 16;

export class PidFile extends AnonFile {
  readonly pid: Pid;
  /** Refers to one thread instead of the process. */
  readonly thread: boolean;

  constructor(t: Task, pid: Pid, flags: number, thread: boolean) {
    const { pidFs } = t.kernel.filesystems;
    super(pidFs, inodeOf(pidFs, pid, t.kernel.realtime()), '[pidfd]', O_RDWR | flags);
    this.pid = pid;
    this.thread = thread;
  }
  override seek(): number {
    return fail(ESPIPE);
  }
  get ended(): boolean {
    const { pid } = this;
    if (this.thread) return pid.task === null;
    return pid.process === null || pid.process.zombie;
  }
  override poll(): number {
    if (!this.ended) return 0;
    return POLLIN | POLLRDNORM | (this.pid.process === null ? POLLHUP : 0);
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.pid.exitQueue];
  }
  override fdInfo(task: TaskContext): string {
    const viewer = (task as Task).pidRef.ns;
    const gone = this.pid.process === null && this.pid.task === null;
    if (gone) return 'Pid:\t-1\nNSpid:\t-1\n';
    const from = this.pid.numbers.findIndex((n) => n.ns === viewer);
    const list = from < 0 ? [0] : this.pid.numbers.slice(from).map((n) => n.nr);
    return `Pid:\t${list[0]}\nNSpid:\t${list.join('\t')}\n`;
  }
  override ioctl(task: TaskContext, request: number, arg: number): number {
    if (request % 65536 === 0xff0b && request >>> 30 === 3 && (request >>> 16) % 16384 >= INFO_SIZE) return this.info(task as Task, arg, (request >>> 16) % 16384);
    const name = NS_IOCTLS[request];
    if (name === undefined || arg !== 0) return fail(ENOTTY);
    const target = this.pid.task ?? this.pid.process?.leader ?? fail(ESRCH);
    return openNamespace(task as Task, namespaceOf(target, name)!);
  }

  /** PIDFD_GET_INFO. The bits of the mask say what the caller wants, and in the answer what is there. */
  private info(t: Task, arg: number, size: number): number {
    if (arg === 0) fail(EINVAL);
    const { pid } = this;
    // Only low bits have a meaning so far.
    const wanted = t.mem.readU32(arg);
    const w = new StructWriter(size);
    const p = pid.process;
    const task = this.thread ? pid.task : p?.leader;
    if (!p || !task) {
      if (!pid.ended || pid.in(t.pidRef.ns) === 0 || !(wanted & INFO_EXIT)) return fail(ESRCH);
      const core = (wanted & INFO_COREDUMP) !== 0;
      w.u64(INFO_CGROUP | INFO_EXIT | (core ? INFO_COREDUMP : 0)).u64(pid.ended.cgroup).at(60).u32(pid.ended.status >>> 0);
      if (size >= 68 && core) w.u32(pid.ended.status & 0x80 ? 1 : 0);
    } else {
      const { cred } = task;
      const { userns } = t.cred;
      const nr = pid.in(t.pidRef.ns);
      if (nr === 0) fail(ESRCH);
      const core = (wanted & INFO_COREDUMP) !== 0;
      w.u64(INFO_PID | INFO_CREDS | INFO_CGROUP | (core ? INFO_COREDUMP : 0)).u64(task.cgroup.id);
      w.u32(nr).u32(task.process.pid.in(t.pidRef.ns)).u32(task.process.parent?.pid.in(t.pidRef.ns) ?? 0);
      for (const [u, g] of [[cred.uid, cred.gid], [cred.euid, cred.egid], [cred.suid, cred.sgid], [cred.fsuid, cred.fsgid]] as const) w.u32(userns.showUid(u)).u32(userns.showGid(g));
      // How a core file would be written: not at all, as the user, or as root.
      if (size >= 68 && core && task.space) w.at(64).u32([2, 4, 8][task.space.dumpable] ?? 0);
    }
    t.mem.write(arg, w.bytes);
    return 0;
  }
}
