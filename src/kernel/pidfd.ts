/** Descriptors that refer to processes, see pidfd_open(2). */
import { AnonFile, HiddenInode } from '../fs/anon.ts';
import type { HiddenFs } from '../fs/anon.ts';
import { namespaceOf, openNamespace } from '../fs/nsfs.ts';
import { O_RDWR } from '../fs/vfs.ts';
import type { TaskContext } from './context.ts';
import { ENOTTY, ESRCH, fail } from './errno.ts';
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
    const name = NS_IOCTLS[request];
    if (name === undefined || arg !== 0) return fail(ENOTTY);
    const target = this.pid.task ?? this.pid.process?.leader ?? fail(ESRCH);
    return openNamespace(task as Task, namespaceOf(target, name)!);
  }
}
