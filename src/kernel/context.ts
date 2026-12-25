import type { Cred, UserNamespace } from './cred.ts';
import type { UserMemory } from './iobuf.ts';
import type { KernelServices } from './services.ts';
import type { Blocking, Sleeper } from './wait.ts';
import type { Inode, OpenFile } from '../fs/vfs.ts';
import type { ByteString } from '../lib/bytes.ts';
import type { NetNamespace } from '../net/namespace.ts';

/** Open files of a process. */
export interface FileTable {
  /** The file behind a descriptor. Throws EBADF. Files opened with O_PATH only count when asked for. */
  get(fd: number, allowPath?: boolean): OpenFile;
  /** The next free descriptor, without taking it. Throws EMFILE when there is none. */
  reserve(min?: number): number;
  /** Put a file into the lowest free slot at or above `min`. Takes over the caller's reference. */
  install(file: OpenFile, closeOnExec: boolean, min?: number): number;
  /** The same for a file that takes a while. Its number is kept free for it. A result that is a number is passed on. */
  installLater<T extends OpenFile | number>(work: Blocking<T>, closeOnExec: boolean): Blocking<number>;
  /** The slot is freed and the reference dropped. */
  close(fd: number): Maybe0;
}
type Maybe0 = number | Generator<undefined, number, undefined>;

/** A process as someone else may see it: every pid namespace has its own number for it. */
export interface ProcessIdentity {
  /** The pid that `viewer` sees, or 0 if the process is not visible there. */
  pidSeenBy(viewer: TaskContext): number;
}

/**
 * The thread on whose behalf the kernel is working, as filesystems and the
 * network see it. The full thing is `Task` in task.ts.
 */
export interface TaskContext extends Sleeper {
  readonly kernel: KernelServices;
  /** Thread id and process id in the initial namespace. */
  readonly tid: number;
  readonly pid: number;
  /** Name of the thread, for those who like to know who changed something. */
  readonly comm?: ByteString;
  readonly mem: UserMemory;
  readonly cred: Cred;
  readonly files: FileTable;
  readonly netns: NetNamespace;
  /** Whether the thread holds a capability, by default over the initial user namespace. */
  capable(cap: number, ns?: UserNamespace): boolean;
  /** Soft limit, Infinity when unlimited. See getrlimit(2). */
  limit(resource: number): number;
  /** Send a signal to this thread's process, as the kernel. */
  raise(signal: number): void;
  readonly identity: ProcessIdentity;
  /** The process with this pid as the thread sees it. For credentials that a privileged sender puts into a message, see unix(7). */
  findProcess?(pid: number): ProcessIdentity | null;
  /** The network namespace of a process, or behind a descriptor of a namespace file. Null when there is none. For rtnetlink(7). */
  findNetns?(how: 'pid' | 'fd', n: number): NetNamespace | null;
  /** Create the file for a Unix socket that is bound to a path. Fails with EADDRINUSE, EACCES, ENOENT, ... */
  createSocketFile(path: ByteString): Inode;
  /** Find the file of a Unix socket to connect to. Checks for write permission. */
  findSocketFile(path: ByteString): Inode;
}
