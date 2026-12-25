/** Namespaces as files: /proc/PID/ns, setns(2), ioctl_ns(2). */
import type { CgroupNamespace } from '../kernel/cgroup.ts';
import type { TaskContext } from '../kernel/context.ts';
import { CAP_SYS_ADMIN } from '../kernel/cred.ts';
import type { UserNamespace } from '../kernel/cred.ts';
import { EINVAL, ENOENT, ENOTTY, EPERM, ESRCH, fail } from '../kernel/errno.ts';
import type { IpcNamespace } from '../kernel/ipc/namespace.ts';
import type { Kernel } from '../kernel/kernel.ts';
import {
  CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWTIME, CLONE_NEWUSER, CLONE_NEWUTS,
} from '../kernel/namespaces.ts';
import type { TimeNamespace, UtsNamespace } from '../kernel/namespaces.ts';
import type { PidNamespace } from '../kernel/pid.ts';
import type { Task } from '../kernel/task.ts';
import type { NetNamespace } from '../net/namespace.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { HiddenFs, HiddenInode } from './anon.ts';
import { DentryNode } from './dentry.ts';
import { MountNode, PathRef } from './mount.ts';
import type { MountNamespace } from './mount.ts';
import { FS_IMMUTABLE_FL, O_ACCMODE, O_CLOEXEC, O_RDONLY, OpenFile, S_IFDIR, S_IFREG } from './vfs.ts';
import type { FileHandle, Inode, Path } from './vfs.ts';

export type AnyNamespace =
  | { kind: 'mnt'; ns: MountNamespace }
  | { kind: 'uts'; ns: UtsNamespace }
  | { kind: 'ipc'; ns: IpcNamespace }
  | { kind: 'net'; ns: NetNamespace }
  | { kind: 'cgroup'; ns: CgroupNamespace }
  | { kind: 'time'; ns: TimeNamespace }
  | { kind: 'pid'; ns: PidNamespace }
  | { kind: 'user'; ns: UserNamespace };

export const NS_FLAGS: Record<AnyNamespace['kind'], number> = {
  mnt: CLONE_NEWNS, uts: CLONE_NEWUTS, ipc: CLONE_NEWIPC, net: CLONE_NEWNET, cgroup: CLONE_NEWCGROUP, time: CLONE_NEWTIME, pid: CLONE_NEWPID, user: CLONE_NEWUSER,
};

/** The user namespace that decides about capabilities over a namespace. */
export function ownerOf(a: AnyNamespace): UserNamespace {
  if (a.kind === 'user') return a.ns.parent ?? a.ns;
  return a.kind === 'net' ? a.ns.owner : a.ns.userns;
}

export const nsTitle = (a: AnyNamespace): string => `${a.kind}:[${a.ns.inum}]`;

const HANDLE_TYPE = 241;
const HANDLE_SIZE = 16;

export class NsInode extends HiddenInode {
  readonly target: AnyNamespace;
  constructor(sb: HiddenFs, target: AnyNamespace, now: bigint) {
    super(sb, S_IFREG | 0o444, now, target.ns.inum);
    this.target = target;
    this.attributes = FS_IMMUTABLE_FL;
    if (target.kind === 'mnt' || target.kind === 'net' || target.kind === 'ipc') target.ns.hold();
  }
  override open(_task: TaskContext, path: Path, flags: number): OpenFile {
    if ((flags & O_ACCMODE) !== O_RDONLY) fail(EPERM);
    return new NsFile(this, path, flags);
  }
  override handle(): FileHandle {
    const { target } = this;
    return { type: HANDLE_TYPE, bytes: new StructWriter(HANDLE_SIZE).u64(target.ns.inum).u32(NS_FLAGS[target.kind]).u32(target.ns.inum).bytes };
  }
}

/** The descriptor that setns(2) takes. */
export class NsFile extends OpenFile {
  get target(): AnyNamespace {
    return (this.inode as NsInode).target;
  }
  override get pollable(): boolean {
    return false;
  }
  // pread(2) gets as far as read(2), while lseek(2) fails.
  override get seekable(): boolean {
    return true;
  }
  override get label(): string {
    return nsTitle(this.target);
  }
  override ioctl(task: TaskContext, request: number, arg: number): number {
    const t = task as Task;
    const { target } = this;
    const reach = (ns: UserNamespace): boolean => ns.isDescendantOf(t.cred.userns);
    switch (request) {
      case 0xb701: { // NS_GET_USERNS
        if (target.kind === 'user' && !target.ns.parent) return fail(EPERM);
        const ns = ownerOf(target);
        return reach(ns) ? openNamespace(t, { kind: 'user', ns }) : fail(EPERM);
      }
      case 0xb702: // NS_GET_PARENT
        if (target.kind === 'user') {
          const { parent } = target.ns;
          return parent && reach(parent) ? openNamespace(t, { kind: 'user', ns: parent }) : fail(EPERM);
        }
        if (target.kind === 'pid') {
          const { parent } = target.ns;
          return parent && t.pidRef.ns.isAncestorOf(parent) ? openNamespace(t, { kind: 'pid', ns: parent }) : fail(EPERM);
        }
        return fail(EINVAL);
      case 0xb703: // NS_GET_NSTYPE
        return NS_FLAGS[target.kind];
      case 0xb704: // NS_GET_OWNER_UID
        if (target.kind !== 'user') return fail(EINVAL);
        t.mem.writeU32(arg, t.cred.userns.showUid(target.ns.owner));
        return 0;
      case 0x8008b70d: // NS_GET_ID
        t.mem.writeU64(arg, target.ns.inum);
        return 0;
      case 0x8010b70a: // NS_MNT_GET_INFO
        if (target.kind !== 'mnt' || arg === 0) return fail(EINVAL);
        writeMountInfo(t, arg, target.ns);
        return 0;
      case 0x8010b70b: // NS_MNT_GET_NEXT
      case 0x8010b70c: { // NS_MNT_GET_PREV
        if (target.kind !== 'mnt') return fail(EINVAL);
        if (!t.capable(CAP_SYS_ADMIN, t.kernel.initUserns)) return fail(EPERM);
        const { inum } = target.ns;
        const next = request === 0x8010b70b;
        const found = [...t.kernel.mountNamespaces.values()].filter((n) => (next ? n.inum > inum : n.inum < inum)).sort((a, b) => a.inum - b.inum);
        const ns = found.at(next ? 0 : -1) ?? fail(ENOENT);
        if (arg !== 0) writeMountInfo(t, arg, ns);
        return openNamespace(t, { kind: 'mnt', ns });
      }
      case 0x8008b705: // NS_GET_MNTNS_ID
        if (target.kind !== 'mnt') return fail(EINVAL);
        t.mem.writeU64(arg, target.ns.inum);
        return 0;
      case 0x8004b706: // NS_GET_PID_FROM_PIDNS
      case 0x8004b707: // NS_GET_TGID_FROM_PIDNS
        return target.kind === 'pid' ? (target.ns.numbers.get(arg | 0)?.in(t.pidRef.ns) || fail(ESRCH)) : fail(EINVAL);
      case 0x8004b708: // NS_GET_PID_IN_PIDNS
      case 0x8004b709: // NS_GET_TGID_IN_PIDNS
        return target.kind === 'pid' ? (t.pidRef.ns.numbers.get(arg | 0)?.in(target.ns) || fail(ESRCH)) : fail(EINVAL);
      default:
        return fail(ENOTTY);
    }
  }
}

/** struct mnt_ns_info */
const writeMountInfo = (t: Task, addr: number, ns: MountNamespace): void =>
  t.mem.write(addr, new StructWriter(16).u32(16).u32(ns.count()).u64(ns.inum).bytes);

/** The one filesystem that holds all of them. */
export class NsFs extends HiddenFs {
  private readonly kernel: Kernel;
  private readonly known = new Map<object, NsInode>();
  private mount: MountNode | null = null;
  constructor(kernel: Kernel, dev: number) {
    super('nsfs', dev, 0x6e736673);
    this.kernel = kernel;
    this.root = new HiddenInode(this, S_IFDIR | 0o755, kernel.realtime());
  }
  /** Where the file of a namespace is: a place outside of every directory tree, that can still be opened and bind mounted. */
  place(target: AnyNamespace): PathRef {
    let inode = this.known.get(target.ns);
    if (!inode) this.known.set(target.ns, (inode = new NsInode(this, target, this.kernel.realtime())));
    this.mount ??= new MountNode(this, new DentryNode('/', null, this.root), 0);
    const d = new DentryNode(nsTitle(target), null, inode);
    const ref = new PathRef(this.mount, d);
    d.forget();
    return ref;
  }
  find(which: (a: AnyNamespace) => boolean): AnyNamespace | null {
    for (const { target } of this.known.values()) if (which(target)) return target;
    return null;
  }
  override release(inode: Inode): void {
    if (!(inode instanceof NsInode)) return;
    const { target } = inode;
    this.known.delete(target.ns);
    if (target.kind === 'mnt' || target.kind === 'net' || target.kind === 'ipc') target.ns.drop();
  }
}

/** The namespace that a handle from name_to_handle_at(2) means: one of the caller's own, or any for who runs the whole system. */
export function namespaceOfHandle(t: Task, { type, bytes }: FileHandle): AnyNamespace | null {
  if (type !== HANDLE_TYPE || bytes.length !== HANDLE_SIZE) return null;
  const r = new StructReader(bytes);
  const [id, flag, inum] = [r.u64(), r.u32(), r.u32()];
  const means = (a: AnyNamespace): boolean => a.ns.inum === id && a.ns.inum === inum && NS_FLAGS[a.kind] === flag;
  for (const name of NS_NAMES) {
    const a = namespaceOf(t, name)!;
    if (means(a)) return a;
  }
  if (t.pidRef.ns !== t.kernel.initPidns || !t.capable(CAP_SYS_ADMIN)) return null;
  const open = t.kernel.filesystems.nsFs.find(means);
  if (open) return open;
  for (const { task } of t.kernel.initPidns.numbers.values()) {
    if (!task) continue;
    for (const name of NS_NAMES) {
      const a = namespaceOf(task, name)!;
      if (means(a)) return a;
    }
  }
  return null;
}

/** A new descriptor for a namespace. */
export function openNamespace(t: Task, target: AnyNamespace): number {
  const ref = t.kernel.filesystems.nsFs.place(target);
  return t.files.install(new NsFile(ref.dentry.inode, ref, O_RDONLY | O_CLOEXEC), true);
}

/** Those of a thread, by the name of their file in /proc/PID/ns. */
export function namespaceOf(t: Task, name: string): AnyNamespace | null {
  switch (name) {
    case 'mnt':
      return { kind: 'mnt', ns: t.ns.mount };
    case 'uts':
      return { kind: 'uts', ns: t.ns.uts };
    case 'ipc':
      return { kind: 'ipc', ns: t.ns.ipc };
    case 'net':
      return { kind: 'net', ns: t.ns.net };
    case 'cgroup':
      return { kind: 'cgroup', ns: t.ns.cgroup };
    case 'time':
      return { kind: 'time', ns: t.ns.time };
    case 'time_for_children':
      return { kind: 'time', ns: t.ns.timeForChildren };
    case 'pid':
      return { kind: 'pid', ns: t.pidRef.ns };
    case 'pid_for_children':
      return { kind: 'pid', ns: t.ns.pidForChildren };
    case 'user':
      return { kind: 'user', ns: t.cred.userns };
    default:
      return null;
  }
}
export const NS_NAMES = ['cgroup', 'ipc', 'mnt', 'net', 'pid', 'pid_for_children', 'time', 'time_for_children', 'user', 'uts'];
