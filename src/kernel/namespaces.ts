import type { MountNamespace } from '../fs/mount.ts';
import type { NetNamespace } from '../net/namespace.ts';
import type { UserNamespace } from './cred.ts';
import type { PidNamespace } from './pid.ts';
import type { IpcNamespace } from './ipc/namespace.ts';
import type { CgroupNamespace } from './cgroup.ts';

export const CLONE_NEWTIME = 0x80;
export const CLONE_NEWNS = 0x20000;
export const CLONE_NEWCGROUP = 0x02000000;
export const CLONE_NEWUTS = 0x04000000;
export const CLONE_NEWIPC = 0x08000000;
export const CLONE_NEWUSER = 0x10000000;
export const CLONE_NEWPID = 0x20000000;
export const CLONE_NEWNET = 0x40000000;

/** Host and domain name, see uts_namespaces(7). */
export class UtsNamespace {
  readonly inum: number;
  readonly userns: UserNamespace;
  hostname: string;
  domainname: string;
  constructor(inum: number, userns: UserNamespace, hostname: string, domainname: string) {
    this.inum = inum;
    this.userns = userns;
    this.hostname = hostname;
    this.domainname = domainname;
  }
}

/** Clock offsets in nanoseconds, see time_namespaces(7). */
export class TimeNamespace {
  readonly inum: number;
  readonly userns: UserNamespace;
  monotonic = 0;
  boottime = 0;
  /** Offsets are fixed once a process runs in it. */
  sealed = false;
  constructor(inum: number, userns: UserNamespace) {
    this.inum = inum;
    this.userns = userns;
  }
}

/** The namespaces of a thread. Never changed in place. The user namespace is part of the credentials. */
export interface Namespaces {
  readonly mount: MountNamespace;
  readonly uts: UtsNamespace;
  readonly ipc: IpcNamespace;
  readonly net: NetNamespace;
  readonly cgroup: CgroupNamespace;
  readonly time: TimeNamespace;
  readonly timeForChildren: TimeNamespace;
  readonly pidForChildren: PidNamespace;
}
