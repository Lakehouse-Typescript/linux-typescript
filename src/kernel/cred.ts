import { EINVAL, fail } from './errno.ts';
import type { Domain } from './landlock.ts';

// Capabilities, see capabilities(7).
export const CAP_CHOWN = 0;
export const CAP_DAC_OVERRIDE = 1;
export const CAP_DAC_READ_SEARCH = 2;
export const CAP_FOWNER = 3;
export const CAP_FSETID = 4;
export const CAP_KILL = 5;
export const CAP_SETGID = 6;
export const CAP_SETUID = 7;
export const CAP_SETPCAP = 8;
export const CAP_LINUX_IMMUTABLE = 9;
export const CAP_NET_BIND_SERVICE = 10;
export const CAP_NET_BROADCAST = 11;
export const CAP_NET_ADMIN = 12;
export const CAP_NET_RAW = 13;
export const CAP_IPC_LOCK = 14;
export const CAP_IPC_OWNER = 15;
export const CAP_SYS_MODULE = 16;
export const CAP_SYS_RAWIO = 17;
export const CAP_SYS_CHROOT = 18;
export const CAP_SYS_PTRACE = 19;
export const CAP_SYS_PACCT = 20;
export const CAP_SYS_ADMIN = 21;
export const CAP_SYS_BOOT = 22;
export const CAP_SYS_NICE = 23;
export const CAP_SYS_RESOURCE = 24;
export const CAP_SYS_TIME = 25;
export const CAP_SYS_TTY_CONFIG = 26;
export const CAP_MKNOD = 27;
export const CAP_LEASE = 28;
export const CAP_AUDIT_WRITE = 29;
export const CAP_AUDIT_CONTROL = 30;
export const CAP_SETFCAP = 31;
export const CAP_MAC_OVERRIDE = 32;
export const CAP_MAC_ADMIN = 33;
export const CAP_SYSLOG = 34;
export const CAP_WAKE_ALARM = 35;
export const CAP_BLOCK_SUSPEND = 36;
export const CAP_AUDIT_READ = 37;
export const CAP_PERFMON = 38;
export const CAP_BPF = 39;
export const CAP_CHECKPOINT_RESTORE = 40;
export const CAP_LAST = 40;

/** A set of capabilities, one bit each. */
export type CapSet = bigint;
export const CAPS_NONE: CapSet = 0n;
export const CAPS_ALL: CapSet = (1n << BigInt(CAP_LAST + 1)) - 1n;
export const capBit = (cap: number): CapSet => 1n << BigInt(cap);

/** One line of /proc/PID/uid_map. */
export interface IdRange {
  /** First id inside the namespace. */
  inside: number;
  /** First id in the parent namespace as written, and the same id in the initial namespace. */
  outside: number;
  host: number;
  count: number;
}

/** Shown for ids that have no mapping. */
export const OVERFLOW_ID = 65534;

/**
 * A user namespace, see user_namespaces(7). The kernel itself always works with
 * ids of the initial namespace ("host ids") and converts at the system call
 * boundary.
 */
export class UserNamespace {
  readonly parent: UserNamespace | null;
  readonly level: number;
  /** Host uid and gid of the creator. */
  readonly owner: number;
  readonly ownerGroup: number;
  uidMap: readonly IdRange[];
  gidMap: readonly IdRange[];
  setgroupsAllowed: boolean;
  /** The creator had CAP_SETFCAP, which limits who may map uid 0 of the parent. */
  ownerMaySetFcap = false;
  readonly inum: number;

  constructor(parent: UserNamespace | null, owner: number, ownerGroup: number, inum: number) {
    this.parent = parent;
    this.level = parent ? parent.level + 1 : 0;
    this.owner = owner;
    this.ownerGroup = ownerGroup;
    this.inum = inum;
    const all: IdRange[] = [{ inside: 0, outside: 0, host: 0, count: 4294967295 }];
    this.uidMap = parent ? [] : all;
    this.gidMap = parent ? [] : all;
    this.setgroupsAllowed = parent ? parent.setgroupsAllowed : true;
  }

  /** Host uid for an id of this namespace, or -1 without a mapping. */
  uidToHost(id: number): number {
    return toHost(this.uidMap, id);
  }
  gidToHost(id: number): number {
    return toHost(this.gidMap, id);
  }
  /** Id in this namespace for a host uid, or -1. */
  uidFromHost(host: number): number {
    return fromHost(this.uidMap, host);
  }
  gidFromHost(host: number): number {
    return fromHost(this.gidMap, host);
  }
  /** Same, with the overflow id for ids without a mapping. */
  showUid(host: number): number {
    const id = this.uidFromHost(host);
    return id < 0 ? OVERFLOW_ID : id;
  }
  showGid(host: number): number {
    const id = this.gidFromHost(host);
    return id < 0 ? OVERFLOW_ID : id;
  }
  /** Convert an id given by a program, or fail with EINVAL. */
  needUid(id: number): number {
    const host = this.uidToHost(id >>> 0);
    return host < 0 ? fail(EINVAL) : host;
  }
  needGid(id: number): number {
    const host = this.gidToHost(id >>> 0);
    return host < 0 ? fail(EINVAL) : host;
  }
  isDescendantOf(other: UserNamespace): boolean {
    let ns: UserNamespace | null = this;
    while (ns && ns !== other) ns = ns.parent;
    return ns === other;
  }
}

function toHost(map: readonly IdRange[], id: number): number {
  for (const r of map) if (id >= r.inside && id < r.inside + r.count) return r.host + (id - r.inside);
  return -1;
}

function fromHost(map: readonly IdRange[], host: number): number {
  for (const r of map) if (host >= r.host && host < r.host + r.count) return r.inside + (host - r.host);
  return -1;
}

/**
 * Who a thread is. Never changed in place: a change makes a copy with `with`,
 * so open files and other holders keep what they were opened with.
 */
export class Cred {
  readonly uid: number = 0;
  readonly euid: number = 0;
  readonly suid: number = 0;
  readonly fsuid: number = 0;
  readonly gid: number = 0;
  readonly egid: number = 0;
  readonly sgid: number = 0;
  readonly fsgid: number = 0;
  readonly groups: readonly number[] = [];
  readonly userns: UserNamespace;
  readonly permitted: CapSet = CAPS_ALL;
  readonly effective: CapSet = CAPS_ALL;
  readonly inheritable: CapSet = CAPS_NONE;
  readonly bounding: CapSet = CAPS_ALL;
  readonly ambient: CapSet = CAPS_NONE;
  /** See capabilities(7), "The securebits flags". */
  readonly securebits: number = 0;
  /** Rights given up with landlock(7). */
  readonly domain: Domain | null = null;

  constructor(userns: UserNamespace, fields: Partial<Omit<Cred, 'userns'>> = {}) {
    this.userns = userns;
    Object.assign(this, fields);
  }

  with(change: Partial<Cred>): Cred {
    return Object.assign(Object.create(Cred.prototype) as Cred, this, change);
  }

  /** Over a file: its owner has to exist in this user namespace. */
  capableOver(cap: number, owner: { uid: number; gid: number }): boolean {
    const { userns } = this;
    if (owner.uid < 0 || owner.gid < 0) return false;
    if (userns.parent && (userns.uidFromHost(owner.uid) < 0 || userns.gidFromHost(owner.gid) < 0)) return false;
    return this.capable(cap, userns);
  }

  /** Whether these credentials hold `cap` over things that belong to `ns`. */
  capable(cap: number, ns: UserNamespace): boolean {
    for (let at: UserNamespace | null = ns; at; at = at.parent) {
      if (at === this.userns) return (this.effective & capBit(cap)) !== 0n;
      // The creator of a namespace has every capability in it.
      if (at.parent === this.userns && at.owner === this.euid) return true;
    }
    return false;
  }

  inGroup(gid: number): boolean {
    return gid === this.fsgid || this.groups.includes(gid);
  }
}
