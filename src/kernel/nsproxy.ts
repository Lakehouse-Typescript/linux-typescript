/** Making and changing namespaces: clone(2), unshare(2), setns(2). */
import type { MountNode } from '../fs/mount.ts';
import { ownerOf, NS_FLAGS, NsFile } from '../fs/nsfs.ts';
import type { AnyNamespace } from '../fs/nsfs.ts';
import { NetNamespace } from '../net/namespace.ts';
import { CgroupNamespace } from './cgroup.ts';
import { CAP_SETFCAP, CAP_SYS_ADMIN, CAP_SYS_CHROOT, CAPS_ALL, CAPS_NONE, UserNamespace } from './cred.ts';
import type { Cred } from './cred.ts';
import { EINVAL, ENOSPC, EPERM, ESRCH, EUSERS, fail } from './errno.ts';
import { IpcNamespace } from './ipc/namespace.ts';
import {
  CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWTIME, CLONE_NEWUSER, CLONE_NEWUTS, TimeNamespace, UtsNamespace,
} from './namespaces.ts';
import type { Namespaces } from './namespaces.ts';
import { PidNamespace } from './pid.ts';
import { PidFile } from './pidfd.ts';
import type { FsContext, Task } from './task.ts';

export const CLONE_NEW_ALL = CLONE_NEWTIME | CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;
/** Nesting of pid and user namespaces, see pid_namespaces(7) and user_namespaces(7). */
const MAX_LEVEL = 32;
/** One more than user_namespaces(7) says. */
const MAX_USER_LEVEL = 33;

const has = (flags: number, bit: number): boolean => Math.floor(flags / bit) % 2 === 1;

export function holdNamespaces(ns: Namespaces): Namespaces {
  ns.mount.hold();
  ns.net.hold();
  ns.ipc.hold();
  return ns;
}
export function dropNamespaces(ns: Namespaces): void {
  ns.mount.drop();
  ns.net.drop();
  ns.ipc.drop();
}

/** The namespaces of `t` with new ones where `flags` ask for them. `fs` is moved to the new mounts. The result is held once. */
export function makeNamespaces(t: Task, flags: number, cred: Cred, fs: FsContext, forChild: boolean): Namespaces {
  const { kernel } = t;
  const want = (bit: number): boolean => has(flags, bit);
  const { userns } = cred;
  const any = CLONE_NEW_ALL & ~CLONE_NEWUSER;
  if (((flags % 2 ** 32) & any) !== 0) {
    if (!cred.capable(CAP_SYS_ADMIN, userns)) fail(EPERM);
    t.usedPrivilege = true;
  }
  const old = t.ns;
  if (want(CLONE_NEWPID)) {
    if (old.pidForChildren.level >= MAX_LEVEL) fail(ENOSPC);
    if (!forChild && old.pidForChildren !== t.pidRef.ns) fail(EINVAL);
  }

  let { mount, net } = old;
  if (want(CLONE_NEWNS)) {
    let root: MountNode | null = null;
    let cwd: MountNode | null = null;
    mount = old.mount.copy(kernel.newInum(), userns, (from, to) => {
      if (from === fs.root.mount) root = to;
      if (from === fs.cwd.mount) cwd = to;
    });
    if (root) fs.setRoot({ mount: root, dentry: fs.root.dentry });
    if (cwd) fs.setCwd({ mount: cwd, dentry: fs.cwd.dentry });
  } else {
    mount.hold();
  }
  if (want(CLONE_NEWNET)) net = new NetNamespace(kernel.newInum(), kernel, userns);
  else net.hold();

  const pidForChildren = want(CLONE_NEWPID) ? new PidNamespace(old.pidForChildren, kernel.newInum(), userns) : old.pidForChildren;
  let { timeForChildren } = old;
  if (want(CLONE_NEWTIME)) {
    const next = new TimeNamespace(kernel.newInum(), userns);
    next.monotonic = old.time.monotonic;
    next.boottime = old.time.boottime;
    timeForChildren = next;
  }
  const time = forChild ? timeForChildren : old.time;
  if (forChild) timeForChildren.sealed = true;
  return {
    mount,
    net,
    uts: want(CLONE_NEWUTS) ? new UtsNamespace(kernel.newInum(), userns, old.uts.hostname, old.uts.domainname) : old.uts,
    ipc: want(CLONE_NEWIPC) ? new IpcNamespace(kernel.newInum(), userns) : old.ipc.hold(),
    cgroup: want(CLONE_NEWCGROUP) ? new CgroupNamespace(kernel.newInum(), userns, t.cgroup) : old.cgroup,
    time,
    timeForChildren,
    pidForChildren,
  };
}

/** Credentials in a new user namespace: every capability, but only in there. */
export function makeUserNamespace(t: Task): Cred {
  const { cred, kernel } = t;
  const parent = cred.userns;
  if (parent.level >= MAX_USER_LEVEL) fail(ENOSPC);
  if (kernel.settings.maxUserNamespaces === 0) fail(ENOSPC);
  if (!kernel.settings.unprivilegedUsernsClone && !t.capable(CAP_SYS_ADMIN)) fail(EPERM);
  // A changed root would make the mounts of the new owner a way out.
  const top = t.ns.mount.root;
  if (t.fs.root.mount !== top || t.fs.root.dentry !== top.root) {
    if (!(t.fs.root.mount.parent === top && t.fs.root.dentry === t.fs.root.mount.root)) fail(EPERM);
  }
  if (parent.uidFromHost(cred.euid) < 0 || parent.gidFromHost(cred.egid) < 0) fail(EPERM);
  const userns = new UserNamespace(parent, cred.euid, cred.egid, kernel.newInum());
  userns.ownerMaySetFcap = cred.capable(CAP_SETFCAP, parent);
  return fullPower(cred, userns);
}
const fullPower = (cred: Cred, userns: UserNamespace): Cred =>
  cred.with({ userns, permitted: CAPS_ALL, effective: CAPS_ALL, bounding: CAPS_ALL, inheritable: CAPS_NONE, ambient: CAPS_NONE, securebits: 0 });

/** Put `t` into other namespaces. */
export function changeNamespaces(t: Task, next: Namespaces): void {
  const old = t.ns;
  t.ns = next;
  dropNamespaces(old);
}

/** setns(2) */
export function setNamespace(t: Task, fd: number, type: number): number {
  const file = t.files.get(fd);
  if (file instanceof NsFile) {
    const { target } = file;
    if (type !== 0 && type !== NS_FLAGS[target.kind]) fail(EINVAL);
    enter(t, [target]);
    return 0;
  }
  if (!(file instanceof PidFile)) return fail(EINVAL);
  if (type === 0 || type & ~CLONE_NEW_ALL) fail(EINVAL);
  const other = file.pid.task ?? file.pid.process?.leader ?? fail(ESRCH);
  const { ns } = other;
  const all: AnyNamespace[] = [
    { kind: 'user', ns: other.cred.userns }, { kind: 'mnt', ns: ns.mount }, { kind: 'uts', ns: ns.uts }, { kind: 'ipc', ns: ns.ipc },
    { kind: 'pid', ns: other.pidRef.ns }, { kind: 'cgroup', ns: ns.cgroup }, { kind: 'net', ns: ns.net }, { kind: 'time', ns: ns.time },
  ];
  enter(t, all.filter((a) => type & NS_FLAGS[a.kind]));
  return 0;
}

function enter(t: Task, list: AnyNamespace[]): void {
  // Look at everything before changing anything.
  let { cred } = t;
  let next: Namespaces = t.ns;
  let place: MountNode | null = null;
  const alone = t.process.tasks.size === 1;
  t.usedPrivilege = true;
  for (const target of list) {
    if (target.kind === 'user') {
      const { ns } = target;
      if (ns === cred.userns || !alone || t.fs.users > 1) fail(EINVAL);
      if (!cred.capable(CAP_SYS_ADMIN, ns)) fail(EPERM);
      cred = fullPower(cred, ns);
      continue;
    }
    if (!cred.capable(CAP_SYS_ADMIN, ownerOf(target)) || !cred.capable(CAP_SYS_ADMIN, cred.userns)) fail(EPERM);
    switch (target.kind) {
      case 'mnt':
        if (!cred.capable(CAP_SYS_CHROOT, cred.userns)) fail(EPERM);
        if (t.fs.users > 1) fail(EINVAL);
        next = { ...next, mount: target.ns };
        place = topOf(target.ns.root);
        break;
      case 'pid':
        if (!t.pidRef.ns.isAncestorOf(target.ns)) fail(EINVAL);
        next = { ...next, pidForChildren: target.ns };
        break;
      case 'time':
        if (!alone) fail(EUSERS);
        target.ns.sealed = true;
        next = { ...next, time: target.ns, timeForChildren: target.ns };
        break;
      case 'uts':
        next = { ...next, uts: target.ns };
        break;
      case 'ipc':
        next = { ...next, ipc: target.ns };
        break;
      case 'cgroup':
        next = { ...next, cgroup: target.ns };
        break;
      case 'net':
        next = { ...next, net: target.ns };
        break;
    }
  }
  t.cred = cred;
  if (next.ipc !== t.ns.ipc) t.kernel.processes.onLeaveIpc?.(t);
  if (next !== t.ns) changeNamespaces(t, holdNamespaces(next));
  if (place) {
    t.fs.setRoot({ mount: place, dentry: place.root });
    t.fs.setCwd({ mount: place, dentry: place.root });
  }
}
/** The mount that covers `/`. */
function topOf(m: MountNode): MountNode {
  for (let next = m.children.get(m.root); next; next = m.children.get(m.root)) m = next;
  return m;
}
