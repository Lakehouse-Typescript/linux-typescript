/** mount(2), umount(2), pivot_root(2), and the calls that build mounts step by step: fsopen, fsmount, move_mount, open_tree. */
import { AnonFile } from '../../fs/anon.ts';
import {
  attachMount, detachMount, MOUNT_FLAGS, MountNamespace, MountNode, moveMount, MS_BIND, MS_DIRSYNC, MS_LAZYTIME, MS_MANDLOCK, MS_MOVE, MS_NOATIME, MS_NODEV,
  MS_NODIRATIME, MS_NOEXEC, MS_NOSUID, MS_NOSYMFOLLOW, MS_PRIVATE, MS_RDONLY, MS_REC, MS_RELATIME, MS_REMOUNT, MS_SHARED, MS_SILENT, MS_SLAVE, MS_STRICTATIME,
  MS_SYNCHRONOUS, MS_UNBINDABLE, PathRef, removeTree, setPropagation,
} from '../../fs/mount.ts';
import { NsFile } from '../../fs/nsfs.ts';
import { FileSystems } from '../../fs/registry.ts';
import { PathFile } from '../../fs/regular.ts';
import { isDir, O_CLOEXEC, O_PATH } from '../../fs/vfs.ts';
import { LinkInode } from '../../fs/virtual.ts';
import type { MountSetting, MountSettings, OpenFile, SuperBlock } from '../../fs/vfs.ts';
import { descend, samePlace, walk } from '../../fs/walk.ts';
import type { Place } from '../../fs/walk.ts';
import { toBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { UserNamespace } from '../cred.ts';
import {
  E2BIG, EACCES, EAGAIN, EBUSY, EFAULT, EINVAL, ENODATA, ENOENT, ENOTDIR, EOPNOTSUPP, EPERM, Errno, ESPIPE, fail,
} from '../errno.ts';
import type { IoBuf } from '../iobuf.ts';
import type { Task } from '../task.ts';
import { AT_EMPTY_PATH, AT_FDCWD, AT_NO_AUTOMOUNT, AT_SYMLINK_NOFOLLOW, pathArg, placeAt, readGrowing } from './common.ts';
import type { Table } from './common.ts';
import { CAP_SYS_ADMIN } from '../cred.ts';

const PROPAGATION = MS_SHARED | MS_SLAVE | MS_PRIVATE | MS_UNBINDABLE;
const SYNC_FLAGS = MS_SYNCHRONOUS | MS_DIRSYNC | MS_MANDLOCK | MS_LAZYTIME;
const ATIME = MS_NOATIME | MS_NODIRATIME | MS_RELATIME;
const AT_RECURSIVE = 0x8000;

const mayMount = (t: Task): void => {
  if (!FileSystems.mayMount(t)) fail(EPERM);
};
/** Only mounts that the caller can see are theirs to change. */
const ours = (t: Task, m: MountNode): boolean => m.namespace === t.ns.mount;
const isMountPoint = (p: Place): boolean => p.dentry === p.mount.root;

/** Those who gave up rights on files cannot get around that with mounts, see landlock(7). */
const mayRearrange = (t: Task): void => {
  if (t.cred.domain?.fixesMounts) fail(EPERM);
};

function mountFlags(flags: number): number {
  let m = flags & MOUNT_FLAGS & ~MS_RELATIME;
  if (flags & MS_STRICTATIME) m &= ~MS_NOATIME;
  else if (!(m & MS_NOATIME)) m |= MS_RELATIME;
  return m;
}

/** A locked flag stays as it is, see mount_namespaces(7). */
function checkLockedFlags(m: MountNode, next: number): void {
  for (const flag of [MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC]) if (m.lockedFlags & flag && !(next & flag)) fail(EPERM);
  if (m.lockedFlags & ATIME && (m.flags & ATIME) !== (next & ATIME)) fail(EPERM);
}

function setMountFlags(m: MountNode, next: number): void {
  checkLockedFlags(m, next);
  if (next & MS_RDONLY && !(m.flags & MS_RDONLY) && m.writers > 0) fail(EBUSY);
  m.flags = next;
  m.namespace?.changed();
}

/** Mounts of the machine that show the same filesystem. */
function writersOf(t: Task, sb: SuperBlock): number {
  let n = 0;
  const seen = new Set<MountNamespace>();
  for (const p of t.kernel.processes.all()) {
    const ns = p.leader.ns.mount;
    if (seen.has(ns)) continue;
    seen.add(ns);
    for (const m of ns.root.subtree()) if (m.sb === sb) n += m.writers;
  }
  return n;
}

function reconfigure(t: Task, m: MountNode, readOnly: boolean, options: ByteString): void {
  const { sb } = m;
  if (!t.capable(21, sb.userns ?? t.kernel.initUserns)) fail(EPERM);
  if (readOnly && !sb.readOnly) {
    if (writersOf(t, sb) > 0) fail(EBUSY);
    t.kernel.filesystems.writeOut(sb);
  }
  if (!readOnly && t.kernel.filesystems.diskOf(sb)?.readOnly) fail(EACCES);
  sb.remount(readOnly, options);
}

function remount(t: Task, place: Place, flags: number, options: ByteString): number {
  const m = place.mount;
  if (!isMountPoint(place) || !ours(t, m)) fail(EINVAL);
  let next = mountFlags(flags);
  // Without a word about access times they stay as they were.
  if (!(flags & (ATIME | MS_STRICTATIME))) next = (next & ~ATIME) | (m.flags & ATIME);
  if (flags & MS_BIND) {
    setMountFlags(m, next);
    return 0;
  }
  checkLockedFlags(m, next);
  reconfigure(t, m, (flags & MS_RDONLY) !== 0, options);
  m.sb.syncFlags = flags & SYNC_FLAGS;
  // Read-only is now a matter of the filesystem.
  m.flags = next;
  t.ns.mount.changed();
  return 0;
}

function changePropagation(t: Task, place: Place, flags: number): number {
  const type = flags & ~(MS_REC | MS_SILENT);
  if (type & (type - 1)) fail(EINVAL);
  if (!isMountPoint(place) || !ours(t, place.mount)) fail(EINVAL);
  setPropagation(place.mount, type, (flags & MS_REC) !== 0);
  t.ns.mount.changed();
  return 0;
}

/** A second view of what is at `from`, not attached anywhere yet. */
function copyOf(t: Task, from: Place, recursive: boolean): MountNode {
  const m = from.mount;
  const { nsFs, pidFs } = t.kernel.filesystems;
  const special = m.sb === nsFs || m.sb === pidFs;
  if (!special && !ours(t, m) && !m.namespace?.detached) fail(EINVAL);
  if (m.unbindable) fail(EINVAL);
  if (!recursive) {
    // Showing what a locked mount hides would break the promise that it stays hidden.
    for (const [at, c] of m.children) if (c.locked && at.isBelow(from.dentry)) fail(EINVAL);
  }
  const tree = recursive ? m.cloneTree(from.dentry, (x) => !x.unbindable) : m.clone(from.dentry);
  tree.locked = false;
  return tree;
}

function attach(t: Task, tree: MountNode, on: Place): void {
  try {
    if (!ours(t, on.mount)) fail(EINVAL);
    attachMount(tree, on.mount, on.dentry);
  } catch (e) {
    removeTree(tree);
    throw e;
  }
}

function bind(t: Task, source: ByteString, on: Place, recursive: boolean): number {
  if (source === '') fail(ENOENT);
  const from = walk(t, source);
  // Processes can only be mounted by open_tree(2).
  if (!ours(t, on.mount) || from.mount.sb === t.kernel.filesystems.pidFs) fail(EINVAL);
  attach(t, copyOf(t, from, recursive), on);
  return 0;
}

function move(t: Task, from: Place, on: Place): number {
  const m = from.mount;
  if (!isMountPoint(from)) fail(EINVAL);
  if (!ours(t, m) || !ours(t, on.mount) || m.locked || !m.parent) fail(EINVAL);
  moveMount(m, on.mount, on.dentry);
  return 0;
}

/** Root of a user namespace must not see more of /proc or /sys than it could before. */
function checkVisible(t: Task, type: string): void {
  if (t.cred.userns === t.kernel.initUserns || (type !== 'proc' && type !== 'sysfs')) return;
  for (const m of t.ns.mount.root.subtree()) {
    if (m.sb.type.name !== type || m.root.parent) continue;
    const hidden = [...m.children].some(([at, c]) => c.locked && !(isDir(at.inode.mode) && at.inode.nlink === 2));
    if (!hidden) return;
  }
  fail(EPERM);
}

function newMount(t: Task, type: string, source: ByteString | null, on: Place, flags: number, options: ByteString): number {
  if (type === '') fail(EINVAL);
  const { filesystems } = t.kernel;
  if (!filesystems.types.has(type.split('.')[0]!)) fail(19);
  checkVisible(t, type);
  const sb = filesystems.open(t, type, source, options, (flags & MS_RDONLY) !== 0);
  if (sb.mounts === 0) sb.syncFlags |= flags & SYNC_FLAGS;
  const tree = filesystems.mountOf(sb, mountFlags(flags), t);
  tree.source = source ?? 'none';
  if (isMountPoint(on) && on.mount.sb === sb) {
    removeTree(tree);
    fail(EBUSY);
  }
  attach(t, tree, on);
  return 0;
}


function mount(t: Task, sourceAt: number, targetAt: number, typeAt: number, flags: number, dataAt: number): number {
  // Very old programs mark the flags with a magic number.
  if (((flags & 0xffff0000) >>> 0) === 0xc0ed0000) flags &= 0xffff;
  const type = typeAt === 0 ? '' : pathArg(t, typeAt);
  const source = sourceAt === 0 ? null : pathArg(t, sourceAt);
  const options = dataAt === 0 || flags & (MS_BIND | MS_MOVE | PROPAGATION) ? '' : pathArg(t, dataAt);
  const on = walk(t, pathArg(t, targetAt));
  mayMount(t);
  // /proc/PID/fd/N comes and goes with the descriptor, so nothing can be mounted there.
  if (on.dentry.inode instanceof LinkInode && on.dentry.inode.magic) fail(ENOENT);
  mayRearrange(t);
  if ((flags & (MS_REMOUNT | MS_BIND)) === (MS_REMOUNT | MS_BIND) || flags & MS_REMOUNT) return remount(t, on, flags, options);
  if (flags & MS_BIND) return bind(t, source ?? '', descend(on), (flags & MS_REC) !== 0);
  if (flags & PROPAGATION) return changePropagation(t, on, flags);
  if (flags & MS_MOVE) return move(t, walk(t, source ?? ''), descend(on));
  return newMount(t, type, source, descend(on), flags, options);
}

const MNT_FORCE = 1;
const MNT_DETACH = 2;
const MNT_EXPIRE = 4;
const UMOUNT_NOFOLLOW = 8;

function umount(t: Task, target: number, flags: number): number {
  if (flags & ~15) fail(EINVAL);
  const place = descend(walk(t, pathArg(t, target), { follow: !(flags & UMOUNT_NOFOLLOW), unnoticed: true }));
  mayMount(t);
  const m = place.mount;
  if (!isMountPoint(place) || !ours(t, m) || m.locked) fail(EINVAL);
  mayRearrange(t);
  if (flags & MNT_FORCE && !t.capable(21, t.kernel.initUserns)) fail(EPERM);
  if (flags & MNT_EXPIRE) {
    if (flags & (MNT_FORCE | MNT_DETACH) || samePlace(place, t.fs.root)) fail(EINVAL);
    if (m.busy || m.children.size > 0) fail(EBUSY);
    if (!m.expiring) {
      m.expiring = true;
      return fail(EAGAIN);
    }
  }
  if (flags & MNT_FORCE) m.sb.abort?.();
  if (samePlace(place, t.fs.root) && !(flags & MNT_DETACH)) {
    // The root stays. Unmounting it means read-only from now on.
    if (!m.sb.readOnly) reconfigure(t, m, true, '');
    return 0;
  }
  if (!m.parent) fail(EINVAL);
  t.kernel.accounting.unmounting(t, m);
  detachMount(m, (flags & MNT_DETACH) !== 0);
  return 0;
}

function pivotRoot(t: Task, newRootAt: number, putOldAt: number): number {
  mayMount(t);
  const next = walk(t, pathArg(t, newRootAt));
  const old = walk(t, pathArg(t, putOldAt));
  if (!isDir(next.dentry.inode.mode) || !isDir(old.dentry.inode.mode)) fail(ENOTDIR);
  mayRearrange(t);
  const root = t.fs.root;
  const ns = t.ns.mount;
  if (next.mount === root.mount || old.mount === root.mount) fail(EBUSY);
  if (!ours(t, root.mount) || !ours(t, next.mount) || !ours(t, old.mount)) fail(EINVAL);
  if (!isMountPoint(next) || !isMountPoint(root) || !root.mount.parent || !next.mount.parent) fail(EINVAL);
  if (next.mount.peers || next.mount.parent!.peers || root.mount.parent!.peers || old.mount.peers) fail(EINVAL);
  if (next.mount.locked) fail(EINVAL);
  // put_old has to be reachable from the new root.
  let at = { mount: old.mount, dentry: old.dentry };
  while (at.mount !== next.mount) {
    if (!at.mount.parent) return fail(EINVAL);
    at = { dentry: at.mount.mountpoint!, mount: at.mount.parent };
  }
  const oldMount = root.mount as MountNode;
  const base = oldMount.parent!;
  const where = oldMount.mountpoint!;
  next.mount.unhook();
  oldMount.unhook();
  if (oldMount.locked) {
    next.mount.locked = true;
    oldMount.locked = false;
  }
  oldMount.placeOn(old.mount, old.dentry);
  next.mount.placeOn(base, where);
  // Everybody whose root or working directory was the old root moves along.
  const from = { mount: oldMount, dentry: root.dentry };
  const contexts = new Set<Task['fs']>();
  for (const p of t.kernel.processes.all()) for (const o of p.tasks) if (o.ns.mount === ns) contexts.add(o.fs);
  for (const fs of contexts) {
    if (samePlace(fs.root, from)) fs.setRoot(next);
    if (samePlace(fs.cwd, from)) fs.setCwd(next);
  }
  ns.changed();
  return 0;
}

// ---------------------------------------------------------------------------
// Mounts that are not attached yet
// ---------------------------------------------------------------------------

/** A descriptor for a mount from open_tree(2) or fsmount(2). What was not attached when it is closed goes away. */
class DetachedFile extends PathFile {
  private readonly tree: MountNode;
  private readonly holder: MountNamespace;
  constructor(t: Task, tree: MountNode, flags: number) {
    super(tree.root.inode, new PathRef(tree, tree.root), O_PATH | flags);
    this.tree = tree;
    this.holder = new MountNamespace(0, t.ns.mount.userns);
    this.holder.detached = true;
    this.holder.setRoot(tree);
  }
  protected override release(): void {
    if (this.tree.namespace === this.holder && !this.tree.parent) removeTree(this.tree);
  }
}

const install = (t: Task, f: OpenFile, cloexec: boolean): number => {
  try {
    return t.files.install(f, cloexec);
  } catch (e) {
    f.drop();
    throw e;
  }
};

function openTree(t: Task, dirfd: number, path: number, flags: number, attrAt = 0, attrSize = 0): number {
  const CLONE = 1;
  if (flags & ~(CLONE | O_CLOEXEC | AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_SYMLINK_NOFOLLOW | AT_RECURSIVE)) fail(EINVAL);
  if (flags & AT_RECURSIVE && !(flags & CLONE)) fail(EINVAL);
  if (flags & CLONE) mayMount(t);
  if (attrAt === 0 !== (attrSize === 0)) fail(EINVAL);
  const change = attrAt === 0 ? null : readAttributeChange(t, attrAt, attrSize);
  const place = placeAt(t, dirfd, path, flags);
  const cloexec = (flags & O_CLOEXEC) !== 0;
  const recursive = (flags & AT_RECURSIVE) !== 0;
  if (!(flags & CLONE)) {
    if (change) changeMount(t, place, false, change);
    return install(t, new PathFile(place.dentry.inode, new PathRef(place.mount, place.dentry), O_PATH), cloexec);
  }
  const f = new DetachedFile(t, copyOf(t, place, recursive), 0);
  try {
    if (change) changeMount(t, f.path as Place, recursive, change);
  } catch (e) {
    f.drop();
    throw e;
  }
  return install(t, f, cloexec);
}

function moveMountCall(t: Task, fromFd: number, fromPath: number, toFd: number, toPath: number, flags: number): number {
  if (flags & ~0x377) fail(EINVAL);
  const SET_GROUP = 0x100;
  const BENEATH = 0x200;
  mayMount(t);
  const look = (fd: number, path: number, bits: number): Place =>
    placeAt(t, fd, path, (bits & 1 ? 0 : AT_SYMLINK_NOFOLLOW) | (bits & 4 ? AT_EMPTY_PATH : 0));
  const from = look(fromFd, fromPath, flags & 7);
  const named = look(toFd, toPath, (flags >> 4) & 7);
  const to = flags & SET_GROUP ? named : descend(named);
  mayRearrange(t);
  const m = from.mount;
  if (!isMountPoint(from)) fail(EINVAL);
  if (flags & SET_GROUP) {
    if (!isMountPoint(to) || to.mount.sb !== m.sb || !ours(t, to.mount)) fail(EINVAL);
    if (to.mount.peers || to.mount.master || (!m.peers && !m.master)) fail(EINVAL);
    if (m.master) to.mount.setMaster(m.master);
    if (m.peers) to.mount.setPeers(m.peers);
    return 0;
  }
  if (flags & BENEATH) return mountBeneath(t, m, to);
  if (!m.namespace?.detached) return move(t, from, to);
  if (m.parent || !ours(t, to.mount)) fail(EINVAL);
  attachMount(m, to.mount, to.dentry);
  return 0;
}

/** Put a mount under the top mount of a directory, so that it shows once that one is unmounted. */
function mountBeneath(t: Task, m: MountNode, to: Place): number {
  const top = to.mount;
  if (!isMountPoint(to) || !ours(t, top) || !top.parent || top.locked) fail(EINVAL);
  if (samePlace(to, t.fs.root) || top === m) fail(EINVAL);
  if (!m.namespace?.detached && (!ours(t, m) || !m.parent || m.parent.peers || m.locked)) fail(EINVAL);
  if ([...m.subtree()].includes(top)) fail(EINVAL);
  if (isDir(m.root.inode.mode) !== isDir(to.dentry.inode.mode)) fail(ENOTDIR);
  const { parent, mountpoint } = top;
  m.unhook();
  top.unhook();
  attachMount(m, parent!, mountpoint!);
  top.placeOn(m, m.root);
  t.ns.mount.changed();
  return 0;
}

// ---- fsopen

const ATTR = { RDONLY: 1, NOSUID: 2, NODEV: 4, NOEXEC: 8, NOATIME: 0x10, STRICTATIME: 0x20, NODIRATIME: 0x80, IDMAP: 0x100000, NOSYMFOLLOW: 0x200000 } as const;
const ATTR_ATIME = 0x70;
const ATTR_ALL = 0x3000ff | 0;

function attrToFlags(attr: number): number {
  const atime = attr & ATTR_ATIME;
  if (atime !== 0 && atime !== ATTR.NOATIME && atime !== ATTR.STRICTATIME) fail(EINVAL);
  let f = atime === 0 ? MS_RELATIME : atime === ATTR.NOATIME ? MS_NOATIME : 0;
  if (attr & ATTR.RDONLY) f |= MS_RDONLY;
  if (attr & ATTR.NOSUID) f |= MS_NOSUID;
  if (attr & ATTR.NODEV) f |= MS_NODEV;
  if (attr & ATTR.NOEXEC) f |= MS_NOEXEC;
  if (attr & ATTR.NODIRATIME) f |= MS_NODIRATIME;
  if (attr & ATTR.NOSYMFOLLOW) f |= MS_NOSYMFOLLOW;
  return f;
}

/** A filesystem that is being configured, from fsopen(2) or fspick(2). */
class ConfigFile extends AnonFile {
  readonly type: string;
  readonly target: PathRef | null;
  source: ByteString | null = null;
  readonly options: ByteString[] = [];
  /** Takes the options of types that want more than text. */
  readonly settings: MountSettings | null;
  readOnly = false;
  /** A mount that waits for fsmount(2). It keeps the filesystem in use. */
  made: MountNode | null = null;
  /** The mount was taken, or making it failed. */
  spent = false;
  private readonly messages: string[] = [];

  constructor(t: Task, type: string, target: PathRef | null) {
    const { filesystems } = t.kernel;
    super(filesystems.anonInode, '[fscontext]', 2);
    this.type = type;
    this.target = target;
    this.settings = target ? null : (filesystems.types.get(type.split('.')[0]!)?.configure?.((text) => this.complain(`${type}: ${text}`)) ?? null);
  }
  add(t: Task, setting: MountSetting): void {
    if (this.settings) this.settings.set(t, setting);
    else this.options.push(setting.kind === 'flag' ? setting.key : `${setting.key}=${setting.value}`);
  }
  complain(text: string): void {
    this.messages.push(`e ${text}`);
  }
  /** What went wrong, one message per read. */
  override read(_t: unknown, buf: IoBuf): number {
    const next = this.messages[0] ?? fail(ENODATA);
    const text = toBytes(next);
    if (buf.left < text.length) fail(90);
    this.messages.shift();
    return buf.put(text);
  }
  override get pollable(): boolean {
    return false;
  }
  override seek(): number {
    return fail(ESPIPE);
  }
  protected override release(): void {
    this.target?.release();
    this.settings?.dispose();
    if (this.made) removeTree(this.made);
  }
}

const configArg = (t: Task, fd: number): ConfigFile => {
  const f = t.files.get(fd);
  return f instanceof ConfigFile ? f : fail(EINVAL);
};

/** Options that every filesystem knows, and that make no difference when all storage is synchronous. */
const GENERAL = new Set(['sync', 'async', 'dirsync', 'lazytime', 'nolazytime', 'mand', 'nomand', 'posixacl', 'silent']);

function configure(t: Task, fd: number, cmd: number, keyAt: number, value: number, aux: number): number {
  if (fd < 0) fail(EINVAL);
  const wants: Record<number, boolean> = {
    0: keyAt !== 0 && value === 0 && aux === 0,
    1: keyAt !== 0 && value !== 0 && aux === 0,
    2: keyAt !== 0 && value !== 0 && aux > 0 && aux <= 1024 * 1024,
    3: keyAt !== 0 && value !== 0 && (aux === AT_FDCWD || aux >= 0),
    4: keyAt !== 0 && value !== 0 && (aux === AT_FDCWD || aux >= 0),
    5: keyAt !== 0 && value === 0 && aux >= 0,
    6: keyAt === 0 && value === 0 && aux === 0,
    7: keyAt === 0 && value === 0 && aux === 0,
    8: keyAt === 0 && value === 0 && aux === 0,
  };
  if (!(cmd in wants)) fail(EOPNOTSUPP);
  if (!wants[cmd]) fail(EINVAL);
  const c = configArg(t, fd);
  const key = keyAt === 0 ? '' : t.mem.readString(keyAt, 256);
  if (cmd <= 5) {
    if (key === '') fail(EINVAL);
    if (c.spent || c.made) fail(EBUSY);
    switch (cmd) {
      case 0:
        if (GENERAL.has(key)) return 0;
        if (key === 'ro') c.readOnly = true;
        else if (key === 'rw') c.readOnly = false;
        else c.add(t, { key, kind: 'flag', value: '', place: null });
        return 0;
      case 1: {
        const text = t.mem.readString(value, 256);
        if (GENERAL.has(key)) return 0;
        if (key === 'source') {
          if (c.source !== null) fail(EINVAL);
          c.source = text;
        } else c.add(t, { key, kind: 'string', value: text, place: null });
        return 0;
      }
      case 3:
      case 4: {
        const path = t.mem.readString(value, 4096);
        if (path === '' && cmd === 3) fail(ENOENT);
        if (GENERAL.has(key)) return 0;
        const base = aux === AT_FDCWD ? '' : `/proc/self/fd/${(t.files.get(aux, true), aux)}/`;
        c.add(t, { key, kind: 'path', value: path.startsWith('/') ? path : base + path, place: null });
        return 0;
      }
      case 5: {
        const f = t.files.get(aux, c.settings !== null);
        if (GENERAL.has(key)) return 0;
        // Most filesystems take paths, and a descriptor has one.
        c.add(t, { key, kind: 'file', value: `/proc/self/fd/${aux}`, place: f.path });
        return 0;
      }
      default:
        return fail(EINVAL);
    }
  }
  const options = c.options.join(',');
  if (cmd === 7) {
    if (!c.target) return fail(EINVAL);
    if (!t.capable(21, c.target.mount.sb.userns ?? t.kernel.initUserns)) fail(EPERM);
    mayRearrange(t);
    reconfigure(t, c.target.mount, c.readOnly, options);
    c.options.length = 0;
    return 0;
  }
  if (c.target || c.made || c.spent) fail(EBUSY);
  mayMount(t);
  try {
    checkVisible(t, c.type);
    const sb = t.kernel.filesystems.open(t, c.type, c.source, options, c.readOnly, c.settings);
    if (cmd === 8 && sb.mounts > 0) fail(EBUSY);
    c.made = t.kernel.filesystems.mountOf(sb, 0, t);
    c.made.source = c.source ?? 'none';
  } catch (e) {
    c.spent = true;
    if (e instanceof Errno && !c.settings) c.complain(`${c.type}: Can't open: error ${e.errno}`);
    throw e;
  }
  return 0;
}

/** struct mount_attr */
interface AttributeChange {
  set: number;
  clear: number;
  propagation: number;
  idmap: UserNamespace | null;
}

/** Null if there is nothing to change. */
function readAttributeChange(t: Task, attrAt: number, size: number): AttributeChange | null {
  if (size > 4096) fail(E2BIG);
  if (size < 32) fail(EINVAL);
  mayMount(t);
  const r = readGrowing(t, attrAt, size, 32, 32, E2BIG);
  const set = r.u64();
  const clear = r.u64();
  const propagation = r.u64();
  const usernsFd = r.u64();
  if (set === 0 && clear === 0 && propagation === 0) return null;
  if (propagation !== 0 && (propagation > 0xffffffff || propagation & ~PROPAGATION || propagation & (propagation - 1))) fail(EINVAL);
  if (set > 0x3fffff || clear > 0x3fffff || (set | clear) & ~ATTR_ALL) fail(EINVAL);
  if (clear & ATTR_ATIME && (clear & ATTR_ATIME) !== ATTR_ATIME) fail(EINVAL);
  if (set & ATTR_ATIME && !(clear & ATTR_ATIME)) fail(EINVAL);
  if (clear & ATTR.IDMAP) fail(EINVAL);
  let idmap: UserNamespace | null = null;
  if (set & ATTR.IDMAP) {
    if (usernsFd > 0x7fffffff) fail(EINVAL);
    const f = t.files.get(usernsFd);
    idmap = f instanceof NsFile && f.target.kind === 'user' ? f.target.ns : fail(EINVAL);
    if (idmap === t.kernel.initUserns) fail(EPERM);
    if (idmap.uidMap.length === 0 || idmap.gidMap.length === 0) fail(EINVAL);
  }
  return { set, clear, propagation, idmap };
}

function changeMount(t: Task, place: Place, recursive: boolean, change: AttributeChange): void {
  const { set, clear, propagation, idmap } = change;
  if (!isMountPoint(place)) fail(EINVAL);
  if (!ours(t, place.mount) && !place.mount.namespace?.detached) fail(EINVAL);
  const targets = recursive ? [...place.mount.subtree()] : [place.mount];
  const plain = clear & ~(ATTR_ATIME | ATTR.IDMAP);
  const next = targets.map((m) => {
    let f = m.flags & ~(plain === 0 ? 0 : attrToFlags(plain) & ~MS_RELATIME);
    if (clear & ATTR_ATIME) f &= ~(MS_RELATIME | MS_NOATIME);
    const add = attrToFlags(set & ~ATTR.IDMAP);
    return f | (clear & ATTR_ATIME ? add : add & ~MS_RELATIME);
  });
  // All or nothing.
  targets.forEach((m, i) => {
    checkLockedFlags(m, next[i]!);
    if (next[i]! & MS_RDONLY && !(m.flags & MS_RDONLY) && m.writers > 0) fail(EBUSY);
    if (idmap) {
      if (m.ids) fail(EPERM);
      if (idmap === m.sb.userns || !m.sb.type.idMappable) fail(EINVAL);
      if (!t.capable(CAP_SYS_ADMIN, m.sb.userns ?? undefined)) fail(EPERM);
      if (!m.namespace?.detached) fail(EINVAL);
      if (m.writers > 0) fail(EBUSY);
    }
  });
  targets.forEach((m, i) => {
    m.flags = next[i]!;
    if (idmap) m.mapIds(idmap);
    if (propagation) setPropagation(m, propagation, false);
  });
  place.mount.namespace?.changed();
}

function setAttributes(t: Task, dirfd: number, path: number, flags: number, attrAt: number, size: number): number {
  if (flags & ~(AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_SYMLINK_NOFOLLOW | AT_RECURSIVE)) fail(EINVAL);
  const change = readAttributeChange(t, attrAt, size);
  if (change) changeMount(t, placeAt(t, dirfd, path, flags), (flags & AT_RECURSIVE) !== 0, change);
  return 0;
}

export const mountCalls: Table = {
  mount: (t, source, target, type, flags, data) => mount(t, source, target, type, flags | 0, data),
  umount2: (t, target, flags) => umount(t, target, flags | 0),
  pivot_root: (t, next, old) => pivotRoot(t, next, old),
  open_tree: (t, dirfd, path, flags) => openTree(t, dirfd | 0, path, flags | 0),
  open_tree_attr: (t, dirfd, path, flags, attr, size) => openTree(t, dirfd | 0, path, flags | 0, attr, size),
  move_mount: (t, fromFd, fromPath, toFd, toPath, flags) => moveMountCall(t, fromFd | 0, fromPath, toFd | 0, toPath, flags | 0),
  fsopen: (t, nameAt, flags) => {
    mayMount(t);
    if (flags & ~1) fail(EINVAL);
    if (nameAt === 0) fail(EFAULT);
    const name = t.mem.readString(nameAt, 4096);
    if (!t.kernel.filesystems.types.has(name.split('.')[0]!)) fail(19);
    return install(t, new ConfigFile(t, name, null), (flags & 1) !== 0);
  },
  fspick: (t, dirfd, path, flags) => {
    mayMount(t);
    if (flags & ~15) fail(EINVAL);
    const place = placeAt(t, dirfd | 0, path, (flags & 2 ? AT_SYMLINK_NOFOLLOW : 0) | (flags & 8 ? AT_EMPTY_PATH : 0));
    if (!isMountPoint(place)) fail(EINVAL);
    const file = new ConfigFile(t, place.mount.sb.type.name, new PathRef(place.mount, place.dentry));
    file.readOnly = place.mount.sb.readOnly;
    return install(t, file, (flags & 1) !== 0);
  },
  fsconfig: (t, fd, cmd, key, value, aux) => configure(t, fd | 0, cmd, key, value, aux | 0),
  fsmount: (t, fd, flags, attributes) => {
    mayMount(t);
    if (flags & ~1) fail(EINVAL);
    if (attributes & ~(ATTR_ALL & ~ATTR.IDMAP)) fail(EINVAL);
    const mode = attrToFlags(attributes);
    const c = configArg(t, fd | 0);
    if (c.spent) fail(EBUSY);
    const mount = c.made ?? fail(EINVAL);
    mount.flags = mode;
    c.spent = true;
    c.made = null;
    return install(t, new DetachedFile(t, mount, 0), (flags & 1) !== 0);
  },
  mount_setattr: (t, dirfd, path, flags, attr, size) => setAttributes(t, dirfd | 0, path, flags | 0, attr, size),
};
