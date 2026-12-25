/** Calls that take a path: open(2), stat(2), rename(2), xattr(7) and the rest of section 2 about names. */
import { demandDevice, READ, WRITE } from '../bpf/cgroup.ts';
import { MS_NOATIME, MS_NODEV, MS_NODIRATIME, MS_NOEXEC, MS_NOSUID, MS_NOSYMFOLLOW, MS_RELATIME, ownerOfFile, PathRef } from '../../fs/mount.ts';
import type { MountNode } from '../../fs/mount.ts';
import { DentryNode } from '../../fs/dentry.ts';
import { namespaceOfHandle } from '../../fs/nsfs.ts';
import type { TimeChange } from '../../fs/ops.ts';
import {
  devMajor, devMinor, FS_APPEND_FL, FS_COMPR_FL, FS_IMMUTABLE_FL, FS_NODUMP_FL, isDir, isLink, isReg, O_ACCMODE, O_CLOEXEC, O_CREAT, O_EXCL, O_LARGEFILE, O_NONBLOCK, O_PATH, O_RDWR, O_TMPFILE, O_TRUNC, S_IFBLK, S_IFMT,
} from '../../fs/vfs.ts';
import type { FileHandle, Inode, OpenFile, Owner } from '../../fs/vfs.ts';
import {
  demandAccess, MAY_EXEC, PATH_MAX, pathString, RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT, walk,
} from '../../fs/walk.ts';
import type { Place, WalkOptions } from '../../fs/walk.ts';
import { toBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { CAP_DAC_READ_SEARCH, CAP_SYS_CHROOT, CAPS_NONE } from '../cred.ts';
import {
  E2BIG, EAGAIN, EBADF, EINVAL, ENAMETOOLONG, ENOENT, ENOTDIR, EOPNOTSUPP, EOVERFLOW, EPERM, ERANGE, ESTALE, fail,
} from '../errno.ts';
import { PidFile, pidOfHandle } from '../pidfd.ts';
import type { Task } from '../task.ts';
import { after, isBlocking, settle } from '../wait.ts';
import type { Maybe } from '../wait.ts';
import {
  AT_EACCESS, AT_EMPTY_PATH, AT_FDCWD, AT_NO_AUTOMOUNT, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW, baseOf, checkFlags, filePlace, NS,
  pathArg, placeAt, placeOf, readGrowing,
} from './common.ts';
import type { Table } from './common.ts';

const options = (t: Task, dirfd: number, path: ByteString): WalkOptions => ({ base: baseOf(t, dirfd, path) });

// ---------------------------------------------------------------------------
// open
// ---------------------------------------------------------------------------

function open(t: Task, dirfd: number, path: ByteString, flags: number, mode: number, resolve: number): Maybe<number> {
  t.kernel.files.checkFlags(flags);
  if (path === '') fail(ENOENT);
  // Before anything is created, make sure there is a descriptor for it.
  t.files.reserve();
  const r = t.kernel.files.open(t, path, flags, mode, { base: baseOf(t, dirfd, path, resolve), resolve });
  const closeOnExec = (flags & O_CLOEXEC) !== 0;
  return isBlocking(r) ? t.files.installLater(r, closeOnExec) : t.files.install(r, closeOnExec);
}

function openat2(t: Task, dirfd: number, addr: number, how: number, size: number): Maybe<number> {
  const r = readGrowing(t, how, size, 24, 24, E2BIG);
  const flags = r.big();
  const mode = r.big();
  const resolve = r.big();
  const known = 0o3 | 0o100 | 0o200 | 0o400 | 0o1000 | 0o2000 | 0o4000 | 0o4010000 | 0o20000 | 0o40000 | 0o100000 | 0o200000 | 0o400000 | 0o1000000 | 0o2000000 | 0o10000000 | 0o20200000;
  if (flags >> 32n !== 0n || Number(flags) & ~known || mode & ~0o7777n || resolve & ~0x3fn) fail(EINVAL);
  const f = Number(flags);
  const res = Number(resolve);
  const creates = (f & O_CREAT) !== 0 || (f & O_TMPFILE) === O_TMPFILE;
  if (mode !== 0n && !creates) fail(EINVAL);
  if (res & RESOLVE_BENEATH && res & RESOLVE_IN_ROOT) fail(EINVAL);
  if (f & O_PATH && f & ~(O_PATH | 0o200000 | 0o400000 | O_CLOEXEC)) fail(EINVAL);
  if (res & RESOLVE_CACHED && (creates || f & O_TRUNC)) fail(EAGAIN);
  const path = pathArg(t, addr);
  return open(t, dirfd, path, f | O_LARGEFILE, Number(mode), res);
}

// ---------------------------------------------------------------------------
// stat
// ---------------------------------------------------------------------------

export function statBytes(t: Task, inode: Inode, owner: Owner): Uint8Array {
  const { userns } = t.cred;
  const w = new StructWriter(128);
  w.u64(inode.dev).u64(inode.ino).u32(inode.shownMode).u32(inode.nlink).u32(userns.showUid(owner.uid)).u32(userns.showGid(owner.gid));
  w.u64(inode.rdev).u64(0).u64(inode.size).u32(inode.blockSize).u32(0).u64(inode.blocks);
  for (const time of [inode.atime, inode.mtime, inode.ctime]) {
    const seconds = floorDiv(time);
    w.u64(seconds).u64(time - seconds * NS);
  }
  return w.bytes;
}
const floorDiv = (ns: bigint): bigint => (ns >= 0n ? ns / NS : -((-ns + NS - 1n) / NS));

const STATX_BASIC = 0x7ff;
const STATX_CHANGED = 0xc0;
const STATX_BTIME = 0x800;
const STATX_MNT_ID = 0x1000;
const STATX_DIOALIGN = 0x2000;
const STATX_MNT_ID_UNIQUE = 0x4000;
const STATX_WRITE_ATOMIC = 0x10000;
const STATX_ATTR_VERITY = 0x100000;
const STATX_ATTR_WRITE_ATOMIC = 0x400000;

function statx(t: Task, dirfd: number, addr: number, flags: number, mask: number, out: number): number {
  if (mask & 0x80000000 || (flags & 0x6000) === 0x6000) fail(EINVAL);
  checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | 0x6000);
  const place = placeAt(t, dirfd, addr, flags);
  const { inode } = place.dentry;
  inode.examine(mask, flags & 0x6000);
  const { userns } = t.cred;
  const owner = place.mount.ownerOf(inode);
  const { sb } = inode;
  // Filesystems that store files only tell the times of changes to who asks for them.
  const born = (sb.birthTimes || (sb.remote && inode.btime !== 0n)) && (mask & STATX_BTIME) !== 0;
  const changed = !sb.birthTimes || (mask & STATX_CHANGED) !== 0;
  let have = (changed ? STATX_BASIC : STATX_BASIC & ~STATX_CHANGED) | (born ? STATX_BTIME : 0);
  have |= mask & STATX_MNT_ID_UNIQUE ? STATX_MNT_ID_UNIQUE : STATX_MNT_ID;
  let attributes = 0;
  if (inode.attributes & FS_IMMUTABLE_FL) attributes |= 0x10;
  if (inode.attributes & FS_APPEND_FL) attributes |= 0x20;
  if (inode.attributes & FS_NODUMP_FL) attributes |= 0x40;
  if (inode.attributes & FS_COMPR_FL) attributes |= 4;
  attributes &= sb.statxAttributes;
  if (place.dentry === place.mount.root) attributes |= 0x2000;
  const disk = (inode.mode & S_IFMT) === S_IFBLK ? t.kernel.devices.blockDevice(inode.rdev) : undefined;
  const direct = (mask & STATX_DIOALIGN) !== 0 && (disk !== undefined || (inode.pages !== null && !inode.pages.permanent));
  if (direct) have |= STATX_DIOALIGN;
  let known = sb.statxAttributes | 0x203000;
  if (mask & STATX_WRITE_ATOMIC && isReg(inode.mode) && known & STATX_ATTR_VERITY) {
    // It can say how much is written in one piece: nothing is promised.
    have |= STATX_WRITE_ATOMIC;
    known |= STATX_ATTR_WRITE_ATOMIC;
  }
  const w = new StructWriter(256);
  w.u32(have).u32(inode.blockSize).u64(attributes).u32(inode.nlink).u32(userns.showUid(owner.uid)).u32(userns.showGid(owner.gid));
  w.u16(inode.shownMode).u16(0).u64(inode.ino).u64(inode.size).u64(inode.blocks).u64(known);
  for (const time of [inode.atime, born ? inode.btime : 0n, changed ? inode.ctime : 0n, changed ? inode.mtime : 0n]) {
    const seconds = floorDiv(time);
    w.u64(seconds).u32(Number(time - seconds * NS)).u32(0);
  }
  w.u32(devMajor(inode.rdev)).u32(devMinor(inode.rdev)).u32(devMajor(inode.dev)).u32(devMinor(inode.dev));
  w.u64(mask & STATX_MNT_ID_UNIQUE ? place.mount.uniqueId : place.mount.id);
  if (direct) w.u32(512).u32(disk?.sectorSize ?? 512);
  t.mem.write(out, w.bytes);
  return 0;
}

function statfs(t: Task, inode: Inode, mount: MountNode | null, out: number): number {
  const s = inode.sb.statfs(inode);
  let flags = 0x20;
  if (mount && !inode.sb.internal) {
    if (mount.readOnly) flags |= 1;
    const pairs: [number, number][] = [[MS_NOSUID, 2], [MS_NODEV, 4], [MS_NOEXEC, 8], [MS_NOATIME, 1024], [MS_NODIRATIME, 2048], [MS_RELATIME, 4096], [MS_NOSYMFOLLOW, 0x2000]];
    for (const [a, b] of pairs) if (mount.flags & a) flags |= b;
  }
  const w = new StructWriter(120).u64(s.type).u64(s.blockSize).u64(s.blocks).u64(s.free).u64(s.available).u64(s.files).u64(s.filesFree);
  w.u32(s.id[0]).u32(s.id[1]).u64(s.nameMax).u64(s.fragment).u64(flags);
  t.mem.write(out, w.bytes);
  return 0;
}

// ---------------------------------------------------------------------------
// Rights
// ---------------------------------------------------------------------------

function access(t: Task, dirfd: number, addr: number, mode: number, flags: number): number {
  if (mode & ~7) fail(EINVAL);
  checkFlags(flags, AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
  const own = t.cred;
  if (!(flags & AT_EACCESS)) {
    // The question is what the user behind a set-user-ID program could do.
    const isRoot = own.uid === own.userns.uidToHost(0) && !(own.securebits & 1);
    t.cred = own.with({ fsuid: own.uid, fsgid: own.gid, effective: own.securebits & 4 ? own.effective : isRoot ? own.permitted : CAPS_NONE });
  }
  try {
    const place = placeAt(t, dirfd, addr, flags);
    const { inode } = place.dentry;
    if (mode !== 1) demandDevice(t, inode.mode, inode.rdev, (mode & 4 ? READ : 0) | (mode & 2 ? WRITE : 0));
    demandAccess(t, place, mode);
    return 0;
  } finally {
    t.cred = own;
  }
}

/** -1 keeps the owner. */
const hostUid = (t: Task, id: number): number => ((id | 0) === -1 ? -1 : t.cred.userns.needUid(id));
const hostGid = (t: Task, id: number): number => ((id | 0) === -1 ? -1 : t.cred.userns.needGid(id));

// ---------------------------------------------------------------------------
// Times
// ---------------------------------------------------------------------------

const UTIME_NOW = 0x3fffffff;
const UTIME_OMIT = 0x3ffffffe;

function utimensat(t: Task, dirfd: number, addr: number, times: number, flags: number): number {
  let atime: TimeChange = 'now';
  let mtime: TimeChange = 'now';
  if (times !== 0) {
    const r = new StructReader(t.mem.read(times, 32));
    const one = (): TimeChange => {
      const seconds = r.i64();
      const ns = r.i64();
      if (ns === UTIME_NOW) return 'now';
      if (ns === UTIME_OMIT) return null;
      if (ns < 0 || ns > 999999999) fail(EINVAL);
      return BigInt(seconds) * NS + BigInt(ns);
    };
    atime = one();
    mtime = one();
    if (atime === null && mtime === null) return 0;
  }
  checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
  let place: Place;
  if (addr === 0 && !(flags & AT_EMPTY_PATH)) {
    if (flags !== 0) fail(EINVAL);
    if (dirfd === AT_FDCWD) fail(14);
    place = filePlace(t, t.files.get(dirfd));
  } else {
    place = placeAt(t, dirfd, addr, flags);
  }
  t.kernel.files.utimes(t, place, atime, mtime);
  return 0;
}

// ---------------------------------------------------------------------------
// Working directory
// ---------------------------------------------------------------------------

function chdir(t: Task, place: Place): number {
  if (!isDir(place.dentry.inode.mode)) fail(ENOTDIR);
  demandAccess(t, place, MAY_EXEC);
  t.fs.setCwd(place);
  return 0;
}

function getcwd(t: Task, addr: number, size: number): number {
  const { cwd, root } = t.fs;
  if (cwd.dentry.gone) fail(ENOENT);
  const path = pathString(cwd, root) ?? `(unreachable)${pathString(cwd, rootOf(cwd)) ?? '/'}`;
  if (path.length + 1 > PATH_MAX) fail(ENAMETOOLONG);
  if (size >= 0 && size < path.length + 1) fail(ERANGE);
  t.mem.write(addr, toBytes(path + '\0'));
  return path.length + 1;
}
function rootOf(place: Place): Place {
  let { mount } = place;
  while (mount.parent) mount = mount.parent;
  return { mount, dentry: mount.root };
}

// ---------------------------------------------------------------------------
// Extended attributes
// ---------------------------------------------------------------------------

function xattrName(t: Task, addr: number): ByteString {
  let name: string;
  try {
    name = t.mem.readString(addr, 256);
  } catch (e) {
    if ((e as { errno?: number }).errno === ENAMETOOLONG) return fail(ERANGE);
    throw e;
  }
  return name === '' ? fail(ERANGE) : name;
}
function setXattr(t: Task, place: Place, name: number, value: number, size: number, flags: number): number {
  checkFlags(flags, 3);
  const key = xattrName(t, name);
  if (size < 0 || size > 65536) fail(E2BIG);
  t.kernel.files.setXattr(t, place, key, size === 0 ? new Uint8Array(0) : t.mem.read(value, size), flags);
  return 0;
}
function getXattr(t: Task, place: Place, name: number, value: number, size: number): number {
  const data = t.kernel.files.getXattr(t, place, xattrName(t, name), size);
  if (size === 0) return data.length;
  if (size < data.length) fail(ERANGE);
  t.mem.write(value, data);
  return data.length;
}
function listXattr(t: Task, place: Place, addr: number, size: number): number {
  const { inode } = place.dentry;
  if (size === 0 && inode.xattrListLength) return inode.xattrListLength();
  const data = toBytes(t.kernel.files.listXattr(t, place, size).map((n) => n + '\0').join(''));
  if (size === 0) return data.length;
  if (size < data.length) fail(ERANGE);
  t.mem.write(addr, data);
  return data.length;
}
function removeXattr(t: Task, place: Place, name: number): number {
  t.kernel.files.removeXattr(t, place, xattrName(t, name));
  return 0;
}
const atPath = (t: Task, path: number, follow: boolean): Place => walk(t, pathArg(t, path), { follow });
const atFd = (t: Task, fd: number): Place => filePlace(t, t.files.get(fd | 0));

function withXattrArgs(t: Task, addr: number, size: number): { value: number; size: number; flags: number } {
  const r = readGrowing(t, addr, size, 16, 16, E2BIG);
  return { value: r.u64(), size: r.u32(), flags: r.u32() };
}

// ---------------------------------------------------------------------------
// File handles, see open_by_handle_at(2)
// ---------------------------------------------------------------------------

const AT_HANDLE_FID = 0x200;
/** Only good to compare files. */
const NUMBER_HANDLE = 129;
/** Instead of a descriptor in open_by_handle_at(2). */
const FD_PIDFS_ROOT = -10002;
const FD_NSFS_ROOT = -10003;

function nameToHandle(t: Task, dirfd: number, addr: number, handle: number, mountId: number, flags: number): number {
  checkFlags(flags, AT_SYMLINK_FOLLOW | AT_EMPTY_PATH | AT_HANDLE_FID | 1);
  const room = t.mem.readU32(handle);
  if (room > 128) fail(EINVAL);
  const place = placeAt(t, dirfd, addr, (flags & AT_EMPTY_PATH) | (flags & AT_SYMLINK_FOLLOW ? 0 : AT_SYMLINK_NOFOLLOW));
  const { inode } = place.dentry;
  const toCompare = (flags & AT_HANDLE_FID) !== 0;
  const byNumber = (): FileHandle => ({ type: NUMBER_HANDLE, bytes: new StructWriter(12).u64(inode.ino).u32(inode.generation).bytes });
  const { type, bytes } = inode.handle(toCompare) ?? (toCompare ? byNumber() : fail(EOPNOTSUPP));
  if (flags & 1) t.mem.writeU64(mountId, place.mount.uniqueId);
  else t.mem.writeU32(mountId, place.mount.id);
  if (room < bytes.length) {
    t.mem.writeU32(handle, bytes.length);
    return fail(EOVERFLOW);
  }
  t.mem.write(handle, new StructWriter(8 + bytes.length).u32(bytes.length).u32(type).raw(bytes).bytes);
  return 0;
}

function openByHandle(t: Task, mountFd: number, handle: number, flags: number): Maybe<number> {
  const size = t.mem.readU32(handle);
  if (size > 128 || size === 0) fail(EINVAL);
  const { filesystems } = t.kernel;
  const on = mountFd === AT_FDCWD ? t.fs.cwd : mountFd === FD_PIDFS_ROOT || mountFd === FD_NSFS_ROOT ? null : filePlace(t, t.files.get(mountFd, true));
  const r = new StructReader(t.mem.read(handle, 8 + size));
  const wanted: FileHandle = { type: r.at(4).i32(), bytes: r.raw(size) };
  const cloexec = (flags & O_CLOEXEC) !== 0;
  const opening = flags & O_PATH ? flags : flags | O_LARGEFILE;
  // Processes and namespaces have rules of their own.
  if (mountFd === FD_PIDFS_ROOT || on?.mount.sb === filesystems.pidFs) {
    if (flags & ~(O_ACCMODE | O_NONBLOCK | O_EXCL | O_LARGEFILE | O_CLOEXEC)) fail(EINVAL);
    const pid = pidOfHandle(t, wanted) ?? fail(ESTALE);
    return t.files.install(new PidFile(t, pid, O_RDWR | (flags & O_NONBLOCK), false), cloexec);
  }
  if (mountFd === FD_NSFS_ROOT || on?.mount.sb === filesystems.nsFs) {
    const namespace = namespaceOfHandle(t, wanted) ?? fail(ESTALE);
    return after(t.kernel.files.openPlace(t, filesystems.nsFs.place(namespace), opening, false), (f) => t.files.install(f, cloexec));
  }
  if (!on) return fail(EBADF);
  if (!t.kernel.files.mayOpenByHandle(t)) fail(EPERM);
  const { sb } = on.mount;
  const inode = sb.fromHandle(wanted) ?? fail(ESTALE);
  const dentry = findName(t.kernel.filesystems.top(sb), inode) ?? new DentryNode('/', null, inode);
  const loose = dentry.parent === null && dentry !== t.kernel.filesystems.top(sb);
  if (isLink(inode.mode) && !(flags & O_PATH)) fail(40);
  t.files.reserve();
  const ref = new PathRef(on.mount, dentry);
  if (loose) dentry.forget();
  let f: Maybe<OpenFile>;
  try {
    f = t.kernel.files.openPlace(t, ref, opening, false);
  } finally {
    if (!isBlocking(f!)) ref.release();
  }
  return isBlocking(f) ? t.files.installLater(f, cloexec) : t.files.install(f, cloexec);
}
function findName(d: DentryNode, inode: Inode): DentryNode | null {
  if (d.inode === inode) return d;
  if (d.children) {
    for (const c of d.children.values()) {
      const hit = findName(c, inode);
      if (hit) return hit;
    }
  }
  return null;
}

export const pathCalls: Table = {
  openat: (t, dirfd, path, flags, mode) => open(t, dirfd | 0, pathArg(t, path), flags | O_LARGEFILE, mode & 0o7777, 0),
  openat2: (t, dirfd, path, how, size) => openat2(t, dirfd | 0, path, how, size),

  newfstatat: (t, dirfd, path, out, flags) => {
    checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH);
    const place = placeAt(t, dirfd | 0, path, flags);
    const { inode } = place.dentry;
    inode.examine();
    t.mem.write(out, statBytes(t, inode, place.mount.ownerOf(inode)));
    return 0;
  },
  fstat: (t, fd, out) => {
    const f = t.files.get(fd | 0, true);
    f.inode.examine();
    t.mem.write(out, statBytes(t, f.inode, ownerOfFile(f)));
    return 0;
  },
  statx: (t, dirfd, path, flags, mask, out) => statx(t, dirfd | 0, path, flags, mask, out),
  statfs: (t, path, out) => {
    const { mount, dentry } = walk(t, pathArg(t, path));
    return statfs(t, dentry.inode, mount, out);
  },
  fstatfs: (t, fd, out) => {
    const f = t.files.get(fd | 0, true);
    return statfs(t, f.inode, (f.path?.mount as MountNode | undefined) ?? null, out);
  },
  faccessat: (t, dirfd, path, mode) => access(t, dirfd | 0, path, mode, 0),
  faccessat2: (t, dirfd, path, mode, flags) => access(t, dirfd | 0, path, mode, flags),

  mkdirat: (t, dirfd, path, mode) => {
    const p = pathArg(t, path);
    t.kernel.files.mkdir(t, p, mode, options(t, dirfd | 0, p));
    return 0;
  },
  mknodat: (t, dirfd, path, mode, dev) => {
    const p = pathArg(t, path);
    t.kernel.files.mknod(t, p, mode & 0xffff, dev >>> 0, options(t, dirfd | 0, p));
    return 0;
  },
  unlinkat: (t, dirfd, path, flags) => {
    checkFlags(flags, AT_REMOVEDIR);
    const p = pathArg(t, path);
    if (flags & AT_REMOVEDIR) t.kernel.files.rmdir(t, p, options(t, dirfd | 0, p));
    else t.kernel.files.unlink(t, p, options(t, dirfd | 0, p));
    return 0;
  },
  symlinkat: (t, target, dirfd, path) => {
    const p = pathArg(t, path);
    t.kernel.files.symlink(t, pathArg(t, target), p, options(t, dirfd | 0, p));
    return 0;
  },
  linkat: (t, fromFd, from, toFd, to, flags) => {
    checkFlags(flags, AT_SYMLINK_FOLLOW | AT_EMPTY_PATH);
    if (flags & AT_EMPTY_PATH && pathArg(t, from) === '' && !t.capable(CAP_DAC_READ_SEARCH)) fail(ENOENT);
    const source = placeAt(t, fromFd | 0, from, (flags & AT_EMPTY_PATH) | (flags & AT_SYMLINK_FOLLOW ? 0 : AT_SYMLINK_NOFOLLOW));
    const p = pathArg(t, to);
    t.kernel.files.link(t, source, p, options(t, toFd | 0, p));
    return 0;
  },
  renameat2: (t, fromFd, from, toFd, to, flags) => {
    const a = pathArg(t, from);
    const b = pathArg(t, to);
    t.kernel.files.rename(t, a, b, options(t, fromFd | 0, a), options(t, toFd | 0, b), flags);
    return 0;
  },
  readlinkat: (t, dirfd, path, addr, size) => {
    if ((size | 0) <= 0) fail(EINVAL);
    const p = pathArg(t, path);
    const place = placeAt(t, dirfd | 0, path, AT_SYMLINK_NOFOLLOW | (p === '' ? AT_EMPTY_PATH : 0));
    const { inode } = place.dentry;
    if (!isLink(inode.mode)) fail(p === '' ? ENOENT : EINVAL);
    const target = toBytes(inode.readlink());
    t.touchAtime(place);
    const n = Math.min(target.length, size | 0);
    t.mem.write(addr, target.subarray(0, n));
    return n;
  },

  fchmodat: (t, dirfd, path, mode) => {
    t.kernel.files.chmod(t, placeAt(t, dirfd | 0, path, 0), mode);
    return 0;
  },
  fchmodat2: (t, dirfd, path, mode, flags) => {
    checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
    t.kernel.files.chmod(t, placeAt(t, dirfd | 0, path, flags), mode);
    return 0;
  },
  fchmod: (t, fd, mode) => {
    t.kernel.files.chmod(t, filePlace(t, t.files.get(fd | 0)), mode);
    return 0;
  },
  fchownat: (t, dirfd, path, uid, gid, flags) => {
    checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
    t.kernel.files.chown(t, placeAt(t, dirfd | 0, path, flags), hostUid(t, uid), hostGid(t, gid));
    return 0;
  },
  fchown: (t, fd, uid, gid) => {
    t.kernel.files.chown(t, filePlace(t, t.files.get(fd | 0)), hostUid(t, uid), hostGid(t, gid));
    return 0;
  },
  utimensat: (t, dirfd, path, times, flags) => utimensat(t, dirfd | 0, path, times, flags | 0),
  truncate: (t, path, size) => {
    if (size < 0) fail(EINVAL);
    const place = walk(t, pathArg(t, path));
    const { files } = t.kernel;
    const asked = files.guardPlace(t, place, false, size, 0);
    if (!asked) return files.truncate(t, place, size);
    return (function* () {
      yield* asked;
      return yield* settle(files.truncate(t, place, size));
    })();
  },
  umask: (t, mask) => {
    const old = t.fs.umask;
    t.fs.umask = mask & 0o777;
    return old;
  },

  chdir: (t, path) => chdir(t, walk(t, pathArg(t, path))),
  fchdir: (t, fd) => chdir(t, placeOf(t.files.get(fd | 0, true))),
  chroot: (t, path) => {
    const place = walk(t, pathArg(t, path));
    if (!isDir(place.dentry.inode.mode)) fail(ENOTDIR);
    demandAccess(t, place, MAY_EXEC);
    if (!t.capable(CAP_SYS_CHROOT, t.cred.userns)) fail(EPERM);
    t.fs.setRoot(place);
    return 0;
  },
  getcwd: (t, addr, size) => getcwd(t, addr, size),

  setxattr: (t, path, name, value, size, flags) => setXattr(t, atPath(t, path, true), name, value, size, flags),
  lsetxattr: (t, path, name, value, size, flags) => setXattr(t, atPath(t, path, false), name, value, size, flags),
  fsetxattr: (t, fd, name, value, size, flags) => setXattr(t, atFd(t, fd), name, value, size, flags),
  getxattr: (t, path, name, value, size) => getXattr(t, atPath(t, path, true), name, value, size),
  lgetxattr: (t, path, name, value, size) => getXattr(t, atPath(t, path, false), name, value, size),
  fgetxattr: (t, fd, name, value, size) => getXattr(t, atFd(t, fd), name, value, size),
  listxattr: (t, path, addr, size) => listXattr(t, atPath(t, path, true), addr, size),
  llistxattr: (t, path, addr, size) => listXattr(t, atPath(t, path, false), addr, size),
  flistxattr: (t, fd, addr, size) => listXattr(t, atFd(t, fd), addr, size),
  removexattr: (t, path, name) => removeXattr(t, atPath(t, path, true), name),
  lremovexattr: (t, path, name) => removeXattr(t, atPath(t, path, false), name),
  fremovexattr: (t, fd, name) => removeXattr(t, atFd(t, fd), name),
  setxattrat: (t, dirfd, path, flags, name, args, size) => {
    checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
    const a = withXattrArgs(t, args, size || 16);
    return setXattr(t, placeAt(t, dirfd | 0, path, flags), name, a.value, a.size, a.flags);
  },
  getxattrat: (t, dirfd, path, flags, name, args) => {
    checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
    const a = withXattrArgs(t, args, 16);
    if (a.flags !== 0) fail(EINVAL);
    return getXattr(t, placeAt(t, dirfd | 0, path, flags), name, a.value, a.size);
  },
  listxattrat: (t, dirfd, path, flags, addr, size) => {
    checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
    return listXattr(t, placeAt(t, dirfd | 0, path, flags), addr, size);
  },
  removexattrat: (t, dirfd, path, flags, name) => {
    checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
    return removeXattr(t, placeAt(t, dirfd | 0, path, flags), name);
  },

  name_to_handle_at: (t, dirfd, path, handle, mountId, flags) => nameToHandle(t, dirfd | 0, path, handle, mountId, flags),
  open_by_handle_at: (t, mountFd, handle, flags) => openByHandle(t, mountFd | 0, handle, flags | 0),
};

