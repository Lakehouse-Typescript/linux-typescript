/** The attributes of chattr(1) and their wider form: file_getattr(2), file_setattr(2) and the FS_IOC_FS*XATTR ioctls. */
import {
  FS_APPEND_FL, FS_DAX_FL, FS_IMMUTABLE_FL, FS_IOC_FSGETXATTR, FS_IOC_FSSETXATTR, FS_NOATIME_FL, FS_NODUMP_FL, FS_PROJINHERIT_FL, FS_SYNC_FL, isDir, isReg,
} from '../../fs/vfs.ts';
import { HiddenFs } from '../../fs/anon.ts';
import type { Inode } from '../../fs/vfs.ts';
import type { Place } from '../../fs/walk.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { E2BIG, EFAULT, EINVAL, EOPNOTSUPP, fail } from '../errno.ts';
import type { Task } from '../task.ts';
import { AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW, checkFlags, placeAt, readGrowing } from './common.ts';
import type { Table } from './common.ts';

/** struct file_attr */
export interface FileAttributes {
  flags: number;
  extentSize: number;
  extents: number;
  project: number;
  copyExtentSize: number;
}
const SIZE = 24;

const EXTENT_SIZE = 0x800;
const EXTENT_SIZE_INHERIT = 0x1000;
const COPY_EXTENT_SIZE = 0x10000;
/** Told by the filesystem, no use in setting them: has preallocated blocks, has extended attributes. */
const TOLD = 0x80000002;
const KNOWN = 0x8001fffb;
const COMMON: [chattr: number, wide: number][] = [
  [FS_IMMUTABLE_FL, 8], [FS_APPEND_FL, 0x10], [FS_SYNC_FL, 0x20], [FS_NOATIME_FL, 0x40], [FS_NODUMP_FL, 0x80], [FS_PROJINHERIT_FL, 0x200], [FS_DAX_FL, 0x8000],
];
const COMMON_WIDE = COMMON.reduce((n, [, wide]) => n | wide, 0);

/** struct fsxattr */
const WIDE = 28;
export const wideBytes = (a: FileAttributes): Uint8Array =>
  new StructWriter(WIDE).u32(a.flags).u32(a.extentSize).u32(a.extents).u32(a.project).u32(a.copyExtentSize).bytes;

export const hasAttributes = (inode: Inode): boolean => (isReg(inode.mode) || isDir(inode.mode)) && !inode.sb.volatile && !(inode.sb instanceof HiddenFs);

export function readAttributes(inode: Inode): FileAttributes {
  if (inode.attributeCall) {
    const r = new StructReader(inode.attributeCall(FS_IOC_FSGETXATTR, WIDE));
    return { flags: r.u32(), extentSize: r.u32(), extents: r.u32(), project: r.u32(), copyExtentSize: r.u32() };
  }
  const flags = COMMON.reduce((n, [chattr, wide]) => (inode.attributes & chattr ? n | wide : n), 0);
  return { flags, extentSize: 0, extents: 0, project: inode.project, copyExtentSize: 0 };
}

export function changeAttributes(t: Task, place: Place, want: FileAttributes): void {
  const { inode } = place.dentry;
  t.kernel.files.mayChangeFlags(t, place);
  if (inode.attributeCall) {
    readAttributes(inode);
    inode.attributeCall(FS_IOC_FSSETXATTR, 0, wideBytes(want));
    return;
  }
  let flags = (want.flags & ~TOLD) >>> 0;
  if (want.project !== inode.project && t.cred.userns !== t.kernel.initUserns) fail(EINVAL);
  if (flags & EXTENT_SIZE && !isReg(inode.mode)) fail(EINVAL);
  if (flags & EXTENT_SIZE_INHERIT && !isDir(inode.mode)) fail(EINVAL);
  if (want.extentSize === 0) flags &= ~(EXTENT_SIZE | EXTENT_SIZE_INHERIT);
  if (want.copyExtentSize === 0) flags &= ~COPY_EXTENT_SIZE;
  const foreign = (flags & ~COMMON_WIDE) !== 0 || want.extentSize !== 0 || want.copyExtentSize !== 0;
  if ((foreign || want.project !== inode.project) && !inode.sb.ignoresAttributes) fail(EOPNOTSUPP);
  const next = COMMON.reduce((n, [chattr, wide]) => (flags & wide ? n | chattr : n & ~chattr), inode.attributes);
  t.kernel.files.setFlags(t, place, next);
  if (want.project !== inode.project) inode.setProject(want.project);
}

function target(t: Task, dirfd: number, path: number, flags: number): Place {
  const found = placeAt(t, dirfd, path, flags);
  // A descriptor that only names a file is not enough.
  if (dirfd !== AT_FDCWD && t.files.peek(dirfd)?.path === found) t.files.get(dirfd);
  return found;
}

function getAttributes(t: Task, dirfd: number, path: number, addr: number, size: number, flags: number): number {
  checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
  if (size > 4096) fail(E2BIG);
  if (size < SIZE) fail(EINVAL);
  const { inode } = target(t, dirfd, path, flags).dentry;
  if (!hasAttributes(inode)) fail(EOPNOTSUPP);
  const a = readAttributes(inode);
  t.mem.write(addr, new StructWriter(size).u64(a.flags).u32(a.extentSize).u32(a.extents).u32(a.project).u32(a.copyExtentSize).bytes);
  return 0;
}

function setAttributes(t: Task, dirfd: number, path: number, addr: number, size: number, flags: number): number {
  checkFlags(flags, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH);
  if (size > 4096) fail(E2BIG);
  if (size < SIZE) fail(EINVAL);
  if (addr === 0) fail(EFAULT);
  const r = readGrowing(t, addr, size, SIZE, SIZE, E2BIG);
  const wide = r.u64();
  if (wide > 0xffffffff || wide & ~KNOWN) fail(EINVAL);
  const want = { flags: wide, extentSize: r.u32(), extents: r.u32(), project: r.u32(), copyExtentSize: r.u32() };
  const place = target(t, dirfd, path, flags);
  if (!hasAttributes(place.dentry.inode)) fail(EOPNOTSUPP);
  changeAttributes(t, place, want);
  return 0;
}

export const attributeCalls: Table = {
  file_getattr: (t, dirfd, path, addr, size, flags) => getAttributes(t, dirfd | 0, path, addr, size, flags | 0),
  file_setattr: (t, dirfd, path, addr, size, flags) => setAttributes(t, dirfd | 0, path, addr, size, flags | 0),
};
