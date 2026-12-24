/** Helpers that many system calls share. */
import type { Place, WalkOptions } from '../../fs/walk.ts';
import { PATH_MAX, RESOLVE_BENEATH, RESOLVE_IN_ROOT, walk } from '../../fs/walk.ts';
import type { Inode, OpenFile, Owner } from '../../fs/vfs.ts';
import { isDir } from '../../fs/vfs.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { EFAULT, EINVAL, ENOENT, ENOTDIR, EXDEV, fail } from '../errno.ts';
import type { IoVec, UserMemory } from '../iobuf.ts';
import type { SyscallTable } from '../syscall.ts';
import type { Task } from '../task.ts';

export type Table = SyscallTable<Task>;

export const AT_FDCWD = -100;
export const AT_SYMLINK_NOFOLLOW = 0x100;
export const AT_EACCESS = 0x200;
export const AT_REMOVEDIR = 0x200;
export const AT_SYMLINK_FOLLOW = 0x400;
export const AT_NO_AUTOMOUNT = 0x800;
export const AT_EMPTY_PATH = 0x1000;

export const NS = 1_000_000_000n;
const IOV_MAX = 1024;
/** Most bytes one call moves, see write(2). */
export const MAX_RW = 0x7ffff000;

/** The place behind a descriptor. */
export function placeOf(f: OpenFile): Place {
  return (f.path as Place | null) ?? fail(ENOTDIR);
}

const nowhere = {
  flags: 0,
  readOnly: false,
  ids: null,
  sb: { userns: null },
  ownerOf: (inode: Inode): Owner => inode,
  storedUid: (id: number): number => id,
  storedGid: (id: number): number => id,
};
/** Same for calls that also work on pipes, sockets and memfds, which have no name. */
export function filePlace(f: OpenFile): Place {
  return (f.path as Place | null) ?? ({ mount: nowhere, dentry: { inode: f.inode, name: '', parent: null } } as unknown as Place);
}

/** Where a path relative to `dirfd` starts. */
export function baseOf(t: Task, dirfd: number, path: ByteString, resolve = 0): Place | undefined {
  if (path === '') fail(ENOENT);
  if (path.startsWith('/')) {
    if (resolve & RESOLVE_BENEATH) fail(EXDEV);
    // For this one "/" is the directory that was given.
    if (!(resolve & RESOLVE_IN_ROOT)) return undefined;
  }
  if (dirfd === AT_FDCWD) return undefined;
  const base = placeOf(t.files.get(dirfd, true));
  if (!isDir(base.dentry.inode.mode)) fail(ENOTDIR);
  return base;
}

export const pathArg = (t: Task, addr: number): ByteString => t.mem.readString(addr, PATH_MAX);

/** What the *at calls name. `flags` may hold AT_EMPTY_PATH and AT_SYMLINK_NOFOLLOW. */
export function placeAt(t: Task, dirfd: number, addr: number, flags: number, options: WalkOptions = {}): Place {
  const path = addr === 0 && flags & AT_EMPTY_PATH ? '' : pathArg(t, addr);
  if (path === '' && flags & AT_EMPTY_PATH) return dirfd === AT_FDCWD ? t.fs.cwd : placeOf(t.files.get(dirfd, true));
  return walk(t, path, { base: baseOf(t, dirfd, path), follow: !(flags & AT_SYMLINK_NOFOLLOW), ...options });
}

/** Same for calls that only look at the file, which may be a pipe or socket. */
export function inodeAt(t: Task, dirfd: number, addr: number, flags: number): { inode: Inode; place: Place | null } {
  const path = addr === 0 && flags & AT_EMPTY_PATH ? '' : pathArg(t, addr);
  if (path === '') {
    if (!(flags & AT_EMPTY_PATH)) fail(ENOENT);
    if (dirfd === AT_FDCWD) return { inode: t.fs.cwd.dentry.inode, place: t.fs.cwd };
    const f = t.files.get(dirfd, true);
    return { inode: f.inode, place: f.path as Place | null };
  }
  const place = walk(t, path, { base: baseOf(t, dirfd, path), follow: !(flags & AT_SYMLINK_NOFOLLOW) });
  return { inode: place.dentry.inode, place };
}

export function readVecs(mem: UserMemory, addr: number, count: number): IoVec[] {
  if (count < 0 || count > IOV_MAX) fail(EINVAL);
  if (count === 0) return [];
  const r = new StructReader(mem.read(addr, count * 16));
  const out: IoVec[] = [];
  let total = 0;
  for (let i = 0; i < count; i++) {
    const at = r.u64();
    let length = r.i64();
    if (length < 0) fail(EINVAL);
    length = Math.min(length, MAX_RW - total);
    total += length;
    out.push({ addr: at, length });
  }
  return out;
}

/** A struct timespec as nanoseconds. */
export function readTime(mem: UserMemory, addr: number): bigint {
  const r = new StructReader(mem.read(addr, 16));
  const seconds = r.i64();
  const ns = r.i64();
  if (seconds < 0 || ns < 0 || ns > 999999999) fail(EINVAL);
  return BigInt(seconds) * NS + BigInt(ns);
}
export function timeBytes(ns: bigint): Uint8Array {
  const seconds = ns >= 0n ? ns / NS : -((-ns + NS - 1n) / NS);
  return new StructWriter(16).u64(seconds).u64(ns - seconds * NS).bytes;
}
export function writeTime(mem: UserMemory, addr: number, ns: bigint): void {
  mem.write(addr, timeBytes(ns));
}
/** A struct timeval as nanoseconds. */
export function readTimeval(mem: UserMemory, addr: number): bigint {
  const r = new StructReader(mem.read(addr, 16));
  const seconds = r.i64();
  const us = r.i64();
  if (seconds < 0 || us < 0 || us > 999999) fail(EINVAL);
  return BigInt(seconds) * NS + BigInt(us) * 1000n;
}
export function timevalBytes(ns: bigint): Uint8Array {
  const us = ns / 1000n;
  return new StructWriter(16).u64(us / 1000000n).u64(us % 1000000n).bytes;
}

/** Point of the monotonic clock after a waiting time. Far away means never. */
export function deadlineAfter(t: Task, ns: bigint): number {
  return ns > 1n << 60n ? Infinity : t.kernel.now() + Number(ns);
}
/** The optional relative timeout of poll, select and friends. */
export function optionalDeadline(t: Task, addr: number): number {
  return addr === 0 ? Infinity : deadlineAfter(t, readTime(t.mem, addr));
}

/** A signal mask argument together with its size. */
export function readMask(t: Task, addr: number, size: number): bigint {
  if (size !== 8) fail(EINVAL);
  return t.mem.readBig(addr);
}
/** Use another signal mask until the call is over. The old one comes back when the thread leaves the kernel. */
export function useMask(t: Task, mask: bigint): void {
  t.restoreMask ??= t.blocked;
  t.setBlocked(mask);
}

/** Read a structure that grows over time: unknown fields at the end have to be zero. */
export function readGrowing(t: Task, addr: number, size: number, least: number, known: number, tooBig: number): StructReader {
  if (size < least) fail(EINVAL);
  if (size > 4096) fail(tooBig);
  const bytes = t.mem.read(addr, size);
  for (let i = known; i < size; i++) if (bytes[i] !== 0) fail(tooBig);
  const out = new Uint8Array(Math.max(known, size));
  out.set(bytes);
  return new StructReader(out);
}

export const checkFlags = (flags: number, allowed: number): void => {
  if (flags & ~allowed) fail(EINVAL);
};

export function needAddress(addr: number): void {
  if (addr === 0) fail(EFAULT);
}
