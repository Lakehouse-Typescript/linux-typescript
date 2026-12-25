/** Memory mappings: mmap(2) and what changes them afterwards. */
import { PAGE_SIZE, TASK_SIZE } from '../../cpu/layout.ts';
import { AnonFile } from '../../fs/anon.ts';
import { MS_NOEXEC, ownerOfFile } from '../../fs/mount.ts';
import type { PageCache } from '../../fs/pagecache.ts';
import { SecretFile } from '../../fs/secret.ts';
import { F_SEAL_FUTURE_WRITE, F_SEAL_WRITE, MemInode, FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE } from '../../fs/tmpfs.ts';
import { FS_APPEND_FL, isReg } from '../../fs/vfs.ts';
import type { OpenFile } from '../../fs/vfs.ts';
import { permitted, MAY_WRITE } from '../../fs/walk.ts';
import { pageDown, pageUp } from '../../mm/address-space.ts';
import type { AddressSpace } from '../../mm/address-space.ts';
import { PROT_ALL, PROT_EXEC, PROT_READ, PROT_WRITE } from '../../mm/vma.ts';
import type { MemoryPolicy, Vma } from '../../mm/vma.ts';
import type { Segment } from '../ipc/shm.ts';
import { CAP_IPC_LOCK, CAP_SYS_ADMIN, CAP_SYS_NICE, CAP_SYS_RAWIO } from '../cred.ts';
import {
  E2BIG, EACCES, EAGAIN, EBADF, EBUSY, EEXIST, EFAULT, EIDRM, EINVAL, ENODEV, ENOMEM, EOPNOTSUPP, EOVERFLOW, EPERM, Errno, ESRCH, ETXTBSY, fail,
} from '../errno.ts';
import { RLIMIT_AS, RLIMIT_DATA, RLIMIT_MEMLOCK } from '../limits.ts';
import { READ_IMPLIES_EXEC } from '../exec.ts';
import { PidFile } from '../pidfd.ts';
import { mayInspect } from '../ptrace.ts';
import type { Task } from '../task.ts';
import type { Userfault } from '../userfaultfd.ts';
import { settle } from '../wait.ts';
import type { Blocking, Maybe } from '../wait.ts';
import { checkFlags } from './common.ts';
import { policyOf, setPolicy } from '../mempolicy.ts';
import type { Table } from './common.ts';

const MAP_SHARED = 1;
const MAP_PRIVATE = 2;
const MAP_SHARED_VALIDATE = 3;
const MAP_DROPPABLE = 8;
const MAP_TYPE = 15;
const MAP_FIXED = 0x10;
const MAP_ANONYMOUS = 0x20;
const MAP_GROWSDOWN = 0x100;
const MAP_LOCKED = 0x2000;
const MAP_NORESERVE = 0x4000;
const MAP_POPULATE = 0x8000;
const MAP_NONBLOCK = 0x10000;
const MAP_HUGETLB = 0x40000;
const MAP_SYNC = 0x80000;
const MAP_FIXED_NOREPLACE = 0x100000;
/** Flags that every kernel knows and MAP_SHARED_VALIDATE therefore accepts. */
const MAP_OLD_FLAGS = 0x393f | MAP_NORESERVE | MAP_POPULATE | MAP_NONBLOCK | 0x20000 | MAP_HUGETLB | 0x7c000000;
/** Sizes of huge pages that a program can ask for, as powers of two. 0 is the usual one. */
const HUGE_SIZES = [0, 21, 30];

const PROT_GROWSDOWN = 0x01000000;
const PROT_GROWSUP = 0x02000000;

export const mayLock = (t: Task): boolean => t.limit(RLIMIT_MEMLOCK) > 0 || t.capable(CAP_IPC_LOCK);

/** Fails when `pages` more would break RLIMIT_AS or, for writable private memory, RLIMIT_DATA. */
export function checkGrowth(t: Task, space: AddressSpace, pages: number, data: boolean): void {
  if ((space.totalPages + pages) * PAGE_SIZE > t.limit(RLIMIT_AS)) fail(ENOMEM);
  if (data && (space.dataPages + pages) * PAGE_SIZE > t.limit(RLIMIT_DATA)) fail(ENOMEM);
  if (space.vmas.length > t.kernel.settings.maxMapCount) fail(ENOMEM);
}

function mmap(t: Task, addr: number, length: number, prot: number, flags: number, fd: number, offset: number): number {
  const space = t.space!;
  if (offset % PAGE_SIZE !== 0) fail(EINVAL);
  const file = flags & MAP_ANONYMOUS ? null : t.files.get(fd);
  if (length <= 0) return length === 0 ? fail(EINVAL) : fail(ENOMEM);
  if (flags & MAP_HUGETLB && (file || !HUGE_SIZES.includes((flags >>> 26) & 63))) fail(EINVAL);
  const size = pageUp(length);
  if (size > TASK_SIZE) fail(ENOMEM);
  if (offset < 0 || offset + size > 2 ** 63) fail(EOVERFLOW);
  if (flags & MAP_FIXED_NOREPLACE) flags |= MAP_FIXED;
  prot &= PROT_ALL;
  if (prot & PROT_READ && t.personality & READ_IMPLIES_EXEC && !(file?.path && file.path.mount.flags & MS_NOEXEC)) prot |= PROT_EXEC;

  const type = flags & MAP_TYPE;
  if (type !== MAP_SHARED && type !== MAP_PRIVATE && type !== MAP_SHARED_VALIDATE && !(type === MAP_DROPPABLE && !file)) fail(EINVAL);
  // Nobody has set huge pages aside.
  if (flags & MAP_HUGETLB && type !== MAP_DROPPABLE) fail(ENOMEM);
  if (type === MAP_SHARED_VALIDATE && !file) fail(EINVAL);
  const droppable = type === MAP_DROPPABLE;
  if (droppable && flags & (MAP_LOCKED | MAP_GROWSDOWN | MAP_HUGETLB)) fail(EINVAL);
  const shared = type === MAP_SHARED || type === MAP_SHARED_VALIDATE;

  if (flags & MAP_LOCKED && !mayLock(t)) fail(EPERM);
  let lock = !droppable && ((flags & MAP_LOCKED) !== 0 || space.lockFuture);
  if (lock) checkLock(t, space, size / PAGE_SIZE, EAGAIN);

  let pages: PageCache | null = null;
  let maxProt = PROT_ALL;
  if (file) {
    if (type === MAP_SHARED_VALIDATE && flags & ~MAP_OLD_FLAGS & ~MAP_FIXED_NOREPLACE) fail(EOPNOTSUPP);
    if (flags & MAP_SYNC && type === MAP_SHARED_VALIDATE) fail(EOPNOTSUPP);
    if (!file.readable) fail(EACCES);
    if (shared && !file.writable) {
      if (prot & PROT_WRITE) fail(EACCES);
      maxProt &= ~PROT_WRITE;
    }
    if (shared && prot & PROT_WRITE && file.inode.attributes & FS_APPEND_FL) fail(EACCES);
    if (shared && prot & PROT_WRITE && file.inode.swapping) fail(ETXTBSY);
    if (file.path ? file.path.mount.flags & MS_NOEXEC : file instanceof AnonFile || file instanceof SecretFile) {
      if (prot & PROT_EXEC) fail(EPERM);
      maxProt &= ~PROT_EXEC;
    }
    if (flags & MAP_GROWSDOWN) fail(EINVAL);
    if (shared && file.inode instanceof MemInode) maxProt &= sealedProt(file, prot);
    const found = file.mappable(t, shared, (prot & PROT_WRITE) !== 0, offset, size);
    pages = found.pages;
    offset = found.offset ?? offset;
    if (found.mayWrite === false) maxProt &= ~PROT_WRITE;
    if (flags & MAP_SYNC && pages && !pages.permanent) fail(EOPNOTSUPP);
    if (found.locked && !lock) checkLock(t, space, size / PAGE_SIZE, EAGAIN);
    lock ||= found.locked === true;
  } else if (shared && flags & MAP_GROWSDOWN) {
    fail(EINVAL);
  }

  const start = place(t, space, addr, size, flags);
  checkGrowth(t, space, size / PAGE_SIZE, !shared && (prot & PROT_WRITE) !== 0);

  const own = file ?? null;
  let backing = own;
  if (shared && pages === null) {
    // Shared memory without a file still has an object that all sharers see.
    backing = t.kernel.filesystems.sharedMemory(size, '/dev/zero (deleted)', { uid: t.cred.fsuid, gid: t.cred.fsgid });
    pages = backing.inode.pages;
    offset = 0;
  }
  const noReserve = (droppable || (flags & MAP_NORESERVE) !== 0) && t.kernel.settings.overcommitMemory !== 2;
  try {
    space.map({
      start,
      length: size,
      prot,
      maxProt,
      shared,
      pages,
      file: backing,
      pageOffset: offset / PAGE_SIZE,
      growsDown: (flags & MAP_GROWSDOWN) !== 0,
      noReserve,
      droppable,
    });
  } finally {
    if (backing !== own) backing!.drop();
  }
  if (file && isReg(file.inode.mode)) t.touchAtimeOf(file);
  if (lock && !space.lockFuture) space.update(start, start + size, (v) => (v.locked = true));
  if (flags & MAP_LOCKED || (flags & MAP_POPULATE && !(flags & MAP_NONBLOCK))) space.populate(start, start + size, false);
  return start;
}

/** What seals leave of a shared mapping's rights, see fcntl(2). */
function sealedProt(file: OpenFile, prot: number): number {
  const { seals } = file.inode as MemInode;
  if (seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) {
    if (prot & PROT_WRITE) fail(EPERM);
    return ~PROT_WRITE;
  }
  return ~0;
}

/** Where a new mapping goes. */
function place(t: Task, space: AddressSpace, addr: number, size: number, flags: number): number {
  if (flags & MAP_FIXED) {
    if (addr < 0 || addr + size > TASK_SIZE) fail(ENOMEM);
    if (addr % PAGE_SIZE !== 0) fail(EINVAL);
    if (addr < t.kernel.settings.mmapMinAddr && !t.capable(CAP_SYS_RAWIO)) fail(EPERM);
    if (flags & MAP_FIXED_NOREPLACE && !space.isFree(addr, addr + size)) fail(EEXIST);
    return addr;
  }
  if (addr > 0) {
    // The address is a wish.
    const at = Math.max(pageDown(addr), pageUp(t.kernel.settings.mmapMinAddr));
    if (at + size <= TASK_SIZE && space.isFree(at, at + size) && !nearStack(space, at + size)) return at;
  }
  return space.findFree(size);
}
/** Too close below a stack that wants to grow. */
function nearStack(space: AddressSpace, end: number): boolean {
  const next = space.overlapping(end, end + 256 * PAGE_SIZE)[0];
  return next !== undefined && next.growsDown;
}

function checkLock(t: Task, space: AddressSpace, pages: number, error: number): void {
  if ((space.lockedPages + pages) * PAGE_SIZE > t.limit(RLIMIT_MEMLOCK) && !t.capable(CAP_IPC_LOCK)) fail(error);
}

function brk(t: Task, wanted: number): number {
  const space = t.space!;
  if (wanted < space.brkStart) return space.brk;
  const old = pageUp(space.brk);
  const next = pageUp(wanted);
  if (space.brk - space.dataStart + (space.dataEnd - space.dataStart) > t.limit(RLIMIT_DATA)) return space.brk;
  if (next < old) {
    space.unmap(next, old);
  } else if (next > old) {
    const limit = t.limit(RLIMIT_DATA);
    if (wanted - space.brkStart + (space.dataEnd - space.dataStart) > limit) return space.brk;
    if (next > TASK_SIZE || !space.isFree(old, next + PAGE_SIZE)) return space.brk;
    try {
      const pages = (next - old) / PAGE_SIZE;
      checkGrowth(t, space, pages, true);
      if (space.lockFuture) checkLock(t, space, pages, EAGAIN);
      const exec = t.personality & READ_IMPLIES_EXEC ? PROT_EXEC : 0;
      space.map({ start: old, length: next - old, prot: PROT_READ | PROT_WRITE | exec, label: '[heap]' });
    } catch (e) {
      if (e instanceof Errno) return space.brk;
      throw e;
    }
  }
  space.brk = wanted;
  return wanted;
}

function range(addr: number, length: number, onOverflow = EINVAL): { start: number; end: number } {
  if (addr % PAGE_SIZE !== 0) fail(EINVAL);
  const size = pageUp(length);
  if (length < 0 || addr < 0 || addr + size > TASK_SIZE) fail(onOverflow);
  return { start: addr, end: addr + size };
}

/** A range as 64-bit registers count it: sizes round up to 0 at the very end, and the end can lie before the start. */
function modular(addr: number, length: number): { start: number; end: number } {
  const start = addr < 0 ? addr + 2 ** 64 : addr;
  const size = pageUp(length);
  const end = start + (size < 0 ? size + 2 ** 64 : size);
  return { start, end: end >= 2 ** 64 ? end - 2 ** 64 : end };
}
/** The same for calls that also take the rest of the pages in which the range begins and ends. */
function modularPages(addr: number, length: number): { start: number; end: number } {
  const into = ((addr % PAGE_SIZE) + PAGE_SIZE) % PAGE_SIZE;
  return modular(addr - into, length + into);
}

function mprotect(t: Task, addr: number, length: number, prot: number): number {
  const grows = prot & (PROT_GROWSDOWN | PROT_GROWSUP);
  prot &= ~grows;
  if (grows === (PROT_GROWSDOWN | PROT_GROWSUP)) fail(EINVAL);
  if (addr % PAGE_SIZE !== 0) fail(EINVAL);
  if (length === 0) return 0;
  let { start, end } = range(addr, length, ENOMEM);
  // PROT_SEM is accepted and means nothing here.
  if (prot & ~(PROT_ALL | 8)) fail(EINVAL);
  prot &= PROT_ALL;
  const space = t.space!;
  if (grows === PROT_GROWSDOWN) {
    const v = space.overlapping(start, end)[0];
    if (!v || v.start >= end) return fail(ENOMEM);
    if (!v.growsDown) fail(EINVAL);
    start = v.start;
  } else if (grows === PROT_GROWSUP) {
    fail(EINVAL);
  }
  if (prot & PROT_READ && t.personality & READ_IMPLIES_EXEC) prot |= PROT_EXEC;
  // Mappings before a problem keep their new protection, so change them one after the other.
  let at = start;
  for (const v of space.overlapping(start, end)) {
    if (v.start > at) fail(ENOMEM);
    const stop = Math.min(v.end, end);
    space.protect(at, stop, prot);
    at = stop;
  }
  if (at < end) fail(ENOMEM);
  return 0;
}

const MREMAP_MAYMOVE = 1;
const MREMAP_FIXED = 2;
const MREMAP_DONTUNMAP = 4;

function mremap(t: Task, old: number, oldLength: number, newLength: number, flags: number, target: number): number {
  checkFlags(flags, 7);
  if (flags & MREMAP_FIXED && !(flags & MREMAP_MAYMOVE)) fail(EINVAL);
  if (flags & MREMAP_DONTUNMAP && (!(flags & MREMAP_MAYMOVE) || pageUp(oldLength) !== pageUp(newLength))) fail(EINVAL);
  if (old % PAGE_SIZE !== 0 || newLength <= 0) fail(EINVAL);
  oldLength = modular(0, oldLength).end;
  newLength = pageUp(newLength);
  const fixed = (flags & MREMAP_FIXED) !== 0;
  if (fixed) {
    if (target % PAGE_SIZE !== 0 || target < 0 || newLength > TASK_SIZE || target > TASK_SIZE - newLength) fail(EINVAL);
    if (target < old + oldLength && old < target + newLength) fail(EINVAL);
    if (target < t.kernel.settings.mmapMinAddr && !t.capable(CAP_SYS_RAWIO)) fail(EPERM);
  }
  if (newLength > TASK_SIZE) fail(EINVAL);
  const space = t.space!;
  const v = space.find(old);
  if (!v) return fail(EFAULT);
  if (flags & MREMAP_DONTUNMAP && v.pages !== null && !v.shared) fail(EINVAL);
  if (newLength > oldLength && (v.ofKernel || (v.pages && oldLength > 0 && old + oldLength > v.end))) fail(EFAULT);
  if (newLength > oldLength) {
    const more = (newLength - oldLength) / PAGE_SIZE;
    if (v.locked) checkLock(t, space, more, EAGAIN);
    checkGrowth(t, space, more, v.accounted);
  }
  return space.remap(old, oldLength, newLength, fixed ? target : null, (flags & MREMAP_MAYMOVE) !== 0, (flags & MREMAP_DONTUNMAP) !== 0);
}

function msync(t: Task, addr: number, length: number, flags: number): number {
  checkFlags(flags, 7);
  if (addr % PAGE_SIZE !== 0 || (flags & 5) === 5) fail(EINVAL);
  const { start, end } = modular(addr, length);
  if (start === end) return 0;
  if (end < start) fail(ENOMEM);
  const space = t.space!;
  let at = start;
  let hole = false;
  for (const v of space.overlapping(start, end)) {
    if (v.start > at) hole = true;
    if (flags & 2 && v.locked) fail(EBUSY);
    if (v.secret && flags & 4) fail(EINVAL);
    if (v.shared && v.pages && flags & 4) {
      const from = Math.max(v.start, start);
      v.pages.writeOut(v.objectPage(from), v.objectPage(Math.min(v.end, end)));
      if (v.pages.inode.sb.remote) (v.file as OpenFile).sync(true);
      else v.pages.inode.sync(true);
    }
    at = v.end;
  }
  if (hole || at < end) fail(ENOMEM);
  return 0;
}

/** Locking stops where nothing is mapped, while advice goes on behind it. */
function updateUntilGap(space: AddressSpace, start: number, end: number, change: (v: Vma) => void): void {
  let at = start;
  for (const v of space.overlapping(start, end)) {
    if (v.start > at) break;
    at = Math.min(v.end, end);
  }
  if (at > start) space.update(start, at, change);
  if (at < end) fail(ENOMEM);
}

/** Some memory is never locked, and some always. */
function setLock(v: Vma, on: boolean, onFault = false): void {
  if (v.droppable || v.secret) return;
  v.locked = on;
  v.lockOnFault = onFault;
}

function mlock(t: Task, addr: number, length: number, onFault: boolean): number {
  if (!mayLock(t)) fail(EPERM);
  const { start, end } = modularPages(addr, length);
  if (start === end) return 0;
  if (end < start) fail(EINVAL);
  if (end > TASK_SIZE) fail(ENOMEM);
  const space = t.space!;
  checkLock(t, space, space.wouldLock(start, end), ENOMEM);
  updateUntilGap(space, start, end, (v) => setLock(v, true, onFault));
  const open = space.beforeSecrets(start, end - start);
  if (!onFault) space.populate(start, start + open, true);
  if (open < end - start) fail(ENOMEM);
  return 0;
}

// ---------------------------------------------------------------------------
// madvise
// ---------------------------------------------------------------------------

const MADV = {
  NORMAL: 0, RANDOM: 1, SEQUENTIAL: 2, WILLNEED: 3, DONTNEED: 4, FREE: 8, REMOVE: 9, DONTFORK: 10, DOFORK: 11,
  HUGEPAGE: 14, NOHUGEPAGE: 15, DONTDUMP: 16, DODUMP: 17, WIPEONFORK: 18, KEEPONFORK: 19, COLD: 20, PAGEOUT: 21, POPULATE_READ: 22,
  POPULATE_WRITE: 23, DONTNEED_LOCKED: 24, COLLAPSE: 25,
  GUARD_INSTALL: 102, GUARD_REMOVE: 103,
} as const;
const KNOWN_ADVICE = new Set<number>(Object.values(MADV));

function madvise(t: Task, space: AddressSpace, addr: number, length: number, advice: number): Maybe<number> {
  if (!KNOWN_ADVICE.has(advice)) return advice === 100 || advice === 101 ? (t.capable(CAP_SYS_ADMIN) ? fail(EINVAL) : fail(EPERM)) : fail(EINVAL);
  if (addr % PAGE_SIZE !== 0) fail(EINVAL);
  const { start, end } = modular(addr, length);
  if (end < start || (length !== 0 && end === start)) fail(EINVAL);
  if (length === 0) return 0;
  if (end > TASK_SIZE && start >= TASK_SIZE) fail(ENOMEM);
  if (advice === MADV.POPULATE_READ || advice === MADV.POPULATE_WRITE) return populate(space, addr, end, advice === MADV.POPULATE_WRITE);
  // Advice is given to what is mapped. A hole in between is an error, but only at the end.
  let hole = false;
  let at = addr;
  const next = (v: Vma): void => {
    if (v.start > at) hole = true;
    const from = Math.max(v.start, addr);
    const to = Math.min(v.end, end);
    adviseOne(t, space, v, from, to, advice);
    at = to;
  };
  const list = space.overlapping(addr, end);
  const removes = advice === MADV.DONTNEED || advice === MADV.DONTNEED_LOCKED || advice === MADV.FREE || advice === MADV.REMOVE;
  if (removes && list.some((v) => (v.watcher as Userfault | null)?.hearsRemovals)) {
    return (function* (): Blocking<number> {
      for (const v of list) {
        const w = v.watcher as Userfault | null;
        if (w?.hearsRemovals) yield* w.tellRemoval(t, Math.max(v.start, addr), Math.min(v.end, end));
        next(v);
      }
      return hole || at < end ? -ENOMEM : 0;
    })();
  }
  for (const v of list) next(v);
  if (hole || at < end) fail(ENOMEM);
  return 0;
}

function populate(space: AddressSpace, start: number, end: number, write: boolean): number {
  if (!space.covers(start, end)) fail(ENOMEM);
  for (const v of space.overlapping(start, end)) {
    if (v.secret) fail(EINVAL);
    if (write ? !(v.prot & PROT_WRITE) : !(v.prot & (PROT_READ | PROT_WRITE))) fail(EINVAL);
  }
  space.populate(start, end, true, write);
  return 0;
}

function adviseOne(t: Task, space: AddressSpace, v: Vma, from: number, to: number, advice: number): void {
  const change = (fn: (v: Vma) => void): void => space.update(from, to, fn);
  switch (advice) {
    case MADV.NORMAL:
    case MADV.RANDOM:
    case MADV.SEQUENTIAL:
      return change((m) => (m.order = advice));
    case MADV.WILLNEED:
      if (v.pages && !v.pages.permanent) {
        const first = v.objectPage(from);
        const last = Math.min(Math.ceil(v.pages.inode.size / PAGE_SIZE), v.objectPage(to));
        const file = v.file as OpenFile | null;
        if (file?.expect) file.expect(t, first, last);
        else for (let p = first; p < last; p++) v.pages.load(p);
      } else space.expectSwapped(from, to);
      return;
    case MADV.DONTNEED:
    case MADV.DONTNEED_LOCKED:
      if (v.locked && advice === MADV.DONTNEED) fail(EINVAL);
      if (v.sealed && !v.pages && !(v.prot & PROT_WRITE)) fail(EPERM);
      space.discard(from, to);
      return;
    case MADV.FREE:
      if (v.pages || v.locked) fail(EINVAL);
      return space.lend(from, to);
    case MADV.REMOVE: {
      if (v.locked || !v.pages || !v.shared) return fail(EINVAL);
      if (!(v.maxProt & PROT_WRITE)) fail(EACCES);
      const { inode } = v.pages;
      const at = v.objectPage(from) * PAGE_SIZE;
      if (!v.pages.permanent) v.pages.drop(at / PAGE_SIZE, at / PAGE_SIZE + (to - from) / PAGE_SIZE);
      inode.allocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, at, to - from);
      return;
    }
    case MADV.DONTFORK:
      return change((m) => (m.dontFork = true));
    case MADV.DOFORK:
      return change((m) => (m.dontFork = false));
    case MADV.HUGEPAGE:
      return change((m) => (m.huge = 1));
    case MADV.NOHUGEPAGE:
      return change((m) => (m.huge = -1));
    case MADV.DONTDUMP:
      return change((m) => (m.dontDump = true));
    case MADV.DODUMP:
      if (v.droppable || v.ofKernel) fail(EINVAL);
      return change((m) => (m.dontDump = false));
    case MADV.WIPEONFORK:
      if (v.pages || v.shared) fail(EINVAL);
      return change((m) => (m.wipeOnFork = true));
    case MADV.KEEPONFORK:
      if (v.droppable) fail(EINVAL);
      return change((m) => (m.wipeOnFork = false));
    case MADV.COLD:
      if (v.locked) fail(EINVAL);
      return space.cool(from, to);
    case MADV.PAGEOUT:
      if (v.locked) fail(EINVAL);
      if (v.pages) {
        if (!permitted(t, v.pages.inode, MAY_WRITE, v.file ? ownerOfFile(v.file) : undefined)) return;
        v.pages.writeOut(v.objectPage(from), v.objectPage(to));
      }
      t.kernel.phys.evictor.takeFrom(space, from, to);
      return;
    case MADV.GUARD_INSTALL:
      if (v.locked || v.ofKernel) fail(EINVAL);
      return space.guard(from, to);
    case MADV.GUARD_REMOVE:
      if (v.ofKernel) fail(EINVAL);
      return space.unguard(from, to);
    case MADV.COLLAPSE:
      return fail(EINVAL);
  }
}

function* processMadvise(t: Task, pidfd: number, vecs: number, count: number, advice: number, flags: number): Blocking<number> {
  if (flags !== 0) fail(EINVAL);
  if (count < 0 || count > 1024) fail(EINVAL);
  const f = t.files.get(pidfd);
  const target = f instanceof PidFile ? (f.pid.process?.leader ?? fail(ESRCH)) : fail(EBADF);
  const own = target.space === t.space;
  if (!own && !([MADV.COLD, MADV.PAGEOUT, MADV.WILLNEED, MADV.COLLAPSE] as number[]).includes(advice)) fail(EINVAL);
  if (!mayInspect(t, target, false)) fail(EPERM);
  if (!own && !t.capable(CAP_SYS_NICE)) fail(EPERM);
  const space = target.space ?? fail(ESRCH);
  let done = 0;
  for (let i = 0; i < count; i++) {
    const addr = t.mem.readU64(vecs + i * 16);
    const length = t.mem.readU64(vecs + i * 16 + 8);
    try {
      yield* settle(madvise(t, space, addr, length, advice));
    } catch (e) {
      if (done > 0) return done;
      throw e;
    }
    done += length;
  }
  return done;
}

const MCL_CURRENT = 1;
const MCL_FUTURE = 2;
const MCL_ONFAULT = 4;

export const memoryCalls: Table = {
  mmap: (t, addr, length, prot, flags, fd, offset) => {
    const go = (): number => mmap(t, addr, length, prot, flags | 0, fd | 0, offset);
    if (t.kernel.files.notifier.marks.asking === 0 || flags & MAP_ANONYMOUS) return go();
    const asked = t.kernel.files.guard(t, t.files.get(fd | 0), false, offset, length);
    if (!asked) return go();
    return (function* () {
      yield* asked;
      return go();
    })();
  },
  munmap: (t, addr, length) => {
    if (length <= 0 || addr % PAGE_SIZE !== 0) fail(EINVAL);
    const { start, end } = range(addr, length);
    t.space!.unmap(start, end);
    return 0;
  },
  brk: (t, addr) => brk(t, addr),
  mprotect: (t, addr, length, prot) => mprotect(t, addr, length, prot),
  mremap: (t, old, oldLength, newLength, flags, target) => mremap(t, old, oldLength, newLength, flags, target),
  msync: (t, addr, length, flags) => msync(t, addr, length, flags),
  madvise: (t, addr, length, advice) => madvise(t, t.space!, addr, length, advice | 0),
  process_madvise: (t, pidfd, vecs, count, advice, flags) => processMadvise(t, pidfd | 0, vecs, count, advice | 0, flags),
  mincore: (t, addr, length, out) => {
    if (addr % PAGE_SIZE !== 0) fail(EINVAL);
    if (length < 0 || addr < 0 || addr + length > TASK_SIZE) fail(ENOMEM);
    const end = addr + pageUp(length);
    const space = t.space!;
    if (!space.covers(addr, end)) fail(ENOMEM);
    const answer = new Uint8Array((end - addr) / PAGE_SIZE);
    for (let i = 0; i < answer.length; i++) answer[i] = space.resident(addr + i * PAGE_SIZE) ? 1 : 0;
    t.mem.write(out, answer);
    return 0;
  },
  mlock: (t, addr, length) => mlock(t, addr, length, false),
  mlock2: (t, addr, length, flags) => {
    checkFlags(flags, 1);
    return mlock(t, addr, length, flags === 1);
  },
  munlock: (t, addr, length) => {
    const { start, end } = modularPages(addr, length);
    if (end < start) fail(EINVAL);
    if (end > start) {
      if (start >= TASK_SIZE) fail(ENOMEM);
      updateUntilGap(t.space!, start, end, (v) => setLock(v, false));
    }
    return 0;
  },
  mlockall: (t, flags) => {
    if (flags === 0 || flags & ~7 || flags === MCL_ONFAULT) fail(EINVAL);
    if (!mayLock(t)) fail(EPERM);
    const space = t.space!;
    if (flags & MCL_CURRENT) {
      if (space.totalPages * PAGE_SIZE > t.limit(RLIMIT_MEMLOCK) && !t.capable(CAP_IPC_LOCK)) fail(ENOMEM);
      for (const v of [...space.vmas]) {
        space.update(v.start, v.end, (m) => {
          setLock(m, true, (flags & MCL_ONFAULT) !== 0);
        });
      }
      if (!(flags & MCL_ONFAULT)) space.populate(0, TASK_SIZE, false);
    }
    space.lockFuture = (flags & MCL_FUTURE) !== 0;
    space.lockFutureOnFault = space.lockFuture && (flags & MCL_ONFAULT) !== 0;
    return 0;
  },
  munlockall: (t) => {
    const space = t.space!;
    space.lockFuture = space.lockFutureOnFault = false;
    for (const v of [...space.vmas]) space.update(v.start, v.end, (m) => setLock(m, false));
    return 0;
  },
  mseal: (t, addr, length, flags) => {
    if (flags !== 0) fail(EINVAL);
    const { start, end } = range(addr, length);
    if (start === end) return 0;
    if (!t.space!.covers(start, end)) fail(ENOMEM);
    t.space!.update(start, end, (v) => (v.sealed = true));
    return 0;
  },
  // Pages of a mapping in another order: every page becomes a mapping of its own.
  remap_file_pages: (t, addr, size, prot, page, _flags) => {
    if (prot !== 0) fail(EINVAL);
    const start = pageDown(addr);
    const length = pageDown(size);
    if (length <= 0 || start + length > TASK_SIZE) fail(EINVAL);
    const space = t.space!;
    const v = space.find(start);
    if (!v || !v.shared || !v.pages || start + length > v.end) return fail(EINVAL);
    const segment = v.segment as Segment | null;
    if (segment?.doomed && segment.attaches === 1 && v.start === start && v.end === start + length) {
      // The old mapping has to go first, and it is all that keeps the segment.
      space.unmap(start, start + length);
      return fail(EIDRM);
    }
    space.map({ start, length, prot: v.prot, maxProt: v.maxProt, shared: true, pages: v.pages, file: v.file, pageOffset: page, segment });
    return 0;
  },

  // Memory policies: there is one node, so every valid policy is in effect anyway.
  mbind: (t, addr, length, mode, mask, maxNode, flags) => {
    checkFlags(flags, 7);
    if (addr % PAGE_SIZE !== 0) fail(EINVAL);
    if (flags & 4 && !t.capable(CAP_SYS_NICE)) fail(EPERM);
    const policy = readPolicy(t, mode, mask, maxNode);
    if (length === 0) return 0;
    const end = addr + pageUp(length);
    if (!t.space!.covers(addr, end)) fail(EFAULT);
    t.space!.update(addr, end, (v) => (v.policy = policy.mode === 0 ? null : policy));
    return 0;
  },
  set_mempolicy: (t, mode, mask, maxNode) => {
    setPolicy(t, readPolicy(t, mode, mask, maxNode));
    return 0;
  },
  get_mempolicy: (t, mode, mask, maxNode, addr, flags) => {
    checkFlags(flags, 7);
    let policy = policyOf(t);
    if (flags & 4) {
      if (flags & 3) fail(EINVAL);
      if (mode !== 0) t.mem.writeU32(mode, 0);
      if (mask !== 0) t.mem.writeU64(mask, 1);
      return 0;
    }
    if (flags & 2) {
      policy = (t.space!.find(addr) ?? fail(EFAULT)).policy ?? { mode: 0, nodes: 0 };
    } else if (addr !== 0 || (flags & 1 && !interleaves(policy))) {
      fail(EINVAL);
    }
    if (mask !== 0 && maxNode < 1) fail(EINVAL);
    if (mode !== 0) t.mem.writeU32(mode, flags & 1 ? 0 : policy.mode);
    if (mask !== 0) t.mem.writeU64(mask, policy.nodes);
    return 0;
  },
  set_mempolicy_home_node: (_t, _start, _length, node, flags) => (flags !== 0 || node !== 0 ? fail(EINVAL) : 0),
  migrate_pages: (t, pid, maxNode, from, to) => {
    const target = pid === 0 ? t : (t.kernel.processes.process(t, pid | 0)?.leader ?? fail(ESRCH));
    if (!mayInspect(t, target, true)) fail(EPERM);
    readNodes(t, from, maxNode);
    if (readNodes(t, to, maxNode) === 0) fail(EINVAL);
    return 0;
  },
  move_pages: (t, pid, count, addrs, nodes, status, flags) => {
    checkFlags(flags, 6);
    if (flags & 4 && !t.capable(CAP_SYS_NICE)) fail(EPERM);
    const target = pid === 0 ? t : (t.kernel.processes.process(t, pid | 0)?.leader ?? fail(ESRCH));
    if (!mayInspect(t, target, true)) fail(EPERM);
    if (count > 1 << 20) fail(E2BIG);
    for (let i = 0; i < count; i++) {
      const addr = t.mem.readU64(addrs + i * 8);
      if (nodes !== 0 && t.mem.readI32(nodes + i * 4) !== 0) fail(ENODEV);
      const mapped = target.space?.find(addr);
      const there = mapped && target.space!.resident(addr);
      t.mem.writeU32(status + i * 4, there ? 0 : mapped ? -2 : -EFAULT);
    }
    return 0;
  },
};

const [PREFERRED, LOCAL] = [1, 4];
const interleaves = (p: MemoryPolicy): boolean => [3, 6].includes(p.mode & ~0xe000);

function readNodes(t: Task, mask: number, maxNode: number): number {
  if (mask === 0 || maxNode <= 1) return 0;
  if (maxNode > PAGE_SIZE * 8) fail(EINVAL);
  const words = Math.ceil((maxNode - 1) / 64);
  let first = 0;
  for (let i = 0; i < words; i++) {
    const w = t.mem.readU64(mask + i * 8);
    if (i === 0) first = w;
    else if (w !== 0) fail(EINVAL);
  }
  // Only node 0 exists.
  if (first > 1) fail(EINVAL);
  return first;
}
function readPolicy(t: Task, mode: number, mask: number, maxNode: number): MemoryPolicy {
  const flags = mode & 0xe000;
  const kind = mode & ~0xe000;
  if (kind < 0 || kind > 6 || (flags & 0xc000) === 0xc000) fail(EINVAL);
  const nodes = readNodes(t, mask, maxNode);
  // MPOL_DEFAULT and MPOL_LOCAL take no nodes, MPOL_PREFERRED may, the others need some.
  if ((kind === 0 || kind === 4) && nodes !== 0) fail(EINVAL);
  if (nodes === 0 && kind !== 0 && kind !== LOCAL && mode !== PREFERRED) fail(EINVAL);
  return mode === PREFERRED && nodes === 0 ? { mode: LOCAL, nodes } : { mode, nodes };
}

