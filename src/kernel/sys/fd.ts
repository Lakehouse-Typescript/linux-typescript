/** Descriptors and waiting for them: fcntl(2), ioctl(2), poll(2), select(2), epoll(7) and the files that only exist as descriptors. */
import { AnonInode } from '../../fs/anon.ts';
import { InotifyFile, IN_ALL_EVENTS, IN_DONT_FOLLOW, IN_MASK_CREATE, IN_ONLYDIR } from '../../fs/inotify.ts';
import { FileLocks, F_RDLCK, F_UNLCK, F_WRLCK, LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN } from '../../fs/locks.ts';
import type { RangeLock } from '../../fs/locks.ts';
import { FIONREAD, makePipe, PipeFile } from '../../fs/pipe.ts';
import { RegularFile } from '../../fs/regular.ts';
import { SecretFile } from '../../fs/secret.ts';
import {
  F_SEAL_EXEC, F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE, memoryFile, MemInode,
} from '../../fs/tmpfs.ts';
import {
  FS_APPEND_FL, FS_IOC_FSGETXATTR, FS_IOC_FSSETXATTR, FS_IOC_GETFLAGS, FS_IOC_SETFLAGS, isDir, isReg, O_APPEND, O_ASYNC, O_CLOEXEC, O_DIRECT, O_LARGEFILE, O_NOATIME, O_NONBLOCK, O_PATH, O_RDWR, S_IFMT, S_IFSOCK, SEEK_CUR, SEEK_END, SEEK_SET,
} from '../../fs/vfs.ts';
import type { ForeignLock, OpenFile } from '../../fs/vfs.ts';
import { MAY_READ, permittedAt } from '../../fs/walk.ts';
import { toBytes } from '../../lib/bytes.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { PROT_WRITE, Vma } from '../../mm/vma.ts';
import { CAP_FOWNER, CAP_SYS_ADMIN, CAP_SYS_RAWIO } from '../cred.ts';
import { EpollFile, EPOLL_CTL_DEL } from '../epoll.ts';
import {
  EACCES, EBADF, EBADR, EBUSY, EFAULT, EFBIG, EINVAL, EISDIR, EMFILE, ENODEV, ENOTDIR, ENOTTY, EOPNOTSUPP, EOVERFLOW, EPERM, Errno, ESRCH, EXDEV, fail, EINTR, RESTART_IF_ALLOWED, RESTART_UNLESS_HANDLED,
} from '../errno.ts';
import { userfaultfd } from '../userfaultfd.ts';
import { EventFile, SignalFile, TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET, TimerFile } from '../eventfd.ts';
import { RLIMIT_NOFILE } from '../limits.ts';
import type { Pid } from '../pid.ts';
import { SIGIO, SIGMAX, SI_SIGIO } from '../signals.ts';
import { FS_IOCTL_DEV, isCommonRequest, SCOPE_SIGNAL } from '../landlock.ts';
import type { Domain } from '../landlock.ts';
import type { Task } from '../task.ts';
import { CLOCK_BOOTTIME, CLOCK_BOOTTIME_ALARM, CLOCK_MONOTONIC, CLOCK_REALTIME, CLOCK_REALTIME_ALARM, findClock } from '../timers.ts';
import { POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, POLLPRI, POLLRDBAND, POLLRDNORM, POLLWRBAND, POLLWRNORM } from '../wait.ts';
import type { Blocking, Maybe, Waiter, WaitQueue } from '../wait.ts';
import { changeAttributes, hasAttributes, readAttributes, wideBytes } from './attributes.ts';
import { filePlace, optionalDeadline, pathArg, readMask, readTime, timeBytes, useMask } from './common.ts';
import type { Table } from './common.ts';
import { walk } from '../../fs/walk.ts';
import { ownerOfFile } from '../../fs/mount.ts';

// ---------------------------------------------------------------------------
// Signals instead of polling, see F_SETOWN in fcntl(2)
// ---------------------------------------------------------------------------

export interface FileOwner {
  /** F_OWNER_* */
  type: number;
  pid: Pid | null;
  uid: number;
  euid: number;
  domain: Domain | null;
}
const F_OWNER_TID = 0;
const F_OWNER_PID = 1;
const F_OWNER_PGRP = 2;

const notices = Symbol('O_ASYNC');
type WithNotice = OpenFile & { [notices]?: AsyncNotice };

class AsyncNotice implements Waiter {
  private readonly file: OpenFile;
  private readonly queues: readonly WaitQueue[];
  readonly fd: number;
  constructor(t: Task, file: OpenFile, fd: number) {
    this.file = file;
    this.fd = fd;
    this.queues = file.pollQueues(t);
    for (const q of this.queues) q.add(this);
  }
  stop(): void {
    for (const q of this.queues) q.remove(this);
  }
  notify(events: number): boolean {
    sendIo(this.file, this.fd, events);
    return false;
  }
}

export function sendIo(file: OpenFile, fd: number, events: number): void {
  const owner = file.owner as FileOwner | null;
  if (!owner?.pid) return;
  const { pid } = owner;
  const first = pid.task ?? pid.process?.leader ?? [...pid.group][0]?.leader;
  if (!first) return;
  const { signals } = first.kernel;
  const code = events & POLLHUP ? 6 : events & POLLERR ? 4 : events & POLLPRI ? 5 : events & POLLIN ? 1 : events & POLLOUT ? 2 : 1;
  const band = [0, POLLIN | POLLRDNORM, POLLOUT | POLLWRNORM | POLLWRBAND, POLLIN, POLLERR, POLLPRI | POLLRDBAND, POLLHUP | POLLERR][code]!;
  const signo = file.ownerSignal || SIGIO;
  const info = file.ownerSignal ? { signo, code, band, fd } : { signo, code: SI_SIGIO, band, fd };
  const allowed = (target: Task): boolean =>
    (owner.domain?.reaches(target.cred.domain, SCOPE_SIGNAL) ?? true) &&
    (owner.euid === 0 || owner.euid === target.cred.suid || owner.euid === target.cred.uid || owner.uid === target.cred.suid || owner.uid === target.cred.uid);
  if (owner.type === F_OWNER_TID) {
    if (pid.task && allowed(pid.task)) signals.sendToTask(pid.task, info);
  } else if (owner.type === F_OWNER_PID) {
    if (pid.process && allowed(pid.process.leader)) signals.sendToProcess(pid.process, info);
  } else {
    for (const p of [...pid.group]) if (allowed(p.leader)) signals.sendToProcess(p, { ...info });
  }
}

/** Turn O_ASYNC on or off. */
export function setAsync(t: Task, file: WithNotice, fd: number, on: boolean): void {
  file[notices]?.stop();
  delete file[notices];
  if (on) {
    file[notices] = new AsyncNotice(t, file, fd);
    file.flags |= O_ASYNC;
  } else {
    file.flags &= ~O_ASYNC;
  }
}
/** The file is closed for good. */
export function stopAsync(file: OpenFile): void {
  (file as WithNotice)[notices]?.stop();
}

function setOwner(t: Task, f: OpenFile, type: number, nr: number): number {
  const pid = nr === 0 ? null : (t.pidRef.ns.numbers.get(nr) ?? fail(ESRCH));
  f.owner = { type, pid, uid: t.cred.uid, euid: t.cred.euid, domain: t.cred.domain } satisfies FileOwner;
  return 0;
}
/** F_SETOWN: a process, or a group if negative. */
function setOwnerOf(t: Task, f: OpenFile, n: number): number {
  if (n === -0x80000000) fail(EINVAL);
  return setOwner(t, f, n < 0 ? F_OWNER_PGRP : F_OWNER_PID, Math.abs(n));
}
/** The number of the owner, 0 when there is nobody of that kind. */
function ownerNumber(t: Task, f: OpenFile): number {
  const { pid, type } = (f.owner as FileOwner | null) ?? { pid: null, type: 0 };
  return pid && (type === F_OWNER_PGRP ? pid.group.size > 0 : type === F_OWNER_TID ? pid.task : pid.process) ? pid.in(t.pidRef.ns) : 0;
}
/** F_GETOWN */
const ownerOf = (t: Task, f: OpenFile): number => ((f.owner as FileOwner | null)?.type === F_OWNER_PGRP ? -ownerNumber(t, f) : ownerNumber(t, f));

// ---------------------------------------------------------------------------
// fcntl
// ---------------------------------------------------------------------------

/** struct flock */
function readLock(t: Task, f: OpenFile, addr: number, ofd: boolean): { lock: RangeLock; type: number } {
  const r = new StructReader(t.mem.read(addr, 32));
  const type = r.u16();
  const whence = r.u16();
  r.skip(4);
  let start = r.i64();
  const length = r.i64();
  const pid = r.i32();
  if (ofd && pid !== 0) fail(EINVAL);
  if (type !== F_RDLCK && type !== F_WRLCK && type !== F_UNLCK) fail(EINVAL);
  if (whence === SEEK_CUR) start += f.pos;
  else if (whence === SEEK_END) start += f.inode.size;
  else if (whence !== SEEK_SET) fail(EINVAL);
  let end = FileLocks.END;
  if (length > 0) {
    end = start + length;
    if (end > 2 ** 63) fail(EOVERFLOW);
  } else if (length < 0) {
    end = start;
    start += length;
  }
  if (start < 0) fail(EINVAL);
  if (end === 2 ** 63) end = FileLocks.END;
  return { type, lock: { owner: ofd ? f : t.files, file: f, write: type === F_WRLCK, start, end, pid: ofd ? -1 : t.pid, ofd } };
}

/** Like the kernel's own: an interrupted wait starts again if the handler allows it. */
function* lockThere(work: Blocking<ForeignLock | null>, how: 'get' | 'set' | 'wait', store: (hit: ForeignLock | null) => void): Blocking<number> {
  try {
    store(yield* work);
    return 0;
  } catch (e) {
    if (how === 'wait' && e instanceof Errno && e.errno === EINTR) return -RESTART_IF_ALLOWED;
    throw e;
  }
}

function lockCall(t: Task, fd: number, addr: number, how: 'get' | 'set' | 'wait', ofd: boolean): Maybe<number> {
  const f = t.files.get(fd);
  const { locks } = t.kernel.filesystems;
  const { type, lock } = readLock(t, f, addr, ofd);
  if (how === 'get' && type === F_UNLCK && !ofd) fail(EINVAL);
  if (how !== 'get' && ((type === F_RDLCK && !f.readable) || (type === F_WRLCK && !f.writable))) fail(EBADF);
  const store = (hit: { type: number; start: number; end: number; pid: number } | null): void => {
    if (!hit) return t.mem.writeU16(addr, F_UNLCK);
    const w = new StructWriter(32).u16(hit.type).u16(SEEK_SET).u32(0).u64(hit.start);
    w.u64(hit.end === FileLocks.END ? 0 : hit.end - hit.start).u32(hit.pid);
    t.mem.write(addr, w.bytes.subarray(0, 28));
  };
  const elsewhere = f.lockElsewhere(t, how, { ...lock, type, pid: t.process.pid.global, whole: false });
  if (elsewhere) return lockThere(elsewhere, how, (hit) => how === 'get' && store(hit && ofd ? { ...hit, pid: -1 } : hit));
  if (how === 'get') {
    const hit = locks.test(f.inode, lock);
    store(hit && { type: hit.write ? F_WRLCK : F_RDLCK, start: hit.start, end: hit.end, pid: hit.ofd ? -1 : (t.kernel.initPidns.numbers.get(hit.pid)?.in(t.pidRef.ns) ?? 0) });
    return 0;
  }
  const r = locks.set(t, f.inode, lock, type === F_UNLCK, how === 'wait');
  return r;
}

/** flock(2) */
function flock(t: Task, f: OpenFile, operation: number): Maybe<number> {
  const type = { [LOCK_SH]: F_RDLCK, [LOCK_EX]: F_WRLCK, [LOCK_UN]: F_UNLCK }[operation & ~LOCK_NB] ?? fail(EINVAL);
  const how = operation & LOCK_NB ? 'set' : 'wait';
  const elsewhere = f.lockElsewhere(t, how, { owner: f, type, start: 0, end: FileLocks.END, pid: t.process.pid.global, whole: true });
  return elsewhere ? lockThere(elsewhere, how, () => {}) : t.kernel.filesystems.locks.flock(t, f, operation);
}

const SETTABLE = O_APPEND | O_NONBLOCK | O_ASYNC | O_DIRECT | O_NOATIME;

function setStatus(t: Task, f: OpenFile, fd: number, flags: number): number {
  if (f.flags & O_APPEND && !(flags & O_APPEND) && f.inode.attributes & FS_APPEND_FL) fail(EPERM);
  if (flags & O_NOATIME && !(f.flags & O_NOATIME) && t.cred.fsuid !== ownerOfFile(f).uid && !t.capableOver(CAP_FOWNER, ownerOfFile(f))) fail(EPERM);
  if (flags & O_DIRECT && !f.direct && !(f instanceof PipeFile)) fail(EINVAL);
  if ((flags ^ f.flags) & O_ASYNC) {
    if (f.announces()) setAsync(t, f, fd, (flags & O_ASYNC) !== 0);
    else flags &= ~O_ASYNC;
  }
  f.flags = (f.flags & ~SETTABLE) | (flags & SETTABLE);
  f.flagsChanged();
  return 0;
}

const SEALS = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_EXEC;

function addSeals(f: OpenFile, seals: number): number {
  const { inode } = f;
  if (!(inode instanceof MemInode) || !isReg(inode.mode)) return fail(EINVAL);
  if (!f.writable) fail(EPERM);
  if (seals & ~SEALS) fail(EINVAL);
  if (inode.seals & F_SEAL_SEAL) fail(EPERM);
  if (seals & F_SEAL_WRITE && !(inode.seals & F_SEAL_WRITE)) {
    for (const u of inode.pages!.users) if (u instanceof Vma && u.shared && u.maxProt & PROT_WRITE) fail(EBUSY);
  }
  if (seals & F_SEAL_EXEC && inode.mode & 0o111) seals |= F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;
  inode.seals |= seals;
  return 0;
}

const hints = Symbol('RWH');

function fcntl(t: Task, fd: number, cmd: number, arg: number): Maybe<number> {
  const f = t.files.get(fd, true);
  // Descriptors from O_PATH only know a few commands.
  if (f.flags & O_PATH && ![0, 1, 2, 3, 1027, 1030].includes(cmd)) fail(EBADF);
  const { mem } = t;
  switch (cmd) {
    case 0: // F_DUPFD
    case 1030: // F_DUPFD_CLOEXEC
      if (arg < 0 || (arg | 0) >= t.limit(RLIMIT_NOFILE)) fail(EINVAL);
      return t.files.install(f.hold(), cmd === 1030, arg | 0);
    case 1:
      return t.files.getCloseOnExec(fd) ? 1 : 0;
    case 2:
      t.files.setCloseOnExec(fd, (arg & 1) !== 0);
      return 0;
    case 3:
      return f.flags;
    case 4:
      return setStatus(t, f, fd, arg | 0);
    case 5:
      return lockCall(t, fd, arg, 'get', false);
    case 6:
      return lockCall(t, fd, arg, 'set', false);
    case 7:
      return lockCall(t, fd, arg, 'wait', false);
    case 36:
      return lockCall(t, fd, arg, 'get', true);
    case 37:
      return lockCall(t, fd, arg, 'set', true);
    case 38:
      return lockCall(t, fd, arg, 'wait', true);
    case 8: // F_SETOWN
      return setOwnerOf(t, f, arg | 0);
    case 9: // F_GETOWN
      return ownerOf(t, f);
    case 15: { // F_SETOWN_EX
      const type = mem.readI32(arg);
      if (type < 0 || type > 2) fail(EINVAL);
      return setOwner(t, f, type, mem.readI32(arg + 4));
    }
    case 16: // F_GETOWN_EX
      mem.writeU32(arg, (f.owner as FileOwner | null)?.type ?? F_OWNER_TID);
      mem.writeU32(arg + 4, ownerNumber(t, f));
      return 0;
    case 10: // F_SETSIG
      if (arg < 0 || arg > SIGMAX) fail(EINVAL);
      f.ownerSignal = arg;
      return 0;
    case 11:
      return f.ownerSignal;
    case 1024:
      return t.kernel.filesystems.locks.setLease(t, f, arg | 0);
    case 1025:
      return t.kernel.filesystems.locks.getLease(f);
    case 1026: // F_NOTIFY
      if (!isDir(f.inode.mode)) fail(ENOTDIR);
      if (!f.owner) setOwner(t, f, F_OWNER_PID, t.process.pid.in(t.pidRef.ns));
      t.kernel.files.notifier.directoryNotice(f, fd, arg >>> 0, t.files);
      return 0;
    case 1027: // F_DUPFD_QUERY
      return t.files.get(arg | 0, true) === f ? 1 : 0;
    case 1028: // F_CREATED_QUERY
      return f.created ? 1 : 0;
    case 1031: { // F_SETPIPE_SZ
      if (!(f instanceof PipeFile)) return fail(EBADF);
      const size = arg >>> 0;
      if (size > 0x80000000) fail(EINVAL);
      return f.resize(t, size);
    }
    case 1032:
      return f instanceof PipeFile ? f.pipe.capacity : fail(EBADF);
    case 1033:
      return addSeals(f, arg);
    case 1034:
      return f.inode instanceof MemInode && isReg(f.inode.mode) ? f.inode.seals : fail(EINVAL);
    case 1035: // F_GET_RW_HINT
    case 1037:
      mem.writeU64(arg, (f.inode.attached.get(hints) as number | undefined) ?? 0);
      return 0;
    case 1036: // F_SET_RW_HINT
    case 1038: {
      const hint = mem.readU64(arg);
      if (hint > 5) fail(EINVAL);
      if (hint === 0) f.inode.attached.delete(hints);
      else f.inode.attached.set(hints, hint);
      return 0;
    }
    default:
      return fail(EINVAL);
  }
}

// ---------------------------------------------------------------------------
// ioctl, as far as it does not depend on the kind of file
// ---------------------------------------------------------------------------

const FIEMAP_KNOWN = 7;
const FIEMAP_SYNC = 1;
const FIEMAP_XATTR = 2;
const FIEMAP_CACHE = 4;

/** FS_IOC_FIEMAP: the header is 32 bytes, each extent 56. */
function mapExtents(t: Task, f: OpenFile, arg: number): number {
  const { inode } = f;
  const r = new StructReader(t.mem.read(arg, 32));
  const [start, length, flags] = [r.u64(), r.u64(), r.u32()];
  r.u32();
  const room = r.u32();
  if (!inode.extents) return fail(EOPNOTSUPP);
  if (room > Math.floor((2 ** 32 - 32) / 56) || length === 0) fail(EINVAL);
  if (start >= inode.sb.maxFileSize) fail(EFBIG);
  if (flags & ~FIEMAP_KNOWN) {
    t.mem.writeU32(arg + 16, (flags & ~FIEMAP_KNOWN) >>> 0);
    fail(EBADR);
  }
  if (flags & FIEMAP_SYNC) f.sync(true);
  const found = flags & FIEMAP_XATTR ? (start === 0 ? (inode.attributeExtents?.() ?? []) : []) : inode.extents(start, start + length, room === 0 ? Infinity : room);
  t.mem.writeU32(arg + 16, flags & ~(FIEMAP_CACHE | FIEMAP_XATTR));
  t.mem.writeU32(arg + 20, found.length);
  if (room > 0) {
    const w = new StructWriter(found.length * 56);
    for (const e of found) w.u64(e.logical).u64(e.physical).u64(e.length).u64(0).u64(0).u32(e.flags).u32(0).u64(0);
    t.mem.write(arg + 32, w.bytes);
  }
  return 0;
}

function ioctl(t: Task, fd: number, request: number, arg: number): Maybe<number> {
  const f = t.files.get(fd);
  const { mem } = t;
  const { inode } = f;
  const plain = isReg(inode.mode) || isDir(inode.mode);
  if (f.denied & FS_IOCTL_DEV && !isCommonRequest(request)) fail(EACCES);
  switch (request) {
    case 0x5451: // FIOCLEX
      t.files.setCloseOnExec(fd, true);
      return 0;
    case 0x5450: // FIONCLEX
      t.files.setCloseOnExec(fd, false);
      return 0;
    case 0x5421: // FIONBIO
      if (mem.readU32(arg) !== 0) f.flags |= O_NONBLOCK;
      else f.flags &= ~O_NONBLOCK;
      f.flagsChanged();
      return 0;
    case 0x5452: { // FIOASYNC
      const on = mem.readU32(arg) !== 0;
      if (on === ((f.flags & O_ASYNC) !== 0)) return 0;
      if (!f.announces()) return fail(ENOTTY);
      setAsync(t, f, fd, on);
      return 0;
    }
    case 0x8901: // FIOSETOWN
    case 0x8902: // SIOCSPGRP
      if ((inode.mode & S_IFMT) !== S_IFSOCK) break;
      return setOwnerOf(t, f, mem.readI32(arg));
    case 0x8903: // FIOGETOWN
    case 0x8904: // SIOCGPGRP
      if ((inode.mode & S_IFMT) !== S_IFSOCK) break;
      mem.writeU32(arg, ownerOf(t, f));
      return 0;
    case 0x5460: // FIOQSIZE
      if (!plain) return fail(ENOTTY);
      mem.writeU64(arg, inode.blocks * 512);
      return 0;
    case FIONREAD:
      if (!isReg(inode.mode) || inode instanceof AnonInode) break;
      mem.writeU32(arg, Math.max(0, inode.size - f.pos));
      return 0;
    case 2: // FIGETBSZ
      if (inode.sb.blockSize === 0) fail(EINVAL);
      mem.writeU32(arg, inode.blockSize);
      return 0;
    case 1: // FIBMAP
      if (!isReg(inode.mode) || inode instanceof AnonInode) break;
      if (!t.capable(CAP_SYS_RAWIO)) fail(EPERM);
      if (!inode.sb.remote) fail(EINVAL);
      mem.writeU32(arg, 0);
      return 0;
    case FS_IOC_GETFLAGS:
      if (!hasAttributes(inode)) break;
      mem.writeU32(arg, inode.attributeCall ? new StructReader(inode.attributeCall(request, 4)).u32() : inode.attributes);
      return 0;
    case FS_IOC_SETFLAGS: {
      if (!hasAttributes(inode)) break;
      t.kernel.files.setFlags(t, filePlace(t, f), mem.readU32(arg));
      return 0;
    }
    case FS_IOC_FSGETXATTR:
      if (!hasAttributes(inode)) break;
      mem.write(arg, wideBytes(readAttributes(inode)));
      return 0;
    case FS_IOC_FSSETXATTR: {
      if (!hasAttributes(inode)) break;
      const r = new StructReader(mem.read(arg, 28));
      const wanted = { flags: r.u32(), extentSize: r.u32(), extents: r.u32(), project: r.u32(), copyExtentSize: r.u32() };
      changeAttributes(t, filePlace(t, f), wanted);
      return 0;
    }
    case 0x80087601: // FS_IOC_GETVERSION
      if (!plain || inode.sb.remote) break;
      mem.writeU32(arg, inode.generation);
      return 0;
    case 0x40049409: // FICLONE
    case 0x4020940d: { // FICLONERANGE
      const from = t.files.get(request === 0x40049409 ? arg | 0 : mem.readI32(arg));
      if (from.inode.sb !== inode.sb) return fail(EXDEV);
      if (isDir(inode.mode) || isDir(from.inode.mode)) return fail(EISDIR);
      if (!isReg(inode.mode) || !isReg(from.inode.mode)) return fail(EINVAL);
      if (!from.readable || !f.writable) return fail(EBADF);
      return fail(EOPNOTSUPP);
    }
    case 0xc0189436: // FIDEDUPERANGE
      return fail(isDir(inode.mode) ? EISDIR : isReg(inode.mode) ? EOPNOTSUPP : EINVAL);
    case 0x80111500: { // FS_IOC_GETFSUUID
      const { uuid, remote } = inode.sb;
      if (remote) fail(ENOTTY);
      if (!uuid) return fail(ENOTTY);
      mem.write(arg, new StructWriter(17).u8(16).raw(uuid).bytes);
      return 0;
    }
    case 0x80811501: { // FS_IOC_GETFSSYSFSPATH
      const { sysfsPath, remote } = inode.sb;
      if (remote) fail(ENOTTY);
      if (sysfsPath === null) return fail(ENOTTY);
      mem.write(arg, new StructWriter(129).u8(sysfsPath.length).raw(toBytes(sysfsPath)).bytes);
      return 0;
    }
    case 0xc020660b: // FS_IOC_FIEMAP
      return mapExtents(t, f, arg);
    case 0xc0045877: // FIFREEZE
    case 0xc0045878: // FITHAW
      return !t.capable(CAP_SYS_ADMIN) ? fail(EPERM) : request === 0xc0045877 ? fail(EOPNOTSUPP) : fail(EINVAL);
  }
  return f.ioctl(t, request, arg);
}

// ---------------------------------------------------------------------------
// poll and select
// ---------------------------------------------------------------------------

export interface Interest {
  file: OpenFile | null;
  events: number;
  found: number;
  /** More events that whoever looks after the file is asked about. */
  also?: number;
}

/** Wait until one of the files has something to report. Returns how many do. */
export function* waitFiles(t: Task, list: Interest[], deadline: number): Blocking<number> {
  const held: OpenFile[] = [];
  const queues = new Set<WaitQueue>();
  // Files whose program knows that we wait for news.
  const told = new Set<OpenFile>();
  const waits = deadline > t.kernel.now();
  try {
    for (;;) {
      let n = 0;
      for (const i of list) {
        const { file } = i;
        if (file?.askReady) {
          if (held.length === 0) for (const { file: f } of list) if (f) held.push(f.hold());
          if (waits && n === 0) told.add(file);
          const answer = file.askReady(t, i.events | (i.also ?? 0) | POLLERR | POLLHUP, told.has(file));
          if (answer) yield* answer;
        }
        if (file) i.found = file.poll(t) & (i.events | POLLERR | POLLHUP);
        if (i.found !== 0) n++;
      }
      if (n > 0 || deadline <= t.kernel.now()) return n;
      if (list.some((i) => i.file?.news)) continue;
      if (queues.size === 0) {
        if (held.length === 0) for (const { file: f } of list) if (f) held.push(f.hold());
        for (const f of held) for (const q of f.pollQueues(t)) queues.add(q);
      }
      if ((yield* t.sleep([...queues], { deadline })) === 'signal') return -EINTR;
    }
  } finally {
    for (const f of held) f.drop();
  }
}

function pollCall(t: Task, addr: number, count: number, deadline: number): { list: Interest[]; store: () => void; run: () => Blocking<number> } {
  if (count > t.limit(RLIMIT_NOFILE)) fail(EINVAL);
  const bytes = count === 0 ? new Uint8Array(0) : t.mem.read(addr, count * 8);
  const r = new StructReader(bytes);
  const list: Interest[] = [];
  for (let i = 0; i < count; i++) {
    const fd = r.i32();
    const events = r.u16();
    r.skip(2);
    const file = fd < 0 ? null : (t.files.peek(fd) ?? null);
    const usable = file !== null && !(file.flags & O_PATH);
    list.push({ file: usable ? file : null, events, found: fd >= 0 && !usable ? POLLNVAL : 0 });
  }
  const store = (): void => {
    list.forEach((e, i) => t.mem.writeU16(addr + i * 8 + 6, e.found));
  };
  return { list, store, run: () => waitFiles(t, list, deadline) };
}

/** See personality(2). */
const STICKY_TIMEOUTS = 0x4000000;

/** Write back how much time is left, as ppoll and pselect do. */
function storeLeft(t: Task, addr: number, deadline: number): void {
  if (addr === 0 || deadline === Infinity || t.personality & STICKY_TIMEOUTS) return;
  t.mem.writeSome(addr, timeBytes(BigInt(Math.max(0, deadline - t.kernel.now()))));
}

function* ppoll(t: Task, addr: number, count: number, timeout: number, mask: number, size: number): Blocking<number> {
  const deadline = optionalDeadline(t, timeout);
  if (mask !== 0) useMask(t, readMask(t, mask, size));
  const p = pollCall(t, addr, count, deadline);
  const n = yield* p.run();
  storeLeft(t, timeout, deadline);
  if (n === -EINTR) return -RESTART_UNLESS_HANDLED;
  p.store();
  return n;
}

const SELECT_IN = POLLIN | POLLRDNORM | POLLRDBAND | POLLHUP | POLLERR;
const SELECT_OUT = POLLOUT | POLLWRNORM | POLLWRBAND | POLLERR;

function* select(t: Task, count: number, addrs: number[], timeout: number, maskArg: number): Blocking<number> {
  const deadline = optionalDeadline(t, timeout);
  if (count < 0) return -EINVAL;
  if (maskArg !== 0) {
    const mask = t.mem.readU64(maskArg);
    const size = t.mem.readU64(maskArg + 8);
    if (mask !== 0) useMask(t, readMask(t, mask, size));
  }
  // Linux ignores bits outside the allocated table, but checks holes left by close.
  const n = Math.min(count, t.files.capacity, 1 << 20);
  const bytes = Math.ceil(n / 64) * 8;
  const wanted = addrs.map((a) => (a === 0 ? null : t.mem.read(a, bytes)));
  const has = (set: Uint8Array | null, fd: number): boolean => set !== null && (set[fd >> 3]! & (1 << (fd & 7))) !== 0;
  const list: Interest[] = [];
  const fds: number[] = [];
  const [read, write, except] = wanted;
  // Visit each requested descriptor once, even if it is in several sets.
  for (let i = 0; i < bytes; i++) {
    const r = read?.[i] ?? 0;
    const w = write?.[i] ?? 0;
    const e = except?.[i] ?? 0;
    for (let bits = r | w | e; bits; bits &= bits - 1) {
      const bit = bits & -bits;
      const fd = i * 8 + 31 - Math.clz32(bit);
      if (fd >= n) break;
      const events = (r & bit ? SELECT_IN : 0) | (w & bit ? SELECT_OUT : 0) | (e & bit ? POLLPRI : 0);
      list.push({ file: t.files.get(fd), events, found: 0, also: POLLPRI | POLLNVAL });
      fds.push(fd);
    }
  }
  let ready = 0;
  const out = wanted.map((w) => (w ? new Uint8Array(w.length) : null));
  for (;;) {
    const r = yield* waitFiles(t, list, deadline);
    if (r < 0) {
      storeLeft(t, timeout, deadline);
      return -RESTART_UNLESS_HANDLED;
    }
    list.forEach((e, i) => {
      const fd = fds[i]!;
      const mark = (set: number): void => {
        out[set]![fd >> 3]! |= 1 << (fd & 7);
        ready++;
      };
      // Errors only count for the sets they belong to.
      const found = e.found & e.events;
      if (has(wanted[0]!, fd) && found & SELECT_IN) mark(0);
      if (has(wanted[1]!, fd) && found & SELECT_OUT) mark(1);
      if (has(wanted[2]!, fd) && found & POLLPRI) mark(2);
    });
    if (ready > 0 || r === 0) break;
    // Only a hang-up that nobody asked about: look again a little later.
    yield* t.sleep([], { deadline: Math.min(deadline, t.kernel.now() + 1e7) });
    if (deadline <= t.kernel.now()) break;
  }
  storeLeft(t, timeout, deadline);
  out.forEach((set, i) => {
    if (set) t.mem.write(addrs[i]!, set);
  });
  return ready;
}

// ---------------------------------------------------------------------------
// The rest
// ---------------------------------------------------------------------------

function epollOf(t: Task, fd: number): EpollFile {
  const f = t.files.get(fd);
  return f instanceof EpollFile ? f : fail(EINVAL);
}
function epollWait(t: Task, fd: number, addr: number, max: number, deadline: number, mask: number, size: number): Maybe<number> {
  if (max <= 0 || max > 0x7ffffff) fail(EINVAL);
  if (mask !== 0) useMask(t, readMask(t, mask, size));
  const f = epollOf(t, fd);
  if (addr >= 2 ** 38 || addr < 0) fail(EFAULT);
  f.hold();
  const run = f.wait(t, addr, max, deadline);
  return (function* () {
    try {
      return yield* run;
    } finally {
      f.drop();
    }
  })();
}

function timerOf(t: Task, fd: number): TimerFile {
  const f = t.files.get(fd);
  return f instanceof TimerFile ? f : fail(EINVAL);
}
const timerSpec = (s: { interval: bigint; left: bigint }): Uint8Array => {
  const out = new Uint8Array(32);
  out.set(timeBytes(s.interval));
  out.set(timeBytes(s.left), 16);
  return out;
};

const MFD_CLOEXEC = 1;
const MFD_ALLOW_SEALING = 2;
const MFD_HUGETLB = 4;
const MFD_NOEXEC_SEAL = 8;
const MFD_EXEC = 16;

function memfdCreate(t: Task, name: number, flags: number): number {
  const huge = (flags & MFD_HUGETLB) !== 0;
  if (flags & ~(huge ? 0xfc00001f : 0x1f)) fail(EINVAL);
  if (flags & MFD_EXEC && flags & MFD_NOEXEC_SEAL) fail(EINVAL);
  if (!(flags & (MFD_EXEC | MFD_NOEXEC_SEAL))) {
    const level = t.pidRef.ns.memfdNoexec;
    if (level === 2) fail(EACCES);
    flags |= level === 1 ? MFD_NOEXEC_SEAL : MFD_EXEC;
  } else if (flags & MFD_EXEC && t.pidRef.ns.memfdNoexec === 2) {
    fail(EACCES);
  }
  let title: string;
  try {
    title = t.mem.readString(name, 250);
  } catch (e) {
    if ((e as { errno?: number }).errno === 36) return fail(EINVAL);
    throw e;
  }
  if (huge) fail(ENODEV);
  const fs = t.kernel.filesystems.shmFs;
  const inode = memoryFile(fs, 0, flags & MFD_NOEXEC_SEAL ? 0o666 : 0o777, { uid: t.cred.fsuid, gid: t.cred.fsgid });
  if (flags & MFD_NOEXEC_SEAL) inode.seals = F_SEAL_EXEC;
  else if (flags & MFD_ALLOW_SEALING) inode.seals = 0;
  const f = new RegularFile(inode, null, O_RDWR | O_LARGEFILE);
  f.title = `/memfd:${title} (deleted)`;
  return t.files.install(f, (flags & MFD_CLOEXEC) !== 0);
}

function memfdSecret(t: Task, flags: number): number {
  if (flags & ~O_CLOEXEC) fail(EINVAL);
  const f = new SecretFile(t.kernel, t.kernel.filesystems.secretFs, { uid: t.cred.fsuid, gid: t.cred.fsgid }, O_RDWR | O_LARGEFILE);
  return t.files.install(f, flags !== 0);
}

export const fdCalls: Table = {
  fcntl: (t, fd, cmd, arg) => fcntl(t, fd | 0, cmd | 0, arg),
  ioctl: (t, fd, request, arg) => ioctl(t, fd | 0, request >>> 0, arg),
  flock: (t, fd, operation) => flock(t, t.files.get(fd | 0), operation | 0),
  dup: (t, fd) => t.files.install(t.files.get(fd | 0, true).hold(), false),
  dup3: (t, from, to, flags) => {
    from |= 0;
    to |= 0;
    if (flags & ~O_CLOEXEC || from === to) fail(EINVAL);
    const f = t.files.get(from, true);
    if (to < 0 || to >= t.limit(RLIMIT_NOFILE)) fail(EBADF);
    const old = t.files.peek(to);
    const last = old?.flushing(t);
    if (last) old!.hold();
    t.files.place(to, f, (flags & O_CLOEXEC) !== 0);
    f.hold();
    if (!last) return to;
    return (function* () {
      try {
        yield* last;
      } finally {
        old!.drop();
      }
      return to;
    })();
  },
  close: (t, fd) => {
    const f = t.files.get(fd | 0, true);
    f.flush(t);
    const last = f.flushing(t);
    const wait = f.useCount > 1 ? null : f.lingering(t);
    if (!wait && !last) return t.files.close(fd | 0);
    // The number is free at once, only the call takes longer.
    f.hold();
    t.files.close(fd | 0);
    return (function* () {
      try {
        const result = last ? yield* last : 0;
        if (wait) yield* wait;
        return result;
      } finally {
        f.drop();
      }
    })();
  },
  close_range: (t, first, last, flags) => {
    first >>>= 0;
    last >>>= 0;
    if (flags & ~6 || first > last) fail(EINVAL);
    if (flags & 2 && t.files.users > 1) {
      const own = flags & 4 ? t.files.copy() : t.files.copy(first, last);
      own.limit = t.files.limit;
      t.files.drop();
      t.files = own;
    }
    const { files } = t;
    if (flags & 4 || t.kernel.servedByPrograms === 0) {
      files.closeRange(first, last, (flags & 4) !== 0);
      return 0;
    }
    const fds = [...files].map(([fd]) => fd).filter((fd) => fd >= first && fd <= last);
    return (function* () {
      yield* files.closeSlowly(t, fds);
      return 0;
    })();
  },
  pipe2: (t, addr, flags) => {
    if (flags & ~(O_CLOEXEC | O_NONBLOCK | O_DIRECT)) fail(EINVAL);
    const { filesystems } = t.kernel;
    const [r, w] = makePipe(t, filesystems.pipeFs, filesystems.pipes, flags & ~O_CLOEXEC);
    const cloexec = (flags & O_CLOEXEC) !== 0;
    let a = -1;
    let b = -1;
    try {
      a = t.files.install(r, cloexec);
    } catch (e) {
      w.drop();
      throw e;
    }
    try {
      b = t.files.install(w, cloexec);
      t.mem.write(addr, new StructWriter(8).u32(a).u32(b).bytes);
    } catch (e) {
      t.files.close(a);
      if (b >= 0) t.files.close(b);
      throw e;
    }
    return 0;
  },

  ppoll: (t, addr, count, timeout, mask, size) => ppoll(t, addr, count >>> 0, timeout, mask, size),
  pselect6: (t, n, r, w, e, timeout, mask) => select(t, n | 0, [r, w, e], timeout, mask),
  epoll_create1: (t, flags) => {
    if (flags & ~O_CLOEXEC) fail(EINVAL);
    return t.files.install(new EpollFile(t.kernel, O_RDWR), (flags & O_CLOEXEC) !== 0);
  },
  epoll_ctl: (t, epfd, op, fd, addr) => {
    op |= 0;
    const event = op === EPOLL_CTL_DEL ? null : new StructReader(t.mem.read(addr, 16));
    const files = t.files.get(epfd | 0);
    const target = t.files.get(fd | 0);
    if (!target.pollable) fail(EPERM);
    if (!(files instanceof EpollFile) || files === target) return fail(EINVAL);
    const wanted = event ? { events: event.u32() | 0, data: event.at(8).big() } : null;
    const inquiry = files.control(t, op, fd | 0, target, wanted);
    if (!inquiry) return 0;
    files.hold();
    return (function* () {
      try {
        yield* inquiry;
      } finally {
        files.drop();
      }
      return 0;
    })();
  },
  epoll_pwait: (t, fd, addr, max, timeout, mask, size) => {
    const ms = timeout | 0;
    return epollWait(t, fd | 0, addr, max | 0, ms < 0 ? Infinity : t.kernel.now() + ms * 1e6, mask, size);
  },
  epoll_pwait2: (t, fd, addr, max, timeout, mask, size) => epollWait(t, fd | 0, addr, max | 0, optionalDeadline(t, timeout), mask, size),

  userfaultfd: (t, flags) => userfaultfd(t, flags | 0),
  eventfd2: (t, count, flags) => {
    if (flags & ~(O_CLOEXEC | O_NONBLOCK | 1)) fail(EINVAL);
    const f = new EventFile(t.kernel, count >>> 0, (flags & 1) !== 0, O_RDWR | (flags & O_NONBLOCK));
    return t.files.install(f, (flags & O_CLOEXEC) !== 0);
  },
  signalfd4: (t, fd, mask, size, flags) => {
    if (flags & ~(O_CLOEXEC | O_NONBLOCK)) fail(EINVAL);
    const set = readMask(t, mask, size);
    if ((fd | 0) === -1) return t.files.install(new SignalFile(t.kernel, set, O_RDWR | (flags & O_NONBLOCK)), (flags & O_CLOEXEC) !== 0);
    const f = t.files.get(fd | 0);
    if (!(f instanceof SignalFile)) return fail(EINVAL);
    f.setMask(set);
    // Each signalfd on this queue must recheck its own mask against pending signals.
    t.process.signalQueue.wakeAll();
    return fd | 0;
  },
  timerfd_create: (t, clockId, flags) => {
    if (flags & ~(O_CLOEXEC | O_NONBLOCK)) fail(EINVAL);
    if (![CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME, CLOCK_REALTIME_ALARM, CLOCK_BOOTTIME_ALARM].includes(clockId)) fail(EINVAL);
    if (clockId >= CLOCK_REALTIME_ALARM && !t.capable(35)) fail(EPERM);
    const f = new TimerFile(t.kernel, clockId, findClock(t, clockId)!, O_RDWR | (flags & O_NONBLOCK));
    return t.files.install(f, (flags & O_CLOEXEC) !== 0);
  },
  timerfd_settime: (t, fd, flags, value, old) => {
    if (flags & ~(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) fail(EINVAL);
    const interval = readTime(t.mem, value);
    const first = readTime(t.mem, value + 16);
    const before = timerOf(t, fd | 0).set(flags, first, interval);
    if (old !== 0) t.mem.write(old, timerSpec(before));
    return 0;
  },
  timerfd_gettime: (t, fd, out) => {
    t.mem.write(out, timerSpec(timerOf(t, fd | 0).get()));
    return 0;
  },

  inotify_init1: (t, flags) => {
    if (flags & ~(O_CLOEXEC | O_NONBLOCK)) fail(EINVAL);
    if (t.files.size >= t.limit(RLIMIT_NOFILE) && t.files.reserve() < 0) fail(EMFILE);
    return t.files.install(new InotifyFile(t.kernel, t.cred.uid, flags & O_NONBLOCK), (flags & O_CLOEXEC) !== 0);
  },
  inotify_add_watch: (t, fd, path, mask) => {
    mask |= 0;
    const f = t.files.get(fd | 0);
    if (!(mask & (IN_ALL_EVENTS | IN_MASK_CREATE))) fail(EINVAL);
    if (!(f instanceof InotifyFile)) return fail(EINVAL);
    const place = walk(t, pathArg(t, path), { follow: !(mask & IN_DONT_FOLLOW) });
    const { inode } = place.dentry;
    if (mask & IN_ONLYDIR && !isDir(inode.mode)) fail(ENOTDIR);
    if (!permittedAt(t, place, MAY_READ)) fail(EACCES);
    return f.addWatch(inode, mask);
  },
  inotify_rm_watch: (t, fd, wd) => {
    const f = t.files.get(fd | 0);
    if (!(f instanceof InotifyFile)) return fail(EINVAL);
    f.removeWatch(wd | 0);
    return 0;
  },
  memfd_secret: (t, flags) => memfdSecret(t, flags >>> 0),
  memfd_create: (t, name, flags) => memfdCreate(t, name, flags >>> 0),
};

