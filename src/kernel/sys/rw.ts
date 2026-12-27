/** Moving bytes: read(2), write(2), sendfile(2), splice(2) and what else goes through descriptors. */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { IN_MODIFY } from '../../fs/inotify.ts';
import { PipeFile } from '../../fs/pipe.ts';
import { DirectoryFile, Limited } from '../../fs/regular.ts';
import { FALLOC_FL_COLLAPSE_RANGE, FALLOC_FL_INSERT_RANGE, FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE, FALLOC_FL_UNSHARE_RANGE, FALLOC_FL_ZERO_RANGE } from '../../fs/tmpfs.ts';
import {
  isDir, isReg, O_APPEND, O_DSYNC, O_PATH, O_SYNC, S_IFBLK, S_IFIFO, S_IFMT, SEEK_HOLE,
} from '../../fs/vfs.ts';
import type { OpenFile } from '../../fs/vfs.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import {
  EACCES,
  EAGAIN, EBADF, EFAULT, EFBIG, EINVAL, EISDIR, ENODEV, ENOENT, ENOTDIR, EOPNOTSUPP, EOVERFLOW, EPERM, ESPIPE, EXDEV, Errno, fail, EPIPE, ETXTBSY,
  RESTART_IF_ALLOWED,
} from '../errno.ts';
import { EventFile } from '../eventfd.ts';
import { FS_TRUNCATE } from '../landlock.ts';
import { CAP_FOWNER } from '../cred.ts';
import { MAY_WRITE, permitted } from '../../fs/walk.ts';
import { KernelBuf, UserBuf } from '../iobuf.ts';
import type { IoBuf, IoVec } from '../iobuf.ts';
import type { Kernel } from '../kernel.ts';
import { RLIMIT_FSIZE } from '../limits.ts';
import { SIGPIPE, SIGXFSZ } from '../signals.ts';
import type { Task } from '../task.ts';
import { after, isBlocking, settle } from '../wait.ts';
import type { Blocking, Maybe } from '../wait.ts';
import { checkFlags, MAX_RW, placeOf, readVecs } from './common.ts';
import type { Table } from './common.ts';
import { AnonInode } from '../../fs/anon.ts';
import { FS_APPEND_FL, FS_IMMUTABLE_FL } from '../../fs/vfs.ts';
import { ownerOfFile } from '../../fs/mount.ts';

const RWF_HIPRI = 1;
const RWF_DSYNC = 2;
const RWF_SYNC = 4;
const RWF_NOWAIT = 8;
const RWF_APPEND = 16;
const RWF_NOAPPEND = 32;
const RWF_ALL = RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT | RWF_APPEND | RWF_NOAPPEND;

function account(t: Task, n: number, write: boolean): void {
  if (n > 0) t.process.workload?.transfer(n, write);
  const { io } = t;
  if (write) {
    io.writeCalls++;
    if (n > 0) io.writeChars += n;
  } else {
    io.readCalls++;
    if (n > 0) io.readChars += n;
  }
}

/** `at` null means the position of the file, which then moves. Nobody hears about it. */
function readAt(t: Task, f: OpenFile, buf: IoBuf, at: number | null, nonBlocking: boolean): Maybe<number> {
  if (at !== null && !f.seekable) fail(ESPIPE);
  if (!f.readable) fail(EBADF);
  if (at !== null || !f.seekable) return f.read(t, buf, at ?? f.pos, nonBlocking);
  const from = f.pos;
  return after(f.read(t, buf, from, nonBlocking), (n) => {
    if (n > 0) f.pos = from + n;
    return n;
  });
}
function writeAt(t: Task, f: OpenFile, buf: IoBuf, at: number | null, nonBlocking: boolean): Maybe<number> {
  if (at !== null && !f.seekable) fail(ESPIPE);
  if (!f.writable) fail(EBADF);
  if (at !== null || !f.seekable) return f.write(t, buf, at ?? f.pos, nonBlocking);
  const from = f.flags & O_APPEND ? f.inode.size : f.pos;
  return after(f.write(t, buf, from, nonBlocking), (n) => {
    if (n > 0) f.pos = from + n;
    return n;
  });
}

/** `at` null means the position of the file, which then moves. */
export function readFile(t: Task, f: OpenFile, buf: IoBuf, at: number | null = null, nonBlocking = false): Maybe<number> {
  return after(readAt(t, f, buf, at, nonBlocking || f.nonBlocking), (n) => {
    if (n > 0) t.kernel.filesystems.touched(f, false);
    account(t, n, false);
    return n;
  });
}

export function writeFile(t: Task, f: OpenFile, buf: IoBuf, at: number | null = null, nonBlocking = false): Maybe<number> {
  return after(writeAt(t, f, buf, at, nonBlocking || f.nonBlocking), (n) => {
    if (n > 0) t.kernel.filesystems.touched(f, true);
    account(t, n, true);
    return n;
  });
}

/** Lengths beyond the limit are cut, those that make no sense fail. */
function span(t: Task, addr: number, length: number): UserBuf {
  if (length < 0) fail(EINVAL);
  return UserBuf.of(t.mem, addr, Math.min(length, MAX_RW));
}

/** Keep a file alive while a call sleeps, even when another thread closes it. */
function held(f: OpenFile, r: Maybe<number>): Maybe<number> {
  if (!isBlocking(r)) return r;
  f.hold();
  return (function* () {
    try {
      return yield* r;
    } finally {
      f.drop();
    }
  })();
}

/** Do something with a file once those who guard it agree, see fanotify(7). */
function guarded(t: Task, f: OpenFile, reads: boolean, at: number | null, length: number, go: () => Maybe<number>): Maybe<number> {
  if (t.kernel.files.notifier.marks.asking === 0) return held(f, go());
  const asked = t.kernel.files.guard(t, f, reads, at ?? f.pos, length);
  if (!asked) return held(f, go());
  return held(f, (function* () {
    yield* asked;
    return yield* settle(go());
  })());
}

const position = (at: number): number => (at < 0 ? fail(EINVAL) : at);

function vectored(t: Task, fd: number, vecs: number, count: number, at: number | null, flags: number, write: boolean): Maybe<number> {
  const f = t.files.get(fd);
  if (at !== null && !f.seekable) fail(ESPIPE);
  if (write ? !f.writable : !f.readable) fail(EBADF);
  const parts = readVecs(t.mem, vecs, count);
  const buf = new UserBuf(t.mem, parts);
  // Linux completes an empty readv or writev before calling the file's I/O handler.
  if (!buf.left) {
    account(t, 0, write);
    return 0;
  }
  if (write && f instanceof EventFile) {
    if (flags & ~RWF_HIPRI) fail(EOPNOTSUPP);
    // The first scalar write sees even a leading empty iovec. UserBuf skips it.
    if (parts[0]!.length === 0) fail(EINVAL);
  }
  return transfer(t, f, buf, at, flags, write);
}

/** RWF_NOWAIT: only what is in memory already, see preadv2(2). */
function readyPart(f: OpenFile, buf: UserBuf, at: number): IoBuf {
  const { inode } = f;
  if (isDir(inode.mode)) fail(EOPNOTSUPP);
  if (!isReg(inode.mode)) return buf;
  const { pages } = inode;
  if (!pages || pages.permanent) return fail(EOPNOTSUPP);
  const end = Math.min(inode.size, at + buf.left);
  if (at >= end) return buf;
  let ready = Math.floor(at / PAGE_SIZE);
  while (ready * PAGE_SIZE < end && pages.peek(ready) !== undefined) ready++;
  const n = Math.min(end, ready * PAGE_SIZE) - at;
  return n <= 0 ? fail(EAGAIN) : new Limited(buf, n);
}

/** Read or write with RWF_* flags. */
export function transfer(t: Task, f: OpenFile, buf: UserBuf, at: number | null, flags: number, write: boolean): Maybe<number> {
  if (flags & ~RWF_ALL) fail(EOPNOTSUPP);
  const noWait = (flags & RWF_NOWAIT) !== 0;
  if (!write) {
    if (flags & (RWF_APPEND | RWF_NOAPPEND)) fail(EOPNOTSUPP);
    const from: IoBuf = noWait ? readyPart(f, buf, at ?? f.pos) : buf;
    return guarded(t, f, true, at, buf.left, () => readFile(t, f, from, at, noWait));
  }
  if (noWait && isReg(f.inode.mode)) fail(EOPNOTSUPP);
  const before = f.flags;
  let extra = 0;
  if (flags & RWF_DSYNC) extra |= O_DSYNC;
  if (flags & RWF_SYNC) extra |= O_SYNC;
  if (flags & RWF_APPEND) extra |= O_APPEND;
  if (extra === 0 && !(flags & RWF_NOAPPEND)) return guarded(t, f, false, at, buf.left, () => writeFile(t, f, buf, at, noWait));
  f.flags = (f.flags & (flags & RWF_NOAPPEND ? ~O_APPEND : ~0)) | extra;
  try {
    return held(f, writeFile(t, f, buf, at, noWait));
  } finally {
    f.flags = before;
  }
}
/** preadv2 and pwritev2 use offset -1 for the position of the file. */
const vecOffset = (at: number): number | null => (at === -1 ? null : position(at));

// ---------------------------------------------------------------------------
// From file to file
// ---------------------------------------------------------------------------

const CHUNK = 65536;

/** Where a copy reads and writes. Null is the position of the file. */
interface Places {
  from: number | null;
  to: number | null;
}

/** Copy between two files, piece by piece. Stops early when a side is not ready and something was moved. */
function* pump(t: Task, from: OpenFile, to: OpenFile, state: Places, length: number): Blocking<number> {
  let done = 0;
  const single = from.wholeMessages || to.wholeMessages;
  const chunk = new Uint8Array(single ? length : Math.min(CHUNK, length));
  while (done < length) {
    const buf = new KernelBuf(chunk.subarray(0, Math.min(chunk.length, length - done)));
    let got: number;
    try {
      const noWait = done > 0 || from.nonBlocking;
      got = yield* settle(readAt(t, from, buf, state.from, noWait));
    } catch (e) {
      if (done > 0 && e instanceof Errno) break;
      throw e;
    }
    if (got <= 0) return done > 0 ? done : got;
    let put = 0;
    while (put < got) {
      let n: number;
      try {
        n = yield* settle(writeAt(t, to, new KernelBuf(chunk.subarray(put, got)), state.to === null ? null : state.to + put, to.nonBlocking));
      } catch (e) {
        if (!(e instanceof Errno)) throw e;
        n = -e.errno;
      }
      if (n <= 0) {
        // What was read but not written goes back, as far as that is possible.
        if (state.from !== null) state.from += put;
        else if (from.seekable) from.pos -= got - put;
        if (state.to !== null) state.to += put;
        done += put;
        return done > 0 ? done : n;
      }
      put += n;
    }
    if (state.from !== null) state.from += got;
    if (state.to !== null) state.to += got;
    done += got;
    if (got < buf.bytes.length || single) break;
    if (t.interrupted) break;
  }
  return done;
}

/** Wait until there is a place in a pipe. Returns 0, or what the call returns instead. */
function* placeIn(t: Task, to: PipeFile, noWait: boolean): Blocking<number> {
  const { pipe } = to;
  for (;;) {
    if (pipe.splicing) {
      if ((yield* t.sleep(pipe.splicing)) === 'signal') return -RESTART_IF_ALLOWED;
      continue;
    }
    if (pipe.readers === 0) {
      t.raise(SIGPIPE);
      return -EPIPE;
    }
    if (!pipe.full) return 0;
    if (noWait) return -EAGAIN;
    if ((yield* t.sleep(pipe.roomQueue)) === 'signal') return -RESTART_IF_ALLOWED;
  }
}

/** Fill a pipe from a file, as far as there is room. The pipe refers to pages of the file, so changes still show. */
function* intoPipe(t: Task, from: OpenFile, to: PipeFile, state: Places, length: number, noWait: boolean): Blocking<number> {
  const wait = yield* placeIn(t, to, noWait || to.nonBlocking);
  if (wait !== 0) return wait;
  const { pipe } = to;
  const at = state.from ?? from.pos;
  const pages = from.cached ? from.inode.pages : null;
  const within = pages ? at % PAGE_SIZE : 0;
  const bytes = new Uint8Array(Math.min(length, pipe.free * PAGE_SIZE - within));
  const got = yield* settle(readAt(t, from, new KernelBuf(bytes), state.from, noWait || from.nonBlocking));
  let done = 0;
  while (done < got) {
    // Somebody else may have been faster.
    if ((pipe.full || pipe.splicing) && (yield* placeIn(t, to, from.seekable)) !== 0) break;
    const start = pages ? (at + done) % PAGE_SIZE : 0;
    const n = Math.min(got - done, PAGE_SIZE - start);
    const frame = pages?.peek(Math.floor((at + done) / PAGE_SIZE));
    if (frame === undefined) {
      pipe.add(bytes.subarray(done, done + n));
    } else {
      t.kernel.phys.get(frame);
      pipe.lend(t.kernel.phys, frame, start, start + n);
    }
    done += n;
  }
  if (got <= 0) return got;
  if (state.from !== null) state.from += done;
  else if (from.seekable) from.pos -= got - done;
  return done > 0 ? done : -EAGAIN;
}

/** Size the transfer after the wait. A single write can wake us with many pages. */
function* outOfPipe(t: Task, from: PipeFile, to: OpenFile, state: Places, length: number, noWait: boolean): Blocking<number> {
  const available = yield* from.waitForData(t, noWait || from.nonBlocking);
  if (available <= 0) return available;
  const count = Math.min(length, available);
  const write = (src: IoBuf) => writeAt(t, to, src, state.to, noWait || to.nonBlocking);
  let done = 0;
  while (done < count) {
    let n: number;
    try {
      n = yield* from.pipe.forward(to.wholeMessages ? count : Math.min(CHUNK, count - done), write);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      n = -e.errno;
    }
    if (n <= 0) return done || n;
    if (state.to !== null) state.to += n;
    done += n;
    from.inode.atime = t.kernel.realtime();
    if (to.wholeMessages || t.interrupted) break;
  }
  return done;
}

/** splice(2) and tee(2) from pipe to pipe: the pages change hands as they are. */
function* join(t: Task, from: PipeFile, to: PipeFile, length: number, noWait: boolean, keep: boolean): Blocking<number> {
  const a = from.pipe;
  const b = to.pipe;
  for (;;) {
    const busy = a.splicing ?? b.splicing;
    if (busy) {
      if ((yield* t.sleep(busy)) === 'signal') return -RESTART_IF_ALLOWED;
      continue;
    }
    if (!b.readers) {
      t.raise(SIGPIPE);
      return -EPIPE;
    }
    if (!a.empty && !b.full) return a.give(b, length, keep);
    if (a.empty && !a.writers) return 0;
    if (noWait || from.nonBlocking || to.nonBlocking) return -EAGAIN;
    if ((yield* t.sleep([...from.pollQueues(), ...to.pollQueues()])) === 'signal') return -RESTART_IF_ALLOWED;
  }
}

/** Tell those who watch the files, and count it as a read and a write. */
function copied(t: Task, from: OpenFile, to: OpenFile, n: number): number {
  const { filesystems } = t.kernel;
  if (n > 0) filesystems.touched(from, false);
  if (n > 0) filesystems.touched(to, true);
  account(t, n, false);
  account(t, n, true);
  return n;
}

/** Ask those who guard one of two files that take part in a copy. */
function* bothAllowed(t: Task, from: OpenFile, to: OpenFile, state: Places, length: number): Blocking<void> {
  const { files } = t.kernel;
  if (files.notifier.marks.asking === 0) return;
  const first = files.guard(t, from, true, state.from ?? from.pos, length);
  if (first) yield* first;
  const second = files.guard(t, to, false, state.to ?? to.pos, length);
  if (second) yield* second;
}

function* sendfile(t: Task, outFd: number, inFd: number, offset: number, count: number): Blocking<number> {
  const from = t.files.get(inFd);
  const to = t.files.get(outFd);
  if (!from.readable || !to.writable) return -EBADF;
  if (count < 0) return -EINVAL;
  if (to.flags & O_APPEND) return -EINVAL;
  const start = offset === 0 ? null : t.mem.readI64(offset);
  if (start !== null && !from.seekable) return -ESPIPE;
  if (start !== null && start < 0) return -EINVAL;
  if (count === 0) return 0;
  if (isDir(from.inode.mode) || !from.seekable || !from.spliceable || !to.takesSplices) return -EINVAL;
  const state = { from: start, to: null };
  from.hold();
  to.hold();
  try {
    const most = Math.min(count, MAX_RW);
    yield* bothAllowed(t, from, to, state, most);
    return copied(t, from, to, yield* to instanceof PipeFile ? intoPipe(t, from, to, state, most, false) : pump(t, from, to, state, most));
  } finally {
    from.drop();
    to.drop();
    if (start !== null) t.mem.writeU64(offset, state.from!);
  }
}

function* copyFileRange(t: Task, inFd: number, inOffset: number, outFd: number, outOffset: number, length: number, flags: number): Blocking<number> {
  if (flags !== 0) return -EINVAL;
  const from = t.files.get(inFd);
  const to = t.files.get(outFd);
  if (isDir(from.inode.mode) || isDir(to.inode.mode)) return -EISDIR;
  if (!isReg(from.inode.mode) || !isReg(to.inode.mode)) return -EINVAL;
  if (!from.readable || !to.writable || to.flags & O_APPEND) return -EBADF;
  if (!from.inode.pages || !to.inode.pages) return -EXDEV;
  if (from.inode.sb !== to.inode.sb && from.inode.sb.type !== to.inode.sb.type) return -EXDEV;
  if (to.inode.attributes & (FS_IMMUTABLE_FL | FS_APPEND_FL)) return -EPERM;
  if (from.inode.swapping || to.inode.swapping) return -ETXTBSY;
  const a = inOffset === 0 ? from.pos : t.mem.readI64(inOffset);
  const b = outOffset === 0 ? to.pos : t.mem.readI64(outOffset);
  if (length < 0 || a < 0 || b < 0) return length < 0 ? -EOVERFLOW : -EINVAL;
  if (a + length > 2 ** 63 || b + length > 2 ** 63) return -EOVERFLOW;
  const n = Math.max(0, Math.min(length, from.inode.size - a, MAX_RW));
  if (from.inode === to.inode && a < b + n && b < a + n && n > 0) return -EINVAL;
  const limit = t.limit(RLIMIT_FSIZE);
  if (b >= limit && length > 0) {
    t.raise(SIGXFSZ);
    return -EFBIG;
  }
  if (b >= to.inode.sb.maxFileSize && length > 0) return -EFBIG;
  if (n === 0) return 0;
  const state = { from: a, to: b };
  yield* bothAllowed(t, from, to, state, n);
  const direct = from.inode.sb === to.inode.sb && from.copyTo ? yield* from.copyTo(t, a, to, b, n) : null;
  const done = direct ?? copied(t, from, to, yield* pump(t, from, to, state, n));
  if (done > 0) {
    if (inOffset === 0) from.pos = a + done;
    else t.mem.writeU64(inOffset, a + done);
    if (outOffset === 0) to.pos = b + done;
    else t.mem.writeU64(outOffset, b + done);
  }
  return done;
}

const SPLICE_F_NONBLOCK = 2;

/** The register arrives signed. Between pipes even SIZE_MAX just means all that fits. */
const pipeLength = (length: number): number => length < 0 ? MAX_RW : Math.min(length, MAX_RW);

function* splice(t: Task, inFd: number, inOffset: number, outFd: number, outOffset: number, length: number, flags: number): Blocking<number> {
  if (flags & ~15) return -EINVAL;
  if (length === 0) return 0;
  const from = t.files.get(inFd);
  const to = t.files.get(outFd);
  if (!from.readable || !to.writable) return -EBADF;
  const a = from instanceof PipeFile;
  const b = to instanceof PipeFile;
  if (!a && !b) return -EINVAL;
  if ((a && inOffset !== 0) || (b && outOffset !== 0)) return -ESPIPE;
  if (a && b && from.pipe === to.pipe) return -EINVAL;
  if ((inOffset !== 0 && !from.seekable) || (outOffset !== 0 && !to.seekable)) return -EINVAL;
  if (!b && (to.flags & O_APPEND || !to.takesSplices)) return -EINVAL;
  if (isDir(from.inode.mode) || !from.spliceable) return -EINVAL;
  const noWait = (flags & SPLICE_F_NONBLOCK) !== 0;
  const start = inOffset === 0 ? null : t.mem.readI64(inOffset);
  const end = outOffset === 0 ? null : t.mem.readI64(outOffset);
  if ((start ?? 0) < 0 || (end ?? 0) < 0) return -EINVAL;
  if (length < 0 && !(a && b)) return -EINVAL;
  const state = { from: start, to: end };
  const most = pipeLength(length);
  from.hold();
  to.hold();
  try {
    yield* bothAllowed(t, from, to, state, most);
    let n: number;
    if (a && b) n = yield* join(t, from, to, most, noWait, false);
    else if (b) n = yield* intoPipe(t, from, to, state, most, noWait);
    else n = yield* outOfPipe(t, from as PipeFile, to, state, most, noWait);
    if (n > 0) t.kernel.filesystems.touched(to, true);
    if (n > 0) t.kernel.filesystems.touched(from, false);
    // A failed transfer leaves offsets alone. A fault here must still release both files.
    if (n >= 0 && start !== null) t.mem.writeU64(inOffset, state.from!);
    if (n >= 0 && end !== null) t.mem.writeU64(outOffset, state.to!);
    return n;
  } finally {
    from.drop();
    to.drop();
  }
}

function* tee(t: Task, inFd: number, outFd: number, length: number, flags: number): Blocking<number> {
  if (flags & ~15) return -EINVAL;
  const from = t.files.get(inFd);
  const to = t.files.get(outFd);
  if (!from.readable || !to.writable) return -EBADF;
  if (!(from instanceof PipeFile) || !(to instanceof PipeFile) || from.pipe === to.pipe) return -EINVAL;
  if (length === 0) return 0;
  from.hold();
  to.hold();
  try {
    const n = yield* join(t, from, to, pipeLength(length), (flags & SPLICE_F_NONBLOCK) !== 0, true);
    if (n > 0) t.kernel.filesystems.touched(from, false);
    return n;
  } finally {
    from.drop();
    to.drop();
  }
}

/** Pages of the program for a pipe, which refers to them from now on. */
function lendPages(t: Task, f: PipeFile, list: readonly IoVec[]): number {
  const { phys } = t.kernel;
  const taken: { frame: number; start: number; end: number }[] = [];
  let done = 0;
  try {
    collect: for (const { addr, length } of list) {
      for (let at = 0; at < length; ) {
        if (taken.length === f.pipe.free) break collect;
        const start = (addr + at) % PAGE_SIZE;
        const n = Math.min(length - at, PAGE_SIZE - start);
        const frame = t.space!.frameAt(addr + at);
        if (frame < 0) break collect;
        phys.get(frame);
        taken.push({ frame, start, end: start + n });
        at += n;
        done += n;
      }
    }
  } catch (e) {
    for (const { frame } of taken) phys.put(frame);
    throw e;
  }
  if (done === 0) return -EFAULT;
  for (const { frame, start, end } of taken) f.pipe.lend(phys, frame, start, end);
  t.kernel.filesystems.touched(f, true);
  return done;
}

function* vmsplice(t: Task, fd: number, vecs: number, count: number, flags: number): Blocking<number> {
  if (flags & ~15) fail(EINVAL);
  const f = t.files.get(fd);
  if (!(f instanceof PipeFile)) return fail(EBADF);
  const list = readVecs(t.mem, vecs, count);
  const buf = new UserBuf(t.mem, list);
  if (buf.left === 0) return 0;
  // Only the flag of the call counts here, not that of the file.
  const noWait = (flags & SPLICE_F_NONBLOCK) !== 0;
  f.hold();
  try {
    if (!f.writable) {
      const n = yield* settle(f.receive(t, buf, noWait, false));
      if (n > 0) t.kernel.filesystems.touched(f, false);
      return n;
    }
    // It waits for the first free place, and then takes what fits.
    const wait = yield* placeIn(t, f, noWait);
    return wait !== 0 ? wait : lendPages(t, f, list);
  } finally {
    f.drop();
  }
}

// ---------------------------------------------------------------------------
// Directories
// ---------------------------------------------------------------------------

// A synchronous listing borrows one batch. A nested call gets its own.
const dirBuffers = new WeakMap<Kernel, StructWriter | undefined>();

/** Only on a fault. Padding after the terminating NUL need not be writable. */
function copiedEntries(f: DirectoryFile, bytes: Uint8Array, copied: number, before: number | bigint): number {
  const r = new StructReader(bytes);
  let done = 0;
  let last = -1;
  while (done + 20 <= copied) {
    const size = r.at(done + 16).u16();
    if (done + size > copied && bytes.indexOf(0, done + 19) >= copied) break;
    last = done;
    done += size;
  }
  f.position = last < 0 ? before : r.at(last + 8).big();
  return done;
}

function getdents(t: Task, fd: number, addr: number, count: number): number {
  const f = t.files.get(fd);
  if (!(f instanceof DirectoryFile)) return fail(ENOTDIR);
  const place = placeOf(f);
  if (place.dentry.lost) fail(ENOENT);
  const room = Math.min(count >>> 0, 1 << 20);
  const up = place.dentry === t.fs.root.dentry && place.mount === t.fs.root.mount ? place.dentry : dirAbove(place);
  const mem = t.mem;
  const w = dirBuffers.get(t.kernel) ?? new StructWriter(32768);
  dirBuffers.set(t.kernel, undefined);
  const start = f.position;
  let before = start;
  let done = 0;
  const flush = (): boolean => {
    const batch = w.bytes.subarray(0, w.pos);
    const n = mem.writeSome(addr + done, batch);
    const full = n === batch.length;
    done += full ? n : copiedEntries(f, batch, n, before);
    before = f.position;
    // Names need a NUL and clean padding on the next pass.
    batch.fill(0);
    w.at(0);
    if (!done) fail(EFAULT);
    return full;
  };
  try {
    f.list(up.inode.ino, (name, ino, type, next) => {
      const size = (20 + name.length + 7) & ~7;
      if (done + w.pos + size > room) {
        if (done + w.pos === 0) fail(EINVAL);
        return false;
      }
      if (w.pos + size > w.bytes.length && !flush()) return false;
      w.u64(ino).u64(next).u16(size).u8(type).str(name, size - 19);
      return true;
    }, room);
    if (w.pos) flush();
  } catch (e) {
    f.position = start;
    throw e;
  } finally {
    if (w.pos) {
      w.bytes.fill(0, 0, w.pos);
      w.at(0);
    }
    dirBuffers.set(t.kernel, w);
  }
  t.touchAtime(place);
  t.kernel.filesystems.touched(f, false);
  return done;
}
function dirAbove(place: ReturnType<typeof placeOf>): (typeof place)['dentry'] {
  let { mount, dentry } = place;
  while (dentry === mount.root && mount.parent) {
    dentry = mount.mountpoint!;
    mount = mount.parent;
  }
  return dentry.parent ?? dentry;
}

// ---------------------------------------------------------------------------
// Sizes and storage
// ---------------------------------------------------------------------------

function fallocate(t: Task, fd: number, mode: number, offset: number, length: number): number {
  const f = t.files.get(fd);
  if (offset < 0 || length <= 0) fail(EINVAL);
  const known = FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_ZERO_RANGE | FALLOC_FL_INSERT_RANGE | FALLOC_FL_UNSHARE_RANGE;
  if (mode & ~known) fail(EOPNOTSUPP);
  // One operation at a time. Punching always keeps the size, collapsing and inserting never do.
  const operation = mode & ~FALLOC_FL_KEEP_SIZE;
  if (operation & (operation - 1)) fail(EOPNOTSUPP);
  if (operation === FALLOC_FL_PUNCH_HOLE && mode === operation) fail(EOPNOTSUPP);
  if (operation & (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE) && mode !== operation) fail(EOPNOTSUPP);
  if (!f.writable) fail(EBADF);
  const { inode } = f;
  if (inode.attributes & FS_IMMUTABLE_FL || (inode.attributes & FS_APPEND_FL && mode & ~FALLOC_FL_KEEP_SIZE)) fail(EPERM);
  if (t.kernel.files.writers(inode) < 0 || inode.swapping) fail(ETXTBSY);
  const type = inode.mode & S_IFMT;
  if (type === S_IFIFO) fail(ESPIPE);
  if (isDir(inode.mode)) fail(EISDIR);
  if (!isReg(inode.mode)) fail(ENODEV);
  if (!inode.pages) fail(EOPNOTSUPP);
  const end = offset + length;
  if (end > inode.sb.maxFileSize) fail(EFBIG);
  if (!(mode & FALLOC_FL_KEEP_SIZE) && end > inode.size && end > t.limit(RLIMIT_FSIZE)) {
    t.raise(SIGXFSZ);
    fail(EFBIG);
  }
  const pages = inode.pages!;
  if (!pages.permanent && !inode.sb.remote) {
    pages.writeOut();
    if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) pages.drop(Math.floor(offset / PAGE_SIZE), Math.ceil(end / PAGE_SIZE));
    else if (mode & (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE)) pages.drop(Math.floor(offset / PAGE_SIZE));
  }
  inode.allocate(mode, offset, length, f);
  t.kernel.files.beforeWrite(t, inode, ownerOfFile(f));
  t.kernel.files.touchTimes(inode, true);
  t.kernel.filesystems.touched(f, true);
  return 0;
}

function syncFile(t: Task, fd: number, dataOnly: boolean): number {
  t.files.get(fd).sync(dataOnly);
  return 0;
}

export const rwCalls: Table = {
  read: (t, fd, addr, n) => {
    const f = t.files.get(fd | 0);
    if (!f.readable) fail(EBADF);
    const buf = span(t, addr, n);
    return guarded(t, f, true, null, buf.left, () => readFile(t, f, buf));
  },
  write: (t, fd, addr, n) => {
    const f = t.files.get(fd | 0);
    if (!f.writable) fail(EBADF);
    const buf = span(t, addr, n);
    return guarded(t, f, false, null, buf.left, () => writeFile(t, f, buf));
  },
  pread64: (t, fd, addr, n, at) => {
    const from = position(at);
    const f = t.files.get(fd | 0);
    if (!f.seekable) fail(ESPIPE);
    if (!f.readable) fail(EBADF);
    const buf = span(t, addr, n);
    return guarded(t, f, true, from, buf.left, () => readFile(t, f, buf, from));
  },
  pwrite64: (t, fd, addr, n, at) => {
    const to = position(at);
    const f = t.files.get(fd | 0);
    const buf = span(t, addr, n);
    return guarded(t, f, false, to, buf.left, () => writeFile(t, f, buf, to));
  },
  readv: (t, fd, vecs, count) => vectored(t, fd | 0, vecs, count | 0, null, 0, false),
  writev: (t, fd, vecs, count) => vectored(t, fd | 0, vecs, count | 0, null, 0, true),
  preadv: (t, fd, vecs, count, at) => vectored(t, fd | 0, vecs, count | 0, position(at), 0, false),
  pwritev: (t, fd, vecs, count, at) => vectored(t, fd | 0, vecs, count | 0, position(at), 0, true),
  preadv2: (t, fd, vecs, count, at, _hi, flags) => vectored(t, fd | 0, vecs, count | 0, vecOffset(at), flags | 0, false),
  pwritev2: (t, fd, vecs, count, at, _hi, flags) => vectored(t, fd | 0, vecs, count | 0, vecOffset(at), flags | 0, true),

  lseek: (t, fd, offset, whence) => {
    const f = t.files.get(fd | 0);
    if (whence < 0 || whence > SEEK_HOLE) fail(EINVAL);
    return f.seek(t, offset, whence, t.argBig(1));
  },
  sendfile: (t, out, from, offset, count) => sendfile(t, out | 0, from | 0, offset, count),
  copy_file_range: (t, from, inOffset, to, outOffset, length, flags) => copyFileRange(t, from | 0, inOffset, to | 0, outOffset, length, flags),
  splice: (t, from, inOffset, to, outOffset, length, flags) => splice(t, from | 0, inOffset, to | 0, outOffset, length, flags),
  tee: (t, from, to, length, flags) => tee(t, from | 0, to | 0, length, flags),
  vmsplice: (t, fd, vecs, count, flags) => vmsplice(t, fd | 0, vecs, count, flags),
  getdents64: (t, fd, addr, count) => guarded(t, t.files.get(fd | 0), true, 0, 0, () => getdents(t, fd | 0, addr, count)),

  fallocate: (t, fd, mode, offset, length) => guarded(t, t.files.get(fd | 0), false, Math.max(0, offset), Math.max(0, length), () => fallocate(t, fd | 0, mode | 0, offset, length)),
  ftruncate: (t, fd, size) => {
    if (size < 0) fail(EINVAL);
    const f = t.files.get(fd | 0);
    if (!f.writable || !isReg(f.inode.mode)) fail(EINVAL);
    if (f.inode.attributes & FS_APPEND_FL) fail(EPERM);
    if (f.denied & FS_TRUNCATE) fail(EACCES);
    return guarded(t, f, false, size, 0, () => {
      t.kernel.files.setSize(t, f.inode, size, ownerOfFile(f), f);
      if (f.path) t.kernel.files.notifier.event(placeOf(f).dentry, IN_MODIFY);
      return 0;
    });
  },
  fsync: (t, fd) => syncFile(t, fd | 0, false),
  fdatasync: (t, fd) => syncFile(t, fd | 0, true),
  sync: (t) => {
    t.kernel.filesystems.syncAll();
    return 0;
  },
  syncfs: (t, fd) => {
    t.kernel.filesystems.writeOut(t.files.get(fd | 0).inode.sb);
    return 0;
  },
  sync_file_range: (t, fd, offset, length, flags) => {
    const f = t.files.get(fd | 0);
    checkFlags(flags, 7);
    if (offset < 0 || length < 0) fail(EINVAL);
    const type = f.inode.mode & S_IFMT;
    if (!isReg(f.inode.mode) && !isDir(f.inode.mode) && type !== S_IFBLK) fail(ESPIPE);
    if (flags & 2) f.inode.pages?.writeOut(Math.floor(offset / PAGE_SIZE), length === 0 ? Infinity : Math.ceil((offset + length) / PAGE_SIZE));
    return 0;
  },
  fadvise64: (t, fd, offset, length, advice) => {
    const f = t.files.get(fd | 0);
    if (f instanceof PipeFile) fail(ESPIPE);
    if (advice < 0 || advice > 5 || length < 0) fail(EINVAL);
    const { pages } = f.inode;
    if (pages && advice === 4 && !pages.permanent) {
      const start = Math.ceil(offset / PAGE_SIZE);
      const end = length === 0 ? Infinity : Math.floor((offset + length) / PAGE_SIZE);
      pages.writeOut(start, end);
      pages.shrink(Infinity, start, end);
    } else if (pages && advice === 3) {
      readAhead(t, f, offset, length);
    } else {
      f.advise?.(advice);
    }
    return 0;
  },
  readahead: (t, fd, offset, count) => {
    const f = t.files.get(fd | 0);
    if (!f.readable) fail(EBADF);
    if (!isReg(f.inode.mode) || f.inode instanceof AnonInode) fail(EINVAL);
    if (f.inode.pages) readAhead(t, f, offset, count);
    return 0;
  },
  cachestat: (t, fd, range, out, flags) => {
    const f = t.files.get(fd | 0);
    if (f.flags & O_PATH) fail(EBADF);
    const offset = t.mem.readU64(range);
    const length = t.mem.readU64(range + 8);
    if (flags !== 0) fail(EINVAL);
    const { pages } = f.inode;
    if (!pages) {
      t.mem.zero(out, 40);
      return 0;
    }
    const owner = ownerOfFile(f);
    if (!f.writable && t.cred.fsuid !== owner.uid && !t.capableOver(CAP_FOWNER, owner) && !permitted(t, f.inode, MAY_WRITE, owner)) fail(EPERM);
    const end = length === 0 ? Infinity : Math.ceil((offset + length) / PAGE_SIZE);
    let cached = 0;
    let dirty = 0;
    for (const i of pages.indexes()) {
      if (i < Math.floor(offset / PAGE_SIZE) || i >= end) continue;
      cached++;
      if (pages.isDirty(i)) dirty++;
    }
    t.mem.write(out, new StructWriter(40).u64(cached).u64(dirty).bytes);
    return 0;
  },
};

function readAhead(t: Task, f: OpenFile, offset: number, length: number): void {
  const { inode } = f;
  if (!inode.pages || offset < 0) return;
  const first = Math.floor(offset / PAGE_SIZE);
  const last = Math.ceil(Math.min(inode.size, length === 0 ? Infinity : offset + length) / PAGE_SIZE);
  // Never so much that it pushes out what others need.
  const most = Math.floor(inode.pages.phys.free / 4);
  if (f.expect) return f.expect(t, first, Math.min(last, first + most));
  for (let i = first; i < Math.min(last, first + most); i++) {
    try {
      inode.pages.load(i);
    } catch (e) {
      if (e instanceof Errno) return;
      throw e;
    }
  }
}

