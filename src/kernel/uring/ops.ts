/** What each operation of io_uring_enter(2) does. */
import type { OpenFile } from '../../fs/vfs.ts';
import { isDir, isReg, S_IFBLK, S_IFMT } from '../../fs/vfs.ts';
import { StructWriter } from '../../lib/struct.ts';
import { dropControls, Message, Socket } from '../../net/socket.ts';
import { OptionInput } from '../../net/sockopt.ts';
import { acceptOn, readName, receiveMessage, sendMessage } from '../../net/syscalls.ts';
import {
  EAGAIN, EALREADY, EBADF, EBADFD, ECANCELED, ECONNABORTED, EFAULT, EINPROGRESS, EINVAL, EMSGSIZE, ENOENT, ENOTSOCK, ENXIO, EOPNOTSUPP, EPERM, Errno, ETIME, fail,
} from '../errno.ts';
import { UserBuf } from '../iobuf.ts';
import type { IoVec, UserMemory } from '../iobuf.ts';
import { NR } from '../nr.ts';
import type { SyscallName } from '../nr.ts';
import { MAX_RW, readTime, readVecs } from '../sys/common.ts';
import { checkIoPriority } from '../sys/sched.ts';
import { transfer } from '../sys/rw.ts';
import { findClock } from '../timers.ts';
import { after, FROM_RING, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, settle } from '../wait.ts';
import type { Blocking, Maybe, Waiter, WaitQueue } from '../wait.ts';
import {
  CQE_F_MORE, CQE_F_NOTIF, CQE_F_SOCK_NONEMPTY, FILE_INDEX_ALLOC, OPS, SETUP_CQE32, SETUP_CQE_MIXED, SETUP_DEFER_TASKRUN,
  SQE_BUFFER_SELECT,
  SQE_CQE_SKIP_SUCCESS, SQE_FIXED_FILE,
} from './abi.ts';
import type { OpName } from './abi.ts';
import { BufferList } from './buffers.ts';
import type { Choice } from './buffers.ts';
import { UringFile } from './file.ts';
import { updateFiles } from './register.ts';
import { FILE, OTHER_FILE } from './request.ts';
import type { Request } from './request.ts';
import type { FixedBuffer, Match, Ring } from './ring.ts';

export interface Op {
  /** What is wrong with the entry, and what has to be read before the program changes it. */
  check?(r: Request): void;
  run(r: Request): Maybe<number>;
  /** `fd` names an open file. */
  file?: boolean;
  /** Finds out about its files itself. */
  ownFile?: boolean;
  /** Can take one of the buffers that were provided. */
  select?: boolean;
  /** `ioprio` means something. */
  priority?: boolean;
  /** Ends at once together with its thread. */
  ends?: boolean;
}

const RWF_NOWAIT = 8;
const RWF_HIPRI = 1;
const MSG_DONTWAIT = 0x40;
const MSG_WAITALL = 0x100;
const MSG_NOSIGNAL = 0x4000;
const SPLICE_F_FD_IN_FIXED = 0x80000000;

/** Run a system call for the request. */
function call(r: Request, name: SyscallName, ...args: number[]): Maybe<number> {
  const [a = 0, b = 0, c = 0, d = 0, e = 0, f = 0] = args;
  return r.ring.kernel.syscalls[NR[name]]!(r.task, a, b, c, d, e, f);
}
/** The result of a call that does not wait. */
function atOnce(result: Maybe<number>): number {
  if (typeof result === 'number') return result;
  const step = result.next();
  if (step.done) return step.value;
  result.return(0);
  return -EAGAIN;
}
/** Fields that an operation does not use have to be zero. */
function unused(...values: number[]): void {
  if (values.some((v) => v !== 0)) fail(EINVAL);
}

// ---- waiting for files

const canWait = (f: OpenFile): boolean => f.pollable && !isReg(f.inode.mode) && !isDir(f.inode.mode) && (f.inode.mode & S_IFMT) !== S_IFBLK;

/** Try until the file no longer answers EAGAIN. In between it sleeps until something happens there, whatever O_NONBLOCK says. */
function* patiently(r: Request, f: OpenFile, interest: number, attempt: () => Maybe<number>, waitFirst = false): Blocking<number> {
  const wanted = interest | POLLERR | POLLHUP;
  for (let first = waitFirst; ; first = false) {
    if (!first || f.poll(r.task) & wanted) {
      let result: number;
      try {
        result = yield* settle(attempt());
      } catch (e) {
        if (!(e instanceof Errno)) throw e;
        result = -e.errno;
      }
      if (result !== -EAGAIN) return result;
    }
    if (!(yield* event(r, f, wanted))) return -ECANCELED;
  }
}
/** Sleep until something happens to the file. False when the request was cancelled. */
function* event(r: Request, f: OpenFile, wanted: number): Blocking<boolean> {
  r.interest = wanted;
  try {
    return (yield* r.task.sleep(f.pollQueues(r.task))) !== 'signal';
  } finally {
    r.interest = 0;
  }
}

/** The provided buffers that a request with IOSQE_BUFFER_SELECT may use. */
function choose(r: Request, bytes: number, many = false): Choice {
  const { bufIndex } = r.sqe;
  if (many && !r.ring.groups.has(bufIndex)) fail(ENOENT);
  return r.ring.group(bufIndex).choose(bytes, many);
}
const selects = (r: Request): boolean => (r.sqe.flags & SQE_BUFFER_SELECT) !== 0;

function completeChoice(r: Request, choice: Choice, result: Maybe<number>): Maybe<number> {
  return after(result, (n) => {
    if (n >= 0) r.resultFlags = choice.used(n);
    return n;
  });
}

function fixedBuffer(r: Request, addr: number, length: number): FixedBuffer {
  const b = r.ring.bufferOf(r, r.sqe.bufIndex);
  if (!b || addr < b.addr || addr + length > b.addr + b.length) return fail(EFAULT);
  return b;
}

// ---- reading and writing

type Kind = 'plain' | 'vectored' | 'fixed' | 'fixed vectored';

function checkTransfer(r: Request, write: boolean, kind: Kind): void {
  const { sqe } = r;
  if (kind === 'vectored' || kind === 'fixed vectored') {
    if (selects(r)) {
      if (sqe.len > 1) fail(EINVAL);
      const [v] = readVecs(r.mem, sqe.addr, sqe.len);
      r.plan = { vecs: v ? [v] : [] };
    } else {
      r.plan = { vecs: readVecs(r.mem, sqe.addr, sqe.len) };
    }
  }
  if (sqe.opFlags & RWF_HIPRI) fail(EINVAL);
  if (sqe.ioprio !== 0) checkIoPriority(r.owner, sqe.ioprio);
}

function runTransfer(r: Request, write: boolean, kind: Kind): Maybe<number> {
  const { sqe } = r;
  const f = r.file!;
  if (write ? !f.writable : !f.readable) fail(EBADF);
  let mem: UserMemory = r.mem;
  const vecs: IoVec[] = (r.plan as { vecs: IoVec[] } | null)?.vecs ?? [{ addr: sqe.addr, length: Math.min(sqe.len, MAX_RW) }];
  if (kind === 'fixed') {
    mem = fixedBuffer(r, sqe.addr, sqe.len).space;
  } else if (kind === 'fixed vectored') {
    for (const v of vecs) mem = fixedBuffer(r, v.addr, v.length).space;
  }
  const bytes = vecs.reduce((n, v) => n + v.length, 0);
  if (!selects(r)) r.wanted = bytes;
  const at = !f.seekable || sqe.off === -1 ? null : sqe.off;
  if (at !== null && at < 0) fail(EINVAL);
  const attempt = (flags: number) => (): Maybe<number> => {
    if (!selects(r)) return transfer(r.task, f, new UserBuf(mem, vecs), at, flags, write);
    // A retry may select a different sized buffer. Keep the original byte limit.
    const choice = choose(r, bytes);
    r.wanted = choice.vecs[0]!.length;
    return completeChoice(r, choice, transfer(r.task, f, new UserBuf(mem, choice.vecs), at, flags, write));
  };
  if (!canWait(f)) return attempt(sqe.opFlags)();
  if (sqe.opFlags & RWF_NOWAIT) return attempt(sqe.opFlags)();
  return patiently(r, f, write ? POLLOUT : POLLIN, attempt(sqe.opFlags | RWF_NOWAIT));
}

const reading = (kind: Kind): Op => ({
  file: true, priority: true, select: kind === 'plain' || kind === 'vectored',
  check: (r) => checkTransfer(r, false, kind),
  run: (r) => runTransfer(r, false, kind),
});
const writing = (kind: Kind): Op => ({
  file: true, priority: true,
  check: (r) => checkTransfer(r, true, kind),
  run: (r) => runTransfer(r, true, kind),
});

function* readMany(r: Request): Blocking<number> {
  const f = r.file!;
  if (!f.readable) return -EBADF;
  if (!canWait(f)) return -EBADFD;
  const at = !f.seekable || r.sqe.off === -1 ? null : r.sqe.off;
  return yield* many(r, f, () => {
    const choice = choose(r, 0);
    const n = atOnce(transfer(r.task, f, new UserBuf(r.mem, choice.vecs), at, RWF_NOWAIT, false));
    return { n, flags: n > 0 ? choice.used(n) : 0 };
  });
}
/** Post a result every time there is something, until the end of the file or an error. */
function* many(r: Request, f: OpenFile, once: () => { n: number; flags: number; last?: boolean }, waitFirst = false): Blocking<number> {
  let flags = 0;
  let last: boolean | undefined;
  for (;;) {
    const n = yield* patiently(r, f, POLLIN, () => {
      const got = once();
      ({ flags, last } = got);
      return got.n;
    }, waitFirst);
    waitFirst = false;
    r.resultFlags = n >= 0 ? flags : 0;
    if (n <= 0 || last) return n;
    if (!r.more(n, flags)) return n;
    r.resultFlags = 0;
  }
}

// ---- sockets

function socketOf(r: Request): Socket {
  return r.file instanceof Socket ? r.file : fail(ENOTSOCK);
}

const POLL_FIRST = 1;
const RECV_MULTISHOT = 2;
const FIXED_BUF = 4;
const ZC_REPORT_USAGE = 8;
const BUNDLE = 0x10;

function checkMessage(r: Request, receives: boolean): void {
  const { sqe } = r;
  if (sqe.ioprio & ~(POLL_FIRST | (receives ? RECV_MULTISHOT : 0) | FIXED_BUF | BUNDLE | ZC_REPORT_USAGE)) fail(EINVAL);
  const vectored = sqe.op === OPS.indexOf('SENDMSG') || sqe.op === OPS.indexOf('RECVMSG') || sqe.op === OPS.indexOf('SENDMSG_ZC');
  if (vectored) {
    keepHeader(r, sqe.addr, !receives);
  } else if (!receives && sqe.off !== 0) {
    r.mem.keep(sqe.off, Math.min(sqe.addrLen, 128));
  }
}
/** A struct msghdr with everything that it points to, except the data. */
function keepHeader(r: Request, at: number, sends: boolean): void {
  const { mem } = r;
  mem.keep(at, 56);
  const nameLength = mem.readI32(at + 8);
  const count = mem.readU64(at + 24);
  if (count > 1024) fail(EMSGSIZE);
  if (count > 0) mem.keep(mem.readU64(at + 16), count * 16);
  if (sends && mem.readU64(at) !== 0 && nameLength > 0) mem.keep(mem.readU64(at), Math.min(nameLength, 128));
}

function runSend(r: Request, vectored: boolean): Maybe<number> {
  const { sqe } = r;
  const s = socketOf(r);
  const waits = !(sqe.opFlags & MSG_DONTWAIT);
  const whole = waits && (sqe.opFlags & MSG_WAITALL) !== 0;
  const flags = (sqe.opFlags & ~MSG_WAITALL) | MSG_NOSIGNAL | (whole ? 0 : MSG_DONTWAIT);
  const bundle = (sqe.ioprio & BUNDLE) !== 0;
  let limit = sqe.len;
  const attempt = (): Maybe<number> => {
    if (vectored) return sendMessage(r.task, s, sqe.addr, flags, !whole);
    let mem: UserMemory = r.mem;
    let vecs = [{ addr: sqe.addr, length: Math.min(sqe.len, MAX_RW) }];
    let choice: Choice | null = null;
    if (sqe.ioprio & FIXED_BUF) mem = fixedBuffer(r, sqe.addr, sqe.len).space;
    if (selects(r)) {
      choice = chooseToSend(r, limit, bundle);
      ({ vecs } = choice);
    }
    r.wanted = vecs.reduce((n, v) => n + v.length, 0);
    const m = new Message(new UserBuf(mem, vecs), flags, !whole);
    if (sqe.off !== 0) m.name = readName(r.task, sqe.off, sqe.addrLen);
    const n = s.send(r.task, m);
    return choice ? completeChoice(r, choice, n) : n;
  };
  const once = (): Maybe<number> => (waits ? patiently(r, s, POLLOUT, attempt, (sqe.ioprio & POLL_FIRST) !== 0) : attempt());
  if (!bundle) return once();
  // It goes on until there are no more buffers.
  return (function* () {
    for (;;) {
      const n = yield* settle(once());
      if (n < 0 || r.ring.group(sqe.bufIndex).count === 0 || !r.more(n, r.resultFlags)) return n;
      r.resultFlags = 0;
      limit = 0;
    }
  })();
}
/** What was provided one by one goes out whole and alone. */
function chooseToSend(r: Request, bytes: number, bundle: boolean): Choice {
  if (r.ring.groups.get(r.sqe.bufIndex) instanceof BufferList) return choose(r, 0);
  return choose(r, bytes, bundle);
}

/** Zero-copy sending has a second result, which says that the buffer is free again. Here it always is. */
const sendingFreely = (vectored: boolean): Op => ({
  file: true, priority: true,
  check: (r) => checkMessage(r, false),
  *run(r) {
    const s = socketOf(r);
    if (s.family === AF_UNIX) return -EOPNOTSUPP;
    const result = yield* settle(runSend(r, vectored));
    const failed = r.isFailure(result);
    if (!r.isSilent(failed)) r.ring.post(r.data, result, r.resultFlags | CQE_F_MORE);
    r.resultFlags = CQE_F_NOTIF;
    r.wanted = null;
    return r.sqe.ioprio & ZC_REPORT_USAGE ? -0x80000000 : 0;
  },
});

/** Only a stream tells whether there is more of it. */
const moreData = (s: Socket): number => (s.type === SOCK_STREAM && s.queued[0] > 0 ? CQE_F_SOCK_NONEMPTY : 0);

function runReceive(r: Request): Maybe<number> {
  const { sqe } = r;
  const s = socketOf(r);
  const waitFirst = (sqe.ioprio & POLL_FIRST) !== 0;
  const once = (): { n: number; flags: number } => {
    let mem: UserMemory = r.mem;
    let vecs = [{ addr: sqe.addr, length: Math.min(sqe.len, MAX_RW) }];
    let choice: Choice | null = null;
    if (sqe.ioprio & FIXED_BUF) mem = fixedBuffer(r, sqe.addr, sqe.len).space;
    if (selects(r)) {
      choice = choose(r, sqe.len, (sqe.ioprio & BUNDLE) !== 0);
      ({ vecs } = choice);
    }
    const m = new Message(new UserBuf(mem, vecs), sqe.opFlags | MSG_DONTWAIT, true);
    m.wantsName = false;
    const n = atOnce(s.receive(r.task, m));
    if (m.controls.length > 0) dropControls(m);
    // An empty message leaves the buffer to the next one.
    return { n, flags: n > 0 ? (choice?.used(n) ?? 0) | moreData(s) : 0 };
  };
  if (sqe.ioprio & RECV_MULTISHOT) return many(r, s, once, waitFirst);
  if (selects(r) || sqe.opFlags & MSG_DONTWAIT || waitFirst) {
    const attempt = (): number => {
      const got = once();
      r.resultFlags = got.flags;
      return got.n;
    };
    return sqe.opFlags & MSG_DONTWAIT ? attempt() : patiently(r, s, POLLIN, attempt, waitFirst);
  }
  const mem = sqe.ioprio & FIXED_BUF ? fixedBuffer(r, sqe.addr, sqe.len).space : r.mem;
  const m = new Message(UserBuf.of(mem, sqe.addr, Math.min(sqe.len, MAX_RW)), sqe.opFlags, false);
  m.wantsName = false;
  if (sqe.opFlags & MSG_WAITALL) r.wanted = sqe.len;
  return (function* () {
    const n = yield* settle(s.receive(r.task, m));
    if (m.controls.length > 0) dropControls(m);
    if (n > 0) r.resultFlags = moreData(s);
    return n;
  })();
}

/** recvmsg into a chosen buffer: a small header, then name, control data and content, see io_uring_prep_recvmsg_multishot(3). */
function receiveIntoChoice(r: Request, multishot: boolean): Blocking<number> {
  const { sqe, mem } = r;
  const s = socketOf(r);
  const nameRoom = mem.readI32(sqe.addr + 8);
  const controlRoom = mem.readU64(sqe.addr + 40);
  const count = mem.readU64(sqe.addr + 24);
  const vecsAt = mem.readU64(sqe.addr + 16);
  const limit = count > 0 ? mem.readU64(vecsAt + 8) : 0;
  const once = (): { n: number; flags: number; last?: boolean } => {
    const choice = choose(r, multishot ? 0 : limit);
    const [{ addr, length }] = choice.vecs as [IoVec];
    if (!multishot) {
      const vec = mem.own(new StructWriter(16).u64(addr).u64(length).bytes);
      mem.write(sqe.addr, mem.read(sqe.addr, 0));
      const header = mem.own(headerBytes(mem.readU64(sqe.addr), nameRoom, vec, mem.readU64(sqe.addr + 32), controlRoom));
      const n = atOnce(receiveMessage(r.task, s, header, sqe.opFlags | MSG_DONTWAIT, true));
      mem.space.writeU32(sqe.addr + 8, mem.readU32(header + 8));
      mem.space.writeU64(sqe.addr + 40, mem.readU64(header + 40));
      mem.space.writeU32(sqe.addr + 48, mem.readU32(header + 48));
      return { n, flags: n > 0 ? choice.used(n) | moreData(s) : 0 };
    }
    const front = 16 + nameRoom + controlRoom;
    if (length < front) return fail(EFAULT);
    const vec = mem.own(new StructWriter(16).u64(addr + front).u64(length - front).bytes);
    const header = mem.own(headerBytes(nameRoom > 0 ? addr + 16 : 0, nameRoom, vec, controlRoom > 0 ? addr + 16 + nameRoom : 0, controlRoom));
    const n = atOnce(receiveMessage(r.task, s, header, sqe.opFlags | MSG_DONTWAIT, true));
    if (n < 0) return { n, flags: 0 };
    mem.write(addr, new StructWriter(16).u32(nameRoom > 0 ? mem.readU32(header + 8) : 0).u32(mem.readU32(header + 40)).u32(n).u32(mem.readU32(header + 48)).bytes);
    const total = front + Math.min(n, length - front);
    return { n: total, flags: choice.used(total), last: n === 0 };
  };
  if (multishot) return many(r, s, once, (sqe.ioprio & POLL_FIRST) !== 0);
  return patiently(r, s, POLLIN, () => {
    const got = once();
    r.resultFlags = got.flags;
    return got.n;
  }, (sqe.ioprio & POLL_FIRST) !== 0);
}
const headerBytes = (name: number, nameLength: number, vecs: number, control: number, controlLength: number): Uint8Array =>
  new StructWriter(56).u64(name).u32(nameLength).u32(0).u64(vecs).u64(1).u64(control).u64(controlLength).u64(0).bytes;

function runReceiveMessage(r: Request): Maybe<number> {
  const { sqe } = r;
  const s = socketOf(r);
  if (sqe.ioprio & RECV_MULTISHOT || selects(r)) return receiveIntoChoice(r, (sqe.ioprio & RECV_MULTISHOT) !== 0);
  return receiveMessage(r.task, s, sqe.addr, sqe.opFlags, false);
}

const ACCEPT_MULTISHOT = 1;
const ACCEPT_DONTWAIT = 2;
const ACCEPT_POLL_FIRST = 4;
const AF_UNIX = 1;
const SOCK_STREAM = 1;
const SOCK_CLOEXEC = 0x80000;
const SOCK_NONBLOCK = 0x800;

/** New files go to `file_index`, see there. */
function newFile(r: Request, closeOnExec: boolean): void {
  r.slot = r.sqe.spliceFd >>> 0;
  if (r.slot !== 0 && closeOnExec) fail(EINVAL);
}

function* acceptMany(r: Request): Blocking<number> {
  const { sqe } = r;
  const s = socketOf(r);
  for (let waitFirst = (sqe.ioprio & ACCEPT_POLL_FIRST) !== 0; ; waitFirst = false) {
    const n = yield* patiently(r, s, POLLIN, () => acceptOn(r.task, s, sqe.addr, sqe.off, sqe.opFlags, true), waitFirst);
    if (n < 0) return n;
    r.resultFlags = moreConnections(s);
    if (!r.more(n, r.resultFlags)) return n;
    r.resultFlags = 0;
  }
}
/** Whether somebody else waits to be accepted. Only TCP tells. */
const moreConnections = (s: Socket): number => (s.family !== AF_UNIX && s.queued[0] > 0 ? CQE_F_SOCK_NONEMPTY : 0);
function* acceptOne(r: Request, s: Socket): Blocking<number> {
  const { sqe } = r;
  const waits = !(sqe.ioprio & ACCEPT_DONTWAIT);
  const accept = (nonBlocking: boolean) => (): Maybe<number> => acceptOn(r.task, s, sqe.addr, sqe.off, sqe.opFlags, nonBlocking);
  const n = yield* waits && sqe.ioprio & ACCEPT_POLL_FIRST ? patiently(r, s, POLLIN, accept(true), true) : settle(accept(!waits)());
  if (n >= 0) r.resultFlags = moreConnections(s);
  return n;
}

function* runConnect(r: Request): Blocking<number> {
  const s = socketOf(r);
  const name = readName(r.task, r.sqe.addr, r.sqe.off);
  const ends = POLLOUT | POLLERR | POLLHUP;
  for (let first = true; ; first = false) {
    const n = yield* settle(s.connect(r.task, name, s.nonBlocking || s.family !== AF_UNIX));
    // That is news of an earlier attempt.
    if (n === -ECONNABORTED && first) continue;
    // It waits for the outcome, also with O_NONBLOCK.
    if (n !== -EINPROGRESS && (first || n !== -EALREADY)) return n;
    if (!(s.poll(r.task) & ends) && !(yield* event(r, s, ends))) return -ECANCELED;
    const e = s.askError();
    if (e !== 0) return -e;
  }
}

// ---- poll

const POLL_ADD_MULTI = 1;
const POLL_UPDATE_EVENTS = 2;
const POLL_UPDATE_USER_DATA = 4;
const POLL_ADD_LEVEL = 8;
interface PollPlan {
  events: number;
  many: boolean;
  /** Another request has changed it. */
  updated: boolean;
}

/** Hears of everything that happens to a file, also while the request is busy with the last event. */
class Watch implements Waiter {
  private readonly r: Request;
  private readonly queues: readonly WaitQueue[];
  private readonly plan: PollPlan;
  /** What the last wake said, and how many there were. */
  private key = 0;
  private wakes = 0;
  constructor(r: Request, plan: PollPlan) {
    this.r = r;
    this.plan = plan;
    this.queues = r.file!.pollQueues(r.task);
    for (const q of this.queues) q.add(this);
  }
  private get wanted(): number {
    return this.plan.events | POLLERR | POLLHUP | POLLRDHUP;
  }
  notify(events: number): boolean {
    if (events !== 0 && !(events & this.wanted)) return false;
    // It was a result of a ring, maybe one of its own. This could go on forever.
    if (events & FROM_RING) this.plan.many = false;
    if (!this.plan.many && this.wakes > 0) return false;
    this.key = events;
    this.wakes++;
    this.r.changed.wakeAll();
    return true;
  }
  get woken(): boolean {
    return this.wakes > 0;
  }
  /** What is there already counts like something that just happened. */
  look(): void {
    const now = this.r.file!.poll(this.r.task) & this.wanted;
    if (now === 0) return;
    this.key = now;
    this.wakes++;
  }
  /** What is there now. After a single wake it is what that one was about, even when it is gone again. */
  events(): number {
    const { key, wakes } = this;
    this.wakes = 0;
    return (wakes === 1 && key !== 0 ? key : this.r.file!.poll(this.r.task)) & this.wanted;
  }
  /** Some files have to ask others whether they are ready. */
  *ask(): Blocking<void> {
    const asked = this.r.file!.askReady?.(this.r.task, this.wanted, true);
    if (asked) yield* asked;
  }
  stop(): void {
    for (const q of this.queues) q.remove(this);
  }
}

function* runPoll(r: Request): Blocking<number> {
  const plan = r.plan as PollPlan;
  const watch = new Watch(r, plan);
  try {
    yield* watch.ask();
    watch.look();
    if (plan.many && r.ring.setup & SETUP_DEFER_TASKRUN) yield* r.pass();
    for (;;) {
      if (plan.updated) watch.look();
      plan.updated = false;
      if (watch.woken) {
        const { many: goesOn } = plan;
        yield* watch.ask();
        const now = watch.events();
        if (now !== 0 && (!goesOn || !r.more(now, 0))) return now;
        continue;
      }
      if ((yield* r.task.sleep(r.changed)) === 'signal') return -ECANCELED;
    }
  } finally {
    watch.stop();
  }
}

function removePoll(r: Request): number {
  const { sqe, ring } = r;
  const flags = sqe.len;
  const [found] = ring.matching((p) => p.name === 'POLL_ADD' && p.data === sqe.addrBig, false);
  if (!found) return -ENOENT;
  if (!(flags & (POLL_UPDATE_EVENTS | POLL_UPDATE_USER_DATA))) {
    found.cancelled = true;
    ring.later(() => found.cancel());
    return 0;
  }
  const plan = found.plan as PollPlan;
  if (flags & POLL_UPDATE_USER_DATA) found.data = sqe.offBig;
  if (flags & POLL_UPDATE_EVENTS) {
    plan.events = sqe.opFlags;
    plan.many = (flags & POLL_ADD_MULTI) !== 0;
    plan.updated = true;
  }
  ring.later(() => found.changed.wakeAll());
  return 0;
}

// ---- time

const TIMEOUT_ABS = 1;
const TIMEOUT_UPDATE = 2;
const TIMEOUT_BOOTTIME = 4;
const TIMEOUT_REALTIME = 8;
const LINK_TIMEOUT_UPDATE = 0x10;
const TIMEOUT_ETIME_SUCCESS = 0x20;
const TIMEOUT_MULTISHOT = 0x40;
const CLOCKS = TIMEOUT_BOOTTIME | TIMEOUT_REALTIME;

interface TimePlan {
  time: bigint;
  flags: number;
  /** When it ends, once it has started. */
  deadline: number;
}
/** Point of the monotonic clock that a time with these flags means. */
function deadlineOf(r: Request, time: bigint, flags: number): number {
  if (!(flags & TIMEOUT_ABS)) return r.ring.kernel.now() + Number(time);
  return findClock(r.owner, flags & TIMEOUT_REALTIME ? 0 : flags & TIMEOUT_BOOTTIME ? 7 : 1)!.when(time);
}
function readClock(mem: UserMemory, addr: number): bigint {
  return readTime(mem, addr);
}
function checkTimeout(r: Request, linked: boolean): void {
  const { sqe } = r;
  const flags = sqe.opFlags;
  unused(sqe.bufIndex, sqe.spliceFd);
  if (sqe.len !== 1) fail(EINVAL);
  if (linked && sqe.off !== 0) fail(EINVAL);
  if (flags & ~(TIMEOUT_ABS | CLOCKS | TIMEOUT_ETIME_SUCCESS | TIMEOUT_MULTISHOT)) fail(EINVAL);
  if ((flags & CLOCKS) === CLOCKS) fail(EINVAL);
  if (flags & TIMEOUT_MULTISHOT && (flags & TIMEOUT_ABS || linked)) fail(EINVAL);
  r.plan = { time: readClock(r.mem, sqe.addr), flags, deadline: 0 } satisfies TimePlan;
}
export function readLimit(r: Request): number {
  const plan = r.plan as TimePlan;
  return deadlineOf(r, plan.time, plan.flags);
}

function* runTimeout(r: Request): Blocking<number> {
  const plan = r.plan as TimePlan;
  const { ring } = r;
  plan.deadline = readLimit(r);
  let left = r.sqe.off >>> 0;
  const repeats = (plan.flags & TIMEOUT_MULTISHOT) !== 0;
  if (left > 0 && !repeats) ring.counting.set(r, ring.results + left);
  if (plan.flags & TIMEOUT_ETIME_SUCCESS) r.wanted = -ETIME;
  for (;;) {
    const why = yield* r.task.sleep(r.changed, { deadline: plan.deadline });
    if (why === 'signal') return -ECANCELED;
    if (why === 'event') {
      if (ring.counting.has(r) || left === 0 || repeats) continue;
      r.wanted = null;
      if (!(ring.setup & SETUP_DEFER_TASKRUN)) ring.timerEnds();
      return 0;
    }
    ring.timerEnds();
    if (!repeats || left === 1) return -ETIME;
    if (left > 0) left--;
    if (!r.more(-ETIME, 0)) return -ETIME;
    plan.deadline += Number(plan.time);
  }
}

function changeTimeout(r: Request): number {
  const { sqe, ring } = r;
  const linked = (sqe.opFlags & LINK_TIMEOUT_UPDATE) !== 0;
  const name: OpName = linked ? 'LINK_TIMEOUT' : 'TIMEOUT';
  const [found] = ring.matching((p) => p.name === name && p.data === sqe.addrBig, false);
  if (!found) return -ENOENT;
  if (!(sqe.opFlags & (TIMEOUT_UPDATE | LINK_TIMEOUT_UPDATE))) {
    found.cancelled = true;
    ring.later(() => found.cancel());
    return 0;
  }
  const { time } = r.plan as TimePlan;
  const plan = found.plan as TimePlan & { arm?: () => void };
  plan.time = time;
  plan.flags = (plan.flags & ~(TIMEOUT_ABS | CLOCKS)) | (sqe.opFlags & (TIMEOUT_ABS | CLOCKS));
  if (linked) {
    plan.arm?.();
  } else {
    plan.deadline = readLimit(found);
    found.changed.wakeAll();
  }
  return 0;
}

// ---- giving up

const CANCEL_ALL = 1;
const CANCEL_FD = 2;
const CANCEL_ANY = 4;
const CANCEL_FD_FIXED = 8;
const CANCEL_USERDATA = 0x10;
const CANCEL_OP = 0x20;
export const CANCEL_FLAGS = 0x3f;

/** Which requests the fields of a cancellation mean. `file` is only asked for when it matters. */
export function cancelling(ring: Ring, flags: number, data: bigint, op: number, file: () => OpenFile): { match: Match; all: boolean } {
  const wanted = flags & CANCEL_FD ? file() : null;
  const byData = (flags & CANCEL_USERDATA) !== 0 || !(flags & (CANCEL_FD | CANCEL_OP | CANCEL_ANY));
  return {
    match: (p) => (flags & CANCEL_ANY) !== 0 || ((!wanted || p.file === wanted) && (!byData || p.data === data) && (!(flags & CANCEL_OP) || p.sqe.op === op)),
    all: (flags & (CANCEL_ALL | CANCEL_ANY)) !== 0,
  };
}
function runCancel(r: Request): number {
  const { sqe, ring } = r;
  const flags = sqe.opFlags;
  const { match, all } = cancelling(ring, flags, sqe.addrBig, sqe.len, () => {
    r.file = ring.fileOf(r, sqe.fd, (flags & CANCEL_FD_FIXED) !== 0 || (sqe.flags & SQE_FIXED_FILE) !== 0);
    return r.file;
  });
  const n = ring.cancel((p) => p !== r && match(p), all);
  return all ? n : n > 0 ? 0 : -ENOENT;
}

// ---- rings talking to each other

const MSG_DATA = 0;
const MSG_SEND_FD = 1;
const MSG_RING_CQE_SKIP = 1;
const MSG_RING_FLAGS_PASS = 2;

export function tellRing(r: { sqe: Request['sqe']; ring: Ring | null }, target: OpenFile | null, use: (index: number) => OpenFile): number {
  const { sqe } = r;
  if (!(target instanceof UringFile)) return -EBADFD;
  const { ring } = target;
  if (!ring.enabled) return -EBADFD;
  if (sqe.addr === MSG_DATA) {
    if (sqe.opFlags & MSG_RING_CQE_SKIP || sqe.addr3 !== 0 || (!(sqe.opFlags & MSG_RING_FLAGS_PASS) && sqe.spliceFd !== 0)) return -EINVAL;
    ring.post(sqe.offBig, sqe.len | 0, sqe.opFlags & MSG_RING_FLAGS_PASS ? sqe.spliceFd >>> 0 : 0);
    return 0;
  }
  if (sqe.addr !== MSG_SEND_FD || sqe.opFlags & MSG_RING_FLAGS_PASS || sqe.len !== 0) return -EINVAL;
  if (ring === r.ring) return -EINVAL;
  const at = ring.install(use(sqe.addr3).hold(), sqe.spliceFd >>> 0);
  if (!(sqe.opFlags & MSG_RING_CQE_SKIP)) ring.post(sqe.offBig, at);
  return at;
}

// ---- commands for sockets

const SIOCINQ = 0x541b;
const SIOCOUTQ = 0x5411;
const [SOCKET_INQ, SOCKET_OUTQ, SOCKET_GETSOCKOPT, SOCKET_SETSOCKOPT] = [0, 1, 2, 3];
function socketCommand(r: Request): number {
  const { sqe } = r;
  if (!(r.file instanceof Socket)) return -EOPNOTSUPP;
  const s = r.file;
  switch (sqe.commandOp) {
    case SOCKET_INQ:
    case SOCKET_OUTQ: {
      const at = r.mem.own(new Uint8Array(4));
      const n = call(r, 'ioctl', FILE, sqe.commandOp === SOCKET_INQ ? SIOCINQ : SIOCOUTQ, at) as number;
      return n < 0 ? n : r.mem.readI32(at);
    }
    case SOCKET_GETSOCKOPT: {
      if (sqe.level !== 1) return -EOPNOTSUPP;
      const length = r.mem.own(new StructWriter(4).u32(sqe.spliceFd).bytes);
      const n = call(r, 'getsockopt', FILE, sqe.level, sqe.optname, sqe.addr3, length) as number;
      return n < 0 ? n : r.mem.readI32(length);
    }
    case SOCKET_SETSOCKOPT:
      s.setOption(r.task, sqe.level, sqe.optname, new OptionInput(r.mem, sqe.addr3, sqe.spliceFd));
      return 0;
    default:
      return -EOPNOTSUPP;
  }
}

// ---- the table

/** A plain system call without a file of its own. */
const plain = (run: Op['run'], check?: Op['check']): Op => ({ run, check });
const onFile = (run: Op['run'], check?: Op['check']): Op => ({ run, check, file: true });

const NOP_INJECT_RESULT = 1;
const NOP_FILE = 2;
const NOP_FIXED_FILE = 4;
const NOP_FIXED_BUFFER = 8;
const NOP_TW = 0x10;
const NOP_CQE32 = 0x20;
const FSYNC_DATASYNC = 1;
const FIXED_FD_NO_CLOEXEC = 1;
const O_CLOEXEC = 0x80000;

function runNop(r: Request): number {
  const { sqe } = r;
  const flags = sqe.opFlags;
  if (flags & NOP_FILE) r.file = r.ring.fileOf(r, sqe.fd, (flags & NOP_FIXED_FILE) !== 0);
  if (flags & NOP_FIXED_BUFFER && !r.ring.bufferOf(r, sqe.bufIndex)) return -EFAULT;
  if (flags & NOP_CQE32) r.extra = [sqe.offBig, sqe.addrBig];
  return flags & NOP_INJECT_RESULT ? sqe.len | 0 : 0;
}

/** splice_fd_in, in the table of the ring or of the process. */
function sourceFile(r: Request): void {
  r.otherFile = r.ring.fileOf(r, r.sqe.spliceFd, (r.sqe.opFlags & SPLICE_F_FD_IN_FIXED) !== 0);
}
function offsetArg(r: Request, value: number, big: bigint): number {
  return value === -1 ? 0 : r.mem.own(new StructWriter(8).u64(big).bytes);
}

export const ops: Partial<Record<OpName, Op>> = {
  NOP: {
    run: runNop, ownFile: true,
    check: (r) => {
      const { opFlags } = r.sqe;
      if (opFlags & ~(NOP_INJECT_RESULT | NOP_FILE | NOP_FIXED_FILE | NOP_FIXED_BUFFER | NOP_TW | NOP_CQE32)) fail(EINVAL);
      if (opFlags & NOP_CQE32 && !(r.ring.setup & (SETUP_CQE32 | SETUP_CQE_MIXED))) fail(EINVAL);
    },
  },
  READV: reading('vectored'),
  WRITEV: writing('vectored'),
  READ_FIXED: reading('fixed'),
  WRITE_FIXED: writing('fixed'),
  READ: reading('plain'),
  WRITE: writing('plain'),
  READV_FIXED: reading('fixed vectored'),
  WRITEV_FIXED: writing('fixed vectored'),
  READ_MULTISHOT: {
    file: true, priority: true, select: true, run: readMany,
    check: (r) => {
      if (!selects(r) || r.sqe.addr !== 0 || r.sqe.len !== 0) fail(EINVAL);
    },
  },
  FSYNC: onFile(
    (r) => call(r, r.sqe.opFlags & FSYNC_DATASYNC ? 'fdatasync' : 'fsync', FILE),
    (r) => {
      const { sqe } = r;
      unused(sqe.addr, sqe.bufIndex, sqe.spliceFd, sqe.opFlags & ~FSYNC_DATASYNC);
      if (sqe.off < 0) fail(EINVAL);
    },
  ),
  SYNC_FILE_RANGE: onFile((r) => call(r, 'sync_file_range', FILE, r.sqe.off, r.sqe.len, r.sqe.opFlags), (r) => unused(r.sqe.addr, r.sqe.bufIndex, r.sqe.spliceFd)),
  FALLOCATE: onFile((r) => call(r, 'fallocate', FILE, r.sqe.len, r.sqe.off, r.sqe.addr), (r) => unused(r.sqe.bufIndex, r.sqe.opFlags, r.sqe.spliceFd)),
  FTRUNCATE: onFile((r) => call(r, 'ftruncate', FILE, r.sqe.off), (r) => unused(r.sqe.opFlags, r.sqe.addr, r.sqe.len, r.sqe.bufIndex, r.sqe.spliceFd, r.sqe.addr3)),
  FADVISE: onFile((r) => call(r, 'fadvise64', FILE, r.sqe.off, r.sqe.addr || r.sqe.len, r.sqe.opFlags), (r) => unused(r.sqe.bufIndex, r.sqe.spliceFd)),
  MADVISE: plain((r) => call(r, 'madvise', r.sqe.addr, r.sqe.off || r.sqe.len, r.sqe.opFlags), (r) => unused(r.sqe.bufIndex, r.sqe.spliceFd)),

  POLL_ADD: onFile(runPoll, (r) => {
    const { sqe } = r;
    unused(sqe.bufIndex, sqe.off, sqe.addr);
    if (sqe.len & ~(POLL_ADD_MULTI | POLL_ADD_LEVEL)) fail(EINVAL);
    if (sqe.len & POLL_ADD_MULTI && sqe.flags & SQE_CQE_SKIP_SUCCESS) fail(EINVAL);
    r.plan = { events: sqe.opFlags, many: (sqe.len & POLL_ADD_MULTI) !== 0, updated: false } satisfies PollPlan;
  }),
  POLL_REMOVE: plain(removePoll, (r) => {
    const { sqe } = r;
    unused(sqe.bufIndex, sqe.spliceFd);
    if (sqe.len & ~(POLL_ADD_MULTI | POLL_UPDATE_EVENTS | POLL_UPDATE_USER_DATA)) fail(EINVAL);
    if (sqe.len === POLL_ADD_MULTI) fail(EINVAL);
    if (!(sqe.len & POLL_UPDATE_USER_DATA) && sqe.off !== 0) fail(EINVAL);
    if (!(sqe.len & POLL_UPDATE_EVENTS) && sqe.opFlags !== 0) fail(EINVAL);
  }),
  EPOLL_CTL: plain(
    (r) => call(r, 'epoll_ctl', r.sqe.fd, r.sqe.len, r.sqe.off, r.sqe.addr),
    (r) => {
      unused(r.sqe.bufIndex, r.sqe.spliceFd);
      if (r.sqe.len !== 2) r.mem.keep(r.sqe.addr, 16);
    },
  ),
  /** Receives into chosen memory, and no network card here can do that. */
  RECV_ZC: { file: true, priority: true, check: () => fail(EINVAL), run: () => -EINVAL },
  EPOLL_WAIT: onFile((r) => call(r, 'epoll_pwait', FILE, r.sqe.addr, r.sqe.len, -1, 0, 8), (r) => unused(r.sqe.off, r.sqe.opFlags, r.sqe.bufIndex, r.sqe.spliceFd)),

  TIMEOUT: plain(runTimeout, (r) => checkTimeout(r, false)),
  LINK_TIMEOUT: plain(() => -EINVAL, (r) => checkTimeout(r, true)),
  TIMEOUT_REMOVE: plain(changeTimeout, (r) => {
    const { sqe } = r;
    const flags = sqe.opFlags;
    unused(sqe.bufIndex, sqe.len, sqe.spliceFd);
    if (flags & (TIMEOUT_UPDATE | LINK_TIMEOUT_UPDATE)) {
      if (flags & ~(TIMEOUT_UPDATE | LINK_TIMEOUT_UPDATE | TIMEOUT_ABS | CLOCKS) || (flags & CLOCKS) === CLOCKS) fail(EINVAL);
      r.plan = { time: readClock(r.mem, sqe.off), flags, deadline: 0 } satisfies TimePlan;
    } else if (flags !== 0) {
      fail(EINVAL);
    }
  }),
  ASYNC_CANCEL: {
    run: runCancel, ownFile: true,
    check: (r) => {
      unused(r.sqe.off, r.sqe.spliceFd);
      const flags = r.sqe.opFlags;
      if (flags & ~CANCEL_FLAGS || (flags & CANCEL_ANY && flags & (CANCEL_FD | CANCEL_OP))) fail(EINVAL);
      if (!(flags & CANCEL_OP) && r.sqe.len !== 0) fail(EINVAL);
    },
  },

  SEND: { file: true, priority: true, select: true, check: (r) => checkMessage(r, false), run: (r) => runSend(r, false) },
  SENDMSG: { file: true, priority: true, check: (r) => checkMessage(r, false), run: (r) => runSend(r, true) },
  SEND_ZC: sendingFreely(false),
  SENDMSG_ZC: sendingFreely(true),
  RECV: {
    file: true, priority: true, select: true, run: runReceive,
    check: (r) => {
      checkMessage(r, true);
      const { sqe } = r;
      if (sqe.ioprio & RECV_MULTISHOT && (!selects(r) || sqe.opFlags & MSG_WAITALL)) fail(EINVAL);
      if (sqe.ioprio & BUNDLE && !selects(r)) fail(EINVAL);
    },
  },
  RECVMSG: {
    file: true, priority: true, select: true, run: runReceiveMessage,
    check: (r) => {
      checkMessage(r, true);
      if (r.sqe.ioprio & RECV_MULTISHOT && (!selects(r) || r.sqe.opFlags & MSG_WAITALL)) fail(EINVAL);
      if (r.sqe.ioprio & BUNDLE) fail(EINVAL);
    },
  },
  ACCEPT: {
    file: true, priority: true,
    check: (r) => {
      const { sqe } = r;
      unused(sqe.len, sqe.bufIndex);
      if (sqe.ioprio & ~(ACCEPT_MULTISHOT | ACCEPT_DONTWAIT | ACCEPT_POLL_FIRST)) fail(EINVAL);
      if (sqe.opFlags & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) fail(EINVAL);
      newFile(r, (sqe.opFlags & SOCK_CLOEXEC) !== 0);
      if (sqe.ioprio & ACCEPT_MULTISHOT && r.slot !== 0 && r.slot !== FILE_INDEX_ALLOC) fail(EINVAL);
    },
    run: (r) => (r.sqe.ioprio & ACCEPT_MULTISHOT ? acceptMany(r) : acceptOne(r, socketOf(r))),
  },
  CONNECT: onFile(runConnect, (r) => {
    unused(r.sqe.len, r.sqe.bufIndex, r.sqe.opFlags, r.sqe.spliceFd);
    if (r.sqe.off < 0 || r.sqe.off > 128) fail(EINVAL);
    r.mem.keep(r.sqe.addr, r.sqe.off);
  }),
  BIND: onFile((r) => call(r, 'bind', FILE, r.sqe.addr, r.sqe.off), (r) => {
    unused(r.sqe.len, r.sqe.bufIndex, r.sqe.opFlags, r.sqe.spliceFd);
    if (r.sqe.off < 0 || r.sqe.off > 128) fail(EINVAL);
    r.mem.keep(r.sqe.addr, r.sqe.off);
  }),
  LISTEN: onFile((r) => call(r, 'listen', FILE, r.sqe.len), (r) => unused(r.sqe.addr, r.sqe.bufIndex, r.sqe.opFlags, r.sqe.spliceFd, r.sqe.off)),
  SHUTDOWN: onFile((r) => call(r, 'shutdown', FILE, r.sqe.len), (r) => unused(r.sqe.off, r.sqe.addr, r.sqe.opFlags, r.sqe.bufIndex, r.sqe.spliceFd)),
  SOCKET: plain((r) => call(r, 'socket', r.sqe.fd, r.sqe.off, r.sqe.len), (r) => {
    const { sqe } = r;
    unused(sqe.addr, sqe.opFlags, sqe.bufIndex);
    newFile(r, (sqe.off & SOCK_CLOEXEC) !== 0);
  }),
  URING_CMD: onFile(socketCommand, (r) => {
    if (r.sqe.opFlags & ~1) fail(EINVAL);
  }),

  OPENAT: plain((r) => call(r, 'openat', r.sqe.fd, r.sqe.addr, r.sqe.opFlags, r.sqe.len), (r) => {
    unused(r.sqe.bufIndex);
    newFile(r, (r.sqe.opFlags & O_CLOEXEC) !== 0);
    r.mem.keepString(r.sqe.addr);
  }),
  OPENAT2: plain((r) => call(r, 'openat2', r.sqe.fd, r.sqe.addr, r.sqe.off, r.sqe.len), (r) => {
    unused(r.sqe.bufIndex);
    if (r.sqe.len < 24) fail(EINVAL);
    r.mem.keep(r.sqe.off, Math.min(r.sqe.len, 4096));
    newFile(r, (r.mem.readU32(r.sqe.off) & O_CLOEXEC) !== 0);
    r.mem.keepString(r.sqe.addr);
  }),
  CLOSE: plain(
    (r) => {
      const { ring, sqe } = r;
      if (sqe.spliceFd !== 0) {
        if (!ring.files) return -ENXIO;
        const index = (sqe.spliceFd >>> 0) - 1;
        if (index >= ring.files.length) return -EINVAL;
        if (!ring.files[index]) return -EBADF;
        ring.replaceFile(index, null);
        return 0;
      }
      if (r.owner.files.peek(sqe.fd) instanceof UringFile) return -EBADF;
      return call(r, 'close', sqe.fd);
    },
    (r) => {
      unused(r.sqe.off, r.sqe.addr, r.sqe.len, r.sqe.opFlags, r.sqe.bufIndex);
      if (r.sqe.spliceFd !== 0 && r.sqe.fd !== 0) fail(EINVAL);
    },
  ),
  FILES_UPDATE: plain(
    (r) => updateFiles(r.ring, r.task, r.sqe.off >>> 0, r.sqe.addr, 0, r.sqe.len),
    (r) => {
      unused(r.sqe.opFlags, r.sqe.spliceFd);
      if (r.sqe.len === 0) fail(EINVAL);
    },
  ),
  FIXED_FD_INSTALL: {
    file: true,
    check: (r) => {
      unused(r.sqe.off, r.sqe.addr, r.sqe.len, r.sqe.bufIndex, r.sqe.spliceFd, r.sqe.addr3);
      if (!(r.sqe.flags & SQE_FIXED_FILE)) fail(EBADF);
      if (r.sqe.opFlags & ~FIXED_FD_NO_CLOEXEC) fail(EINVAL);
      if (r.sqe.personality !== 0) fail(EPERM);
    },
    run: (r) => r.owner.files.install(r.file!.hold(), !(r.sqe.opFlags & FIXED_FD_NO_CLOEXEC)),
  },
  STATX: plain((r) => call(r, 'statx', r.sqe.fd, r.sqe.addr, r.sqe.opFlags, r.sqe.len, r.sqe.off), (r) => {
    unused(r.sqe.bufIndex, r.sqe.spliceFd);
    if (r.sqe.addr !== 0) r.mem.keepString(r.sqe.addr);
  }),
  RENAMEAT: plain((r) => call(r, 'renameat2', r.sqe.fd, r.sqe.addr, r.sqe.len | 0, r.sqe.off, r.sqe.opFlags), (r) => {
    unused(r.sqe.bufIndex, r.sqe.spliceFd);
    r.mem.keepString(r.sqe.addr);
    r.mem.keepString(r.sqe.off);
  }),
  UNLINKAT: plain((r) => call(r, 'unlinkat', r.sqe.fd, r.sqe.addr, r.sqe.opFlags), (r) => {
    unused(r.sqe.off, r.sqe.len, r.sqe.bufIndex, r.sqe.spliceFd);
    if (r.sqe.opFlags & ~0x200) fail(EINVAL);
    r.mem.keepString(r.sqe.addr);
  }),
  MKDIRAT: plain((r) => call(r, 'mkdirat', r.sqe.fd, r.sqe.addr, r.sqe.len), (r) => {
    unused(r.sqe.off, r.sqe.opFlags, r.sqe.bufIndex, r.sqe.spliceFd);
    r.mem.keepString(r.sqe.addr);
  }),
  SYMLINKAT: plain((r) => call(r, 'symlinkat', r.sqe.addr, r.sqe.fd, r.sqe.off), (r) => {
    unused(r.sqe.len, r.sqe.opFlags, r.sqe.bufIndex, r.sqe.spliceFd);
    r.mem.keepString(r.sqe.addr);
    r.mem.keepString(r.sqe.off);
  }),
  LINKAT: plain((r) => call(r, 'linkat', r.sqe.fd, r.sqe.addr, r.sqe.len | 0, r.sqe.off, r.sqe.opFlags), (r) => {
    unused(r.sqe.bufIndex, r.sqe.spliceFd);
    r.mem.keepString(r.sqe.addr);
    r.mem.keepString(r.sqe.off);
  }),
  SETXATTR: plain((r) => call(r, 'setxattr', r.sqe.addr3, r.sqe.addr, r.sqe.off, r.sqe.len, r.sqe.opFlags), (r) => keepAttribute(r, true, true)),
  GETXATTR: plain((r) => call(r, 'getxattr', r.sqe.addr3, r.sqe.addr, r.sqe.off, r.sqe.len), (r) => keepAttribute(r, true, false)),
  FSETXATTR: onFile((r) => call(r, 'fsetxattr', FILE, r.sqe.addr, r.sqe.off, r.sqe.len, r.sqe.opFlags), (r) => keepAttribute(r, false, true)),
  FGETXATTR: onFile((r) => call(r, 'fgetxattr', FILE, r.sqe.addr, r.sqe.off, r.sqe.len), (r) => keepAttribute(r, false, false)),

  SPLICE: onFile(
    (r) => {
      const { sqe } = r;
      sourceFile(r);
      r.wanted = sqe.len;
      return call(r, 'splice', OTHER_FILE, offsetArg(r, sqe.addr, sqe.addrBig), FILE, offsetArg(r, sqe.off, sqe.offBig), sqe.len, sqe.opFlags & ~SPLICE_F_FD_IN_FIXED);
    },
    (r) => {
      if (r.sqe.opFlags & ~(15 | SPLICE_F_FD_IN_FIXED)) fail(EINVAL);
    },
  ),
  TEE: onFile(
    (r) => {
      sourceFile(r);
      r.wanted = r.sqe.len;
      return call(r, 'tee', OTHER_FILE, FILE, r.sqe.len, r.sqe.opFlags & ~SPLICE_F_FD_IN_FIXED);
    },
    (r) => {
      unused(r.sqe.addr, r.sqe.off);
      if (r.sqe.opFlags & ~(15 | SPLICE_F_FD_IN_FIXED)) fail(EINVAL);
    },
  ),
  PIPE: plain((r) => call(r, 'pipe2', r.sqe.addr, r.sqe.opFlags), (r) => {
    unused(r.sqe.fd, r.sqe.off, r.sqe.addr3);
    r.tellsPlace = true;
    newFile(r, (r.sqe.opFlags & O_CLOEXEC) !== 0);
  }),

  PROVIDE_BUFFERS: plain(
    (r) => {
      const { sqe, ring } = r;
      let group = ring.groups.get(sqe.bufIndex);
      if (!group) ring.groups.set(sqe.bufIndex, (group = new BufferList()));
      if (!(group instanceof BufferList)) return -EINVAL;
      group.add(sqe.addr, sqe.len, sqe.fd, sqe.off);
      return 0;
    },
    (r) => {
      const { sqe } = r;
      unused(sqe.opFlags, sqe.spliceFd);
      if (sqe.fd <= 0 || sqe.fd > 65536) fail(7);
      if (sqe.len === 0) fail(EINVAL);
      if (sqe.off > 65535) fail(7);
      if (sqe.off + sqe.fd > 65536) fail(EINVAL);
      if (sqe.addr < 0 || sqe.addr + sqe.len * sqe.fd > 2 ** 38) fail(EFAULT);
    },
  ),
  REMOVE_BUFFERS: plain(
    (r) => {
      const group = r.ring.groups.get(r.sqe.bufIndex);
      if (!group) return -ENOENT;
      return group instanceof BufferList ? group.remove(r.sqe.fd) : -EINVAL;
    },
    (r) => {
      unused(r.sqe.opFlags, r.sqe.addr, r.sqe.len, r.sqe.off, r.sqe.spliceFd);
      if (r.sqe.fd <= 0 || r.sqe.fd > 65536) fail(EINVAL);
    },
  ),

  MSG_RING: onFile(
    (r) => tellRing(r, r.file, (index) => {
      const node = r.ring.files?.[index];
      return node ? r.use(node) : fail(EBADF);
    }),
    (r) => {
      unused(r.sqe.bufIndex, r.sqe.personality);
      if (r.sqe.opFlags & ~(MSG_RING_CQE_SKIP | MSG_RING_FLAGS_PASS)) fail(EINVAL);
    },
  ),
  WAITID: {
    run: (r) => call(r, 'waitid', r.sqe.len, r.sqe.fd, r.sqe.off, r.sqe.spliceFd, 0), ends: true,
    check: (r) => unused(r.sqe.addr, r.sqe.bufIndex, r.sqe.addr3, r.sqe.opFlags),
  },
  FUTEX_WAIT: { run: (r) => call(r, 'futex_wait', r.sqe.addr, r.sqe.off, r.sqe.addr3, r.sqe.fd, 0, 0), check: checkFutex, ends: true },
  FUTEX_WAKE: plain((r) => call(r, 'futex_wake', r.sqe.addr, r.sqe.addr3, r.sqe.off, r.sqe.fd), checkFutex),
  FUTEX_WAITV: {
    run: (r) => call(r, 'futex_waitv', r.sqe.addr, r.sqe.len, 0, 0, 0), ends: true,
    check: (r) => {
      unused(r.sqe.fd, r.sqe.bufIndex, r.sqe.spliceFd, r.sqe.off, r.sqe.opFlags, r.sqe.addr3);
      if (r.sqe.len === 0 || r.sqe.len > 128) fail(EINVAL);
      r.mem.keep(r.sqe.addr, r.sqe.len * 24);
    },
  },
};

function checkFutex(r: Request): void {
  const { sqe } = r;
  unused(sqe.len, sqe.opFlags, sqe.bufIndex, sqe.spliceFd);
  if ((sqe.fd & ~0x83) !== 0 || (sqe.fd & 3) !== 2) fail(EINVAL);
}
function keepAttribute(r: Request, byPath: boolean, sets: boolean): void {
  const { sqe, mem } = r;
  if (!sets && sqe.opFlags !== 0) fail(EINVAL);
  mem.keepString(sqe.addr, 256);
  if (byPath) mem.keepString(sqe.addr3);
  if (sets && sqe.len > 65536) fail(7);
  if (sets && sqe.off !== 0) mem.keep(sqe.off, sqe.len);
}

export const isSupported = (op: number): boolean => ops[OPS[op]!] !== undefined;
