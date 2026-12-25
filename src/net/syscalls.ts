/** The socket system calls, with the structure layouts of 64-bit Linux. */
import type { TaskContext } from '../kernel/context.ts';
import { EAGAIN, EINVAL, EMSGSIZE, ENOBUFS, ENOTSOCK, Errno, fail } from '../kernel/errno.ts';
import { UserBuf } from '../kernel/iobuf.ts';
import type { IoVec } from '../kernel/iobuf.ts';
import type { SyscallTable } from '../kernel/syscall.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import { isBlocking, settle } from '../kernel/wait.ts';
import { O_NONBLOCK } from '../fs/vfs.ts';
import { PageNeeded } from '../mm/watch.ts';
import { writeControls } from './cmsg.ts';
import {
  MSG_CMSG_CLOEXEC, MSG_DONTWAIT, MSG_ERRQUEUE, MSG_WAITFORONE, SO_ATTACH_FILTER, SOCK_CLOEXEC, SOCK_NONBLOCK, SOL_SOCKET,
} from './constants.ts';
import { openPair, openSocket } from './families.ts';
import { deviceIoctl } from './ioctl.ts';
import { OptionInput } from './sockopt.ts';
import { dropControls, Message, setNetworkIoctl, Socket } from './socket.ts';

setNetworkIoctl(deviceIoctl);

const TYPE_MASK = 0xf;
/** sizeof(struct sockaddr_storage) */
const MAX_NAME = 128;
const MAX_VECS = 1024;
const MSGHDR = 56;
const MMSGHDR = 64;
/** Longest transfer of one call, as for write(2). */
const MAX_TRANSFER = 0x7ffff000;

function socketAt(task: TaskContext, fd: number): Socket {
  const file = task.files.get(fd | 0);
  return file instanceof Socket ? file : fail(ENOTSOCK);
}

/** Keeps the socket open while the caller sleeps, even if another thread closes it. */
function guard(s: Socket, result: Maybe<number>): Maybe<number> {
  return isBlocking(result) ? guarded(s, result) : result;
}
function* guarded(s: Socket, result: Blocking<number>): Blocking<number> {
  s.hold();
  try {
    return yield* result;
  } finally {
    s.drop();
  }
}

export function readName(task: TaskContext, addr: number, length: number): Uint8Array {
  length |= 0;
  if (length < 0 || length > MAX_NAME) fail(EINVAL);
  return length === 0 ? new Uint8Array(0) : task.mem.read(addr, length);
}
/** Write an address the way getsockname(2) does it: cut to the space there is, with the true length. */
function writeName(task: TaskContext, addr: number, lengthAt: number, name: Uint8Array | null): void {
  const room = task.mem.readI32(lengthAt);
  if (room < 0) fail(EINVAL);
  const n = name?.length ?? 0;
  if (n > 0 && room > 0) task.mem.write(addr, name!.subarray(0, Math.min(room, n)));
  task.mem.writeU32(lengthAt, n);
}

const typeFlags = (type: number): number => (type & ~TYPE_MASK & ~(SOCK_NONBLOCK | SOCK_CLOEXEC) ? fail(EINVAL) : type);

function install(task: TaskContext, s: Socket, flags: number): number {
  if (flags & SOCK_NONBLOCK) s.flags |= O_NONBLOCK;
  return task.files.install(s, (flags & SOCK_CLOEXEC) !== 0);
}

// ---- messages

interface Header {
  name: number;
  nameLength: number;
  vecs: IoVec[];
  control: number;
  controlLength: number;
}

function readHeader(task: TaskContext, at: number): Header {
  const { mem } = task;
  const name = mem.readU64(at);
  const nameLength = mem.readI32(at + 8);
  const iov = mem.readU64(at + 16);
  const count = mem.readU64(at + 24);
  const control = mem.readU64(at + 32);
  const controlLength = mem.readU64(at + 40);
  if (name !== 0 && nameLength < 0) fail(EINVAL);
  if (count > MAX_VECS) fail(EMSGSIZE);
  const vecs: IoVec[] = [];
  let left = MAX_TRANSFER;
  for (let i = 0; i < count; i++) {
    const addr = mem.readU64(iov + i * 16);
    const length = mem.readI64(iov + i * 16 + 8);
    if (length < 0) fail(EINVAL);
    vecs.push({ addr, length: Math.min(length, left) });
    left -= Math.min(length, left);
  }
  return { name, nameLength, vecs, control, controlLength };
}

export function sendMessage(task: TaskContext, s: Socket, at: number, flags: number, nonBlocking = s.nonBlocking): Maybe<number> {
  const h = readHeader(task, at);
  const m = new Message(new UserBuf(task.mem, h.vecs), flags, nonBlocking);
  if (h.name !== 0 && h.nameLength > 0) m.name = readName(task, h.name, Math.min(h.nameLength, MAX_NAME));
  if (h.controlLength > 0) {
    if (h.controlLength > s.ns.sysctl.optmem_max) fail(ENOBUFS);
    m.control = task.mem.read(h.control, h.controlLength);
  }
  return s.send(task, m);
}

export function receiveMessage(task: TaskContext, s: Socket, at: number, flags: number, nonBlocking = s.nonBlocking): Maybe<number> {
  const h = readHeader(task, at);
  const m = new Message(new UserBuf(task.mem, h.vecs), flags, nonBlocking);
  m.wantsName = h.name !== 0;
  m.wantsControl = true;
  const result = s.receive(task, m);
  if (isBlocking(result)) return finishLater(task, m, h, at, result);
  return finish(task, m, h, at, result);
}
function* finishLater(task: TaskContext, m: Message, h: Header, at: number, result: Blocking<number>): Blocking<number> {
  return finish(task, m, h, at, yield* result);
}
/** Store what recvmsg returns besides the data. */
function finish(task: TaskContext, m: Message, h: Header, at: number, result: number): number {
  if (result < 0) return result;
  const { mem } = task;
  try {
    if (h.name !== 0) {
      const name = m.name ?? new Uint8Array(0);
      if (name.length > 0) mem.write(h.name, name.subarray(0, Math.min(h.nameLength, name.length)));
      mem.writeU32(at + 8, name.length);
    }
    const used = m.controls.length > 0 ? writeControls(task, m, h.control, h.control === 0 ? 0 : h.controlLength) : 0;
    m.controls = [];
    mem.writeU64(at + 40, used);
    // The program sees MSG_CMSG_CLOEXEC again, as it always has.
    mem.writeU32(at + 48, m.result | (m.flags & MSG_CMSG_CLOEXEC));
  } catch (e) {
    dropControls(m);
    throw e;
  }
  return result;
}

/** Several messages in one call. What went well is reported, an error only when nothing did. */
function* sendMany(task: TaskContext, s: Socket, at: number, count: number, flags: number): Blocking<number> {
  let done = 0;
  while (done < count) {
    let n: number;
    try {
      n = yield* settle(sendMessage(task, s, at + done * MMSGHDR, flags));
      if (n >= 0) task.mem.writeU32(at + done * MMSGHDR + MSGHDR, n);
    } catch (e) {
      n = failure(e, done);
    }
    if (n < 0) return done > 0 ? done : n;
    done++;
  }
  return done;
}
/** The error of one message out of many, of which `done` went well. */
function failure(e: unknown, done: number): number {
  if (e instanceof Errno) return -e.errno;
  // The call would start again and forget what it did. Better leave the rest to the next call.
  if (e instanceof PageNeeded && done > 0) return -EAGAIN;
  throw e;
}

function* receiveMany(task: TaskContext, s: Socket, at: number, count: number, flags: number, timeout: number): Blocking<number> {
  const { mem, kernel } = task;
  let deadline = Infinity;
  if (timeout !== 0) {
    const seconds = mem.readI64(timeout);
    const nanos = mem.readI64(timeout + 8);
    if (seconds < 0 || nanos < 0 || nanos >= 1e9) fail(EINVAL);
    deadline = kernel.now() + seconds * 1e9 + nanos;
  }
  // An error that struck earlier comes first.
  if (!(flags & MSG_ERRQUEUE) && s.pendingError) return -s.takeError();
  let done = 0;
  while (done < count) {
    let n: number;
    try {
      n = yield* settle(receiveMessage(task, s, at + done * MMSGHDR, flags & ~MSG_WAITFORONE));
      if (n >= 0) mem.writeU32(at + done * MMSGHDR + MSGHDR, n);
    } catch (e) {
      n = failure(e, done);
    }
    if (n < 0) {
      if (done === 0) return n;
      // Tell about the error next time.
      if (n !== -EAGAIN && n > -500) s.pendingError = -n;
      break;
    }
    done++;
    if (flags & MSG_WAITFORONE) flags |= MSG_DONTWAIT;
    // The timeout is only looked at after a message arrived, see BUGS in recvmmsg(2).
    if (kernel.now() >= deadline) break;
  }
  if (timeout !== 0) {
    const left = Math.max(0, deadline - kernel.now());
    mem.writeU64(timeout, Math.floor(left / 1e9));
    mem.writeU64(timeout + 8, left % 1e9);
  }
  return done;
}

// ---- calls

/** A page that user space has to fill in first makes the whole call start again. Nothing may be lost then. */
function expectLength(task: TaskContext, addr: number, lengthAt: number): void {
  if (addr !== 0) task.mem.expect(lengthAt, 4);
}

function accept(task: TaskContext, fd: number, addr: number, lengthAt: number, flags: number): Maybe<number> {
  task.files.get(fd | 0);
  if (flags & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) fail(EINVAL);
  // Without a place for it the connection stays in the queue.
  task.files.reserve();
  const s = socketAt(task, fd);
  return acceptOn(task, s, addr, lengthAt, flags, s.nonBlocking);
}
export function acceptOn(task: TaskContext, s: Socket, addr: number, lengthAt: number, flags: number, nonBlocking: boolean): Maybe<number> {
  expectLength(task, addr, lengthAt);
  const result = s.accept(task, nonBlocking);
  if (isBlocking(result)) return guard(s, task.files.installLater(acceptLater(task, result, addr, lengthAt, flags), (flags & SOCK_CLOEXEC) !== 0));
  return typeof result === 'number' ? result : install(task, adopt(task, result, addr, lengthAt), flags);
}
function* acceptLater(task: TaskContext, result: Blocking<Socket | number>, addr: number, lengthAt: number, flags: number): Blocking<Socket | number> {
  const s = yield* result;
  if (typeof s === 'number') return s;
  if (flags & SOCK_NONBLOCK) s.flags |= O_NONBLOCK;
  return adopt(task, s, addr, lengthAt);
}
function adopt(task: TaskContext, s: Socket, addr: number, lengthAt: number): Socket {
  try {
    if (addr !== 0) writeName(task, addr, lengthAt, s.acceptedFrom());
  } catch (e) {
    s.drop();
    throw e;
  }
  return s;
}

function receiveFrom(task: TaskContext, m: Message, addr: number, lengthAt: number, result: number): number {
  if (m.controls.length > 0) dropControls(m);
  if (result >= 0 && addr !== 0) writeName(task, addr, lengthAt, m.name);
  return result;
}
function* receiveFromLater(task: TaskContext, m: Message, addr: number, lengthAt: number, result: Blocking<number>): Blocking<number> {
  return receiveFrom(task, m, addr, lengthAt, yield* result);
}

export const socketSyscalls: SyscallTable = {
  socket(task, family, type, protocol) {
    typeFlags(type | 0);
    return install(task, openSocket(task, family | 0, type & TYPE_MASK, protocol | 0), type);
  },
  socketpair(task, family, type, protocol, out) {
    typeFlags(type | 0);
    // The numbers are known, and told, before anybody asks whether such sockets exist.
    const first = task.files.reserve();
    const second = task.files.reserve(first + 1);
    task.mem.writeU32(out, first);
    task.mem.writeU32(out + 4, second);
    for (const s of openPair(task, family | 0, type & TYPE_MASK, protocol | 0)) install(task, s, type);
    return 0;
  },
  bind(task, fd, addr, length) {
    const s = socketAt(task, fd);
    s.bind(task, readName(task, addr, length));
    return 0;
  },
  listen(task, fd, backlog) {
    socketAt(task, fd).listen(task, backlog | 0);
    return 0;
  },
  accept: (task, fd, addr, length) => accept(task, fd, addr, length, 0),
  accept4: (task, fd, addr, length, flags) => accept(task, fd, addr, length, flags | 0),
  connect(task, fd, addr, length) {
    const s = socketAt(task, fd);
    return guard(s, s.connect(task, readName(task, addr, length), s.nonBlocking));
  },
  getsockname(task, fd, addr, length) {
    writeName(task, addr, length, socketAt(task, fd).address(false));
    return 0;
  },
  getpeername(task, fd, addr, length) {
    writeName(task, addr, length, socketAt(task, fd).address(true));
    return 0;
  },
  sendto(task, fd, buf, length, flags, addr, addrLength) {
    const s = socketAt(task, fd);
    const m = new Message(UserBuf.of(task.mem, buf, Math.min(length < 0 ? MAX_TRANSFER : length, MAX_TRANSFER)), flags | 0, s.nonBlocking);
    if (addr !== 0) m.name = readName(task, addr, addrLength);
    return guard(s, s.send(task, m));
  },
  recvfrom(task, fd, buf, length, flags, addr, addrLength) {
    const s = socketAt(task, fd);
    const m = new Message(UserBuf.of(task.mem, buf, Math.min(length < 0 ? MAX_TRANSFER : length, MAX_TRANSFER)), flags | 0, s.nonBlocking);
    m.wantsName = addr !== 0;
    expectLength(task, addr, addrLength);
    const result = s.receive(task, m);
    if (isBlocking(result)) return guard(s, receiveFromLater(task, m, addr, addrLength, result));
    return receiveFrom(task, m, addr, addrLength, result);
  },
  sendmsg(task, fd, at, flags) {
    const s = socketAt(task, fd);
    return guard(s, sendMessage(task, s, at, flags | 0));
  },
  recvmsg(task, fd, at, flags) {
    const s = socketAt(task, fd);
    return guard(s, receiveMessage(task, s, at, flags | 0));
  },
  sendmmsg(task, fd, at, count, flags) {
    const s = socketAt(task, fd);
    return guard(s, sendMany(task, s, at, Math.min(count >>> 0, MAX_VECS), flags | 0));
  },
  recvmmsg(task, fd, at, count, flags, timeout) {
    const s = socketAt(task, fd);
    return guard(s, receiveMany(task, s, at, Math.min(count >>> 0, MAX_VECS), flags | 0, timeout));
  },
  setsockopt(task, fd, level, name, value, length) {
    const s = socketAt(task, fd);
    if ((length | 0) < 0) fail(EINVAL);
    s.setOption(task, level | 0, name | 0, new OptionInput(task.mem, value, length | 0));
    return 0;
  },
  getsockopt(task, fd, level, name, value, lengthAt) {
    const s = socketAt(task, fd);
    const { mem } = task;
    const length = mem.readI32(lengthAt);
    if (length < 0) fail(EINVAL);
    const input = new OptionInput(mem, value, length);
    // SO_GET_FILTER counts instructions instead of bytes.
    const filter = (level | 0) === SOL_SOCKET && (name | 0) === SO_ATTACH_FILTER;
    let v = s.getOption(task, level | 0, name | 0, filter ? length * 8 : length, input);
    if (typeof v === 'number') {
      const b = new Uint8Array(4);
      new DataView(b.buffer).setInt32(0, v, true);
      v = b;
    }
    if (filter) {
      if (length > 0 && length * 8 < v.length) fail(EINVAL);
      if (length > 0) mem.write(value, v);
      mem.writeU32(lengthAt, v.length / 8);
      return 0;
    }
    const n = Math.min(length, v.length);
    if (n > 0) mem.write(value, v.subarray(0, n));
    mem.writeU32(lengthAt, n);
    return 0;
  },
  shutdown(task, fd, how) {
    const s = socketAt(task, fd);
    if ((how | 0) < 0 || (how | 0) > 2) fail(EINVAL);
    s.shutdown(how | 0);
    return 0;
  },
};
