/** POSIX message queues, see mq_overview(7). A queue is a file in a filesystem that every IPC namespace has one of. */
import type { FileSystemType, Inode, OpenFile, Owner, Path } from '../../fs/vfs.ts';
import { isReg, O_ACCMODE, O_CREAT, O_EXCL, O_NONBLOCK, O_RDONLY, O_WRONLY, S_IFREG, S_ISVTX } from '../../fs/vfs.ts';
import { mayRemove, permitted } from '../../fs/walk.ts';
import { TextFile, VirtualDir, VirtualFs, VirtualInode } from '../../fs/virtual.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { Heap } from '../../lib/heap.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { NetlinkSocket } from '../../net/netlink/socket.ts';
import { CAP_SYS_RESOURCE } from '../cred.ts';
import {
  EACCES, EAGAIN, EBADF, EBUSY, EEXIST, EINTR, EINVAL, EMFILE, EMSGSIZE, ENAMETOOLONG, ENOENT, ENOSPC, EPERM, ETIMEDOUT, fail,
} from '../errno.ts';
import type { Kernel } from '../kernel.ts';
import { RLIMIT_MSGQUEUE } from '../limits.ts';
import type { Process, Task } from '../task.ts';
import { SI_MESGQ } from '../signals.ts';
import { pathArg, readTime } from '../sys/common.ts';
import type { Table } from '../sys/common.ts';
import { POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, WaitQueue } from '../wait.ts';
import type { Blocking, Maybe, WakeReason } from '../wait.ts';
import type { IpcNamespace } from './namespace.ts';

const HARD_MSGMAX = 65536;
const HARD_MSGSIZEMAX = 16777216;
const PRIORITIES = 32768;
/** What getrlimit(2) counts for a message besides its content, twice: once per message and once per priority. */
const OVERHEAD = 48;
const SIGEV_SIGNAL = 0;
const SIGEV_NONE = 1;
const SIGEV_THREAD = 2;
const COOKIE_LENGTH = 32;
/** Last byte of the cookie that the C library gets back. */
const COOKIE_ARRIVED = 1;
const COOKIE_REMOVED = 2;

interface Message {
  heapIndex: number;
  order: number;
  priority: number;
  data: Uint8Array;
}
interface Attributes {
  maxMessages: number;
  messageSize: number;
}
interface Notice {
  process: Process;
  how: number;
  signo: number;
  value: bigint;
  socket: NetlinkSocket | null;
  cookie: Uint8Array | null;
}
interface Waiting {
  task: Task;
  queue: WaitQueue;
  /** For a sender what it wants to add, for a receiver what it got. */
  message: Message | null;
  done: boolean;
}

/** Highest real-time priority first, then who came first. */
function next(list: Waiting[]): Waiting | undefined {
  let best = 0;
  list.forEach((w, i) => {
    if (w.task.rtPriority > list[best]!.task.rtPriority) best = i;
  });
  return list.splice(best, 1)[0];
}

export class QueueInode extends VirtualInode {
  declare readonly sb: MqFs;
  readonly name: ByteString;
  readonly limits: Attributes;
  /** Charged to this user until the queue is gone. */
  readonly payer: number;
  readonly cost: number;
  /** Highest priority first, older before newer. */
  readonly messages = new Heap<Message>((a, b) => a.priority === b.priority ? a.order < b.order : a.priority > b.priority);
  private nextOrder = 0;
  bytes = 0;
  notice: Notice | null = null;
  readonly senders: Waiting[] = [];
  readonly receivers: Waiting[] = [];
  readonly ready = new WaitQueue();

  constructor(sb: MqFs, name: ByteString, mode: number, owner: Owner, attributes: Attributes, payer: number, cost: number) {
    super(sb, S_IFREG | mode);
    this.name = name;
    this.limits = attributes;
    this.payer = payer;
    this.cost = cost;
    this.uid = owner.uid;
    this.gid = owner.gid;
    this.size = 80;
    this.atime = this.mtime = this.ctime = this.btime = sb.kernel.realtime();
  }
  override alive(): boolean {
    return this.nlink > 0;
  }
  override open(_task: Task, path: Path, flags: number): OpenFile {
    return new QueueFile(this, path, flags);
  }
  get full(): boolean {
    return this.messages.size >= this.limits.maxMessages;
  }

  private insert(m: Message): void {
    // A blocked sender joins its priority only when there is room.
    if (this.messages.size === 0) this.nextOrder = 0;
    m.order = this.nextOrder++;
    this.messages.push(m);
    this.bytes += m.data.length;
  }
  /** Add a message when there is room for it. */
  put(from: Task, m: Message): void {
    const receiver = next(this.receivers);
    this.mtime = this.ctime = this.sb.kernel.realtime();
    if (receiver) {
      receiver.message = m;
      receiver.done = true;
      receiver.queue.wakeAll();
      return;
    }
    this.insert(m);
    if (this.messages.size === 1) this.notify(from);
    this.ready.wakeAll(POLLIN | POLLRDNORM);
  }
  take(): Message {
    const m = this.messages.pop()!;
    this.bytes -= m.data.length;
    this.atime = this.ctime = this.sb.kernel.realtime();
    const sender = next(this.senders);
    if (sender) {
      this.insert(sender.message!);
      sender.done = true;
      sender.queue.wakeAll();
    } else {
      this.ready.wakeAll(POLLOUT | POLLWRNORM);
    }
    return m;
  }
  private notify(from: Task): void {
    const n = this.notice;
    if (!n) return;
    this.notice = null;
    if (n.how === SIGEV_SIGNAL && n.signo !== 0) {
      this.sb.kernel.signals.sendToProcess(n.process, { signo: n.signo, code: SI_MESGQ, pid: from.process.pid.global, uid: from.cred.uid, value: n.value });
    } else if (n.how === SIGEV_THREAD) {
      this.answer(n, COOKIE_ARRIVED);
    }
  }
  private answer(n: Notice, what: number): void {
    n.cookie![COOKIE_LENGTH - 1] = what;
    n.socket!.hear(n.cookie!, 0, 0);
    n.socket!.drop();
  }
  forget(process: Process): void {
    const n = this.notice;
    if (n?.process !== process) return;
    this.notice = null;
    if (n.how === SIGEV_THREAD) this.answer(n, COOKIE_REMOVED);
  }
  describe(t: Task): string {
    const n = this.notice;
    const f = (v: number, width: number): string => String(v).padEnd(width);
    return `QSIZE:${f(this.bytes, 10)} NOTIFY:${f(n?.how ?? 0, 5)} SIGNO:${f(n?.how === SIGEV_SIGNAL ? n.signo : 0, 5)} NOTIFY_PID:${f(n?.process.pid.in(t.pidRef.ns) ?? 0, 6)}\n`;
  }
}

export class QueueFile extends TextFile {
  declare readonly inode: QueueInode;
  constructor(inode: QueueInode, path: Path | null, flags: number) {
    super(inode, path as Path, flags, { read: (t) => inode.describe(t), positions: Infinity });
  }
  override get label(): string {
    return `/${this.inode.name}${this.inode.nlink === 0 ? ' (deleted)' : ''}`;
  }
  override write(): number {
    return fail(EINVAL);
  }
  override get pollable(): boolean {
    return true;
  }
  override poll(): number {
    const q = this.inode;
    return (q.messages.size > 0 ? POLLIN | POLLRDNORM : 0) | (q.full ? 0 : POLLOUT | POLLWRNORM);
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.inode.ready];
  }
  /** Any close by the process that asked for a notice takes the request back. */
  override flush(task: Task): void {
    this.inode.forget(task.process);
  }
}

class QueueDir extends VirtualDir {
  declare readonly sb: MqFs;
  constructor(sb: MqFs) {
    super(sb, 0o777 | S_ISVTX);
    this.size = 40;
    this.uid = Math.max(0, sb.ns.userns.uidToHost(0));
    this.gid = Math.max(0, sb.ns.userns.gidToHost(0));
  }
  get count(): number {
    return this.names.size;
  }
  make(t: Task, name: ByteString, mode: number, owner: Owner, wanted: Attributes | null): QueueInode {
    const { ns } = this.sb;
    if (this.count >= ns.mqQueuesMax && !t.capable(CAP_SYS_RESOURCE, this.sb.kernel.initUserns)) fail(ENOSPC);
    const a = wanted ?? { maxMessages: Math.min(ns.mqMsgMax, ns.mqMsgDefault), messageSize: Math.min(ns.mqMsgSizeMax, ns.mqMsgSizeDefault) };
    const cost = a.maxMessages * (a.messageSize + OVERHEAD) + Math.min(a.maxMessages, PRIORITIES) * OVERHEAD;
    const { charged } = this.sb.kernel.messageQueues;
    const { uid } = t.cred;
    const total = (charged.get(uid) ?? 0) + cost;
    if (total > t.limit(RLIMIT_MSGQUEUE)) fail(EMFILE);
    charged.set(uid, total);
    const q = this.add(name, new QueueInode(this.sb, name, mode, owner, a, uid, cost));
    this.size += 20;
    this.mtime = this.ctime = this.sb.kernel.realtime();
    return q;
  }
  override create(name: ByteString, mode: number, owner: Owner): Inode {
    if (!isReg(mode)) fail(EPERM);
    if (this.sb.ns.ended) fail(EACCES);
    return this.make(this.sb.caller, name, mode & 0o7777, owner, null);
  }
  override unlink(name: ByteString, target: Inode): void {
    this.remove(name);
    this.size -= 20;
    this.mtime = this.ctime = target.ctime = this.sb.kernel.realtime();
    target.nlink = 0;
    if (!target.pinned) this.sb.release(target);
  }
}

export class MqFs extends VirtualFs {
  readonly ns: IpcNamespace;
  readonly dir: QueueDir;
  constructor(type: FileSystemType, kernel: Kernel, ns: IpcNamespace) {
    super(type, kernel, 0x19800202);
    this.ns = ns;
    this.dir = new QueueDir(this);
    this.root = this.dir;
  }
  override release(inode: Inode): void {
    if (!(inode instanceof QueueInode) || inode.nlink > 0) return;
    const { charged } = this.kernel.messageQueues;
    const left = (charged.get(inode.payer) ?? 0) - inode.cost;
    if (left > 0) charged.set(inode.payer, left);
    else charged.delete(inode.payer);
  }
}

export class MqFsType implements FileSystemType {
  readonly name = 'mqueue';
  readonly nodev = true;
  readonly userMountable = true;
  /** Bytes per user, for RLIMIT_MSGQUEUE. */
  readonly charged = new Map<number, number>();
  private readonly kernel: Kernel;
  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }
  of(ns: IpcNamespace): MqFs {
    return (ns.queues ??= this.kernel.filesystems.adopt(new MqFs(this, this.kernel, ns))) as MqFs;
  }
  mount(request: { task: unknown }): MqFs {
    return this.of((request.task as Task).ns.ipc);
  }
}

// ---------------------------------------------------------------------------
// System calls
// ---------------------------------------------------------------------------

function nameArg(t: Task, addr: number, reserve = false): ByteString {
  const name = pathArg(t, addr);
  if (name === '') fail(ENOENT);
  // A queue that nobody can have a descriptor for would only be left behind.
  if (reserve) t.files.reserve();
  if (name.includes('/') || name === '.' || name === '..') fail(EACCES);
  if (name.length > 255) fail(ENAMETOOLONG);
  return name;
}

function attributesArg(t: Task, addr: number): Attributes | null {
  if (addr === 0) return null;
  const r = new StructReader(t.mem.read(addr, 64)).skip(8);
  return { maxMessages: r.i64(), messageSize: r.i64() };
}
function checkAttributes(t: Task, a: Attributes): void {
  const { ipc } = t.ns;
  const free = t.capable(CAP_SYS_RESOURCE, t.kernel.initUserns);
  if (a.maxMessages <= 0 || a.messageSize <= 0) fail(EINVAL);
  if (a.maxMessages > (free ? HARD_MSGMAX : ipc.mqMsgMax) || a.messageSize > (free ? HARD_MSGSIZEMAX : ipc.mqMsgSizeMax)) fail(EINVAL);
}

function open(t: Task, nameAt: number, flags: number, mode: number, attrAt: number): number {
  const wanted = attributesArg(t, attrAt);
  const name = nameArg(t, nameAt, true);
  const { dir } = t.kernel.messageQueues.of(t.ns.ipc);
  let q = dir.lookup(name) as QueueInode | null;
  const access = flags & O_ACCMODE;
  if (q) {
    if (flags & O_CREAT && flags & O_EXCL) fail(EEXIST);
    if (access === O_ACCMODE) fail(EINVAL);
    const mask = access === O_RDONLY ? 4 : access === O_WRONLY ? 2 : 6;
    if (!permitted(t, q, mask)) fail(EACCES);
  } else {
    if (!(flags & O_CREAT)) fail(ENOENT);
    if (wanted) checkAttributes(t, wanted);
    q = dir.make(t, name, mode & 0o777 & ~t.fs.umask, { uid: t.cred.fsuid, gid: t.cred.fsgid }, wanted);
  }
  return t.files.install(new QueueFile(q, null, access | (flags & O_NONBLOCK)), true);
}

function unlink(t: Task, nameAt: number): number {
  const name = nameArg(t, nameAt);
  const { dir } = t.kernel.messageQueues.of(t.ns.ipc);
  const q = dir.lookup(name) ?? fail(ENOENT);
  if (!mayRemove(t, dir, q)) fail(EPERM);
  dir.unlink(name, q);
  return 0;
}

const queueArg = (t: Task, fd: number): QueueFile => {
  const file = t.files.get(fd | 0);
  return file instanceof QueueFile ? file : fail(EBADF);
};

/** Point of the monotonic clock for an absolute time of day. */
function untilArg(t: Task, addr: number): number {
  if (addr === 0) return Infinity;
  const left = readTime(t.mem, addr) - t.kernel.realtime();
  return left > 1n << 60n ? Infinity : t.kernel.now() + Math.max(0, Number(left));
}

function* wait(t: Task, list: Waiting[], w: Waiting, deadline: number): Blocking<number> {
  list.push(w);
  let why: WakeReason = deadline <= t.kernel.now() ? 'timeout' : 'event';
  while (!w.done && why === 'event') why = yield* t.sleep(w.queue, { deadline });
  if (w.done) return 0;
  const i = list.indexOf(w);
  if (i >= 0) list.splice(i, 1);
  return why === 'signal' ? -EINTR : -ETIMEDOUT;
}

function send(t: Task, fd: number, at: number, length: number, priority: number, timeout: number): Maybe<number> {
  const deadline = untilArg(t, timeout);
  if (priority >= PRIORITIES) fail(EINVAL);
  const file = queueArg(t, fd);
  if (!file.writable) fail(EBADF);
  const q = file.inode;
  if (length < 0 || length > q.limits.messageSize) fail(EMSGSIZE);
  const message = { priority, data: t.mem.read(at, length), heapIndex: -1, order: 0 };
  if (!q.full) {
    q.put(t, message);
    return 0;
  }
  if (file.nonBlocking) return fail(EAGAIN);
  return wait(t, q.senders, { task: t, queue: new WaitQueue(), message, done: false }, deadline);
}

function receive(t: Task, fd: number, at: number, length: number, priorityAt: number, timeout: number): Maybe<number> {
  const deadline = untilArg(t, timeout);
  const file = queueArg(t, fd);
  if (!file.readable) fail(EBADF);
  const q = file.inode;
  if (length >= 0 && length < q.limits.messageSize) fail(EMSGSIZE);
  const deliver = (m: Message): number => {
    if (priorityAt !== 0) t.mem.writeU32(priorityAt, m.priority);
    t.mem.write(at, m.data);
    return m.data.length;
  };
  if (q.messages.size > 0) return deliver(q.take());
  if (file.nonBlocking) return fail(EAGAIN);
  return (function* () {
    const w: Waiting = { task: t, queue: new WaitQueue(), message: null, done: false };
    const r = yield* wait(t, q.receivers, w, deadline);
    return r < 0 ? r : deliver(w.message!);
  })();
}

function notify(t: Task, fd: number, event: number): number {
  let notice: Notice | null = null;
  if (event !== 0) {
    const r = new StructReader(t.mem.read(event, 64));
    const value = r.big();
    const signo = r.i32();
    const how = r.i32();
    if (how !== SIGEV_SIGNAL && how !== SIGEV_NONE && how !== SIGEV_THREAD) fail(EINVAL);
    if (how === SIGEV_SIGNAL && (signo < 0 || signo > 64)) fail(EINVAL);
    notice = { process: t.process, how, signo, value, socket: null, cookie: null };
    if (how === SIGEV_THREAD) {
      notice.cookie = t.mem.read(Number(value), COOKIE_LENGTH);
      const socket = t.files.get(signo);
      if (!(socket instanceof NetlinkSocket)) return fail(EBADF);
      notice.socket = socket;
    }
  }
  const q = queueArg(t, fd).inode;
  if (!notice) {
    q.forget(t.process);
    return 0;
  }
  if (q.notice) fail(EBUSY);
  notice.socket?.hold();
  q.notice = notice;
  return 0;
}

function attributes(t: Task, fd: number, newAt: number, oldAt: number): number {
  const flags = newAt === 0 ? null : new StructReader(t.mem.read(newAt, 64)).i64();
  if (flags !== null && (flags & ~O_NONBLOCK) !== 0) fail(EINVAL);
  const file = queueArg(t, fd);
  const q = file.inode;
  const old = new StructWriter(64).u64(file.flags & O_NONBLOCK).u64(q.limits.maxMessages).u64(q.limits.messageSize).u64(q.messages.size).bytes;
  if (flags !== null) file.flags = (file.flags & ~O_NONBLOCK) | flags;
  if (oldAt !== 0) t.mem.write(oldAt, old);
  return 0;
}

export const mqCalls: Table = {
  mq_open: (t, name, flags, mode, attr) => open(t, name, flags | 0, mode, attr),
  mq_unlink: (t, name) => unlink(t, name),
  mq_timedsend: (t, fd, at, length, priority, timeout) => send(t, fd, at, length, priority >>> 0, timeout),
  mq_timedreceive: (t, fd, at, length, priority, timeout) => receive(t, fd, at, length, priority, timeout),
  mq_notify: (t, fd, event) => notify(t, fd, event),
  mq_getsetattr: (t, fd, next, old) => attributes(t, fd, next, old),
};
