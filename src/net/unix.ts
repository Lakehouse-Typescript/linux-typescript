/** Unix sockets, see unix(7). */
import type { Inode, OpenFile } from '../fs/vfs.ts';
import type { ProcessIdentity, TaskContext } from '../kernel/context.ts';
import { CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN, CAP_SYS_RESOURCE } from '../kernel/cred.ts';
import type { Cred } from '../kernel/cred.ts';
import {
  EADDRINUSE, EAGAIN, ECONNREFUSED, ECONNRESET, EFAULT, EINTR, EINVAL, EISCONN, EMSGSIZE, ENOSPC, ENOTCONN, EOPNOTSUPP, EPERM, EPIPE, EPROTOTYPE, ESRCH,
  ETOOMANYREFS, fail, isErrno, RESTART_IF_ALLOWED,
} from '../kernel/errno.ts';
import { SCOPE_ABSTRACT_UNIX_SOCKET } from '../kernel/landlock.ts';
import type { Domain } from '../kernel/landlock.ts';
import type { Blocking, Maybe, WakeReason } from '../kernel/wait.ts';
import { isBlocking, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, POLLRDBAND, POLLRDHUP, POLLRDNORM, POLLWRBAND, POLLWRNORM } from '../kernel/wait.ts';
import { fromBytes, toBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { Queue } from '../lib/queue.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { addTimestamp, control32, parseControl, rightsMessage } from './cmsg.ts';
import {
  AF_UNIX, AF_UNSPEC, MSG_ERRQUEUE, MSG_OOB, MSG_PEEK, MSG_TRUNC, MSG_WAITALL, SCM_CREDENTIALS, SCM_RIGHTS, SHUT_RD, SHUT_WR,
  SO_INQ, SO_PASSRIGHTS, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET,
} from './constants.ts';
import { passed } from './inbox.ts';
import type { NetNamespace } from './namespace.ts';
import { addressFamily } from './sockaddr.ts';
import { Socket } from './socket.ts';
import type { Message, PeerCred } from './socket.ts';
import type { OptionInput, OptionValue } from './sockopt.ts';
import { contextOfMessage } from './filter.ts';
import { collectIfStranded } from './unix-gc.ts';

const READABLE = POLLIN | POLLRDNORM;
const WRITABLE = POLLOUT | POLLWRNORM | POLLWRBAND;
const SIOCINQ = 0x541b;
const SIOCOUTQ = 0x5411;
const SIOCATMARK = 0x8905;
const RLIMIT_NOFILE = 7;
/** Most descriptors in one message, see SCM_RIGHTS in unix(7). */
const MAX_FILES = 253;
/** A stream write is cut into pieces of this size. */
const PIECE = 36544;

/** Where an inode keeps the socket that is bound to it. */
const BOUND = Symbol('bound socket');

interface Parcel {
  data: Uint8Array;
  /** Bytes that a stream reader took already. */
  used: number;
  /** Null when neither end asked for credentials at the time. */
  cred: PeerCred | null;
  files: OpenFile[] | null;
  /** Who sent it, for the name and to give back buffer space. */
  sender: UnixSocket;
  charge: number;
  stamp: bigint;
  /** Somebody has peeked at it. */
  seen: boolean;
}

/** Buffer space of a stream piece. Big ones are kept in pages. */
function pieceCharge(n: number): number {
  if (n <= 3776) return messageCharge(n);
  const paged = Math.min(n, Math.ceil((n - 3776) / 4096) * 4096);
  return paged + messageCharge(n - paged);
}
/** Buffers come in powers of two, except for big ones. */
function messageCharge(n: number): number {
  if (n > 16064) return 256 + (Math.ceil((n - 16064) / 4096) + 4) * 4096;
  return n <= 192 ? 768 : 256 + 2 ** Math.ceil(Math.log2(n + 320));
}

/** A message that is not sent after all. */
function giveUp(files: OpenFile[] | null, e: number): number {
  files?.forEach((f) => f.drop());
  return e;
}

/** Running out of buffer space is fine. A fault partway through the copy fails the whole piece. */
function copyPiece(m: Message, data: Uint8Array): number {
  const n = Math.min(m.data.left, data.length);
  if (n === 0) return 0;
  try {
    return m.data.put(data) === n ? n : -EFAULT;
  } catch (e) {
    if (isErrno(e, EFAULT)) return -EFAULT;
    throw e;
  }
}

const credOf = (identity: ProcessIdentity, c: Cred): PeerCred => ({ pid: (viewer) => identity.pidSeenBy(viewer), uid: c.euid, gid: c.egid, groups: c.groups });

export class UnixSocket extends Socket {
  /** As shown by getsockname: a path, a name that begins with NUL, or null. */
  name: ByteString | null = null;
  /** The path in the filesystem that belongs to it. */
  private file: Inode | null = null;
  peer: UnixSocket | null = null;
  /** Datagram sockets that are connected to this one. */
  private readonly admirers = new Set<UnixSocket>();
  readonly queue = new Queue<Parcel>();
  /** Bytes left to read, independent of the space charged to senders. */
  private unreadBytes = 0;
  /** Space that our messages take in the queues of others. */
  private sent = 0;
  private readShut = false;
  private writeShut = false;
  private everConnected = false;

  accepting = false;
  private backlog = 0;
  readonly pending: UnixSocket[] = [];
  private credentials: PeerCred | null = null;
  /** The latest byte that was sent with MSG_OOB. It stays in the queue as an empty mark after it was read. */
  private oobMark: Parcel | null = null;

  constructor(task: TaskContext | null, ns: NetNamespace, type: number) {
    super(task, ns, AF_UNIX, type, 0);
    this.home = task?.cred.domain ?? null;
    ns.unixSockets.add(this);
  }

  get connected(): boolean {
    return this.everConnected;
  }
  override fdInfo(): string {
    let count = 0;
    for (const p of this.queue) count += p.files?.length ?? 0;
    return `scm_fds: ${count}\n`;
  }
  /** Where the program that made the socket is confined. Decides who may reach its abstract name. */
  private readonly home: Domain | null;
  /** In the queue of a listener. */
  awaited = false;
  /** SO_PASSRIGHTS: takes file descriptors. */
  private passRights = true;
  /** SO_INQ: wants to know with every read how much is left. */
  private reportQueue = false;

  get shutdownMask(): number {
    return (this.readShut ? 1 : 0) | (this.writeShut ? 2 : 0);
  }
  get queueLimit(): number {
    return this.backlog;
  }
  /** Where the socket is in the filesystem, for `ss -e`. */
  get boundFile(): { ino: number; dev: number } | null {
    return this.file ? { ino: this.file.ino, dev: this.file.sb.dev } : null;
  }

  private get stream(): boolean {
    return this.type === SOCK_STREAM;
  }
  private get datagram(): boolean {
    return this.type === SOCK_DGRAM;
  }

  // ---- names

  private static encode(name: ByteString | null): Uint8Array {
    if (name === null) return new StructWriter(2).u16(AF_UNIX).bytes;
    const path = name.startsWith('\0') ? name : `${name}\0`;
    const w = new StructWriter(2 + path.length).u16(AF_UNIX);
    w.raw(toBytes(path));
    return w.bytes;
  }
  /** The name in a socket address, or null when there is none. */
  private static decode(b: Uint8Array): ByteString | null {
    if (b.length < 2 || b.length > 110 || addressFamily(b) !== AF_UNIX) fail(EINVAL);
    if (b.length === 2) return null;
    if (b[2] === 0) return fromBytes(b, 2, b.length);
    const end = b.indexOf(0, 2);
    return fromBytes(b, 2, end < 0 ? b.length : end);
  }

  override bind(task: TaskContext, address: Uint8Array): void {
    if (address.length === 2 && addressFamily(address) === AF_UNIX) {
      if (this.name === null) this.autobind();
      return;
    }
    const name = UnixSocket.decode(address)!;
    if (this.name !== null) fail(EINVAL);
    if (name.startsWith('\0')) {
      if (this.ns.abstractNames.has(this.keyOf(name))) fail(EADDRINUSE);
      this.ns.abstractNames.set(this.keyOf(name), this);
    } else {
      this.file = task.createSocketFile(name);
      this.file.pin();
      this.file.attached.set(BOUND, this);
    }
    this.name = name;
  }
  /** Each socket type has abstract names of its own. */
  private keyOf(name: string): string {
    return `${this.type}${name}`;
  }
  /** Five hexadecimal digits after a NUL, see "Autobind feature" in unix(7). */
  private autobind(): void {
    const r = this.ns.kernel.random(4);
    const start = ((r[0]! << 16) | (r[1]! << 8) | r[2]!) & 0xfffff;
    for (let i = 0; i < 0x100000; i++) {
      const name = `\0${((start + i) & 0xfffff).toString(16).padStart(5, '0')}`;
      if (this.ns.abstractNames.has(this.keyOf(name))) continue;
      this.ns.abstractNames.set(this.keyOf(name), this);
      this.name = name;
      return;
    }
    fail(ENOSPC);
  }

  private find(task: TaskContext, address: Uint8Array): UnixSocket {
    const name = UnixSocket.decode(address);
    if (name === null) return fail(EINVAL);
    let found: UnixSocket | undefined;
    if (name.startsWith('\0')) found = this.ns.abstractNames.get(this.keyOf(name));
    else found = task.findSocketFile(name).attached.get(BOUND) as UnixSocket | undefined;
    if (!found || found.closed) return fail(ECONNREFUSED);
    if (found.type !== this.type) fail(EPROTOTYPE);
    return found;
  }

  /** landlock(7) can keep a program away from abstract names that others made. */
  private demandReach(task: TaskContext): void {
    if (this.name?.startsWith('\0') && task.cred.domain?.reaches(this.home, SCOPE_ABSTRACT_UNIX_SOCKET) === false) fail(EPERM);
  }

  override address(peer: boolean): Uint8Array {
    if (!peer) return UnixSocket.encode(this.name);
    if (this.peer === null) return fail(ENOTCONN);
    return UnixSocket.encode(this.peer.name);
  }
  override get peerCredentials(): PeerCred | null {
    return this.credentials;
  }

  // ---- connections

  /** socketpair(2). */
  static pair(task: TaskContext, ns: NetNamespace, type: number): [UnixSocket, UnixSocket] {
    const a = new UnixSocket(task, ns, type);
    const b = new UnixSocket(task, ns, type);
    a.join(b);
    b.join(a);
    a.credentials = b.credentials = credOf(task.identity, task.cred);
    return [a, b];
  }
  private join(other: UnixSocket): void {
    this.peer = other;
    this.everConnected = true;
    other.admirers.add(this);
  }
  private leave(): void {
    this.peer?.admirers.delete(this);
    this.peer = null;
  }

  override listen(task: TaskContext, backlog: number): void {
    if (this.datagram) fail(EOPNOTSUPP);
    if (this.name === null || this.everConnected) fail(EINVAL);
    this.accepting = true;
    this.backlog = Math.min(backlog >>> 0, this.ns.sysctl.somaxconn);
    this.credentials = credOf(task.identity, task.cred);
    this.outgoing.wakeAll();
  }
  override get listening(): boolean {
    return this.accepting;
  }

  override connect(task: TaskContext, address: Uint8Array, nonBlocking: boolean): Maybe<number> {
    if (address.length < 2) fail(EINVAL);
    if (this.datagram) return this.connectDatagram(task, address);
    if (addressFamily(address) !== AF_UNIX) fail(EINVAL);
    const server = this.find(task, address);
    const now = this.tryConnect(task, server);
    if (now !== null) return now;
    if (nonBlocking) return -EAGAIN;
    return this.connectLater(task, address, server);
  }
  /** Null when the queue of the listener is full. */
  private tryConnect(task: TaskContext, server: UnixSocket): number | null {
    if (!server.accepting || server.closed || server.readShut) return -ECONNREFUSED;
    if (server.pending.length > server.backlog) return null;
    if (this.accepting) return -EINVAL;
    if (this.everConnected) return -EISCONN;
    server.demandReach(task);
    const far = new UnixSocket(null, server.ns, this.type);
    far.name = server.name;
    far.sendBuffer = this.sendBuffer;
    far.passCredentials = server.passCredentials;
    far.passRights = server.passRights;
    far.inode.uid = server.inode.uid;
    if (this.passCredentials && this.name === null) this.autobind();
    this.join(far);
    far.join(this);
    far.credentials = credOf(task.identity, task.cred);
    this.credentials = server.credentials;
    far.awaited = true;
    server.pending.push(far);
    server.incoming.wake(READABLE);
    return 0;
  }
  private *connectLater(task: TaskContext, address: Uint8Array, server: UnixSocket): Blocking<number> {
    const deadline = this.writeDeadline(false);
    let e = 0;
    for (;;) {
      if (server.closed) server = this.find(task, address);
      const now = this.tryConnect(task, server);
      if (now !== null) return now;
      if (e < 0) return e;
      e = yield* this.pause(task, server.outgoing, deadline, true);
    }
  }
  private connectDatagram(task: TaskContext, address: Uint8Array): number {
    if (addressFamily(address) === AF_UNSPEC) {
      this.discard();
      this.leave();
      this.everConnected = false;
      this.outgoing.wakeAll();
      return 0;
    }
    const other = this.find(task, address);
    if (!other.takesFrom(this)) return -EPERM;
    other.demandReach(task);
    if (this.passCredentials && this.name === null) this.autobind();
    if (this.peer !== other) this.discard();
    this.leave();
    this.join(other);
    this.outgoing.wakeAll();
    return 0;
  }
  /** What the old peer sent is lost when a socket turns away from it. */
  private discard(): void {
    const { peer } = this;
    if (peer === null || this.queue.length === 0) return;
    this.empty();
    if (peer !== this && peer.peer === this && !peer.closed) peer.setError(ECONNRESET);
  }
  /** A connected datagram socket only hears its peer. */
  private takesFrom(sender: UnixSocket): boolean {
    return this.peer === null || this.peer === sender;
  }

  override accept(task: TaskContext, nonBlocking: boolean): Maybe<Socket | number> {
    if (this.datagram) return -EOPNOTSUPP;
    if (!this.accepting) return -EINVAL;
    const s = this.takePending(task);
    if (s) return s;
    if (nonBlocking) return -EAGAIN;
    return this.acceptLater(task);
  }
  private takePending(task: TaskContext): UnixSocket | null {
    const s = this.pending.shift();
    if (!s) return null;
    s.awaited = false;
    s.inode.uid = task.cred.fsuid;
    s.inode.gid = task.cred.fsgid;
    this.outgoing.wake(WRITABLE);
    return s;
  }
  private *acceptLater(task: TaskContext): Blocking<Socket | number> {
    const deadline = this.readDeadline(false);
    let e = 0;
    for (;;) {
      const s = this.takePending(task);
      if (s) return s;
      if (this.readShut) return -EINVAL;
      if (e < 0) return e;
      e = yield* this.pause(task, this.incoming, deadline, true);
    }
  }

  // ---- sending

  /** Files and credentials that go along with a message. */
  private pack(task: TaskContext, raw: Uint8Array | null): { files: OpenFile[] | null; cred: PeerCred | null } {
    let files: OpenFile[] | null = null;
    let cred: PeerCred | null = null;
    if (raw === null || raw.length === 0) return { files, cred };
    try {
      for (const { level, type, data } of parseControl(raw)) {
        if (level !== SOL_SOCKET) continue;
        if (type === SCM_RIGHTS) {
          const n = data.length >> 2;
          if (n + (files?.length ?? 0) > MAX_FILES) fail(EINVAL);
          const r = new StructReader(data);
          for (let i = 0; i < n; i++) {
            const file = task.files.get(r.i32(), true);
            if (!file.travels) fail(EINVAL);
            (files ??= []).push(file.hold());
          }
        } else if (type === SCM_CREDENTIALS) cred = this.claimed(task, data);
        else fail(EINVAL);
      }
      if (files !== null && this.ns.stack.travelling + files.length > task.limit(RLIMIT_NOFILE) && !task.capable(CAP_SYS_RESOURCE) && !task.capable(CAP_SYS_ADMIN)) {
        fail(ETOOMANYREFS);
      }
    } catch (e) {
      files?.forEach((f) => f.drop());
      throw e;
    }
    return { files, cred };
  }
  /** Privileged senders may lie about who they are. */
  private claimed(task: TaskContext, data: Uint8Array): PeerCred {
    if (data.length !== 12) fail(EINVAL);
    const r = new StructReader(data);
    const pid = r.i32();
    const { cred } = task;
    const { userns } = cred;
    const uid = userns.uidToHost(r.u32());
    const gid = userns.gidToHost(r.u32());
    if (uid < 0 || gid < 0) fail(EINVAL);
    let { identity } = task;
    if (pid !== identity.pidSeenBy(task)) {
      if (!task.capable(CAP_SYS_ADMIN, userns)) fail(EPERM);
      identity = task.findProcess?.(pid) ?? fail(ESRCH);
    }
    if (![cred.uid, cred.euid, cred.suid].includes(uid) && !task.capable(CAP_SETUID, userns)) fail(EPERM);
    if (![cred.gid, cred.egid, cred.sgid].includes(gid) && !task.capable(CAP_SETGID, userns)) fail(EPERM);
    return { pid: (viewer) => identity.pidSeenBy(viewer), uid, gid, groups: [] };
  }

  private parcel(task: TaskContext, to: UnixSocket, data: Uint8Array, files: OpenFile[] | null, cred: PeerCred | null, charge: number): Parcel {
    if (cred === null && (this.passCredentials || to.passCredentials || this.passPidfd || to.passPidfd)) {
      cred = { ...credOf(task.identity, task.cred), uid: task.cred.uid, gid: task.cred.gid };
    }
    const stamp = to.timestamps || to.timestamping ? this.ns.kernel.realtime() : 0n;
    return { data, used: 0, cred, files, sender: this, charge, stamp, seen: false };
  }
  private post(to: UnixSocket, p: Parcel): void {
    this.sent += p.charge;
    if (p.files) this.ns.stack.sendAway(p.files);
    to.queue.push(p);
    to.unreadBytes += p.data.length;
    to.incoming.wakeAll(READABLE);
  }
  /** Whether poll reports that there is room. A reserve makes wake-ups worth their while. */
  private get roomy(): boolean {
    return this.sent * 4 <= this.sendBuffer;
  }

  override send(task: TaskContext, m: Message): Maybe<number> {
    if (this.stream) return this.sendStream(task, m);
    return this.sendMessage(task, m);
  }

  private sendStream(task: TaskContext, m: Message): Maybe<number> {
    if (m.flags & MSG_OOB && m.data.left === 0) return -EOPNOTSUPP;
    const { files, cred } = this.pack(task, m.control);
    const give = (e: number): number => {
      files?.forEach((f) => f.drop());
      return e;
    };
    if (m.name !== null && m.name.length > 0) return give(this.peer ? -EISCONN : -EOPNOTSUPP);
    if (!this.everConnected) return give(-ENOTCONN);
    const state = { files, cred, done: 0 };
    const result = this.push(task, m, state);
    if (result !== null) return result;
    if (m.nonBlocking) return state.done > 0 ? state.done : give(-EAGAIN);
    return this.sendStreamLater(task, m, state);
  }
  /** Queue pieces until the data or the space runs out. Null: wait for space. */
  private push(task: TaskContext, m: Message, state: { files: OpenFile[] | null; cred: PeerCred | null; done: number }): number | null {
    const urgent = (m.flags & MSG_OOB) !== 0;
    do {
      const { peer } = this;
      if (this.writeShut || peer === null || peer.closed || peer.readShut) {
        if (state.done > 0) return state.done;
        state.files?.forEach((f) => f.drop());
        return this.brokenPipe(task, m);
      }
      if (state.files !== null && !peer.passRights) {
        giveUp(state.files, -EPERM);
        return state.done || -EPERM;
      }
      if (m.data.left === 0) break;
      if (this.sent >= this.sendBuffer) return null;
      let n = Math.min(m.data.left, PIECE, Math.max(2048, (this.sendBuffer >> 1) - 64));
      if (urgent && m.data.left > 1) n = Math.min(n, m.data.left - 1);
      let data: Uint8Array;
      try {
        data = m.data.takeAll(n);
      } catch (e) {
        if (state.done > 0) return state.done;
        state.files?.forEach((f) => f.drop());
        throw e;
      }
      const p = this.parcel(task, peer, data, state.files, state.cred, pieceCharge(n));
      state.files = null;
      if (urgent && m.data.left === 0) {
        const old = peer.oobMark;
        // An older byte that nobody took is ordinary data from now on.
        if (old && old.used > 0) peer.take(old);
        peer.oobMark = p;
      }
      this.post(peer, p);
      if (peer.oobMark === p) peer.incoming.wakeAll(POLLPRI | POLLRDBAND);
      state.done += n;
    } while (m.data.left > 0);
    state.files?.forEach((f) => f.drop());
    return state.done;
  }
  private *sendStreamLater(task: TaskContext, m: Message, state: { files: OpenFile[] | null; cred: PeerCred | null; done: number }): Blocking<number> {
    const deadline = this.writeDeadline(false);
    let e = 0;
    for (;;) {
      const result = this.push(task, m, state);
      if (result !== null) return result;
      if (e < 0) {
        if (state.done > 0) return state.done;
        state.files?.forEach((f) => f.drop());
        return e;
      }
      e = yield* this.pause(task, this.outgoing, deadline);
    }
  }

  private sendMessage(task: TaskContext, m: Message): Maybe<number> {
    if (!this.datagram) {
      if (this.pendingError) return -this.takeError();
      if (!this.everConnected) return -ENOTCONN;
      m.name = null;
    }
    if (m.flags & MSG_OOB) return -EOPNOTSUPP;
    const { files, cred } = this.pack(task, m.control);
    try {
      const size = m.data.left;
      if (m.name !== null && m.name.length === 0) m.name = null;
      if (m.name === null && this.peer === null) return giveUp(files, this.writeShut ? this.brokenPipe(task, m) : -ENOTCONN);
      if (size > this.sendBuffer - 32) return giveUp(files, -EMSGSIZE);
      if (this.passCredentials && this.name === null) this.autobind();
      const data = m.data.takeAll();
      const now = this.deliver(task, m, data, files, cred);
      if (now !== null) return now < 0 ? giveUp(files, now) : now;
      if (m.nonBlocking) return giveUp(files, -EAGAIN);
      return this.sendMessageLater(task, m, data, files, cred);
    } catch (e) {
      files?.forEach((f) => f.drop());
      throw e;
    }
  }
  /** Null: wait for space, on this end or at the receiver. */
  private deliver(task: TaskContext, m: Message, data: Uint8Array, files: OpenFile[] | null, cred: PeerCred | null): number | null {
    if (this.pendingError) return -this.takeError();
    if (m.name !== null && UnixSocket.decode(m.name) === null) return -EINVAL;
    if (this.writeShut) return this.brokenPipe(task, m);
    const to = m.name === null ? this.peer : this.find(task, m.name);
    if (to === null || to.closed) {
      if (!this.datagram) return this.brokenPipe(task, m);
      if (this.peer === to) {
        this.discard();
        this.leave();
        this.everConnected = false;
      }
      return -ECONNREFUSED;
    }
    if (this.datagram && !to.takesFrom(this)) return -EPERM;
    if (to.readShut) return this.datagram ? -EPIPE : this.brokenPipe(task, m);
    if (to !== this.peer) to.demandReach(task);
    if (files !== null && !to.passRights) return -EPERM;
    if (this.sent >= this.sendBuffer) return null;
    // Two sockets that only talk to each other are limited by their buffers alone.
    if (to !== this && to.peer !== this && to.crowded) return null;
    const { length } = data;
    if (to.filter) {
      const keep = to.filter.program.run(contextOfMessage(data));
      // The sender does not learn that nobody will read this.
      if (keep === 0) return giveUp(files, length);
      if (keep < length) data = data.subarray(0, keep);
    }
    this.post(to, this.parcel(task, to, data, files, cred, messageCharge(length)));
    return length;
  }
  private get crowded(): boolean {
    return this.queue.length > this.ns.sysctl.max_dgram_qlen;
  }
  private *sendMessageLater(task: TaskContext, m: Message, data: Uint8Array, files: OpenFile[] | null, cred: PeerCred | null): Blocking<number> {
    const deadline = this.writeDeadline(false);
    let why: WakeReason = 'event';
    try {
      for (;;) {
        const now = this.deliver(task, m, data, files, cred);
        if (now !== null) return now < 0 ? giveUp(files, now) : now;
        if (why === 'timeout') return giveUp(files, -EAGAIN);
        if (why === 'signal') return giveUp(files, deadline === Infinity ? -RESTART_IF_ALLOWED : -EINTR);
        const to = m.name === null ? this.peer : this.find(task, m.name);
        const queues = to && to !== this ? [this.outgoing, to.outgoing] : [this.outgoing];
        why = deadline <= this.ns.kernel.now() ? 'timeout' : yield* task.sleep(queues, { deadline });
      }
    } catch (e) {
      files?.forEach((f) => f.drop());
      throw e;
    }
  }

  // ---- receiving

  private take(p: Parcel): void {
    // Only a superseded urgent mark can leave from the middle.
    this.queue.remove(p);
    this.unreadBytes -= p.data.length - p.used;
    if (this.oobMark === p) this.oobMark = null;
    const { sender } = p;
    sender.sent -= p.charge;
    if (sender.roomy) sender.outgoing.wakeAll(WRITABLE);
    // Datagram senders that hit the limit of our queue wait here.
    if (this.datagram && this.queue.length === this.ns.sysctl.max_dgram_qlen) {
      this.outgoing.wakeAll(WRITABLE);
      for (const a of this.admirers) if (a !== sender) a.outgoing.wakeAll(WRITABLE);
      if (sender.peer === this) sender.outgoing.wakeAll(WRITABLE);
    }
    // A dropped message or a skipped urgent byte may still own files.
    if (p.files) {
      const files = p.files;
      p.files = null;
      this.ns.stack.arrive(files);
      for (const f of files) f.drop();
    }
  }
  private describe(p: Parcel, m: Message, peek: boolean): void {
    if (this.passCredentials && m.wantsControl) {
      const c = p.cred;
      m.controls.push({ level: SOL_SOCKET, type: SCM_CREDENTIALS, data: new Uint8Array(12), cred: c ?? { pid: () => 0, uid: -1, gid: -1, groups: [] } });
    }
    if (p.files === null) return;
    // Peeking hands out more references to the same files.
    const files = peek ? p.files.map((f) => f.hold()) : p.files;
    if (!peek) {
      this.ns.stack.arrive(p.files);
      p.files = null;
    }
    m.controls.push(rightsMessage(files));
  }

  override receive(task: TaskContext, m: Message): Maybe<number> {
    if (m.flags & MSG_ERRQUEUE) return -EAGAIN;
    if (this.stream) {
      const result = this.receiveStream(task, m);
      return this.reportQueue && m.wantsControl ? this.tellQueue(result, m) : result;
    }
    if (!this.datagram && !this.everConnected) return -ENOTCONN;
    if (m.flags & MSG_OOB) return -EOPNOTSUPP;
    const now = this.receiveMessage(m);
    if (now !== null) return now;
    if (m.nonBlocking) return -EAGAIN;
    return this.receiveMessageLater(task, m);
  }
  private receiveMessage(m: Message): number | null {
    if (this.pendingError) return -this.takeError();
    let index = 0;
    let skip = 0;
    if (m.flags & MSG_PEEK && this.peekOffset >= 0) {
      skip = this.peekOffset;
      for (let p; (p = this.queue.at(index)) && passed(p, skip); index++) skip -= p.data.length;
    }
    const p = this.queue.at(index);
    if (!p) {
      // The end of a connection is reported again and again.
      if (this.readShut || this.peerGone) return this.datagram && m.nonBlocking ? null : 0;
      return null;
    }
    const peek = (m.flags & MSG_PEEK) !== 0;
    const data = skip > 0 ? p.data.subarray(skip) : p.data;
    const n = copyPiece(m, data);
    if (n < 0) {
      if (!peek) this.take(p);
      return n;
    }
    if (n < data.length) m.result |= MSG_TRUNC;
    if (p.sender.name !== null) m.name = UnixSocket.encode(p.sender.name);
    addTimestamp(this, m, p.stamp);
    this.describe(p, m, peek);
    if (peek) {
      p.seen = true;
      if (this.peekOffset >= 0) this.peekOffset += n;
    } else {
      this.take(p);
      if (this.peekOffset > 0) this.peekOffset = Math.max(0, this.peekOffset - p.data.length);
    }
    return m.flags & MSG_TRUNC ? data.length : n;
  }
  private get peerGone(): boolean {
    return !this.datagram && this.everConnected && (this.peer === null || this.peer.closed);
  }
  private *receiveMessageLater(task: TaskContext, m: Message): Blocking<number> {
    const deadline = this.readDeadline(false);
    let e = 0;
    for (;;) {
      const now = this.receiveMessage(m);
      if (now !== null) return now;
      if (e < 0) return e;
      e = yield* this.pause(task, this.incoming, deadline, true);
    }
  }

  private tellQueue(result: Maybe<number>, m: Message): Maybe<number> {
    if (isBlocking(result)) return this.tellQueueLater(result, m);
    if (result >= 0) m.controls.push(control32(SOL_SOCKET, SO_INQ, this.unreadBytes));
    return result;
  }
  private *tellQueueLater(result: Blocking<number>, m: Message): Blocking<number> {
    return this.tellQueue(yield* result, m) as number;
  }

  private receiveStream(task: TaskContext, m: Message): Maybe<number> {
    if (!this.everConnected) return -EINVAL;
    if (m.flags & MSG_OOB) return this.receiveUrgent(m);
    const want = m.data.left;
    const peek = (m.flags & MSG_PEEK) !== 0;
    if (want === 0 && this.somethingToRead(peek)) {
      // What comes with the data can be had without it.
      const passed = this.queue.first === this.oobMark && !this.oobInline;
      const p = this.queue.at(passed ? 1 : 0)!;
      if (p.sender.name !== null) m.name = UnixSocket.encode(p.sender.name);
      this.describeStream(p, m, peek, true);
      return 0;
    }
    const enough = m.flags & MSG_WAITALL ? want : Math.min(want, this.receiveLowWater);
    const got = { done: 0, last: null as Parcel | null, over: false };
    this.gather(m, got);
    const now = this.settled(m, got, enough);
    if (now !== null) return now;
    return this.receiveStreamLater(task, m, got, enough);
  }
  private settled(m: Message, got: { done: number; over: boolean }, enough: number): number | null {
    // Peeking never waits for more.
    if (got.over || (got.done > 0 && (got.done >= enough || m.flags & MSG_PEEK))) return got.done;
    if (got.done === 0) {
      if (this.pendingError) return -this.takeError();
      if (this.readShut || this.peerGone) return 0;
      return m.nonBlocking ? -EAGAIN : null;
    }
    // A read that wanted more finds the error on its second look, but what it has matters more. Nobody hears of the error then.
    if (this.pendingError) this.takeError();
    else if (!m.nonBlocking && !this.readShut && !this.peerGone) return null;
    return got.done;
  }
  /** Before a read of nothing. It passes the mark like any other. */
  private somethingToRead(peek: boolean): boolean {
    const p = this.queue.first;
    if (!p || p !== this.oobMark) return p !== undefined;
    if (this.oobInline && p.used === 0) {
      if (!peek) this.oobMark = null;
      return true;
    }
    if (!peek) this.take(p);
    return this.queue.length > (peek ? 1 : 0);
  }
  /** Copy from as many pieces as belong together: same sender, and none after one that brought files. */
  private gather(m: Message, got: { done: number; last: Parcel | null; over: boolean }): void {
    const peek = (m.flags & MSG_PEEK) !== 0;
    let skip = peek ? Math.max(this.peekOffset, 0) + got.done : 0;
    let i = 0;
    while (m.data.left > 0 && i < this.queue.length) {
      const p = this.queue.at(i)!;
      if (p === this.oobMark) {
        // Reads end in front of the mark. The next one goes on behind it, and an urgent byte that nobody wanted is lost.
        if (got.done > 0) {
          got.over = true;
          return;
        }
        if (!this.oobInline || p.used > 0) {
          if (peek) i++;
          else this.take(p);
          continue;
        }
      }
      const left = p.data.length - p.used;
      if (skip >= left && left > 0) {
        skip -= left;
        i++;
        continue;
      }
      if (got.last !== null && !this.belongs(got.last, p)) {
        got.over = true;
        return;
      }
      if (got.last === null && p.sender.name !== null) m.name = UnixSocket.encode(p.sender.name);
      const offset = p.used + skip;
      const n = copyPiece(m, offset ? p.data.subarray(offset) : p.data);
      if (n < 0) {
        if (got.done === 0) fail(EFAULT);
        // Even MSG_WAITALL must return the pieces that already left the queue.
        got.over = true;
        return;
      }
      skip = 0;
      const files = p.files !== null;
      if (got.last === null || files) this.describeStream(p, m, peek, got.last === null);
      got.last = p;
      got.done += n;
      if (peek) {
        if (this.peekOffset >= 0) this.peekOffset += n;
        i++;
      } else {
        p.used += n;
        this.unreadBytes -= n;
        if (this.peekOffset > 0) this.peekOffset = Math.max(0, this.peekOffset - n);
        if (p.used === p.data.length) this.take(p);
      }
      if (files) {
        got.over = true;
        return;
      }
    }
  }
  private describeStream(p: Parcel, m: Message, peek: boolean, first: boolean): void {
    const pass = this.passCredentials;
    if (!first) this.passCredentials = false;
    this.describe(p, m, peek);
    this.passCredentials = pass;
  }
  private belongs(a: Parcel, b: Parcel): boolean {
    if (!this.passCredentials) return true;
    return a.sender === b.sender && a.cred?.uid === b.cred?.uid && a.cred?.gid === b.cred?.gid && (a.cred === null) === (b.cred === null);
  }
  private *receiveStreamLater(task: TaskContext, m: Message, got: { done: number; last: Parcel | null; over: boolean }, enough: number): Blocking<number> {
    const deadline = this.readDeadline(false);
    let e = 0;
    for (;;) {
      this.gather(m, got);
      const now = this.settled(m, got, enough);
      if (now !== null) return now;
      if (e < 0) return got.done > 0 ? got.done : e;
      e = yield* this.pause(task, this.incoming, deadline);
    }
  }
  private receiveUrgent(m: Message): number {
    const p = this.oobMark;
    if (p === null || p.used > 0 || this.oobInline) return -EINVAL;
    m.result |= MSG_OOB;
    if (m.data.left > 0) m.data.put(p.data);
    if (!(m.flags & MSG_PEEK)) {
      p.used = 1;
      this.unreadBytes--;
    }
    return 1;
  }

  // ---- the rest

  override shutdown(how: number): void {
    const read = how !== SHUT_WR;
    const write = how !== SHUT_RD;
    if (read) this.readShut = true;
    if (write) this.writeShut = true;
    const { peer } = this;
    if (peer && !this.datagram && peer.peer === this) {
      if (read) peer.writeShut = true;
      if (write) peer.readShut = true;
      peer.wakeAll();
    }
    this.wakeAll();
  }

  override poll(): number {
    let events = 0;
    if (this.pendingError) events |= POLLERR;
    if (this.readShut && this.writeShut) events |= POLLHUP;
    if (this.readShut) events |= POLLRDHUP | READABLE;
    if (this.accepting) return this.pending.length > 0 ? events | READABLE : events;
    if (this.oobMark?.used === 0) events |= POLLPRI;
    if (this.queue.length > 0) events |= READABLE;
    if (!this.datagram && !this.everConnected) events |= POLLHUP;
    if (this.roomy) {
      const { peer } = this;
      if (!this.datagram || peer === null || peer === this || peer.peer === this || !peer.crowded) events |= WRITABLE;
    }
    return events;
  }

  protected override shut(): void {
    this.ns.unixSockets.delete(this);
    // Accepted connections have the name of the listener, but do not own it.
    if (this.name?.startsWith('\0') && this.ns.abstractNames.get(this.keyOf(this.name)) === this) this.ns.abstractNames.delete(this.keyOf(this.name));
    if (this.file) {
      this.file.attached.delete(BOUND);
      this.file.unpin();
      this.file = null;
    }
    for (const s of this.pending.splice(0)) s.drop();
    const { peer } = this;
    if (peer && !this.datagram) {
      peer.readShut = peer.writeShut = true;
      // Measured: empty messages count as well, except for a single one.
      const unread = this.unreadBytes > 0 || (!this.stream && this.queue.length > 1);
      if (this.awaited || unread) peer.pendingError = ECONNRESET;
      peer.wakeAll();
    }
    this.empty();
    this.outgoing.wakeAll();
    for (const a of this.admirers) a.outgoing.wakeAll(WRITABLE);
    if (this.peer) this.peer.admirers.delete(this);
    if (this.datagram) this.peer = null;
  }
  /** Throw away what nobody will read. */
  empty(): void {
    while (this.queue.length > 0) this.take(this.queue.first!);
  }
  override drop(): void {
    super.drop();
    collectIfStranded(this);
  }

  protected override socketIoctl(task: TaskContext, request: number, arg: number): number {
    if (request === SIOCINQ) {
      if (this.accepting) return fail(EINVAL);
      task.mem.writeU32(arg, this.datagram ? this.queue.first?.data.length ?? 0 : this.unreadBytes);
    } else if (request === SIOCOUTQ) task.mem.writeU32(arg, this.sent);
    else if (request === SIOCATMARK) task.mem.writeU32(arg, this.stream ? (this.atMark ? 1 : 0) : fail(EOPNOTSUPP));
    else return super.socketIoctl(task, request, arg);
    return 0;
  }
  private get atMark(): boolean {
    if (this.accepting) return this.pending.length > 0;
    return this.queue.first === this.oobMark;
  }
  override setOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    if (level === SOL_SOCKET && name === SO_PASSRIGHTS) this.passRights = value.int() !== 0;
    else if (level === SOL_SOCKET && name === SO_INQ && this.stream) {
      const v = value.int();
      if (value.length !== 4 || v < 0 || v > 1) fail(EINVAL);
      this.reportQueue = v !== 0;
    } else super.setOption(task, level, name, value);
  }
  override getOption(task: TaskContext, level: number, name: number, length: number, input: OptionInput): OptionValue {
    if (level === SOL_SOCKET && name === SO_PASSRIGHTS) return this.passRights ? 1 : 0;
    return super.getOption(task, level, name, length, input);
  }
  override get queued(): [number, number] {
    if (this.accepting) return [this.pending.length, this.backlog];
    return [this.unreadBytes, this.sent];
  }
  /** Messages are charged to the socket that sent them. */
  override get memory(): [number, number] {
    return this.accepting ? [0, 0] : [0, this.sent];
  }
}
