/** What all kinds of sockets have in common. See socket(7). */
import { O_RDWR, OpenFile } from '../fs/vfs.ts';
import type { Cgroup } from '../kernel/cgroup.ts';
import type { TaskContext } from '../kernel/context.ts';
import { EAGAIN, EINTR, EINVAL, ENOENT, ENOTCONN, ENOTTY, EOPNOTSUPP, EPIPE, fail, RESTART_IF_ALLOWED } from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import { isBlocking, WaitQueue } from '../kernel/wait.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import {
  AF_INET6, AF_NETLINK, AF_PACKET, AF_UNIX, IPPROTO_UDP, IPPROTO_UDPLITE, MSG_DONTWAIT, MSG_ERRQUEUE, MSG_NOSIGNAL, MSG_PEEK, MSG_TRUNC,
  SO_EE_ORIGIN_NONE, SOCK_RAW, SOCK_STREAM, SOL_SOCKET,
} from './constants.ts';
import type { ControlMessage } from './cmsg.ts';
import { SocketFilter } from './filter.ts';
import type { PacketProgram, Team } from './filter.ts';
import { groupOf } from './group-programs.ts';
import type { NetNamespace } from './namespace.ts';
import { getSocketOption, setSocketOption } from './sockopt.ts';
import type { OptionInput, OptionValue } from './sockopt.ts';

export const SIGPIPE = 13;

/** A message on its way in or out, with everything around the data. */
export class Message {
  data: IoBuf;
  /** MSG_* of the call. */
  flags: number;
  nonBlocking: boolean;
  /** Address to send to, or address the data came from. */
  name: Uint8Array | null = null;
  /** Control data to send, as the program laid it out. */
  control: Uint8Array | null = null;
  /** Control data received. Only collected when `wantsControl`. */
  controls: ControlMessage[] = [];
  wantsName = true;
  wantsControl = false;
  /** MSG_* that recvmsg reports. */
  result = 0;

  constructor(data: IoBuf, flags = 0, nonBlocking = false) {
    this.data = data;
    this.flags = flags;
    this.nonBlocking = nonBlocking || (flags & MSG_DONTWAIT) !== 0;
  }
}

/** An entry of the error queue, see ip(7) IP_RECVERR. */
export interface SocketErrorReport {
  errno: number;
  origin: number;
  type: number;
  code: number;
  info: number;
  data: number;
  /** Address the failed packet went to, and who reported the failure. */
  name: Uint8Array | null;
  offender: Uint8Array | null;
  /** Beginning of the packet that failed. */
  payload: Uint8Array;
  stamp: bigint;
  /** Extra control messages, for timestamps. */
  extra?: ControlMessage[];
}

export interface PeerCred {
  /** Pid as the reader sees it. */
  pid: (viewer: TaskContext) => number;
  uid: number;
  gid: number;
  groups: readonly number[];
}

/** Memory that a buffered message is counted as. Matches what a real system charges closely enough. */
export function chargeFor(bytes: number): number {
  if (bytes <= 140) return 832;
  if (bytes > 16000) return bytes + 832;
  return 256 + 2 ** Math.ceil(Math.log2(bytes + 352));
}

const SIOCGSTAMP = 0x8906;
const SIOCGSTAMPNS = 0x8907;
/**
 * Requests about the network, which work on every socket. They need the
 * whole of the network, which needs sockets, so syscalls.ts fills this in.
 */
let networkIoctl: (task: TaskContext, s: Socket, request: number, arg: number) => number | null = () => null;
export function setNetworkIoctl(f: typeof networkIoctl): void {
  networkIoctl = f;
}

export abstract class Socket extends OpenFile {
  readonly ns: NetNamespace;
  /** Changes only with IPV6_ADDRFORM. */
  family: number;
  readonly type: number;
  readonly protocol: number;
  /** Woken when there may be something to read or accept, and when there is room to write. */
  readonly incoming = new WaitQueue();
  readonly outgoing = new WaitQueue();
  private readonly both = [this.incoming, this.outgoing];
  readonly creator: { uid: number; gid: number };
  /** Whose programs see its packets. */
  group: Cgroup | null = null;
  private cookieValue = 0;
  closed = false;
  /** Whatever it sends from now on is no longer on behalf of a program. */
  ownerless = false;

  // Options, see socket(7).
  debug = false;
  reuseAddress = false;
  reusePort = false;
  keepAlive = false;
  broadcast = false;
  dontRoute = false;
  oobInline = false;
  noCheck = false;
  bsdCompat = false;
  linger: number | null = null;
  priority = 0;
  mark = 0;
  /** Interface index of SO_BINDTODEVICE, or 0. */
  boundDevice = 0;
  receiveBuffer: number;
  sendBuffer: number;
  /** SO_BUF_LOCK: sizes that a program chose are not tuned. */
  receiveBufferLocked = false;
  sendBufferLocked = false;
  receiveLowWater = 1;
  receiveTimeout = Infinity;
  sendTimeout = Infinity;
  /** SO_TIMESTAMP: 0 off, 1 microseconds, 2 nanoseconds. */
  timestamps = 0;
  /** SO_TIMESTAMPING. */
  timestamping = 0;
  /** The last option about them had one of the newer numbers, and so do the messages. */
  timestampsNew = false;
  passCredentials = false;
  passPidfd = false;
  reportOverflow = false;
  reportMark = false;
  reportPriority = false;
  /** SO_TXTIME: the clock for the departure of single messages, and flags. */
  departure: [clock: number, flags: number] = [0, 0];
  departs = false;
  peekOffset = -1;
  noFcs = false;
  /** Settings that change nothing here but are remembered, by level and name. */
  idle: Record<string, number> = {};
  selectErrorQueue = false;
  busyPoll = 0;
  maxPacingRate = -1n;
  incomingCpu = -1;
  zeroCopy = false;
  filter: SocketFilter | null = null;
  filterLocked = false;
  /** With whom an address is shared, once somebody does. */
  team: Team | null = null;
  txRehash = 1;

  /** SO_ERROR. */
  pendingError = 0;
  /** Messages that did not fit. */
  drops = 0;
  lastStamp = 0n;
  readonly errors: SocketErrorReport[] = [];

  constructor(task: TaskContext | null, ns: NetNamespace, family: number, type: number, protocol: number) {
    const uid = task?.cred.fsuid ?? 0;
    const gid = task?.cred.fsgid ?? 0;
    const inode = ns.stack.sockfs.make(uid, gid, ns.kernel.realtime());
    super(inode, null, O_RDWR);
    inode.socket = this;
    this.ns = ns.hold();
    this.family = family;
    this.type = type;
    this.protocol = protocol;
    this.creator = { uid, gid };
    this.joinGroup(groupOf(task));
    this.receiveBuffer = ns.sysctl.rmem_default;
    this.sendBuffer = ns.sysctl.wmem_default;
    ns.sockets.add(this);
  }

  /** A number that no other socket ever has, SO_COOKIE. */
  get cookie(): number {
    return (this.cookieValue ||= this.ns.stack.nextCookie());
  }

  joinGroup(group: Cgroup | null): void {
    this.group?.countSockets(-1);
    this.group = group;
    group?.countSockets(1);
  }

  // ---- what the kinds of sockets implement

  bind(task: TaskContext, address: Uint8Array): void {
    fail(EOPNOTSUPP);
  }
  connect(task: TaskContext, address: Uint8Array, nonBlocking: boolean): Maybe<number> {
    return fail(EOPNOTSUPP);
  }
  listen(task: TaskContext, backlog: number): void {
    fail(EOPNOTSUPP);
  }
  /** The next connection. */
  accept(task: TaskContext, nonBlocking: boolean): Maybe<Socket | number> {
    return fail(EOPNOTSUPP);
  }
  /** The address that accept(2) reports. */
  acceptedFrom(): Uint8Array {
    return this.address(true);
  }
  /** Address of this end, or of the other end. Fails with ENOTCONN. */
  address(peer: boolean): Uint8Array {
    return fail(EOPNOTSUPP);
  }
  shutdown(how: number): void {
    fail(EOPNOTSUPP);
  }
  /** Returns the number of bytes taken, or a negative error number. */
  abstract send(task: TaskContext, m: Message): Maybe<number>;
  abstract receive(task: TaskContext, m: Message): Maybe<number>;
  /** Options of the levels above SOL_SOCKET. */
  protected setLevelOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    fail(EOPNOTSUPP);
  }
  protected getLevelOption(task: TaskContext, level: number, name: number, length: number, input: OptionInput): OptionValue {
    return fail(EOPNOTSUPP);
  }
  /** Credentials of the other end, SO_PEERCRED. */
  get peerCredentials(): PeerCred | null {
    return null;
  }
  get listening(): boolean {
    return false;
  }
  /** Bytes waiting to be read and to be sent, for `ss`. */
  get queued(): [receive: number, send: number] {
    return [0, 0];
  }
  /** Memory used by both directions, for SO_MEMINFO and /proc/net/sockstat. */
  get memory(): [receive: number, send: number] {
    return this.queued;
  }
  /** How much has to be there for a reader to wake up. */
  setLowWater(v: number): void {
    this.receiveLowWater = v < 0 ? 0x7fffffff : v || 1;
  }
  /** Whether SOF_TIMESTAMPING_OPT_ID has something to count from. */
  get countable(): boolean {
    return true;
  }
  /** A buffer size changed. */
  bufferChanged(): void {}
  deviceBindingChanged(): void {}
  /** Whether SO_REUSEPORT means something here, and is on. */
  get canTeamUp(): boolean {
    return false;
  }
  /** SIOCINQ and friends. */
  protected socketIoctl(task: TaskContext, request: number, arg: number): number {
    if (request === SIOCGSTAMP || request === SIOCGSTAMPNS) {
      // Nobody writes down when messages between programs came.
      if (this.family === AF_UNIX || this.family === AF_NETLINK) fail(ENOTTY);
      return this.readStamp(task, arg, request === SIOCGSTAMPNS);
    }
    return networkIoctl(task, this, request, arg) ?? fail(ENOTTY);
  }
  /** When the last message came in. Remembered from the first question on. */
  private readStamp(task: TaskContext, arg: number, nanoseconds: boolean): number {
    this.wantsStamp = true;
    if (this.lastStamp === 0n) return -ENOENT;
    task.mem.writeU64(arg, this.lastStamp / 1000000000n);
    task.mem.writeU64(arg + 8, (this.lastStamp % 1000000000n) / (nanoseconds ? 1n : 1000n));
    return 0;
  }
  wantsStamp = false;

  // ---- options

  setOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    if (level === SOL_SOCKET) setSocketOption(task, this, name, value);
    else this.setLevelOption(task, level, name, value);
  }
  getOption(task: TaskContext, level: number, name: number, length: number, input: OptionInput): OptionValue {
    if (level === SOL_SOCKET) return getSocketOption(task, this, name, length);
    return this.getLevelOption(task, level, name, length, input);
  }

  /** The kind of socket, as /proc/net/protocols calls it. */
  get protocolName(): string {
    const { family, type, protocol } = this;
    if (family === AF_UNIX) return type === SOCK_STREAM ? 'UNIX-STREAM' : 'UNIX';
    if (family === AF_NETLINK) return 'NETLINK';
    if (family === AF_PACKET) return 'PACKET';
    const v6 = family === AF_INET6 ? 'v6' : '';
    if (type === SOCK_STREAM) return `TCP${v6}`;
    if (type === SOCK_RAW) return `RAW${v6}`;
    if (protocol === IPPROTO_UDPLITE) return v6 ? 'UDPLITEv6' : 'UDP-Lite';
    return `${protocol === IPPROTO_UDP ? 'UDP' : 'PING'}${v6}`;
  }

  // ---- OpenFile

  override announces(): boolean {
    return true;
  }
  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    if (buf.left === 0) return 0;
    const m = new Message(buf, 0, nonBlocking || this.nonBlocking);
    m.wantsName = false;
    return this.finishRead(this.receive(task, m), m);
  }
  /** Reading ignores control data, but file descriptors in it still have to be dropped. */
  private finishRead(result: Maybe<number>, m: Message): Maybe<number> {
    if (isBlocking(result)) return this.readLater(result, m);
    if (m.controls.length > 0) dropControls(m);
    return result;
  }
  private *readLater(result: Blocking<number>, m: Message): Blocking<number> {
    const n = yield* result;
    if (m.controls.length > 0) dropControls(m);
    return n;
  }
  override write(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    return this.send(task, new Message(buf, 0, nonBlocking || this.nonBlocking));
  }
  override pollQueues(): readonly WaitQueue[] {
    return this.both;
  }
  override ioctl(task: TaskContext, request: number, arg: number): Maybe<number> {
    return this.socketIoctl(task, request, arg);
  }
  protected override release(): void {
    this.closed = true;
    this.shut();
    this.ownerless = true;
    this.useFilter(null);
    this.team?.leave(this);
    this.ns.sockets.delete(this);
    this.joinGroup(null);
    this.ns.drop();
  }
  /** The last file descriptor is gone. */
  protected abstract shut(): void;

  // ---- help for the implementations

  useFilter(program: PacketProgram | null): void {
    this.filter?.drop();
    this.filter = program && new SocketFilter(program);
  }
  /** Take the pending error away. */
  takeError(): number {
    const e = this.pendingError;
    this.pendingError = 0;
    return e;
  }
  /** What SO_ERROR tells. */
  askError(): number {
    return this.takeError();
  }
  /** Report an asynchronous error. */
  setError(errno: number): void {
    this.pendingError = errno;
    this.wakeAll();
  }
  wakeAll(events = 0): void {
    this.incoming.wakeAll(events);
    this.outgoing.wakeAll(events);
  }

  readDeadline(nonBlocking: boolean): number {
    return nonBlocking ? 0 : this.receiveTimeout === Infinity ? Infinity : this.ns.kernel.now() + this.receiveTimeout;
  }
  writeDeadline(nonBlocking: boolean): number {
    return nonBlocking ? 0 : this.sendTimeout === Infinity ? Infinity : this.ns.kernel.now() + this.sendTimeout;
  }
  /**
   * Sleep once. Returns 0 when it is time to look again, else the negative
   * error number that the call ends with. With a timeout, a signal always ends
   * the call, see signal(7).
   */
  *pause(task: TaskContext, queue: WaitQueue, deadline: number, exclusive = false): Blocking<number> {
    if (deadline <= this.ns.kernel.now()) return -EAGAIN;
    const why = yield* task.sleep(queue, { deadline, exclusive });
    if (why === 'event') return 0;
    if (why === 'timeout') return -EAGAIN;
    return deadline === Infinity ? -RESTART_IF_ALLOWED : -EINTR;
  }

  /** Writing after the end of the connection. */
  brokenPipe(task: TaskContext, m: Message): number {
    if (!(m.flags & MSG_NOSIGNAL)) task.raise(SIGPIPE);
    return -EPIPE;
  }

  queueError(e: SocketErrorReport): void {
    if (this.errors.length > 256) return;
    this.errors.push(e);
    if (e.origin !== SO_EE_ORIGIN_NONE && this.pendingError === 0 && e.errno !== 0 && e.errno !== 42) this.pendingError = e.errno;
    this.wakeAll(0x8);
  }

  /** recvmsg with MSG_ERRQUEUE never waits. */
  protected takeErrorReport(m: Message, describe: (e: SocketErrorReport, m: Message) => void): number {
    const e = this.errors[0];
    if (!e) return -EAGAIN;
    const n = Math.min(m.data.left, e.payload.length);
    if (n > 0) m.data.put(e.payload.subarray(0, n));
    if (n < e.payload.length) m.result |= MSG_TRUNC;
    if (!(m.flags & MSG_PEEK)) {
      this.errors.shift();
      // The next report becomes the pending error.
      this.pendingError = this.errors[0]?.origin ? this.errors[0].errno : 0;
    }
    m.name = e.name;
    m.result |= MSG_ERRQUEUE;
    if (m.wantsControl) describe(e, m);
    return n;
  }
}

/** Nobody took what came with a message. */
export function dropControls(m: Message): void {
  for (const c of m.controls) c.discard?.();
  m.controls = [];
}

/** For calls that need a connected socket. */
export function needPeer<T>(v: T | null | undefined): T {
  return v ?? fail(ENOTCONN);
}

export const invalid = (): never => fail(EINVAL);
