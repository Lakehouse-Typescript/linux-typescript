/** Options of level SOL_SOCKET, see socket(7). */
import { SocketProgram } from '../kernel/bpf/socket-filter.ts';
import type { TaskContext } from '../kernel/context.ts';
import { CAP_NET_ADMIN, CAP_NET_RAW } from '../kernel/cred.ts';
import {
  EACCES, EDOM, EINVAL, ENODEV, ENOENT, ENOPROTOOPT, ENOTCONN, EOPNOTSUPP, EPERM, ERANGE, fail,
} from '../kernel/errno.ts';
import type { UserMemory } from '../kernel/iobuf.ts';
import type { Task } from '../kernel/task.ts';
import { fromBytes, toBytes } from '../lib/bytes.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { ClassicFilter } from './bpf.ts';
import * as C from './constants.ts';
import { Team } from './filter.ts';
import type { PacketProgram } from './filter.ts';
import type { Socket } from './socket.ts';

/** What getsockopt returns: an int, or bytes. */
export type OptionValue = number | Uint8Array;

/** The argument of setsockopt, read from the program when it is needed. */
export class OptionInput {
  private readonly mem: UserMemory;
  readonly addr: number;
  readonly length: number;

  constructor(mem: UserMemory, addr: number, length: number) {
    this.mem = mem;
    this.addr = addr;
    this.length = length;
  }
  int(): number {
    if (this.length < 4) fail(EINVAL);
    return this.mem.readI32(this.addr);
  }
  /** Several IP options also take a single byte. */
  intOrByte(): number {
    if (this.length >= 4) return this.mem.readI32(this.addr);
    return this.length >= 1 ? this.mem.readU8(this.addr) : 0;
  }
  bytes(max = this.length): Uint8Array {
    return this.mem.read(this.addr, Math.min(max, this.length));
  }
  /** A structure that must be there completely. */
  struct(size: number): StructReader {
    if (this.length < size) fail(EINVAL);
    return new StructReader(this.mem.read(this.addr, size));
  }
  at(addr: number, length: number): Uint8Array {
    return this.mem.read(addr, length);
  }
  /** Some options answer in the structure that they came with. */
  write(at: number, data: Uint8Array): void {
    this.mem.write(this.addr + at, data);
  }
}

/** What Documentation/networking/timestamping.rst lists, without the clocks of network cards. */
const TIMESTAMPING_FLAGS = 0x7ffff;
const OPT_ID = 1 << 7;
const OPT_TSONLY = 1 << 11;
const OPT_STATS = 1 << 12;
const BIND_PHC = 1 << 15;
const OPT_ID_TCP = 1 << 16;
/** CLOCK_REALTIME, CLOCK_MONOTONIC and CLOCK_TAI. */
const DEPARTURE_CLOCKS = [0, 1, 11];

const MIN_SEND = 4608;
const MIN_RECEIVE = 2304;
const HUGE = 0x3fffffff;

export function netAdmin(task: TaskContext, s: Socket): boolean {
  return task.capable(CAP_NET_ADMIN, s.ns.owner);
}
export function netRaw(task: TaskContext, s: Socket): boolean {
  return task.capable(CAP_NET_RAW, s.ns.owner);
}

/** struct sock_fprog. The program itself is looked at later, when it is known that it may be used. */
export function classicProgram(value: OptionInput): () => PacketProgram {
  if (value.length !== 16) fail(EINVAL);
  return () => {
    const r = value.struct(16);
    const n = r.u16();
    const at = r.at(8).u64();
    if (n === 0 || n > 4096 || at === 0) fail(EINVAL);
    return new ClassicFilter(value.at(at, n * 8));
  };
}
/** The program decides from now on who of the sockets at this address gets a packet. */
function steer(s: Socket, program: PacketProgram): void {
  if (s.canTeamUp) Team.of(s).use(program);
  else {
    program.drop?.();
    fail(EINVAL);
  }
}

function timeout(value: OptionInput): number {
  const r = value.struct(16);
  const seconds = r.i64();
  const micros = r.i64();
  if (micros < 0 || micros >= 1000000) fail(EDOM);
  if (seconds < 0) return 0;
  if (seconds === 0 && micros === 0) return Infinity;
  return seconds * 1e9 + micros * 1e3;
}

function setTimestamping(s: Socket, v: number): void {
  if (v & ~TIMESTAMPING_FLAGS) fail(EINVAL);
  if (v & OPT_ID_TCP && !(v & OPT_ID)) fail(EINVAL);
  if (v & OPT_ID && !s.countable) fail(EINVAL);
  if (v & OPT_STATS && !(v & OPT_TSONLY)) fail(EINVAL);
  if (v & BIND_PHC) fail(EOPNOTSUPP);
  s.timestamping = v;
}
/** struct sock_txtime. Nothing here waits for the time, as on every interface without a scheduler for it. */
function setDeparture(task: TaskContext, s: Socket, value: OptionInput): void {
  if (value.length !== 8) fail(EINVAL);
  const r = value.struct(8);
  const clock = r.i32();
  const flags = r.u32();
  if (clock !== 1 && !netAdmin(task, s)) fail(EPERM);
  if (!DEPARTURE_CLOCKS.includes(clock) || flags & ~3) fail(EINVAL);
  s.departure = [clock, flags];
  s.departs = true;
}
const isTcp = (s: Socket): boolean => (s.family === C.AF_INET || s.family === C.AF_INET6) && s.type === C.SOCK_STREAM;
/** UDP without its lite variant. */
const isUdp = (s: Socket): boolean => (s.family === C.AF_INET || s.family === C.AF_INET6) && s.protocol === C.IPPROTO_UDP && s.type === C.SOCK_DGRAM;
/** Raw and echo sockets always look at the start. */
const canPeekLater = (s: Socket): boolean => s.family === C.AF_UNIX || isTcp(s) || isUdp(s) || (s.protocol === C.IPPROTO_UDPLITE && s.type === C.SOCK_DGRAM);

export function setSocketOption(task: TaskContext, s: Socket, name: number, value: OptionInput): void {
  if (name === C.SO_BINDTODEVICE) return bindToDevice(task, s, value);
  if (name === C.SO_TXTIME) return setDeparture(task, s, value);
  const v = value.int();
  const on = v !== 0;
  const { sysctl } = s.ns;
  switch (name) {
    case C.SO_DEBUG:
      if (on && !netAdmin(task, s)) fail(EPERM);
      s.debug = on;
      break;
    case C.SO_REUSEADDR:
      s.reuseAddress = on;
      break;
    case C.SO_REUSEPORT:
      if (on && s.family !== C.AF_INET && s.family !== C.AF_INET6) fail(EOPNOTSUPP);
      s.reusePort = on;
      break;
    case C.SO_TYPE:
    case C.SO_PROTOCOL:
    case C.SO_DOMAIN:
    case C.SO_ERROR:
      return fail(ENOPROTOOPT);
    case C.SO_DONTROUTE:
      s.dontRoute = on;
      s.deviceBindingChanged();
      break;
    case C.SO_BROADCAST:
      s.broadcast = on;
      break;
    case C.SO_SNDBUF:
      s.sendBuffer = Math.max(MIN_SEND, Math.min(v >>> 0, sysctl.wmem_max) * 2);
      s.sendBufferLocked = true;
      s.bufferChanged();
      s.outgoing.wakeAll();
      break;
    case C.SO_SNDBUFFORCE:
      if (!netAdmin(task, s)) fail(EPERM);
      s.sendBuffer = Math.max(MIN_SEND, Math.min(Math.max(v, 0), HUGE) * 2);
      s.sendBufferLocked = true;
      s.bufferChanged();
      s.outgoing.wakeAll();
      break;
    case C.SO_RCVBUF:
      s.receiveBuffer = Math.max(MIN_RECEIVE, Math.min(v >>> 0, sysctl.rmem_max) * 2);
      s.receiveBufferLocked = true;
      s.bufferChanged();
      break;
    case C.SO_RCVBUFFORCE:
      if (!netAdmin(task, s)) fail(EPERM);
      s.receiveBuffer = Math.max(MIN_RECEIVE, Math.min(Math.max(v, 0), HUGE) * 2);
      s.receiveBufferLocked = true;
      s.bufferChanged();
      break;
    case C.SO_KEEPALIVE:
      s.keepAlive = on;
      s.bufferChanged();
      break;
    case C.SO_OOBINLINE:
      s.oobInline = on;
      break;
    case C.SO_NO_CHECK:
      s.noCheck = on;
      break;
    case C.SO_PRIORITY:
      if ((v < 0 || v > 6) && !netRaw(task, s) && !netAdmin(task, s)) fail(EPERM);
      s.priority = v;
      break;
    case C.SO_LINGER: {
      const r = value.struct(8);
      s.linger = r.i32() ? r.i32() >>> 0 : null;
      break;
    }
    case C.SO_BSDCOMPAT:
      break;
    case C.SO_PASSCRED:
      if (s.family !== C.AF_UNIX && s.family !== C.AF_NETLINK) fail(EOPNOTSUPP);
      s.passCredentials = on;
      break;
    case C.SO_PASSPIDFD:
      if (s.family !== C.AF_UNIX) fail(EOPNOTSUPP);
      s.passPidfd = on;
      break;
    case C.SO_PASSSEC:
      if (s.family !== C.AF_UNIX && s.family !== C.AF_NETLINK) fail(EOPNOTSUPP);
      s.idle[name] = flag(on);
      break;
    case C.SO_TIMESTAMP:
    case C.SO_TIMESTAMP_NEW:
      s.timestamps = on ? 1 : 0;
      if (v !== 0) s.timestampsNew = name === C.SO_TIMESTAMP_NEW;
      break;
    case C.SO_TIMESTAMPNS:
    case C.SO_TIMESTAMPNS_NEW:
      s.timestamps = on ? 2 : 0;
      if (v !== 0) s.timestampsNew = name === C.SO_TIMESTAMPNS_NEW;
      break;
    case C.SO_TIMESTAMPING:
    case C.SO_TIMESTAMPING_NEW:
      setTimestamping(s, v);
      s.timestampsNew = name === C.SO_TIMESTAMPING_NEW;
      break;
    case C.SO_RCVLOWAT:
      s.setLowWater(v);
      s.incoming.wakeAll();
      break;
    case C.SO_SNDLOWAT:
      return fail(ENOPROTOOPT);
    case C.SO_RCVTIMEO:
    case C.SO_RCVTIMEO_NEW:
      s.receiveTimeout = timeout(value);
      break;
    case C.SO_SNDTIMEO:
    case C.SO_SNDTIMEO_NEW:
      s.sendTimeout = timeout(value);
      break;
    case C.SO_ATTACH_FILTER: {
      const program = classicProgram(value);
      if (s.filterLocked) fail(EPERM);
      s.useFilter(program());
      break;
    }
    case C.SO_ATTACH_REUSEPORT_CBPF: {
      const program = classicProgram(value);
      if (s.filterLocked) fail(EPERM);
      steer(s, program());
      break;
    }
    case C.SO_DETACH_FILTER:
      if (s.filterLocked) fail(EPERM);
      if (!s.filter) fail(ENOENT);
      s.useFilter(null);
      break;
    case C.SO_LOCK_FILTER:
      if (s.filterLocked && !on) fail(EPERM);
      s.filterLocked = on;
      break;
    case C.SO_ATTACH_BPF:
    case C.SO_ATTACH_REUSEPORT_EBPF: {
      if (value.length !== 4) fail(EINVAL);
      if (s.filterLocked) fail(EPERM);
      const program = SocketProgram.of(task as Task, v);
      if (name === C.SO_ATTACH_BPF) s.useFilter(program);
      else steer(s, program);
      break;
    }
    case C.SO_DETACH_REUSEPORT_BPF:
      if (!s.reusePort && s.team === null) fail(EINVAL);
      if (!s.team?.program) fail(ENOENT);
      s.team!.use(null);
      break;
    case C.SO_MARK:
      if (!netAdmin(task, s) && !netRaw(task, s)) fail(EPERM);
      s.mark = v >>> 0;
      s.deviceBindingChanged();
      break;
    case C.SO_RCVMARK:
      if (!netAdmin(task, s) && !netRaw(task, s)) fail(EPERM);
      s.reportMark = on;
      break;
    case C.SO_RCVPRIORITY:
      s.reportPriority = on;
      break;
    case C.SO_RXQ_OVFL:
      s.reportOverflow = on;
      break;
    case C.SO_PEEK_OFF:
      if (!canPeekLater(s)) fail(EOPNOTSUPP);
      if (v < -1) fail(EINVAL);
      s.peekOffset = v;
      break;
    case C.SO_NOFCS:
      s.noFcs = on;
      break;
    case C.SO_SELECT_ERR_QUEUE:
      s.selectErrorQueue = on;
      break;
    case C.SO_BUSY_POLL:
      if (v < 0) fail(EINVAL);
      if (v > 0 && !netAdmin(task, s)) fail(EPERM);
      s.busyPoll = v;
      break;
    case C.SO_PREFER_BUSY_POLL:
    case C.SO_BUSY_POLL_BUDGET:
      if (v !== 0 && !netAdmin(task, s)) fail(EPERM);
      if (name === C.SO_BUSY_POLL_BUDGET && (v < 0 || v > 0xffff)) fail(EINVAL);
      s.idle[name] = flag(on);
      break;
    case C.SO_WIFI_STATUS:
      s.idle[name] = flag(on);
      break;
    case C.SO_MAX_PACING_RATE:
      s.maxPacingRate = value.length >= 8 ? value.struct(8).big() : v === -1 ? -1n : BigInt(v >>> 0);
      break;
    case C.SO_INCOMING_CPU:
      s.incomingCpu = v;
      break;
    case C.SO_CNX_ADVICE:
      break;
    case C.SO_ZEROCOPY:
      if (!isTcp(s) && !isUdp(s)) fail(EOPNOTSUPP);
      if (v < 0 || v > 1) fail(EINVAL);
      s.zeroCopy = on;
      break;
    case C.SO_BINDTOIFINDEX:
      // Nobody checks whether such a device exists.
      bindToIndex(task, s, v);
      break;
    case C.SO_BUF_LOCK:
      if (v & ~3) fail(EINVAL);
      s.sendBufferLocked = (v & 1) !== 0;
      s.receiveBufferLocked = (v & 2) !== 0;
      break;
    case C.SO_RESERVE_MEM:
      return fail(v < 0 ? EINVAL : EOPNOTSUPP);
    case C.SO_PASSRIGHTS:
      return fail(EOPNOTSUPP);
    case C.SO_TXREHASH:
      if (!isTcp(s)) fail(EOPNOTSUPP);
      if (v < -1 || v > 1) fail(EINVAL);
      s.txRehash = v === -1 ? 1 : v;
      break;
    default:
      return fail(ENOPROTOOPT);
  }
}

function bindToDevice(task: TaskContext, s: Socket, value: OptionInput): void {
  if (value.length < 0) fail(EINVAL);
  const raw = value.bytes(15);
  const end = raw.indexOf(0);
  const name = fromBytes(raw, 0, end < 0 ? raw.length : end);
  let index = 0;
  if (name !== '') index = (s.ns.byName(name) ?? fail(ENODEV)).index;
  bindToIndex(task, s, index);
}
function bindToIndex(task: TaskContext, s: Socket, index: number): void {
  if (index < 0) fail(EINVAL);
  // Leaving a device needs a privilege, choosing one for the first time does not.
  if (s.boundDevice !== 0 && !netRaw(task, s)) fail(EPERM);
  s.boundDevice = index;
  s.deviceBindingChanged();
}

const flag = (on: boolean): number => (on ? 1 : 0);

function timeoutValue(ns: number): Uint8Array {
  if (ns === Infinity) return new Uint8Array(16);
  // Zero means "no timeout", so an immediate one shows as something else.
  const micros = Math.max(0, Math.floor(ns / 1e3));
  return new StructWriter(16).u64(Math.floor(micros / 1e6)).u64(micros % 1e6).bytes;
}

export function getSocketOption(task: TaskContext, s: Socket, name: number, length: number): OptionValue {
  switch (name) {
    case C.SO_DEBUG: return flag(s.debug);
    case C.SO_REUSEADDR: return flag(s.reuseAddress);
    case C.SO_REUSEPORT: return flag(s.reusePort);
    case C.SO_TYPE: return s.type;
    // What a packet socket listens to is not a protocol of the socket.
    case C.SO_PROTOCOL: return s.family === C.AF_PACKET ? 0 : s.protocol;
    case C.SO_DOMAIN: return s.family;
    case C.SO_ERROR: return s.askError();
    case C.SO_DONTROUTE: return flag(s.dontRoute);
    case C.SO_BROADCAST: return flag(s.broadcast);
    case C.SO_SNDBUF: return s.sendBuffer;
    case C.SO_RCVBUF: return s.receiveBuffer;
    case C.SO_KEEPALIVE: return flag(s.keepAlive);
    case C.SO_OOBINLINE: return flag(s.oobInline);
    case C.SO_NO_CHECK: return flag(s.noCheck);
    case C.SO_PRIORITY: return s.priority;
    case C.SO_LINGER: return new StructWriter(8).u32(flag(s.linger !== null)).u32(s.linger ?? 0).bytes;
    case C.SO_BSDCOMPAT: return 0;
    case C.SO_TIMESTAMP: return flag(s.timestamps === 1 && !s.timestampsNew);
    case C.SO_TIMESTAMPNS: return flag(s.timestamps === 2 && !s.timestampsNew);
    case C.SO_TIMESTAMP_NEW: return flag(s.timestamps !== 0 && s.timestampsNew);
    case C.SO_TIMESTAMPNS_NEW: return flag(s.timestamps === 2 && s.timestampsNew);
    case C.SO_TIMESTAMPING: return new StructWriter(8).u32(s.timestamping).bytes;
    case C.SO_TIMESTAMPING_NEW: return new StructWriter(8).u32(s.timestampsNew ? s.timestamping : 0).bytes;
    case C.SO_RCVTIMEO:
    case C.SO_RCVTIMEO_NEW: return timeoutValue(s.receiveTimeout);
    case C.SO_SNDTIMEO:
    case C.SO_SNDTIMEO_NEW: return timeoutValue(s.sendTimeout);
    case C.SO_RCVLOWAT: return s.receiveLowWater;
    case C.SO_SNDLOWAT: return 1;
    case C.SO_PASSCRED:
      if (s.family !== C.AF_UNIX && s.family !== C.AF_NETLINK) fail(EOPNOTSUPP);
      return flag(s.passCredentials);
    case C.SO_PASSPIDFD:
      if (s.family !== C.AF_UNIX) fail(EOPNOTSUPP);
      return flag(s.passPidfd);
    case C.SO_PASSSEC:
      if (s.family !== C.AF_UNIX && s.family !== C.AF_NETLINK) fail(EOPNOTSUPP);
      return s.idle[name] ?? 0;
    case C.SO_PEERCRED: {
      const c = s.peerCredentials;
      const { userns } = task.cred;
      const w = new StructWriter(12);
      if (c) w.u32(c.pid(task)).u32(userns.showUid(c.uid)).u32(userns.showGid(c.gid));
      else w.u32(0).u32(0xffffffff).u32(0xffffffff);
      return w.bytes;
    }
    case C.SO_PEERGROUPS: {
      const c = s.peerCredentials ?? fail(61);
      const w = new StructWriter(c.groups.length * 4);
      for (const g of c.groups) w.u32(task.cred.userns.showGid(g));
      if (length < w.bytes.length) fail(ERANGE);
      return w.bytes;
    }
    case C.SO_PEERNAME: {
      let name;
      try {
        name = s.address(true);
      } catch {
        return fail(ENOTCONN);
      }
      if (name.length < length) fail(EINVAL);
      return name;
    }
    case C.SO_ACCEPTCONN: return flag(s.listening);
    case C.SO_PEERSEC: return fail(ENOPROTOOPT);
    case C.SO_MARK: return s.mark | 0;
    case C.SO_RCVMARK: return flag(s.reportMark);
    case C.SO_RCVPRIORITY: return flag(s.reportPriority);
    case C.SO_RXQ_OVFL: return flag(s.reportOverflow);
    case C.SO_PEEK_OFF: return canPeekLater(s) ? s.peekOffset : fail(EOPNOTSUPP);
    case C.SO_NOFCS: return flag(s.noFcs);
    case C.SO_BINDTODEVICE: {
      if (s.boundDevice === 0) return new Uint8Array(0);
      const dev = s.ns.devices.get(s.boundDevice) ?? fail(ENODEV);
      if (length < 16) fail(EINVAL);
      return toBytes(`${dev.name}\0`);
    }
    case C.SO_ATTACH_FILTER: {
      // The length counts instructions here.
      if (!s.filter) return new Uint8Array(0);
      if (s.filter.program.raw.length === 0) fail(EACCES);
      return s.filter.program.raw;
    }
    case C.SO_LOCK_FILTER: return flag(s.filterLocked);
    case C.SO_BPF_EXTENSIONS: return 64;
    case C.SO_SELECT_ERR_QUEUE: return flag(s.selectErrorQueue);
    case C.SO_BUSY_POLL: return s.busyPoll;
    case C.SO_WIFI_STATUS:
    case C.SO_PREFER_BUSY_POLL: return s.idle[name] ?? 0;
    case C.SO_MAX_PACING_RATE:
      if (length >= 8) return new StructWriter(8).u64(s.maxPacingRate).bytes;
      return s.maxPacingRate < 0n || s.maxPacingRate > 0xffffffffn ? -1 : Number(s.maxPacingRate) | 0;
    case C.SO_INCOMING_CPU: return s.incomingCpu;
    case C.SO_INCOMING_NAPI_ID: return 0;
    case C.SO_MEMINFO: {
      const [r, w] = s.memory;
      return new StructWriter(36).u32(r).u32(s.receiveBuffer).u32(w).u32(s.sendBuffer).u32(0).u32(w).u32(0).u32(0).u32(s.drops).bytes;
    }
    case C.SO_COOKIE: return length < 8 ? fail(EINVAL) : new StructWriter(8).u64(s.cookie).bytes;
    case C.SO_NETNS_COOKIE: return length !== 8 ? fail(EINVAL) : new StructWriter(8).u64(s.ns.cookie).bytes;
    case C.SO_ZEROCOPY: return flag(s.zeroCopy);
    case C.SO_TXTIME: return new StructWriter(8).u32(s.departure[0]).u32(s.departure[1]).bytes;
    case C.SO_PASSRIGHTS: return fail(EOPNOTSUPP);
    case C.SO_BINDTOIFINDEX: return s.boundDevice;
    case C.SO_BUF_LOCK: return flag(s.sendBufferLocked) | (flag(s.receiveBufferLocked) << 1);
    case C.SO_RESERVE_MEM: return 0;
    case C.SO_TXREHASH: return isTcp(s) ? s.txRehash : fail(EOPNOTSUPP);
    default: return fail(ENOPROTOOPT);
  }
}
