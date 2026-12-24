/** Which kinds of sockets there are, see socket(2). */
import type { TaskContext } from '../kernel/context.ts';
import { CAP_NET_RAW } from '../kernel/cred.ts';
import { EAFNOSUPPORT, EINVAL, EOPNOTSUPP, EPERM, EPROTONOSUPPORT, ESOCKTNOSUPPORT, fail } from '../kernel/errno.ts';
import * as C from './constants.ts';
import { openNetlink } from './netlink/open.ts';
import { PacketSocket } from './packet-socket.ts';
import { openPing, RawSocket } from './raw.ts';
import type { Socket } from './socket.ts';
import { TcpSocket } from './tcp/socket.ts';
import { UdpSocket } from './udp.ts';
import { UnixSocket } from './unix.ts';

const HIGHEST_TYPE = 10;

export function openSocket(task: TaskContext, family: number, type: number, protocol: number): Socket {
  if (family < 0 || family > 45) fail(EAFNOSUPPORT);
  if (type < 0 || type > HIGHEST_TYPE) fail(EINVAL);
  switch (family) {
    case C.AF_UNIX: return openUnix(task, type, protocol);
    case C.AF_INET:
    case C.AF_INET6: return openInet(task, family, type, protocol);
    case C.AF_NETLINK: return openNetlink(task, type, protocol);
    case C.AF_PACKET: return openPacket(task, type, protocol);
    default: return fail(EAFNOSUPPORT);
  }
}

function openUnix(task: TaskContext, type: number, protocol: number): UnixSocket {
  if (protocol !== 0 && protocol !== C.AF_UNIX) fail(EPROTONOSUPPORT);
  // Raw means the same as datagram here.
  if (type === C.SOCK_RAW) type = C.SOCK_DGRAM;
  if (type !== C.SOCK_STREAM && type !== C.SOCK_DGRAM && type !== C.SOCK_SEQPACKET) fail(ESOCKTNOSUPPORT);
  return new UnixSocket(task, task.netns, type);
}

function openInet(task: TaskContext, family: number, type: number, protocol: number): Socket {
  const { netns } = task;
  if (protocol < 0 || protocol > 262) fail(EINVAL);
  if (type === C.SOCK_STREAM) {
    if (protocol !== 0 && protocol !== C.IPPROTO_TCP) fail(EPROTONOSUPPORT);
    return new TcpSocket(task, netns, family);
  }
  if (type === C.SOCK_DGRAM) {
    if (protocol === 0 || protocol === C.IPPROTO_UDP || protocol === C.IPPROTO_UDPLITE) return new UdpSocket(task, netns, family, protocol || C.IPPROTO_UDP);
    return openPing(task, netns, family, protocol);
  }
  if (type !== C.SOCK_RAW) fail(ESOCKTNOSUPPORT);
  if (protocol === 0) fail(EPROTONOSUPPORT);
  if (!task.capable(CAP_NET_RAW, netns.owner)) fail(EPERM);
  return new RawSocket(task, netns, family, protocol);
}

function openPacket(task: TaskContext, type: number, protocol: number): PacketSocket {
  if (!task.capable(CAP_NET_RAW, task.netns.owner)) fail(EPERM);
  if (type !== C.SOCK_RAW && type !== C.SOCK_DGRAM && type !== C.SOCK_PACKET) fail(ESOCKTNOSUPPORT);
  // The protocol comes in network byte order.
  const p = protocol & 0xffff;
  return new PacketSocket(task, task.netns, type, ((p & 0xff) << 8) | (p >> 8));
}

/** socketpair(2). Only Unix sockets can do it. */
export function openPair(task: TaskContext, family: number, type: number, protocol: number): [Socket, Socket] {
  if (family !== C.AF_UNIX) {
    openSocket(task, family, type, protocol).drop();
    return fail(EOPNOTSUPP);
  }
  if (protocol !== 0 && protocol !== C.AF_UNIX) fail(EPROTONOSUPPORT);
  if (type === C.SOCK_RAW) type = C.SOCK_DGRAM;
  if (type !== C.SOCK_STREAM && type !== C.SOCK_DGRAM && type !== C.SOCK_SEQPACKET) fail(ESOCKTNOSUPPORT);
  return UnixSocket.pair(task, task.netns, type);
}
