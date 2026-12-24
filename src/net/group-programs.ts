/**
 * Programs of control groups that see the packets of sockets, see
 * src/kernel/bpf/group-packets.ts. A socket belongs to the group of the
 * thread that made it, wherever the thread goes later. An accepted socket
 * belongs to the group of its listener.
 */
import { groupVerdict, groupsWatch } from '../kernel/bpf/group-packets.ts';
import type { SocketFacts } from '../kernel/bpf/group-packets.ts';
import type { Bpf } from '../kernel/bpf/programs.ts';
import type { Cgroup } from '../kernel/cgroup.ts';
import type { TaskContext } from '../kernel/context.ts';
import { ENOBUFS, EPERM } from '../kernel/errno.ts';
import type { Task } from '../kernel/task.ts';
import type { Ip } from './addr.ts';
import { toMapped, writeIp } from './addr.ts';
import { AF_INET6, SOCK_RAW } from './constants.ts';
import type { NetDevice } from './device.ts';
import { contextOf } from './filter.ts';
import type { InetSocket } from './inet.ts';
import type { Packet } from './packet.ts';
import type { Socket } from './socket.ts';
import type { Conn } from './tcp/conn.ts';
import { SYN_RECV } from './tcp/states.ts';

/** Kernels without control groups exist in tests. */
export const groupOf = (task: TaskContext | null): Cgroup | null => (task as Partial<Task> | null)?.cgroup ?? null;
const programsOf = (s: Socket): Bpf | undefined => (s.ns.kernel as { bpf?: Bpf }).bpf;

/** A quick answer for the usual case that nobody watches. */
export function isWatched(s: Socket): boolean {
  if (s.group === null) return false;
  const bpf = programsOf(s);
  return bpf !== undefined && groupsWatch(bpf);
}

function bytesOf(ip: Ip, wide: boolean): Uint8Array {
  const b = new Uint8Array(wide || typeof ip === 'string' ? 16 : 4);
  if (ip !== 0) writeIp(b, 0, wide && typeof ip === 'number' ? toMapped(ip) : ip);
  return b;
}
/** What is known of the socket, which can differ from what the packet says. */
function factsOf(s: InetSocket, c: Conn | null): SocketFacts {
  // Until the handshake is over there is only the listener.
  const end = c !== null && !(c.listener !== null && c.state === SYN_RECV) ? c : s;
  const wide = s.family === AF_INET6 || end === c;
  return {
    group: s.group!,
    get cookie() {
      return s.cookie;
    },
    uid: s.creator.uid,
    family: s.family,
    local: bytesOf(end.localIp, wide),
    remote: bytesOf(end.remoteIp ?? 0, wide),
    localPort: s.type === SOCK_RAW ? s.protocol : end.localPort,
    remotePort: end.remotePort,
  };
}

/** Whether a watched socket may have a packet, which starts with its IP header. */
export function mayArrive(s: InetSocket, c: Conn | null, p: Packet): boolean {
  return groupVerdict(programsOf(s)!, false, contextOf(p, 0, p.net), factsOf(s, c)) === 'pass';
}
/** Whether a packet of a watched socket may go. Returns 0, -EPERM, or -ENOBUFS when it just gets lost. */
export function mayLeave(p: Packet, dev: NetDevice): number {
  const { conn } = p;
  if (conn !== null && conn.unowned) return 0;
  const context = { ...contextOf(p, 0, p.net), ifindex: dev.index };
  const verdict = groupVerdict(programsOf(p.sock!)!, true, context, factsOf(p.sock as InetSocket, conn));
  return verdict === 'refused' ? -EPERM : verdict === 'lost' ? -ENOBUFS : 0;
}
