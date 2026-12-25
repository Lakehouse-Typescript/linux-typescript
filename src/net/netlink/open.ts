/** Netlink sockets by protocol, see netlink(7). */
import type { TaskContext } from '../../kernel/context.ts';
import { ECONNREFUSED, EINVAL, EPROTONOSUPPORT, ESOCKTNOSUPPORT, fail } from '../../kernel/errno.ts';
import { SOCK_DGRAM, SOCK_RAW } from '../constants.ts';
import type { Socket } from '../socket.ts';
import { refuse } from './attributes.ts';
import { connectorProtocol, NETLINK_CONNECTOR } from './connector.ts';
import { diagProtocol } from './diag.ts';
import { genericProtocol } from './generic.ts';
import { netfilterProtocol } from './netfilter.ts';
import { NETLINK_ROUTE, routeProtocol } from './route/index.ts';
import { NetlinkSocket } from './socket.ts';
import type { Protocol } from './socket.ts';

export const NETLINK_USERSOCK = 2;
export const NETLINK_SOCK_DIAG = 4;
export const NETLINK_XFRM = 6;
export const NETLINK_AUDIT = 9;
export const NETLINK_NETFILTER = 12;
export const NETLINK_KOBJECT_UEVENT = 15;
export const NETLINK_GENERIC = 16;

/** For programs that talk to each other. The kernel itself is not there. */
const userProtocol: Protocol = { groups: 32, open: false, chat: true, deaf: true, request: () => refuse(ECONNREFUSED) };
/** The kernel is there, but has nothing to say. */
const silent = (groups: number): Protocol => ({ groups, open: false, chat: false, request: () => refuse(EINVAL) });
/** There is no audit system. libaudit takes this refusal for "not compiled in". */
const auditProtocol: Protocol = { groups: 2, open: false, chat: false, deaf: true, request: () => refuse(ECONNREFUSED) };
/** Events about devices only go out, see uevent.ts. */
const ueventProtocol: Protocol = { groups: 32, open: true, chat: false, request: () => {} };

export const protocols = new Map<number, Protocol>([
  [NETLINK_ROUTE, routeProtocol], [NETLINK_USERSOCK, userProtocol], [NETLINK_SOCK_DIAG, diagProtocol], [NETLINK_XFRM, silent(32)],
  [NETLINK_AUDIT, auditProtocol], [NETLINK_CONNECTOR, connectorProtocol], [NETLINK_NETFILTER, netfilterProtocol], [NETLINK_KOBJECT_UEVENT, ueventProtocol], [NETLINK_GENERIC, genericProtocol],
]);

export function openNetlink(task: TaskContext, type: number, protocol: number): Socket {
  if (type !== SOCK_RAW && type !== SOCK_DGRAM) fail(ESOCKTNOSUPPORT);
  const kind = protocols.get(protocol) ?? fail(EPROTONOSUPPORT);
  return new NetlinkSocket(task, task.netns, type, protocol, kind);
}
