/** Netlink sockets by protocol. */
import type { TaskContext } from '../../kernel/context.ts';
import { EPROTONOSUPPORT, fail } from '../../kernel/errno.ts';
import type { Socket } from '../socket.ts';

export function openNetlink(_task: TaskContext, _type: number, _protocol: number): Socket {
  return fail(EPROTONOSUPPORT);
}
