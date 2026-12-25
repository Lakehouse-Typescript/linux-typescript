/** What the message families of NETLINK_GENERIC have in common. */
import type { Attributes } from './attributes.ts';
import type { Answer, NetlinkSocket, Request } from './socket.ts';

/** What a command can do, GENL_* flags. */
export const ADMIN = 0x01;
export const DO = 0x02;
export const DUMP = 0x04;
export const HAS_POLICY = 0x08;

export interface GenericRequest extends Request {
  command: number;
  version: number;
  attributes: Attributes;
  dumping: boolean;
}
export interface Family {
  id: number;
  name: string;
  version: number;
  attributes: number;
  commands: Record<number, number>;
  /** Name to number, the numbers are shared by all families. */
  groups: Record<string, number>;
  request(r: GenericRequest): Answer;
  /** A socket is gone. */
  closed?(sock: NetlinkSocket): void;
}
