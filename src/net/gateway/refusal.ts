import {
  EACCES, EADDRNOTAVAIL, EAFNOSUPPORT, ECONNREFUSED, EHOSTDOWN, EHOSTUNREACH, ENETDOWN, ENETUNREACH, EPERM,
} from '../../kernel/errno.ts';
import type { Packet } from '../packet.ts';
import type { NetNamespace } from '../namespace.ts';

const ICMP_UNREACHABLE = 3;
const ICMP6_UNREACHABLE = 1;
/** Codes of "destination unreachable", RFC 792, RFC 1812 and RFC 4443. */
const CODES = new Map<number, [v4: number, v6: number]>([
  [ENETUNREACH, [0, 0]], [ENETDOWN, [0, 0]],
  // What a host says that has no IPv6, for example.
  [EADDRNOTAVAIL, [0, 0]], [EAFNOSUPPORT, [0, 0]],
  [EHOSTUNREACH, [1, 3]], [EHOSTDOWN, [1, 3]],
  [ECONNREFUSED, [3, 4]],
  [EACCES, [13, 1]], [EPERM, [13, 1]],
]);

/** Tell the guest why the host could not deliver a packet. False when there is no message for that. */
export function refusePacket(ns: NetNamespace, p: Packet, errno: number): boolean {
  const codes = CODES.get(errno);
  if (!codes) return false;
  p.off = p.net;
  if (typeof p.src === 'number') ns.ip4.icmp.error(p, ICMP_UNREACHABLE, codes[0], 0);
  else ns.ip6.icmp.error(p, ICMP6_UNREACHABLE, codes[1], 0);
  return true;
}
