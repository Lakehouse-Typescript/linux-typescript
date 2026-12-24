/** What NETLINK_GET_STRICT_CHK asks for: a dump request may contain only what has an effect. */
import { EINVAL } from '../../../kernel/errno.ts';
import { AF_INET6 } from '../../constants.ts';
import { refuse } from '../attributes.ts';
import { RTM_GETADDR, RTM_GETLINK, RTM_GETNEIGH, RTM_GETROUTE, RTM_GETRULE } from './message.ts';
import type { Query } from './message.ts';

interface Shape {
  /** What the messages call the request. */
  name: string;
  /** Bytes of the header that must be 0. */
  zero: number[];
  /** Attributes with an effect, or null when none may follow. */
  attributes: number[] | null;
  /** The first number that is not an attribute at all. */
  unknown: number;
  unsupported: string;
}

const from = (a: number, b: number): number[] => Array.from({ length: b - a + 1 }, (_, i) => a + i);

const shapes = new Map<number, Shape>([
  [RTM_GETLINK, { name: 'link', zero: [1, 2, 3, ...from(8, 15)], attributes: [10, 18, 29, 46], unknown: 256, unsupported: 'Unsupported attribute in link dump request' }],
  [RTM_GETADDR, { name: 'address', zero: [1, 2, 3], attributes: [], unknown: 12, unsupported: 'Unsupported attribute in dump request' }],
  [RTM_GETROUTE, { name: 'FIB', zero: [1, 2, 3, 6], attributes: [4, 15], unknown: 32, unsupported: 'Unsupported attribute in dump request' }],
  [RTM_GETNEIGH, { name: 'neighbor', zero: [...from(1, 9), 11], attributes: [8, 9], unknown: 18, unsupported: 'Unsupported attribute in neighbor dump request' }],
  [RTM_GETRULE, { name: 'fib rule', zero: from(1, 11), attributes: null, unknown: 0, unsupported: '' }],
]);

export function checkDump(q: Query): void {
  const s = shapes.get(q.r.type);
  if (!s) return;
  const by = q.r.type === RTM_GETADDR && q.family !== AF_INET6 ? 'ipv4: ' : '';
  const no = (text: string): never => refuse(EINVAL, by + text);
  const request = q.r.type === RTM_GETLINK ? 'link dump' : `${s.name} dump request`;
  if (!q.complete) no(`Invalid header for ${request}`);
  if (s.zero.some((i) => q.head.getUint8(i) !== 0)) no(`Invalid values in header for ${s.name} dump request`);
  if (q.r.type === RTM_GETLINK && q.head.getInt32(4, true) !== 0) no('Filter by device index not supported for link dumps');
  // Asking for clones or prefixes only is fine, even if the answer is empty.
  if (q.r.type === RTM_GETROUTE && q.head.getUint32(8, true) & ~0xa00) no('Invalid flags for FIB dump request');
  if (q.r.type === RTM_GETNEIGH && q.head.getUint8(10) & ~8) no('Invalid flags in header for neighbor dump request');
  for (const a of q.attributes.list) {
    if (s.attributes === null) no('Invalid data after header in fib rule dump request');
    if (a.type >= s.unknown) refuse(EINVAL, 'Unknown attribute type', a.offset);
    if (!s.attributes!.includes(a.type)) no(s.unsupported);
  }
}
