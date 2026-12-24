/** Pieces that all rtnetlink requests share, see rtnetlink(7). */
import type { TaskContext } from '../../../kernel/context.ts';
import { CAP_NET_ADMIN } from '../../../kernel/cred.ts';
import { EINVAL, ENODEV, EPERM } from '../../../kernel/errno.ts';
import type { NetDevice } from '../../device.ts';
import type { NetNamespace } from '../../namespace.ts';
import { Attributes, refuse } from '../attributes.ts';
import type { Answer, Reply, Request } from '../socket.ts';

// Message types.
export const RTM_NEWLINK = 16;
export const RTM_DELLINK = 17;
export const RTM_GETLINK = 18;
export const RTM_SETLINK = 19;
export const RTM_NEWADDR = 20;
export const RTM_DELADDR = 21;
export const RTM_GETADDR = 22;
export const RTM_NEWROUTE = 24;
export const RTM_DELROUTE = 25;
export const RTM_GETROUTE = 26;
export const RTM_NEWNEIGH = 28;
export const RTM_DELNEIGH = 29;
export const RTM_GETNEIGH = 30;
export const RTM_NEWRULE = 32;
export const RTM_DELRULE = 33;
export const RTM_GETRULE = 34;
export const RTM_NEWQDISC = 36;
export const RTM_GETQDISC = 38;
export const RTM_GETTCLASS = 42;
export const RTM_GETTFILTER = 46;
export const RTM_GETMULTICAST = 58;
export const RTM_NEWNEIGHTBL = 64;
export const RTM_GETNEIGHTBL = 66;
export const RTM_SETNEIGHTBL = 67;
export const RTM_GETADDRLABEL = 74;
export const RTM_NEWNETCONF = 80;
export const RTM_DELNETCONF = 81;
export const RTM_GETNETCONF = 82;
export const RTM_NEWMDB = 84;
export const RTM_GETMDB = 86;
export const RTM_NEWNSID = 88;
export const RTM_GETNSID = 90;
export const RTM_NEWSTATS = 92;
export const RTM_GETSTATS = 94;
export const RTM_GETNEXTHOP = 106;
export const RTM_NEWLINKPROP = 108;
export const RTM_DELLINKPROP = 109;
export const RTM_GETVLAN = 114;

// Multicast groups.
export const GROUP_LINK = 1;
export const GROUP_NEIGH = 3;
export const GROUP_IPV4_IFADDR = 5;
export const GROUP_IPV4_ROUTE = 7;
export const GROUP_IPV4_RULE = 8;
export const GROUP_IPV6_IFADDR = 9;
export const GROUP_IPV6_ROUTE = 11;
export const GROUP_IPV6_RULE = 16;
export const GROUP_IPV4_NETCONF = 21;
export const GROUP_IPV6_NETCONF = 22;
export const GROUP_NSID = 25;
export const GROUPS = 36;

/** Clock ticks as programs see them. */
export const USER_HZ = 100;
export const ticks = (ns: number): number => Math.max(0, Math.floor(ns / (1e9 / USER_HZ)));

/** One request, taken apart. */
export class Query {
  readonly r: Request;
  readonly task: TaskContext;
  readonly ns: NetNamespace;
  /** The fixed part behind the netlink header. */
  readonly head: DataView;
  readonly attributes: Attributes;

  constructor(r: Request, headerSize: number) {
    this.r = r;
    this.task = r.task;
    this.ns = r.sock.ns;
    // Old programs send only the first byte, the family, in dump requests.
    const head = new Uint8Array(headerSize);
    head.set(r.body.subarray(0, headerSize));
    this.head = new DataView(head.buffer);
    const at = (headerSize + 3) & ~3;
    this.attributes = new Attributes(r.body.length > at ? r.body.subarray(at) : new Uint8Array(0), 16 + at);
    this.complete = r.body.length >= headerSize;
  }
  readonly complete: boolean;

  needHeader(text = 'Invalid header length'): void {
    if (!this.complete) refuse(EINVAL, text);
  }
  get family(): number {
    return this.head.getUint8(0);
  }
  has(flag: number): boolean {
    return (this.r.flags & flag) === flag;
  }
  /** Changes need privileges over the network. */
  admin(): void {
    if (!this.task.capable(CAP_NET_ADMIN, this.ns.owner)) refuse(EPERM);
  }
  device(index: number, text = ''): NetDevice {
    return this.ns.devices.get(index) ?? refuse(ENODEV, text);
  }
}

/** A group of messages: which size of header they have and what to do. */
export interface Handler {
  header: number;
  /** Dump when NLM_F_DUMP is set. */
  dump?(q: Query): Iterable<Reply>;
  /** Whether the dump leaves something out because the request said so. */
  filtered?(q: Query): boolean | 'entries';
  run?(q: Query): Answer;
}

/** Namespaces have numbers for each other. They are given out when first needed. */
export function namespaceId(from: NetNamespace, to: NetNamespace, assign = true): number {
  let id = from.peerIds.get(to);
  if (id === undefined && assign) {
    const used = new Set(from.peerIds.values());
    id = 0;
    while (used.has(id)) id++;
    from.peerIds.set(to, id);
  }
  return id ?? -1;
}
export function namespaceById(ns: NetNamespace, id: number): NetNamespace {
  for (const [other, n] of ns.peerIds) if (n === id) return other;
  return refuse(EINVAL, 'Invalid target network namespace id');
}
