/** Where the packet filter gets to see packets. The numbers are those of nftables. */
import type { NetDevice } from '../device.ts';
import type { Packet } from '../packet.ts';
import type { Socket } from '../socket.ts';

export const HOOK_PRE = 0;
export const HOOK_IN = 1;
export const HOOK_FORWARD = 2;
export const HOOK_OUT = 3;
export const HOOK_POST = 4;
export const HOOK_INGRESS = 0;
/** The same for chains of the family inet. */
export const INET_INGRESS = 5;
export const HOOK_EGRESS = 1;
export const HOOK_ARP_IN = 0;
export const HOOK_ARP_OUT = 1;

/** Families of tables. Those of IP are the same as the address families. */
export const NFPROTO_INET = 1;
export const NFPROTO_IPV4 = 2;
export const NFPROTO_ARP = 3;
export const NFPROTO_NETDEV = 5;
export const NFPROTO_BRIDGE = 7;
export const NFPROTO_IPV6 = 10;

export interface Netfilter {
  /** Returns the packet that goes on, or null. It may have been changed, or put together from fragments. */
  pass(hook: number, family: number, p: Packet, input: NetDevice | null, output: NetDevice | null): Packet | null;
  /** Frames that a bridge moves around. `hook` is FORWARD between two ports. */
  bridge(hook: number, p: Packet, input: NetDevice | null, output: NetDevice | null, bridge: NetDevice): Packet | null;
  /** Whether there are rules for frames right after they arrived or before they leave. */
  readonly seesDevices: boolean;
  passDevice(egress: boolean, p: Packet, dev: NetDevice): Packet | null;
  /** An address of a device went away, or the device itself. */
  forget(dev: NetDevice): void;
  /** SO_ORIGINAL_DST: where a connection went before it was redirected. */
  originalDestination(s: Socket, family: number): Uint8Array | null;
  /** Connections that are tracked now. */
  readonly tracked: number;
  /** Files that connection tracking adds to /proc/net. */
  procFiles(): Record<string, () => string>;
  /** The programs that hear what rules log, for /proc/net/netfilter/nfnetlink_log. */
  logGroups(): string;
  destroy(): void;
}
