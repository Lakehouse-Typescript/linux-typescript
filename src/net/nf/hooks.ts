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
export const HOOK_ARP_IN = 0;
export const HOOK_ARP_OUT = 1;

export interface Netfilter {
  /** Returns false when the packet must not go on. It may have been changed. */
  pass(hook: number, family: number, p: Packet, input: NetDevice | null, output: NetDevice | null): boolean;
  /** SO_ORIGINAL_DST: where a connection went before it was redirected. */
  originalDestination(s: Socket, family: number): Uint8Array | null;
  /** Connections that are tracked now. */
  readonly tracked: number;
  /** Files that connection tracking adds to /proc/net. */
  procFiles(): Record<string, () => string>;
  destroy(): void;
}
