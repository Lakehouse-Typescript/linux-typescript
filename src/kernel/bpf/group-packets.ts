/**
 * Programs of control groups that look at the packets of sockets, see
 * "BPF_PROG_TYPE_CGROUP_SKB" in bpf(2) and IPAddressAllow= in
 * systemd.resource-control(5).
 */
import type { FilterContext } from '../../net/bpf.ts';
import type { Cgroup } from '../cgroup.ts';
import { ARRIVING, Attachments, LEAVING } from './cgroup.ts';
import { CGROUP_SKB, TYPES } from './programs.ts';
import type { Bpf } from './programs.ts';

/** What a program can ask about the socket of a packet. */
export interface SocketFacts {
  /** The group of whoever made the socket. */
  readonly group: Cgroup;
  readonly cookie: number;
  /** Of the owner, as the kernel counts them. */
  readonly uid: number;
  readonly family: number;
  /** 4 or 16 bytes. A socket for IPv6 with an IPv4 peer has the mapped form. */
  readonly local: Uint8Array;
  readonly remote: Uint8Array;
  readonly localPort: number;
  readonly remotePort: number;
}

/** `lost`: the sender is not told. `full`: it goes out, and the sender should slow down. */
export type Verdict = 'pass' | 'full' | 'refused' | 'lost';

/** Whether any group has such programs, for a quick answer. */
export const groupsWatch = (bpf: Bpf): boolean => bpf.attached.size > 0;

const V6 = 16;
function contextFor(c: FilterContext, s: SocketFacts, leaving: boolean): Uint8Array {
  const context = new Uint8Array(TYPES[CGROUP_SKB]!.contextSize);
  const view = new DataView(context.buffer);
  const protocol = c.protocol ?? 0;
  const net = c.net ?? 0;
  view.setUint32(0, c.data.length - net, true);
  view.setUint32(4, leaving ? 0 : (c.kind ?? 0), true);
  view.setUint32(8, c.mark ?? 0, true);
  view.setUint32(16, ((protocol & 0xff) << 8) | (protocol >> 8), true);
  if (!leaving) view.setUint32(36, c.ifindex ?? 0, true);
  view.setUint32(40, c.ifindex ?? 0, true);
  view.setUint32(88, s.family, true);
  // Addresses are as in the packet, first the IPv4 pair, then the one for IPv6.
  for (const [address, v4, v6] of [[s.remote, 92, 100], [s.local, 96, 116]] as const) {
    if (address.length === V6) context.set(address, v6);
    context.set(address.subarray(-4), v4);
  }
  // The other side's port is in the byte order of the network.
  view.setUint16(134, s.remotePort);
  view.setUint32(136, s.localPort, true);
  return context;
}

/** Asks the programs of the socket's group and of those above it. */
export function groupVerdict(bpf: Bpf, leaving: boolean, c: FilterContext, socket: SocketFacts): Verdict {
  const programs = Attachments.effective(socket.group, leaving ? LEAVING : ARRIVING);
  if (programs.length === 0) return 'pass';
  const bytes = c.whole ?? c.data;
  const network = bytes.length - c.data.length + (c.net ?? 0);
  const context = contextFor(c, socket, leaving);
  let allowed = true;
  let full = false;
  for (const program of programs) {
    const answer = bpf.run(program, { context, packet: { bytes, data: network, network, link: -1 }, socket });
    if (!(answer & 1)) allowed = false;
    if (answer & 2) full = true;
  }
  if (allowed) return full ? 'full' : 'pass';
  return leaving && !full ? 'refused' : 'lost';
}
