/**
 * Extension headers of IPv6 that programs send and see, RFC 3542, and its
 * predecessor RFC 2292, whose numbers are still in use.
 *
 * Routing headers can only be seen. Type 0 is forbidden (RFC 5095), and the
 * others need routers that agreed on their use.
 */
import { EINVAL, fail } from '../kernel/errno.ts';
import { StructWriter } from '../lib/struct.ts';
import { toMapped, writeIp } from './addr.ts';
import { control, control32 } from './cmsg.ts';
import type { ControlMessage } from './cmsg.ts';
import {
  IPPROTO_DSTOPTS, IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPV6_2292DSTOPTS, IPV6_2292HOPLIMIT, IPV6_2292HOPOPTS, IPV6_2292PKTINFO, IPV6_2292RTHDR, IPV6_DSTOPTS,
  IPV6_FLOWINFO, IPV6_HOPLIMIT, IPV6_HOPOPTS, IPV6_PKTINFO, IPV6_RECVDSTOPTS, IPV6_RECVFRAGSIZE, IPV6_RECVHOPLIMIT, IPV6_RECVHOPOPTS, IPV6_RECVPATHMTU,
  IPV6_RECVPKTINFO, IPV6_RECVRTHDR, IPV6_RECVTCLASS, IPV6_RTHDR, IPV6_RTHDRDSTOPTS, IPV6_TCLASS, SOL_IPV6,
} from './constants.ts';
import type { Packet } from './packet.ts';

const FIXED = 40;

// ---- sending

type Place = 'hop' | 'beforeRouting' | 'destination';
const PLACES: Record<number, Place> = {
  [IPV6_HOPOPTS]: 'hop', [IPV6_2292HOPOPTS]: 'hop', [IPV6_RTHDRDSTOPTS]: 'beforeRouting', [IPV6_DSTOPTS]: 'destination', [IPV6_2292DSTOPTS]: 'destination',
};
/** Whether this option or control message sets a header, except for the routing header. */
export const setsHeader = (name: number): boolean => PLACES[name] !== undefined;

/** The headers that go into a packet. Never changed, so that sockets and messages can share them. */
export class SentHeaders {
  static readonly none = new SentHeaders(null, null, null);
  private readonly hop: Uint8Array | null;
  /** For every stop on the way. Without a routing header there are none, and nobody gets to see it. */
  private readonly beforeRouting: Uint8Array | null;
  private readonly destination: Uint8Array | null;
  readonly length: number;

  private constructor(hop: Uint8Array | null, beforeRouting: Uint8Array | null, destination: Uint8Array | null) {
    this.hop = hop;
    this.beforeRouting = beforeRouting;
    this.destination = destination;
    this.length = (hop?.length ?? 0) + (destination?.length ?? 0);
  }

  /** With another header. An empty one takes it away. */
  with(name: number, given: Uint8Array): SentHeaders {
    let header: Uint8Array | null = null;
    if (given.length > 0) {
      const length = given.length < 8 ? fail(EINVAL) : (given[1]! + 1) * 8;
      if (length > given.length) fail(EINVAL);
      header = given.slice(0, length);
    }
    const { hop, beforeRouting, destination } = this;
    switch (PLACES[name]!) {
      case 'hop': return new SentHeaders(header, beforeRouting, destination);
      case 'beforeRouting': return new SentHeaders(hop, header, destination);
      case 'destination': return new SentHeaders(hop, beforeRouting, header);
    }
  }
  get(name: number): Uint8Array {
    return this[PLACES[name]!] ?? new Uint8Array(0);
  }

  /** Put them between the IP header and a header of type `next`. Returns the type of the first one. */
  write(b: Uint8Array, at: number, next: number): number {
    const { hop, destination } = this;
    if (destination) {
      const place = at + (hop?.length ?? 0);
      b.set(destination, place);
      b[place] = next;
      next = IPPROTO_DSTOPTS;
    }
    if (hop) {
      b.set(hop, at);
      b[at] = next;
      next = IPPROTO_HOPOPTS;
    }
    return next;
  }
}

// ---- receiving

/** What a socket can ask to be told about each packet, in the order of the control messages. */
const NEWS = [
  IPV6_RECVPKTINFO, IPV6_RECVHOPLIMIT, IPV6_RECVTCLASS, IPV6_FLOWINFO, IPV6_RECVHOPOPTS, IPV6_RECVDSTOPTS, IPV6_RECVRTHDR,
  IPV6_2292PKTINFO, IPV6_2292HOPLIMIT, IPV6_2292HOPOPTS, IPV6_2292DSTOPTS, IPV6_2292RTHDR, IPV6_RECVFRAGSIZE, IPV6_RECVPATHMTU,
];
const BITS = new Map(NEWS.map((name, i) => [name, 1 << i]));
/** The bit of an option that asks for control messages, or 0. A socket keeps them all in one number. */
export const newsBit = (name: number): number => BITS.get(name) ?? 0;
const asks = (wanted: number, name: number): boolean => (wanted & newsBit(name)) !== 0;

export function describe6(p: Packet, wanted: number, ifindex: number): ControlMessage[] {
  const out: ControlMessage[] = [];
  const tell = (option: number, type: number, make: () => Uint8Array): void => {
    if (asks(wanted, option)) out.push(control(SOL_IPV6, type, make()));
  };
  const tell32 = (option: number, type: number, v: number): void => {
    if (asks(wanted, option)) out.push(control32(SOL_IPV6, type, v));
  };
  const place = (): Uint8Array => {
    const w = new StructWriter(20);
    writeIp(w.bytes, 0, typeof p.dst === 'number' ? toMapped(p.dst) : p.dst);
    return w.at(16).u32(ifindex).bytes;
  };
  tell(IPV6_RECVPKTINFO, IPV6_PKTINFO, place);
  if (typeof p.dst === 'number') {
    tell(IPV6_2292PKTINFO, IPV6_2292PKTINFO, place);
    return out;
  }
  tell32(IPV6_RECVHOPLIMIT, IPV6_HOPLIMIT, p.ttl);
  tell32(IPV6_RECVTCLASS, IPV6_TCLASS, p.tos);
  if (asks(wanted, IPV6_FLOWINFO)) {
    // Traffic class and label, as they are in the packet.
    const info = p.buf.slice(p.net, p.net + 4);
    info[0]! &= 0x0f;
    if (info.some((x) => x !== 0)) out.push(control(SOL_IPV6, IPV6_FLOWINFO, info));
  }
  headers(p, wanted, { [IPPROTO_HOPOPTS]: [IPV6_RECVHOPOPTS, IPV6_HOPOPTS], [IPPROTO_DSTOPTS]: [IPV6_RECVDSTOPTS, IPV6_DSTOPTS], [IPPROTO_ROUTING]: [IPV6_RECVRTHDR, IPV6_RTHDR] }, out);
  tell(IPV6_2292PKTINFO, IPV6_2292PKTINFO, place);
  tell32(IPV6_2292HOPLIMIT, IPV6_2292HOPLIMIT, p.ttl);
  const same = (name: number): [number, number] => [name, name];
  headers(p, wanted, { [IPPROTO_HOPOPTS]: same(IPV6_2292HOPOPTS), [IPPROTO_DSTOPTS]: same(IPV6_2292DSTOPTS), [IPPROTO_ROUTING]: same(IPV6_2292RTHDR) }, out);
  if (p.fragmentSize > 0) tell32(IPV6_RECVFRAGSIZE, IPV6_RECVFRAGSIZE, p.fragmentSize);
  return out;
}

/** Every header of the kinds that are wanted, whole and in the order of the packet. */
function headers(p: Packet, wanted: number, kinds: Record<number, [option: number, type: number]>, out: ControlMessage[]): void {
  const b = p.buf;
  let next = b[p.net + 6]!;
  for (let at = p.net + FIXED; at < p.transport; ) {
    const length = next === IPPROTO_FRAGMENT ? 8 : (b[at + 1]! + 1) * 8;
    const kind = kinds[next];
    if (kind && asks(wanted, kind[0])) out.push(control(SOL_IPV6, kind[1], b.slice(at, at + length)));
    next = b[at]!;
    at += length;
  }
}
