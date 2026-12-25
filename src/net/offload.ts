/**
 * Work that was put off while a packet stayed inside this machine: cutting big
 * segments to size and computing transport checksums. Done at the last moment,
 * and only when the packet really leaves.
 */
import { checksum, get16, get32, put16, put32 } from './checksum.ts';
import { IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_ROUTING, IPPROTO_DSTOPTS, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_UDPLITE } from './constants.ts';
import { finishSum, HEADROOM, Packet } from './packet.ts';

/** Walks the extension headers of an IPv6 packet. Returns the last protocol and where it starts, or -1. */
export function skipExtensions(b: Uint8Array, net: number, end: number): { protocol: number; at: number; fragment: number } {
  let protocol = b[net + 6]!;
  let at = net + 40;
  let fragment = -1;
  for (;;) {
    if (protocol === IPPROTO_HOPOPTS || protocol === IPPROTO_ROUTING || protocol === IPPROTO_DSTOPTS) {
      if (at + 8 > end) return { protocol: -1, at, fragment };
      protocol = b[at]!;
      at += (b[at + 1]! + 1) * 8;
    } else if (protocol === IPPROTO_FRAGMENT) {
      if (at + 8 > end) return { protocol: -1, at, fragment };
      fragment = at;
      protocol = b[at]!;
      at += 8;
      // Only the first fragment carries the transport header.
      if ((get16(b, fragment + 2) & 0xfff8) !== 0) return { protocol, at, fragment };
    } else {
      return { protocol, at: at > end ? end : at, fragment };
    }
  }
}

function transportProtocol(p: Packet): number {
  if (p.buf[p.net]! >> 4 === 4) return p.buf[p.net + 9]!;
  return skipExtensions(p.buf, p.net, p.end).protocol;
}

export function finishAnySum(p: Packet): void {
  const protocol = transportProtocol(p);
  if (protocol === IPPROTO_TCP) finishSum(p, protocol, 16);
  else if (protocol === IPPROTO_UDP || protocol === IPPROTO_UDPLITE) finishSum(p, protocol, 6);
  else if (protocol === IPPROTO_ICMPV6) finishSum(p, protocol, 2);
  else if (protocol === IPPROTO_ICMP) {
    p.flatten();
    put16(p.buf, p.transport + 2, 0);
    put16(p.buf, p.transport + 2, checksum(p.buf, p.transport, p.end));
  }
  p.unsummed = false;
}

/** Cut a segment (or a run of UDP datagrams) into packets of `segmentSize` payload bytes. `sums`: with their checksums. */
export function splitSegments(p: Packet, sums = true): Packet[] {
  const out: Packet[] = [];
  const protocol = transportProtocol(p);
  const tcp = protocol === IPPROTO_TCP;
  const header = p.transport + (tcp ? (p.buf[p.transport + 12]! >> 4) * 4 : 8);
  const payload = new Uint8Array(p.length - (header - p.off));
  payload.set(p.buf.subarray(header, p.end));
  if (p.tail) payload.set(p.tail, p.end - header);
  const v4 = p.buf[p.net]! >> 4 === 4;
  const id = v4 ? get16(p.buf, p.net + 4) : 0;
  const seq = tcp ? get32(p.buf, p.transport + 4) : 0;
  const headerLength = header - p.off;
  for (let at = 0; at < payload.length; at += p.segmentSize) {
    const n = Math.min(p.segmentSize, payload.length - at);
    const buf = new Uint8Array(HEADROOM + headerLength + n);
    buf.set(p.buf.subarray(p.off, header), HEADROOM);
    buf.set(payload.subarray(at, at + n), HEADROOM + headerLength);
    const s = p.copyMeta(buf, HEADROOM);
    s.segmentSize = 0;
    s.run = false;
    if (v4) {
      put16(buf, s.net + 2, buf.length - s.net);
      put16(buf, s.net + 4, (id + out.length) & 0xffff);
      put16(buf, s.net + 10, 0);
      put16(buf, s.net + 10, checksum(buf, s.net, s.net + (buf[s.net]! & 15) * 4));
    } else {
      put16(buf, s.net + 4, buf.length - s.net - 40);
    }
    if (tcp) {
      put32(buf, s.transport + 4, (seq + at) >>> 0);
      const last = at + n === payload.length;
      // FIN and PSH belong to the end, CWR to the beginning.
      if (!last) buf[s.transport + 13]! &= ~0x09;
      if (at > 0) buf[s.transport + 13]! &= ~0x80;
    } else put16(buf, s.transport + 4, 8 + n);
    if (sums) finishSum(s, protocol, tcp ? 16 : 6);
    out.push(s);
  }
  return out;
}
