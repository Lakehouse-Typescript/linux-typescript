/** Putting fragments back together, RFC 791, RFC 8200 4.5 and the overlap rule of RFC 5722. */
import type { Timer } from '../kernel/services.ts';
import { get16, get32, put16, checksum } from './checksum.ts';
import type { NetDevice } from './device.ts';
import { ICMP_TIME_EXCEEDED } from './icmp.ts';
import { ICMP6_PARAM_PROBLEM } from './icmp6.ts';
import type { NetNamespace } from './namespace.ts';
import { HEADROOM, Packet } from './packet.ts';

interface Piece {
  start: number;
  end: number;
  data: Uint8Array;
}
interface Pending {
  pieces: Piece[];
  /** Length of the whole payload, -1 until the last fragment came. */
  total: number;
  have: number;
  first: Packet | null;
  /** The headers that go in front of the result. */
  header: Uint8Array | null;
  timer: Timer;
  /** Which congestion marks (the low two bits of the traffic class) the fragments had, one bit for each. */
  marks: number;
  /** Biggest fragment, for path MTU on forwarding. */
  biggest: number;
  dev: NetDevice;
}

export class Reassembler {
  private readonly ns: NetNamespace;
  private readonly v6: boolean;
  private readonly pending = new Map<string, Pending>();
  /** Bytes held, for /proc/net/sockstat. */
  memory = 0;

  constructor(ns: NetNamespace, v6: boolean) {
    this.ns = ns;
    this.v6 = v6;
  }
  get size(): number {
    return this.pending.size;
  }
  clear(): void {
    for (const q of this.pending.values()) q.timer.cancel();
    this.pending.clear();
    this.memory = 0;
  }

  /** Take in a fragment. Returns the whole packet when it is complete. For IPv6 `at` is the fragment header. */
  add(p: Packet, dev: NetDevice, at = 0): Packet | null {
    const mib = this.v6 ? this.ns.mib.ip6 : this.ns.mib.ip;
    mib.ReasmReqds++;
    p.flatten();
    const b = p.buf;
    let offset: number;
    let more: boolean;
    let key: string;
    let dataAt: number;
    if (this.v6) {
      const word = get16(b, at + 2);
      offset = word & 0xfff8;
      more = (word & 1) !== 0;
      key = `${p.src}${p.dst}${get32(b, at + 4)}`;
      dataAt = at + 8;
      p.proto = b[at]!;
    } else {
      const word = get16(b, p.net + 6);
      offset = (word & 0x1fff) * 8;
      more = (word & 0x2000) !== 0;
      key = `${p.src}/${p.dst}/${p.proto}/${get16(b, p.net + 4)}`;
      dataAt = p.transport;
    }
    // Only the last fragment may have an odd length. Of others IPv4 takes what is good.
    if (!this.v6 && more) p.end -= (p.end - dataAt) & 7;
    const data = b.subarray(dataAt, p.end);
    const end = offset + data.length;
    if (data.length === 0) {
      mib.ReasmFails++;
      return null;
    }
    const uneven = more && (data.length & 7) !== 0;
    if (uneven || end > 65535) {
      if (this.v6) this.ns.ip6.icmp.error(p, ICMP6_PARAM_PROBLEM, 0, uneven ? 4 : at + 2 - p.net);
      return null;
    }
    let q = this.pending.get(key);
    if (!q) {
      if (this.memory > this.ns.sysctl.ipfrag_high_thresh) {
        mib.ReasmFails++;
        return null;
      }
      const seconds = this.v6 ? this.ns.sysctl.ip6frag_time : this.ns.sysctl.ipfrag_time;
      const timer = this.ns.kernel.addTimer(this.ns.kernel.now() + seconds * 1e9, () => this.expire(key));
      q = { pieces: [], total: -1, have: 0, first: null, header: null, timer, marks: 0, biggest: 0, dev };
      this.pending.set(key, q);
    }
    if ((!more && q.total >= 0 && q.total !== end) || (q.total >= 0 && end > q.total) || (!more && q.pieces.some((x) => x.end > end))) {
      this.discard(key, q);
      return null;
    }
    if (!more) q.total = end;
    let i = q.pieces.findIndex((x) => x.start >= offset);
    if (i < 0) i = q.pieces.length;
    const before = q.pieces[i - 1];
    const after = q.pieces[i];
    if (after && after.start === offset && after.end === end) return null;
    // Overlaps only happen in attacks, so the whole packet is thrown away.
    if ((before && before.end > offset) || (after && after.start < end)) {
      this.ns.mib.ipExt.ReasmOverlaps++;
      this.discard(key, q);
      return null;
    }
    q.pieces.splice(i, 0, { start: offset, end, data });
    q.have += data.length;
    q.marks |= 1 << (p.tos & 3);
    this.memory += data.length;
    q.biggest = Math.max(q.biggest, p.end - p.net);
    if (offset === 0) {
      q.first = p;
      q.header = this.v6 ? b.slice(p.net, at) : b.slice(p.net, p.transport);
      if (this.v6) this.unlinkFragmentHeader(q.header, b[at]!);
    }
    if (q.total < 0 || q.have < q.total) return null;
    // The fragments of a packet either all take part in congestion marking or none does, RFC 3168 5.3.
    if (q.marks & 1 && q.marks !== 1) {
      this.discard(key, q);
      return null;
    }
    this.remove(key, q);
    mib.ReasmOKs++;
    return this.join(q, q.first!, q.header!);
  }

  /** The header before the fragment header now has to name what followed it. */
  private unlinkFragmentHeader(header: Uint8Array, next: number): void {
    let field = 6;
    let at = 40;
    while (at < header.length) {
      field = at;
      at += (header[at + 1]! + 1) * 8;
    }
    header[field] = next;
  }

  private join(q: Pending, first: Packet, header: Uint8Array): Packet {
    const marked = (q.marks & 8) !== 0;
    if (marked) header[1]! |= this.v6 ? 0x30 : 3;
    const buf = new Uint8Array(HEADROOM + header.length + q.total);
    buf.set(header, HEADROOM);
    for (const x of q.pieces) buf.set(x.data, HEADROOM + header.length + x.start);
    const p = new Packet(buf, HEADROOM);
    p.net = HEADROOM;
    p.transport = HEADROOM + header.length;
    if (this.v6) put16(buf, HEADROOM + 4, header.length - 40 + q.total);
    else {
      put16(buf, HEADROOM + 2, header.length + q.total);
      put16(buf, HEADROOM + 6, get16(buf, HEADROOM + 6) & 0x4000);
      put16(buf, HEADROOM + 10, 0);
      put16(buf, HEADROOM + 10, checksum(buf, HEADROOM, HEADROOM + header.length));
    }
    p.protocol = first.protocol;
    p.dev = first.dev;
    p.kind = first.kind;
    p.mark = first.mark;
    p.stamp = first.stamp;
    p.src = first.src;
    p.dst = first.dst;
    p.proto = first.proto;
    p.ttl = first.ttl;
    p.tos = marked ? first.tos | 3 : first.tos;
    p.looped = first.looped;
    p.homeType = first.homeType;
    p.home = first.home;
    p.mayFragment = true;
    p.fragmentSize = q.biggest;
    return p;
  }

  private remove(key: string, q: Pending): void {
    q.timer.cancel();
    this.pending.delete(key);
    this.memory -= q.have;
  }
  private discard(key: string, q: Pending): void {
    this.remove(key, q);
    (this.v6 ? this.ns.mib.ip6 : this.ns.mib.ip).ReasmFails++;
  }
  private expire(key: string): void {
    const q = this.pending.get(key);
    if (!q) return;
    this.discard(key, q);
    const mib = this.v6 ? this.ns.mib.ip6 : this.ns.mib.ip;
    mib.ReasmTimeout++;
    // Without the first fragment there is nothing to quote, RFC 792.
    if (!q.first) return;
    q.first.off = q.first.net;
    if (this.v6) this.ns.ip6.icmp.error(q.first, 3, 1, 0);
    else this.ns.ip4.icmp.error(q.first, ICMP_TIME_EXCEEDED, 1, 0);
  }
}
