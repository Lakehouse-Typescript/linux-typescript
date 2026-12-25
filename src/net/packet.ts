/** A packet on its way through the network. */
import type { Ip } from './addr.ts';
import { fold, get16, put16, sum } from './checksum.ts';
import { ETH_P_8021AD, ETH_P_8021Q, ETH_P_802_2, ETH_P_802_3, ETH_P_IP, IPPROTO_UDPLITE, PACKET_HOST } from './constants.ts';
import type { NetDevice } from './device.ts';
import type { Flow } from './nf/flow.ts';
import type { Socket } from './socket.ts';
import type { Conn } from './tcp/conn.ts';

/** Room kept in front of the first header, so that lower layers can add theirs without copying. */
export const HEADROOM = 80;

export class Packet {
  /** Headers, and the payload unless it is in `tail`. */
  buf: Uint8Array;
  /** Start of the layer that is being worked on, and end of the content. */
  off: number;
  end: number;
  /** Payload that follows `buf` without having been copied. Shared, so never written to. */
  tail: Uint8Array | null = null;
  /** Where the headers begin, -1 when unknown. */
  mac = -1;
  net = -1;
  transport = -1;
  /** Ethernet protocol number of the network layer. */
  protocol = ETH_P_IP;
  /** Arrived on, or leaving by. */
  dev: NetDevice | null = null;
  /** PACKET_* as seen by the receiving host. */
  kind = PACKET_HOST;
  /**
   * The transport checksum was never computed, because the packet did not leave
   * this machine. It is filled in when somebody outside gets to see it.
   */
  unsummed = false;
  /** Set for a TCP segment, or a run of UDP datagrams, that stands for several of at most this payload size. */
  segmentSize = 0;
  /** Such a packet is a run of datagrams. */
  run = false;
  mark = 0;
  priority = 0;
  /** Arrival, nanoseconds since 1970. 0 when nobody asked. */
  stamp = 0n;
  /** The VLAN tag that travels next to a frame, priority and number, or -1. Its type is in `vlanType`. */
  vlan = -1;
  vlanType = 0;
  /** Sender on this machine. */
  sock: Socket | null = null;
  /** The connection it belongs to, if it is one of our segments. */
  conn: Conn | null = null;
  /** Connection tracking, see nf/conntrack.ts. */
  flow: Flow | null = null;
  flowReply = false;
  /** One of the CT_ bits, what the packet means to `flow`. */
  flowState = 0;
  untracked = false;
  /** Connections in different zones have nothing to do with each other. */
  zone = 0;
  /** The table of connections had no room. */
  dropped = false;
  /** Socket that gets the packet although it is for someone else (transparent proxies). */
  steered: Socket | null = null;
  /** `nft monitor trace` wants to know about it. */
  trace = false;
  /** A copy of our own multicast or broadcast, which skips the link layer. */
  looped = false;
  /**
   * On its way from this machine to itself: the RTN_* type of the path that was
   * chosen when it was sent, and the device that sockets shall see it come from,
   * which is the owner of the address and not the loopback device.
   */
  homeType = 0;
  home: NetDevice | null = null;
  /** May be fragmented although the header forbids it, because we put it together from fragments. */
  mayFragment = false;
  /** It came with a fragment header. */
  fragmented = false;
  /** What the router alert option of IPv6 says, or -1. */
  alert = -1;
  /** Size of the biggest fragment it was put together from. */
  fragmentSize = 0;
  /** Addresses, protocol and hop count, once the network layer has looked at the header. */
  src: Ip = 0;
  dst: Ip = 0;
  proto = 0;
  ttl = 0;
  tos = 0;

  constructor(buf: Uint8Array, off = 0, end = buf.length) {
    this.buf = buf;
    this.off = off;
    this.end = end;
  }

  /** An empty packet with room for `size` bytes after the headroom. */
  static make(size: number): Packet {
    return new Packet(new Uint8Array(HEADROOM + size), HEADROOM, HEADROOM + size);
  }

  /** Bytes from the current layer on. */
  get length(): number {
    return this.tail === null ? this.end - this.off : this.end - this.off + this.tail.length;
  }

  private get transportHeader(): number {
    return this.run ? 8 : (this.buf[this.transport + 12]! >> 4) * 4;
  }
  /** How many packets it stands for. */
  get pieces(): number {
    if (this.segmentSize === 0) return 1;
    return Math.max(1, Math.ceil((this.length - (this.transport - this.off) - this.transportHeader) / this.segmentSize));
  }
  /** Size of the biggest of them, from the network header on. */
  get biggest(): number {
    return this.segmentSize === 0 ? this.length + this.off - this.net : this.transport - this.net + this.transportHeader + this.segmentSize;
  }

  /** Make room for a header of n bytes in front. */
  push(n: number): void {
    if (this.off < n) {
      const buf = new Uint8Array(HEADROOM + this.end);
      buf.set(this.buf.subarray(0, this.end), HEADROOM);
      this.buf = buf;
      this.off += HEADROOM;
      this.end += HEADROOM;
      if (this.mac >= 0) this.mac += HEADROOM;
      if (this.net >= 0) this.net += HEADROOM;
      if (this.transport >= 0) this.transport += HEADROOM;
    }
    this.off -= n;
  }

  /** Move the VLAN tag of a frame, whose link header was looked at, next to it. Returns false when the frame ends too early. */
  takeTag(): boolean {
    // The type that follows it, and at least two bytes more.
    if (this.end - this.off < 6) this.flatten();
    if (this.length < 6) return false;
    this.vlan = get16(this.buf, this.off);
    this.vlanType = this.protocol;
    this.buf.copyWithin(this.mac + 4, this.mac, this.mac + 12);
    this.mac += 4;
    this.off += 4;
    this.net = this.off;
    this.protocol = ethertype(this.buf, this.mac);
    return true;
  }
  /** Write it into the frame again, for somebody who only gets the bytes. */
  putTag(): void {
    if (this.vlan < 0) return;
    this.off = this.mac;
    this.push(4);
    this.buf.copyWithin(this.off, this.off + 4, this.off + 16);
    put16(this.buf, this.off + 12, this.vlanType);
    put16(this.buf, this.off + 14, this.vlan);
    this.mac = this.off;
    this.protocol = this.vlanType;
    this.vlan = -1;
  }

  /** Put everything into one piece. */
  flatten(): void {
    if (this.tail === null) return;
    const buf = new Uint8Array(this.end + this.tail.length);
    buf.set(this.buf.subarray(0, this.end));
    buf.set(this.tail, this.end);
    this.buf = buf;
    this.end = buf.length;
    this.tail = null;
  }

  /** Cut the packet to n bytes, counted from the current layer. */
  trim(n: number): void {
    const head = this.end - this.off;
    if (n <= head) {
      this.end = this.off + n;
      this.tail = null;
    } else if (this.tail !== null && n - head < this.tail.length) {
      this.tail = this.tail.subarray(0, n - head);
    }
  }

  /** A packet whose headers can be changed without affecting this one. */
  copy(): Packet {
    const p = this.copyMeta(this.buf.slice(0, this.end), this.off);
    p.tail = this.tail;
    return p;
  }

  /** A packet like this one around other bytes, whose current layer starts at `off`. */
  copyMeta(buf: Uint8Array, off: number): Packet {
    const p = new Packet(buf, off);
    const by = off - this.off;
    if (this.mac >= 0) p.mac = this.mac + by;
    if (this.net >= 0) p.net = this.net + by;
    if (this.transport >= 0) p.transport = this.transport + by;
    p.protocol = this.protocol;
    p.dev = this.dev;
    p.kind = this.kind;
    p.unsummed = this.unsummed;
    p.segmentSize = this.segmentSize;
    p.run = this.run;
    p.mark = this.mark;
    p.priority = this.priority;
    p.stamp = this.stamp;
    p.vlan = this.vlan;
    p.vlanType = this.vlanType;
    p.sock = this.sock;
    p.conn = this.conn;
    p.flow = this.flow;
    p.flowReply = this.flowReply;
    p.untracked = this.untracked;
    p.flowState = this.flowState;
    p.zone = this.zone;
    p.trace = this.trace;
    p.looped = this.looped;
    p.homeType = this.homeType;
    p.home = this.home;
    p.mayFragment = this.mayFragment;
    p.fragmentSize = this.fragmentSize;
    p.src = this.src;
    p.dst = this.dst;
    p.proto = this.proto;
    p.ttl = this.ttl;
    p.tos = this.tos;
    return p;
  }

  /** The content from the current layer on, in one piece. Do not write to it. */
  view(): Uint8Array {
    this.flatten();
    return this.buf.subarray(this.off, this.end);
  }

  /** What follows the first `skip` bytes of the current layer. Shared with the packet. */
  payload(skip: number): Uint8Array {
    if (this.tail !== null) {
      if (this.end - this.off === skip) return this.tail;
      this.flatten();
    }
    return this.buf.subarray(this.off + skip, this.end);
  }
}

/** Sum of the pseudo header of TCP and UDP. IPv4 and IPv6 give the same formula. */
export function pseudoSum(p: Packet, protocol: number, length: number): number {
  const b = p.buf;
  const v6 = b[p.net]! >> 4 === 6;
  const addresses = v6 ? sum(b, p.net + 8, p.net + 40) : sum(b, p.net + 12, p.net + 20);
  return addresses + protocol + (length >>> 16) + (length & 0xffff);
}

/** Sum over the transport header and payload. Works for a tail at an odd offset too. */
export function transportSum(p: Packet, seed: number): number {
  let s = sum(p.buf, p.transport, p.end, seed);
  if (p.tail !== null) {
    if ((p.end - p.transport) & 1) {
      p.flatten();
      return sum(p.buf, p.transport, p.end, seed);
    }
    s = sum(p.tail, 0, p.tail.length, s);
  }
  return s;
}

/** Sum of a whole message with its pseudo header. UDP-Lite says in the header how much of it counts, RFC 3828. */
function messageSum(p: Packet, protocol: number): number {
  const length = p.end - p.transport + (p.tail?.length ?? 0);
  const seed = pseudoSum(p, protocol, length);
  const covered = protocol === IPPROTO_UDPLITE ? get16(p.buf, p.transport + 4) : 0;
  if (covered === 0 || covered >= length) return fold(transportSum(p, seed));
  p.flatten();
  return fold(sum(p.buf, p.transport, p.transport + covered, seed));
}

/** Fill in a transport checksum that was left out. `field` is its place in the header. */
export function finishSum(p: Packet, protocol: number, field: number): void {
  put16(p.buf, p.transport + field, 0);
  const s = ~messageSum(p, protocol) & 0xffff;
  // UDP uses zero for "no checksum", so a computed zero is sent as ones.
  put16(p.buf, p.transport + field, s === 0 ? 0xffff : s);
  p.unsummed = false;
}

export function checkSum(p: Packet, protocol: number): boolean {
  if (p.unsummed) return true;
  return messageSum(p, protocol) === 0xffff;
}

export function ethertype(b: Uint8Array, mac: number): number {
  const type = get16(b, mac + 12);
  if (type >= 0x600) return type;
  // Small numbers are the length of a frame as in IEEE 802.3. Novell put nothing in front of its packets, which begin with 0xffff.
  return b[mac + 14] === 0xff && b[mac + 15] === 0xff ? ETH_P_802_3 : ETH_P_802_2;
}
export const isTagType = (type: number): boolean => type === ETH_P_8021Q || type === ETH_P_8021AD;
/** The type of what the VLAN tags at `at` belong to, and where that begins. 0 when the frame ends before. */
export function behindTags(b: Uint8Array, at: number, end: number, type: number): { type: number; at: number } {
  while (isTagType(type)) {
    if (at + 4 > end) return { type: 0, at };
    type = get16(b, at + 2);
    at += 4;
  }
  return { type, at };
}
