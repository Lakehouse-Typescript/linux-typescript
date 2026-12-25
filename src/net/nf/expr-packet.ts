/** Expressions that read and change the packet and what is known about it. */
import { EINVAL, EOPNOTSUPP, ERANGE, fail } from '../../kernel/errno.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { isAny, readIp4, readIp6, writeIp } from '../addr.ts';
import type { Ip } from '../addr.ts';
import { adjust, get16, get32 } from '../checksum.ts';
import {
  IFF_LOOPBACK, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_UDPLITE, PACKET_BROADCAST, PACKET_MULTICAST,
} from '../constants.ts';
import type { NetDevice } from '../device.ts';
import { RTN_BROADCAST, RTN_LOCAL, RTN_UNICAST } from '../fib.ts';
import type { NetNamespace } from '../namespace.ts';
import type { Attributes, Writer } from '../netlink/attributes.ts';
import { finishAnySum } from '../offload.ts';
import type { Packet } from '../packet.ts';
import { query } from '../routing.ts';
import { TcpSocket } from '../tcp/socket.ts';
import { UdpSocket } from '../udp.ts';
import type { Builder, Make } from './build.ts';
import { writeRegister } from './build.ts';
import { BREAK, isIp, sender } from './eval.ts';
import type { Eval, Expression, Place } from './eval.ts';
import { HOOK_FORWARD, HOOK_IN, HOOK_INGRESS, HOOK_OUT, HOOK_POST, HOOK_PRE, NFPROTO_BRIDGE, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_NETDEV } from './hooks.ts';

const NAME = 16;

/** Refuse an expression in places where a packet cannot have what it needs. */
export function onlyAt(at: Place, hooks: number[], families = [NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6]): void {
  if (!families.includes(at.table.family) || !hooks.includes(at.hook)) fail(EOPNOTSUPP);
}

// ---- headers

const LINK = 0;
const NETWORK = 1;
const TRANSPORT = 2;
const INNER = 3;

/** Where a layer begins, or -1 when the packet does not have it. */
export function layer(e: Eval, base: number): number {
  const { p } = e;
  switch (base) {
    case LINK: return p.mac;
    case NETWORK: return p.net;
    case TRANSPORT: return isIp(e.family) && !laterFragment(p) ? p.transport : -1;
    case INNER: {
      if (!isIp(e.family) || laterFragment(p)) return -1;
      if (p.proto === IPPROTO_UDP || p.proto === IPPROTO_UDPLITE) return p.transport + 8;
      if (p.proto === IPPROTO_TCP) return e.has(p.transport, 20) ? p.transport + (p.buf[p.transport + 12]! >> 4) * 4 : -1;
      return p.proto === 47 ? p.transport + 4 : p.proto === 4 || p.proto === 41 ? p.transport : -1;
    }
    default: return -1;
  }
}
const laterFragment = (p: Packet): boolean => typeof p.src === 'number' && (get16(p.buf, p.net + 6) & 0x1fff) !== 0;

export class Payload implements Expression {
  readonly name = 'payload';
  readonly dreg: number;
  readonly base: number;
  readonly offset: number;
  readonly length: number;

  constructor(dreg: number, base: number, offset: number, length: number) {
    this.dreg = dreg;
    this.base = base;
    this.offset = offset;
    this.length = length;
  }
  static make: Make = (a, b) => {
    const base = a.need(2).be32;
    if (base > 4) fail(EOPNOTSUPP);
    const offset = a.need(3).be32;
    const length = a.need(4).be32;
    if (length > 255 || offset > 65535) fail(ERANGE);
    if (a.has(5)) {
      if (a.has(1)) fail(EINVAL);
      return new PayloadWrite(b.load(a.get(5)!, length), base, offset, length, a.get(6)?.be32 ?? 0, a.get(7)?.be32 ?? 0, a.get(8)?.be32 ?? 0);
    }
    return new Payload(b.store(a.need(1), length), base, offset, length);
  };
  run(e: Eval): void {
    const start = layer(e, this.base);
    const at = start + this.offset;
    const { length, dreg } = this;
    if (this.base === LINK && e.p.vlan >= 0 && this.offset + length > 12 && start >= 0) {
      // Rules know the tag at its place in the frame.
      if (!e.has(at, length - 4)) {
        e.code = BREAK;
        return;
      }
      if (length & 3) e.words.setUint32((dreg + length) & ~3, 0);
      for (let i = 0; i < length; i++) e.regs[dreg + i] = taggedByte(e.p, this.offset + i);
      return;
    }
    if (start < 0 || !e.has(at, length)) {
      e.code = BREAK;
      return;
    }
    if (length & 3) e.words.setUint32((dreg + length) & ~3, 0);
    // Making room for the rest of the packet may have moved it.
    const from = e.p.buf;
    const move = layer(e, this.base) + this.offset;
    for (let i = 0; i < length; i++) e.regs[dreg + i] = from[move + i]!;
  }
  describe(w: Writer): void {
    writeRegister(w, 1, this.dreg);
    w.be32(2, this.base).be32(3, this.offset).be32(4, this.length);
  }
}

function taggedByte(p: Packet, i: number): number {
  if (i < 12) return p.buf[p.mac + i]!;
  if (i >= 16) return p.buf[p.mac + i - 4]!;
  return ((i < 14 ? p.vlanType : p.vlan) >> (i & 1 ? 0 : 8)) & 255;
}

const SUM_INET = 1;
const SUM_PSEUDO = 1;

class PayloadWrite implements Expression {
  readonly name = 'payload';
  private readonly sreg: number;
  private readonly base: number;
  private readonly offset: number;
  private readonly length: number;
  private readonly sumType: number;
  private readonly sumOffset: number;
  private readonly sumFlags: number;

  constructor(sreg: number, base: number, offset: number, length: number, sumType: number, sumOffset: number, sumFlags: number) {
    if (sumType > 2 || sumFlags > SUM_PSEUDO) fail(EOPNOTSUPP);
    this.sreg = sreg;
    this.base = base;
    this.offset = offset;
    this.length = length;
    this.sumType = sumType;
    this.sumOffset = sumOffset;
    this.sumFlags = sumFlags;
  }
  run(e: Eval): void {
    const { length, base } = this;
    if (layer(e, base) < 0 || !e.has(layer(e, base) + this.offset, length)) {
      e.code = BREAK;
      return;
    }
    const start = layer(e, base);
    let at = start + this.offset;
    if (base === LINK && e.p.vlan >= 0 && this.offset + length > 12) {
      if (this.offset < 16) {
        // The type of the tag, what is in it, or both.
        if (!(this.offset === 12 && length === 4) && !(length === 2 && (this.offset === 12 || this.offset === 14))) {
          e.code = BREAK;
          return;
        }
        const tag = new Uint8Array(4);
        for (let i = 0; i < 4; i++) tag[i] = taggedByte(e.p, 12 + i);
        tag.set(e.regs.subarray(this.sreg, this.sreg + length), this.offset - 12);
        e.p.vlanType = get16(tag, 0);
        e.p.vlan = get16(tag, 2);
        return;
      }
      at -= 4;
    }
    // The transport checksum covers what is written, so it has to be there.
    writeBytes(e, at, e.regs.subarray(this.sreg, this.sreg + length), this.sumType === SUM_INET && !(e.p.unsummed && base >= TRANSPORT) ? start + this.sumOffset : -1, this.sumFlags === SUM_PSEUDO || (base === INNER && this.sumType === 0));
  }
  describe(w: Writer): void {
    writeRegister(w, 5, this.sreg);
    w.be32(2, this.base).be32(3, this.offset).be32(4, this.length).be32(6, this.sumType).be32(7, this.sumOffset).be32(8, this.sumFlags);
  }
}

/** Change bytes of a packet, together with the checksum at `sumAt` (or -1) and that of the transport layer. */
export function writeBytes(e: Eval, at: number, data: Uint8Array, sumAt: number, transport: boolean): void {
  const { p } = e;
  const b = p.buf;
  // Sums go over pairs of bytes that start at an even distance.
  const from = at - ((at - p.net) & 1);
  const to = at + data.length + ((at + data.length - from) & 1);
  let delta = 0;
  for (let i = from; i < to; i += 2) delta -= (b[i]! << 8) | (i + 1 < p.end ? b[i + 1]! : 0);
  b.set(data, at);
  for (let i = from; i < to; i += 2) delta += (b[i]! << 8) | (i + 1 < p.end ? b[i + 1]! : 0);
  if (sumAt >= 0 && !(sumAt >= at && sumAt < at + data.length)) adjust(b, sumAt, delta);
  if (transport && !p.unsummed && isIp(e.family)) {
    const field = p.proto === IPPROTO_TCP ? 16 : p.proto === IPPROTO_UDP ? (get16(b, p.transport + 6) === 0 ? -1 : 6) : p.proto === IPPROTO_ICMPV6 ? 2 : -1;
    if (field >= 0) adjust(b, p.transport + field, delta);
  }
  refresh(e);
}
/** Look at the header again after someone wrote to it. */
export function refresh(e: Eval): void {
  const { p } = e;
  const { buf, net } = p;
  if (e.family === NFPROTO_IPV4) {
    p.src = readIp4(buf, net + 12);
    p.dst = readIp4(buf, net + 16);
    p.ttl = buf[net + 8]!;
    p.tos = buf[net + 1]!;
  } else if (e.family === NFPROTO_IPV6) {
    p.src = readIp6(buf, net + 8);
    p.dst = readIp6(buf, net + 24);
    p.ttl = buf[net + 7]!;
    p.tos = ((buf[net]! & 15) << 4) | (buf[net + 1]! >> 4);
  }
}

/** Options and extension headers. */
const EXT_IPV6 = 0;
const EXT_TCP = 1;
const EXT_IPV4 = 2;

/** Offset of an option from the start of its header, and its length, or null. */
export function findOption(b: Uint8Array, from: number, to: number, type: number): { at: number; length: number } | null {
  for (let at = from; at < to; ) {
    const kind = b[at]!;
    if (kind === type && kind < 2) return { at, length: 1 };
    if (kind === 0) return null;
    if (kind === 1) {
      at++;
      continue;
    }
    if (at + 1 >= to) return null;
    const length = b[at + 1]!;
    if (length < 2 || at + length > to) return null;
    if (kind === type) return { at, length };
    at += length;
  }
  return null;
}

class ExtensionHeader implements Expression {
  readonly name = 'exthdr';
  private readonly dreg: number;
  private readonly sreg: number;
  private readonly type: number;
  private readonly offset: number;
  private readonly length: number;
  private readonly flags: number;
  private readonly op: number;

  constructor(a: Attributes, b: Builder) {
    this.op = a.get(6)?.be32 ?? EXT_IPV6;
    if (this.op > 4) fail(EOPNOTSUPP);
    this.type = a.need(2).u8;
    this.offset = a.get(3)?.be32 ?? 0;
    this.length = a.get(4)?.be32 ?? 0;
    this.flags = a.get(5)?.be32 ?? 0;
    if (this.offset > 255 || this.length > 255) fail(ERANGE);
    if (this.flags & ~1) fail(EINVAL);
    this.dreg = this.sreg = -1;
    if (a.has(7)) {
      if (a.has(1) || this.op !== EXT_TCP || ![2, 4].includes(this.length)) fail(EOPNOTSUPP);
      this.sreg = b.load(a.get(7)!, this.length);
    } else if (a.has(1)) this.dreg = b.store(a.get(1)!, this.flags & 1 ? 1 : this.length);
    // Without any register it takes the option out.
    else if (this.op !== EXT_TCP) fail(EOPNOTSUPP);
  }
  static make: Make = (a, b) => new ExtensionHeader(a, b);

  private find(e: Eval): { at: number; length: number } | null {
    const { p } = e;
    if (!isIp(e.family)) return null;
    if (this.op === EXT_TCP) {
      if (p.proto !== IPPROTO_TCP || laterFragment(p) || !e.has(p.transport, 20)) return null;
      const size = (e.p.buf[p.transport + 12]! >> 4) * 4;
      return e.has(p.transport, size) ? findOption(e.p.buf, p.transport + 20, p.transport + size, this.type) : null;
    }
    if (this.op === EXT_IPV4) return e.family === NFPROTO_IPV4 ? findOption(p.buf, p.net + 20, p.transport, this.type) : null;
    if (this.op !== EXT_IPV6 || e.family !== NFPROTO_IPV6) return null;
    let next = p.buf[p.net + 6]!;
    for (let at = p.net + 40; at < p.transport; ) {
      const length = next === 44 ? 8 : next === 51 ? (p.buf[at + 1]! + 2) * 4 : (p.buf[at + 1]! + 1) * 8;
      if (next === this.type) return { at, length };
      next = p.buf[at]!;
      at += length;
    }
    return null;
  }
  run(e: Eval): void {
    const x = this.find(e);
    if (this.flags & 1) {
      e.words.setUint32(this.dreg, 0);
      e.regs[this.dreg] = x ? 1 : 0;
      return;
    }
    if (!x || (this.dreg >= 0 && this.offset + this.length > Math.max(x.length, 1))) {
      if (this.dreg >= 0) e.code = BREAK;
      return;
    }
    const { buf } = e.p;
    if (this.dreg >= 0) {
      if (this.length & 3) e.words.setUint32((this.dreg + this.length) & ~3, 0);
      for (let i = 0; i < this.length; i++) e.regs[this.dreg + i] = buf[x.at + this.offset + i]!;
      return;
    }
    const sum = e.p.unsummed ? -1 : e.p.transport + 16;
    if (this.sreg < 0) {
      writeBytes(e, x.at, new Uint8Array(x.length).fill(1), sum, false);
      return;
    }
    const v = e.regs.subarray(this.sreg, this.sreg + this.length);
    // The MSS only gets smaller, because a bigger one would do harm.
    if (this.type === 2 && this.length === 2 && get16(buf, x.at + this.offset) <= get16(v, 0)) return;
    if (this.offset + this.length <= x.length) writeBytes(e, x.at + this.offset, v, sum, false);
  }
  describe(w: Writer): void {
    if (this.dreg >= 0) writeRegister(w, 1, this.dreg);
    if (this.sreg >= 0) writeRegister(w, 7, this.sreg);
    w.u8(2, this.type).be32(3, this.offset).be32(4, this.length).be32(5, this.flags).be32(6, this.op);
  }
}

// ---- meta

const META = {
  LEN: 0, PROTOCOL: 1, PRIORITY: 2, MARK: 3, IIF: 4, OIF: 5, IIFNAME: 6, OIFNAME: 7, IIFTYPE: 8, OIFTYPE: 9, SKUID: 10, SKGID: 11,
  NFTRACE: 12, RTCLASSID: 13, SECMARK: 14, NFPROTO: 15, L4PROTO: 16, BRI_IIFNAME: 17, BRI_OIFNAME: 18, PKTTYPE: 19, CPU: 20,
  IIFGROUP: 21, OIFGROUP: 22, CGROUP: 23, PRANDOM: 24, SECPATH: 25, IIFKIND: 26, OIFKIND: 27, BRI_IIFPVID: 28, BRI_IIFVPROTO: 29,
  TIME_NS: 30, TIME_DAY: 31, TIME_HOUR: 32, SDIF: 33, SDIFNAME: 34, BRI_BROUTE: 35,
} as const;
const META_LENGTH = [4, 2, 4, 4, 4, 4, NAME, NAME, 2, 2, 4, 4, 1, 4, 4, 1, 1, NAME, NAME, 1, 4, 4, 4, 4, 4, 1, NAME, NAME, 2, 2, 8, 1, 4, 4, NAME, 1];
const BRIDGE_ONLY: number[] = [META.BRI_IIFNAME, META.BRI_OIFNAME, META.BRI_IIFPVID, META.BRI_IIFVPROTO, META.BRI_BROUTE];

function putName(e: Eval, dreg: number, name: ByteString): void {
  e.regs.fill(0, dreg, dreg + NAME);
  for (let i = 0; i < name.length && i < NAME - 1; i++) e.regs[dreg + i] = name.charCodeAt(i);
}

class Meta implements Expression {
  readonly name = 'meta';
  private readonly key: number;
  private readonly dreg: number;
  private readonly ns: NetNamespace;

  constructor(key: number, dreg: number, ns: NetNamespace) {
    this.key = key;
    this.dreg = dreg;
    this.ns = ns;
  }
  static make: Make = (a, b) => {
    const key = a.need(2).be32;
    if (a.has(1) && a.has(3)) fail(EINVAL);
    if (a.has(3)) return new MetaWrite(a, b);
    const length = META_LENGTH[key] ?? fail(EOPNOTSUPP);
    if (BRIDGE_ONLY.includes(key) && b.family !== NFPROTO_BRIDGE) fail(EOPNOTSUPP);
    return new Meta(key, b.store(a.need(1), length), b.ns);
  };
  check(at: Place): void {
    if (this.key === META.SECPATH) onlyAt(at, [HOOK_PRE, HOOK_IN, HOOK_FORWARD], [NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_NETDEV]);
    if (this.key === META.SDIF || this.key === META.SDIFNAME) onlyAt(at, [HOOK_IN, HOOK_FORWARD]);
  }

  run(e: Eval): void {
    const { p, words, input, output } = e;
    const { dreg } = this;
    const word = (v: number): void => words.setUint32(dreg, v, true);
    const byte = (v: number): void => word(v & 255);
    const short = (v: number): void => word(v & 0xffff);
    const network = (v: number): void => words.setUint32(dreg, (v & 0xffff) * 65536);
    const of = (d: NetDevice | null, use: (d: NetDevice) => void): void => {
      if (d) use(d);
      else e.code = BREAK;
    };
    switch (this.key) {
      case META.LEN: return word(p.length);
      case META.PROTOCOL: return network(p.protocol);
      case META.PRIORITY: return word(p.priority);
      case META.MARK: return word(p.mark);
      case META.IIF: return word(input?.index ?? 0);
      case META.OIF: return word(output?.index ?? 0);
      case META.IIFNAME: return putName(e, dreg, input?.name ?? '');
      case META.OIFNAME: return putName(e, dreg, output?.name ?? '');
      case META.IIFTYPE: return of(input, (d) => short(d.type));
      case META.OIFTYPE: return of(output, (d) => short(d.type));
      case META.IIFGROUP: return of(input, (d) => word(d.group));
      case META.OIFGROUP: return of(output, (d) => word(d.group));
      case META.IIFKIND: return of(input, (d) => (d.kind === '' ? void (e.code = BREAK) : putName(e, dreg, d.kind)));
      case META.OIFKIND: return of(output, (d) => (d.kind === '' ? void (e.code = BREAK) : putName(e, dreg, d.kind)));
      case META.SKUID: case META.SKGID: {
        const s = sender(e);
        if (!s) e.code = BREAK;
        else word(this.key === META.SKUID ? s.creator.uid : s.creator.gid);
        return;
      }
      case META.NFTRACE: return byte(p.trace ? 1 : 0);
      case META.NFPROTO: return byte(e.family);
      case META.L4PROTO:
        if (!isIp(e.family)) e.code = BREAK;
        else byte(p.proto);
        return;
      case META.PKTTYPE: {
        // What we send to ourselves has no type yet.
        const loop = input !== null && (input.flags & IFF_LOOPBACK) !== 0;
        if (!loop && !(output !== null && output.flags & IFF_LOOPBACK)) return byte(p.kind);
        const type = this.ns.routes.addressType(p.dst);
        return byte(type === 5 ? PACKET_MULTICAST : type === 3 ? PACKET_BROADCAST : p.kind);
      }
      case META.CPU: case META.RTCLASSID: case META.SECMARK: case META.SECPATH: case META.SDIF: return word(0);
      case META.CGROUP: return isIp(e.family) && e.p.sock ? word(0) : void (e.code = BREAK);
      case META.SDIFNAME: return putName(e, dreg, '');
      case META.PRANDOM: return word(Math.floor(Math.random() * 2 ** 32));
      case META.BRI_IIFNAME: return input?.master ? putName(e, dreg, input.master.name) : void (e.code = BREAK);
      case META.BRI_OIFNAME: return output?.master ? putName(e, dreg, output.master.name) : void (e.code = BREAK);
      case META.BRI_IIFPVID: return short(1);
      case META.BRI_IIFVPROTO: return network(0x8100);
      case META.TIME_NS: return words.setBigUint64(dreg, this.ns.kernel.realtime(), true);
      case META.TIME_DAY: return byte((Math.floor(this.seconds / 86400) + 4) % 7);
      case META.TIME_HOUR: return word(this.seconds % 86400);
      default: e.code = BREAK;
    }
  }
  private get seconds(): number {
    return Number(this.ns.kernel.realtime() / 1000000000n);
  }
  describe(w: Writer): void {
    w.be32(2, this.key);
    writeRegister(w, 1, this.dreg);
  }
}

class MetaWrite implements Expression {
  readonly name = 'meta';
  private readonly key: number;
  private readonly sreg: number;

  constructor(a: Attributes, b: Builder) {
    this.key = a.need(2).be32;
    const { MARK, PRIORITY, PKTTYPE, NFTRACE } = META;
    const length = this.key === MARK || this.key === PRIORITY ? 4 : this.key === PKTTYPE || this.key === NFTRACE ? 1 : fail(EOPNOTSUPP);
    this.sreg = b.load(a.need(3), length);
  }
  check(at: Place): void {
    if (this.key !== META.PKTTYPE) return;
    if (at.table.family === NFPROTO_NETDEV) return onlyAt(at, [HOOK_INGRESS], [NFPROTO_NETDEV]);
    onlyAt(at, [HOOK_PRE], [NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_BRIDGE]);
  }
  run({ p, words, regs }: Eval): void {
    const v = words.getUint32(this.sreg, true);
    switch (this.key) {
      case META.MARK: p.mark = v; break;
      case META.PRIORITY: p.priority = v; break;
      case META.PKTTYPE: p.kind = regs[this.sreg]!; break;
      default: p.trace = regs[this.sreg]! !== 0;
    }
  }
  describe(w: Writer): void {
    w.be32(2, this.key);
    writeRegister(w, 3, this.sreg);
  }
}

// ---- routes

const RT_CLASSID = 0;
const RT_NEXTHOP4 = 1;
const RT_NEXTHOP6 = 2;
const RT_TCPMSS = 3;
const RT_XFRM = 4;

class RouteInfo implements Expression {
  readonly name = 'rt';
  private readonly key: number;
  private readonly dreg: number;
  private readonly ns: NetNamespace;
  constructor(a: Attributes, b: Builder) {
    this.key = a.need(2).be32;
    const length = [4, 4, 16, 2, 1][this.key] ?? fail(EOPNOTSUPP);
    this.dreg = b.store(a.need(1), length);
    this.ns = b.ns;
  }
  static make: Make = (a, b) => new RouteInfo(a, b);
  check(at: Place): void {
    const out = [HOOK_FORWARD, HOOK_OUT, HOOK_POST];
    onlyAt(at, this.key === RT_TCPMSS || this.key === RT_XFRM ? out : [HOOK_PRE, HOOK_IN, ...out]);
  }
  run(e: Eval): void {
    const { p, words } = e;
    if (e.hook === HOOK_PRE || !isIp(e.family)) {
      e.code = BREAK;
      return;
    }
    if (this.key === RT_CLASSID || this.key === RT_XFRM) return words.setUint32(this.dreg, 0);
    const v4 = typeof p.dst === 'number';
    if ((this.key === RT_NEXTHOP4 && !v4) || (this.key === RT_NEXTHOP6 && v4)) {
      e.code = BREAK;
      return;
    }
    const to = (ip: Ip, oif: number): { gateway: Ip | null; mtu: number } | null => {
      const r = this.ns.routes.output(query(ip, { oif, tos: p.tos, mark: p.mark, protocol: p.proto }));
      return typeof r === 'number' ? null : r;
    };
    if (this.key === RT_TCPMSS) {
      // Both directions have to fit through the path.
      const headers = v4 ? 40 : 60;
      const mtu = Math.min(to(p.dst, 0)?.mtu ?? 65535, to(p.src, 0)?.mtu ?? 65535);
      words.setUint32(this.dreg, Math.max(mtu - headers, 0) & 0xffff, true);
      return;
    }
    const hop = e.hook === HOOK_IN ? p.dst : (to(p.dst, 0)?.gateway ?? p.dst);
    writeIp(e.regs, this.dreg, hop);
  }
  describe(w: Writer): void {
    w.be32(2, this.key);
    writeRegister(w, 1, this.dreg);
  }
}

const FIB = { SADDR: 1, DADDR: 2, MARK: 4, IIF: 8, OIF: 16, PRESENT: 32 } as const;
const FIB_OIF = 1;
const FIB_OIFNAME = 2;
const FIB_ADDRTYPE = 3;

/** What the routing tables say about an address of the packet. */
class FibLookup implements Expression {
  readonly name = 'fib';
  private readonly dreg: number;
  private readonly result: number;
  private readonly flags: number;
  private readonly ns: NetNamespace;
  constructor(a: Attributes, b: Builder) {
    const { SADDR, DADDR, IIF, OIF, PRESENT } = FIB;
    this.flags = a.need(3).be32;
    if (this.flags === 0 || this.flags > 63) fail(EINVAL);
    if (!(this.flags & (SADDR | DADDR)) || (this.flags & (SADDR | DADDR)) === (SADDR | DADDR)) fail(EINVAL);
    if ((this.flags & (IIF | OIF)) === (IIF | OIF)) fail(EINVAL);
    this.result = a.need(2).be32;
    if (this.result < FIB_OIF || this.result > FIB_ADDRTYPE) fail(EINVAL);
    if (this.flags & OIF && this.result !== FIB_ADDRTYPE) fail(EINVAL);
    if (this.flags & PRESENT && this.result === FIB_ADDRTYPE) fail(EINVAL);
    this.dreg = b.store(a.need(1), this.result === FIB_OIFNAME && !(this.flags & PRESENT) ? NAME : 4);
    this.ns = b.ns;
  }
  static make: Make = (a, b) => new FibLookup(a, b);
  check(at: Place): void {
    if (at.table.family === NFPROTO_NETDEV) return;
    if (this.result !== FIB_ADDRTYPE) return onlyAt(at, [HOOK_PRE, HOOK_IN, HOOK_FORWARD]);
    if (this.flags & FIB.IIF) return onlyAt(at, [HOOK_PRE, HOOK_IN, HOOK_FORWARD]);
    if (this.flags & FIB.OIF) return onlyAt(at, [HOOK_OUT, HOOK_POST, HOOK_FORWARD]);
    onlyAt(at, [HOOK_PRE, HOOK_IN, HOOK_FORWARD, HOOK_OUT, HOOK_POST]);
  }
  run(e: Eval): void {
    const { p, words } = e;
    const { flags, dreg } = this;
    if (!isIp(e.family)) {
      e.code = BREAK;
      return;
    }
    const ip = flags & FIB.SADDR ? p.src : p.dst;
    if (this.result === FIB_ADDRTYPE) {
      const dev = flags & FIB.IIF ? e.input : flags & FIB.OIF ? e.output : null;
      words.setUint32(dreg, this.ns.routes.addressType(ip, dev ?? undefined), true);
      return;
    }
    const dev = this.wayTo(ip, e);
    if (flags & FIB.PRESENT) words.setUint32(dreg, dev ? 1 : 0, true);
    else if (this.result === FIB_OIF) words.setUint32(dreg, dev?.index ?? 0, true);
    else putName(e, dreg, dev?.name ?? '');
  }
  private wayTo(ip: Ip, e: Eval): NetDevice | null {
    const { p, input } = e;
    const { flags } = this;
    if (input && input.flags & IFF_LOOPBACK) return input;
    if (flags & FIB.DADDR && p.kind !== 0 || isAny(ip)) return input;
    const type = this.ns.routes.addressType(ip);
    if (type === RTN_LOCAL) return null;
    if (flags & FIB.DADDR && type === RTN_BROADCAST) return input;
    return routeBack(this.ns, ip, flags & FIB.SADDR ? p.dst : p.src, p, flags & FIB.IIF ? input : null, (flags & FIB.MARK) !== 0);
  }
  describe(w: Writer): void {
    writeRegister(w, 1, this.dreg);
    w.be32(2, this.result).be32(3, this.flags);
  }
}
/** The device that leads to an address of another host. With `via`, only that one will do. */
export function routeBack(ns: NetNamespace, ip: Ip, other: Ip, p: Packet, via: NetDevice | null, mark: boolean): NetDevice | null {
  const r = ns.routes.lookup(query(ip, { src: isAny(other) ? null : other, oif: via?.index ?? 0, tos: p.tos, mark: mark ? p.mark : 0 }));
  if (typeof r === 'number' || r.type !== RTN_UNICAST) return null;
  if (via) return r.hops.some((h) => h.dev === via) ? via : null;
  return r.hops[0]?.dev ?? null;
}

// ---- sockets

/** The socket that this packet belongs to, and whether it is a real one yet. */
export function socketOf(ns: NetNamespace, e: Eval): { sock: TcpSocket | UdpSocket; whole: boolean } | null {
  const { p } = e;
  if (!isIp(e.family)) return null;
  if (e.hook === HOOK_OUT) {
    const s = p.sock;
    if (!(s instanceof TcpSocket || s instanceof UdpSocket)) return null;
    // The answer to a SYN comes from the listener, but not quite.
    return { sock: s, whole: !(s instanceof TcpSocket && s.listening) };
  }
  const dev = e.input ?? ns.lo;
  if (p.proto === IPPROTO_TCP) {
    const { sock, whole } = ns.tcp.receiver(p, dev);
    return sock && { sock, whole };
  }
  if (p.proto !== IPPROTO_UDP || !e.has(p.transport, 8)) return null;
  const sock = ns.udp.find(p.src, get16(p.buf, p.transport), p.dst, get16(p.buf, p.transport + 2), dev);
  return sock && { sock, whole: true };
}

const SOCKET_TRANSPARENT = 0;
const SOCKET_MARK = 1;
// 2 asks whether the socket listens on all addresses.

class SocketInfo implements Expression {
  readonly name = 'socket';
  private readonly key: number;
  private readonly level: number;
  private readonly dreg: number;
  private readonly ns: NetNamespace;
  constructor(a: Attributes, b: Builder) {
    if (![NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_INET].includes(b.family)) fail(EOPNOTSUPP);
    this.key = a.need(1).be32;
    const length = [1, 4, 1][this.key] ?? fail(EOPNOTSUPP);
    this.level = a.get(3)?.be32 ?? 0;
    this.dreg = b.store(a.need(2), length);
    this.ns = b.ns;
  }
  static make: Make = (a, b) => new SocketInfo(a, b);
  check(at: Place): void {
    onlyAt(at, [HOOK_PRE, HOOK_IN, HOOK_OUT]);
  }
  run(e: Eval): void {
    const found = socketOf(this.ns, e);
    if (!found || (this.key !== SOCKET_TRANSPARENT && !found.whole)) {
      e.code = BREAK;
      return;
    }
    const { sock } = found;
    const v = this.key === SOCKET_TRANSPARENT ? (sock.transparent ? 1 : 0) : this.key === SOCKET_MARK ? sock.mark : isAny(sock.localIp) ? 1 : 0;
    e.words.setUint32(this.dreg, v, true);
  }
  describe(w: Writer): void {
    w.be32(1, this.key);
    writeRegister(w, 2, this.dreg);
    if (this.level) w.be32(3, this.level);
  }
}

/** Hands a packet to a local socket although it is for someone else, see Documentation/networking/tproxy.rst. */
class TransparentProxy implements Expression {
  readonly name = 'tproxy';
  private readonly family: number;
  private readonly address: number;
  private readonly port: number;
  private readonly ns: NetNamespace;
  constructor(a: Attributes, b: Builder) {
    this.family = a.need(1).be32;
    this.address = a.has(2) ? b.load(a.get(2)!, this.family === NFPROTO_IPV6 ? 16 : 4) : -1;
    this.port = a.has(3) ? b.load(a.get(3)!, 2) : -1;
    if (this.address < 0 && this.port < 0) fail(EINVAL);
    this.ns = b.ns;
  }
  static make: Make = (a, b) => new TransparentProxy(a, b);
  check(at: Place): void {
    onlyAt(at, [HOOK_PRE]);
  }
  run(e: Eval): void {
    const { p } = e;
    const v4 = typeof p.dst === 'number';
    if (this.family !== 0 && (this.family === NFPROTO_IPV4) !== v4) {
      e.code = BREAK;
      return;
    }
    const ip = this.address < 0 ? null : v4 ? get32(e.regs, this.address) : readIp6(e.regs, this.address);
    if (!steer(this.ns, e, ip, this.port < 0 ? 0 : get16(e.regs, this.port))) e.code = BREAK;
  }
  describe(w: Writer): void {
    w.be32(1, this.family);
    if (this.address >= 0) writeRegister(w, 2, this.address);
    if (this.port >= 0) writeRegister(w, 3, this.port);
  }
}
/** Find the proxy's socket and note it at the packet. */
export function steer(ns: NetNamespace, e: Eval, ip: Ip | null, port: number): boolean {
  const { p, input } = e;
  if (!input || !e.has(p.transport, 8)) return false;
  const local = ip ?? (typeof p.dst === 'number' ? input.addresses4[0]?.ip : input.addresses6[0]?.ip) ?? p.dst;
  const dport = port || get16(p.buf, p.transport + 2);
  const sport = get16(p.buf, p.transport);
  if (p.proto === IPPROTO_TCP) {
    // Later segments of a connection find their own way.
    const s = ns.tcp.receiver(p, input);
    p.steered = s.sock && !s.sock.listening ? s.sock : ns.tcp.listenerAt(local, dport, input);
  } else if (p.proto === IPPROTO_UDP) {
    p.steered = ns.udp.find(p.src, sport, p.dst, dport, input) ?? ns.udp.find(p.src, sport, local, dport, input);
  }
  return p.steered !== null && (p.steered as TcpSocket).transparent;
}

// ---- other devices

/** Sends a copy somewhere else, or the packet itself. */
class Duplicate implements Expression {
  readonly name: string;
  private readonly away: boolean;
  private readonly device: number;
  private readonly address: number;
  private readonly family: number;
  private readonly ns: NetNamespace;
  constructor(a: Attributes, b: Builder, away: boolean) {
    this.away = away;
    this.name = away ? 'fwd' : 'dup';
    const [dev, ip] = away ? [a.get(1), a.get(2)] : [a.get(2), a.get(1)];
    this.family = (away ? a.get(3)?.be32 : 0) ?? 0;
    if (away && b.family !== NFPROTO_NETDEV) fail(EOPNOTSUPP);
    if (b.family === NFPROTO_NETDEV && !dev) fail(EINVAL);
    if (!dev && !ip) fail(EINVAL);
    this.device = dev ? b.load(dev, 4) : -1;
    this.address = ip ? b.load(ip, (away ? this.family : b.family) === NFPROTO_IPV6 ? 16 : 4) : -1;
    this.ns = b.ns;
  }
  run(e: Eval): void {
    const dev = this.device < 0 ? null : this.ns.devices.get(e.words.getUint32(this.device, true)) ?? null;
    const p = this.away ? e.p : e.p.copy();
    if (this.away) e.code = 2;
    p.flow = null;
    if (this.address < 0) {
      if (!dev) return;
      if (dev.framed && p.mac >= 0) p.off = p.mac;
      dev.send(p);
      return;
    }
    const v4 = typeof p.dst === 'number';
    const to = v4 ? get32(e.regs, this.address) : readIp6(e.regs, this.address);
    const path = this.ns.routes.output(query(to, { oif: dev?.index ?? 0 }));
    if (typeof path === 'number') return;
    // A packet that others sent came one hop further by this. That also ends loops.
    if (this.away || e.hook === HOOK_PRE || e.hook === HOOK_IN) {
      if (p.ttl <= 1) return;
      p.buf[p.net + (v4 ? 8 : 7)] = --p.ttl;
      if (v4) adjust(p.buf, p.net + 10, -0x100);
    }
    // Copies are never cut into pieces.
    if (!this.away && v4 && !(p.buf[p.net + 6]! & 0x40)) {
      p.buf[p.net + 6]! |= 0x40;
      adjust(p.buf, p.net + 10, 0x4000);
    }
    p.off = p.net;
    if (p.unsummed) finishAnySum(p);
    (v4 ? this.ns.ip4 : this.ns.ip6).neighbours.output(p, path.dev, path.hop);
  }
  describe(w: Writer): void {
    if (this.device >= 0) writeRegister(w, this.away ? 1 : 2, this.device);
    if (this.address >= 0) writeRegister(w, this.away ? 2 : 1, this.address);
    if (this.away && this.family) w.be32(3, this.family);
  }
}

export const packetExpressions: Record<string, Make> = {
  payload: Payload.make, exthdr: ExtensionHeader.make, meta: Meta.make, rt: RouteInfo.make, fib: FibLookup.make, socket: SocketInfo.make,
  tproxy: TransparentProxy.make, dup: (a, b) => new Duplicate(a, b, false), fwd: (a, b) => new Duplicate(a, b, true),
};
