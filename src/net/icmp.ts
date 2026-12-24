/** ICMP, RFC 792 and the rules of RFC 1122 3.2.2 and RFC 1812 4.3 about when to send what. */
import {
  ECONNREFUSED, EHOSTDOWN, EHOSTUNREACH, EMSGSIZE, ENETUNREACH, ENONET, ENOPROTOOPT, EOPNOTSUPP, EPROTO,
} from '../kernel/errno.ts';
import { BROADCAST4, isMulticast4, readIp4, writeIp } from './addr.ts';
import type { Ip, Ip4 } from './addr.ts';
import { checksum, get16, put16 } from './checksum.ts';
import { IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, PACKET_HOST, SO_EE_ORIGIN_ICMP } from './constants.ts';
import type { NetDevice } from './device.ts';
import { RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST } from './fib.ts';
import { count } from './mib.ts';
import type { NetNamespace } from './namespace.ts';
import { Packet } from './packet.ts';
import { CT_RELATED } from './nf/flow.ts';
import { query } from './routing.ts';

export const ICMP_ECHOREPLY = 0;
export const ICMP_DEST_UNREACH = 3;
export const ICMP_SOURCE_QUENCH = 4;
export const ICMP_REDIRECT = 5;
export const ICMP_ECHO = 8;
export const ICMP_TIME_EXCEEDED = 11;
export const ICMP_PARAMETERPROB = 12;
export const ICMP_TIMESTAMP = 13;
export const ICMP_TIMESTAMPREPLY = 14;

/** An ICMP error, as the socket that caused it gets to see it. */
export interface IcmpNotice {
  /** SO_EE_ORIGIN_*. */
  origin: number;
  type: number;
  code: number;
  errno: number;
  /** Ends a connected socket, while others may only be temporary trouble. */
  fatal: boolean;
  /** Path MTU, or the pointer of a parameter problem. */
  info: number;
  /** Who sent the error. */
  from: Ip;
  dev: NetDevice;
  /** The packet of ours that the error quotes. */
  quoted: Packet;
}

/** What a destination unreachable code means to a program, see icmp(7) and errno(3). */
const UNREACHABLE: readonly [errno: number, fatal: boolean][] = [
  [ENETUNREACH, false], [EHOSTUNREACH, false], [ENOPROTOOPT, true], [ECONNREFUSED, true], [EMSGSIZE, false], [EOPNOTSUPP, false],
  [ENETUNREACH, true], [EHOSTDOWN, true], [ENONET, true], [ENETUNREACH, true], [EHOSTUNREACH, true], [ENETUNREACH, false],
  [EHOSTUNREACH, false], [EHOSTUNREACH, true], [EHOSTUNREACH, true], [EHOSTUNREACH, true],
];

/** Allows a burst, then a steady rate. */
export class RateLimit {
  private tokens: number;
  private last = 0;
  private readonly burst: number;
  constructor(burst: number) {
    this.burst = burst;
    this.tokens = burst;
  }
  /** `every`: nanoseconds per message. */
  allow(now: number, every: number): boolean {
    this.tokens = Math.min(this.burst, this.tokens + (now - this.last) / every);
    this.last = now;
    if (this.tokens < 1) return false;
    this.tokens--;
    return true;
  }
}

export class Icmp4 {
  private readonly ns: NetNamespace;
  private readonly perHost = new Map<Ip, RateLimit>();
  private readonly global = new RateLimit(50);

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  receive(p: Packet, dev: NetDevice, route: number): void {
    const { mib, sysctl } = this.ns;
    mib.icmp.InMsgs++;
    p.flatten();
    const b = p.buf;
    const at = p.transport;
    if (p.end - at < 8 || (!p.unsummed && checksum(b, at, p.end) !== 0)) {
      mib.icmp.InErrors++;
      if (p.end - at >= 8) mib.icmp.InCsumErrors++;
      return;
    }
    const type = b[at]!;
    count(mib.icmpIn, type);
    const toAll = route === RTN_BROADCAST || route === RTN_MULTICAST;
    switch (type) {
      case ICMP_ECHO:
        if (sysctl.icmp_echo_ignore_all || (toAll && sysctl.icmp_echo_ignore_broadcasts)) return;
        this.reply(p, ICMP_ECHOREPLY, b.slice(at + 4, p.end), dev);
        break;
      case ICMP_TIMESTAMP: {
        if (p.end - at < 20 || (toAll && sysctl.icmp_echo_ignore_broadcasts)) return;
        const body = b.slice(at + 4, at + 20);
        const midnight = Number((this.ns.kernel.realtime() / 1000000n) % 86400000n);
        for (const field of [8, 12]) writeIp(body, field, midnight);
        this.reply(p, ICMP_TIMESTAMPREPLY, body, dev);
        break;
      }
      case ICMP_ECHOREPLY:
        this.ns.raw.pingReply(p, dev);
        break;
      case ICMP_DEST_UNREACH:
      case ICMP_TIME_EXCEEDED:
      case ICMP_PARAMETERPROB:
      case ICMP_SOURCE_QUENCH:
        this.notice(p, dev, type, b[at + 1]!);
        break;
      case ICMP_REDIRECT:
        if (p.end - at >= 28) this.ns.ip4.acceptRedirect(readIp4(b, at + 4), readIp4(b, at + 24), p.src as Ip4, dev);
        break;
    }
  }

  private reply(p: Packet, type: number, body: Uint8Array, dev: NetDevice): void {
    const { routes, ip4, mib } = this.ns;
    const own = routes.isLocal(p.dst) ? p.dst : null;
    const path = routes.output(query(p.src, { src: own, oif: own === null ? dev.index : 0, tos: p.tos, mark: this.ns.sysctl.fwmark_reflect ? p.mark : 0, protocol: IPPROTO_ICMP }));
    if (typeof path === 'number') return;
    const r = Packet.make(4 + body.length);
    r.buf[r.off] = type;
    r.buf.set(body, r.off + 4);
    put16(r.buf, r.off + 2, checksum(r.buf, r.off, r.end));
    mib.icmp.OutMsgs++;
    count(mib.icmpOut, type);
    ip4.send(r, path, { protocol: IPPROTO_ICMP, ttl: routes.hopLimit(path), tos: p.tos, dontFragment: false });
  }

  /** An error about something we sent. Find out who has to hear it. */
  private notice(p: Packet, dev: NetDevice, type: number, code: number): void {
    const b = p.buf;
    const at = p.transport + 8;
    if (p.end - at < 20) return;
    const header = (b[at]! & 15) * 4;
    if (b[at]! >> 4 !== 4 || p.end - at < header + 8) return;
    const quoted = new Packet(b, at + header, p.end);
    quoted.net = at;
    quoted.transport = at + header;
    quoted.src = readIp4(b, at + 12);
    quoted.dst = readIp4(b, at + 16);
    quoted.proto = b[at + 9]!;
    quoted.dev = dev;
    let errno = EHOSTUNREACH;
    let fatal = false;
    let info = 0;
    if (type === ICMP_DEST_UNREACH) {
      [errno, fatal] = UNREACHABLE[code] ?? [EHOSTUNREACH, true];
      if (code === 4) {
        info = get16(b, p.transport + 6);
        const size = get16(b, at + 2);
        // Old routers do not say how much would fit, RFC 1191 5.
        if (info === 0) info = [32000, 17914, 8166, 4352, 2002, 1492, 576, 296].find((x) => x < size) ?? 68;
        if (this.ns.sysctl.ip_no_pmtu_disc === 0) this.ns.routes.learnMtu(quoted.dst, info);
      }
    } else if (type === ICMP_PARAMETERPROB) {
      errno = EPROTO;
      fatal = true;
      info = b[p.transport + 4]!;
    } else if (type === ICMP_SOURCE_QUENCH) return;
    const n: IcmpNotice = { origin: SO_EE_ORIGIN_ICMP, type, code, errno, fatal, info, from: p.src, dev, quoted };
    this.ns.raw.error(n);
    if (quoted.proto === IPPROTO_UDP) this.ns.udp.error(n);
    else if (quoted.proto === IPPROTO_TCP) this.ns.tcp.error(n);
    else if (quoted.proto === IPPROTO_ICMP) this.ns.raw.pingError(n);
  }

  /** Tell the sender of `p` that something went wrong with it. `p.net` is its IP header. */
  error(p: Packet, type: number, code: number, info: number): void {
    const { routes, mib, ip4 } = this.ns;
    const b = p.buf;
    const src = p.src as Ip4;
    const dst = p.dst as Ip4;
    if (p.kind !== PACKET_HOST) return;
    if (dst === BROADCAST4 || isMulticast4(dst) || src === 0 || src === BROADCAST4 || isMulticast4(src)) return;
    // Fragments other than the first say too little.
    if (get16(b, p.net + 6) & 0x1fff) return;
    if (p.proto === IPPROTO_ICMP) {
      const inner = p.transport < p.end ? b[p.transport]! : p.tail?.[0];
      if (inner === undefined || ![0, 8, 13, 14, 15, 16, 17, 18].includes(inner)) return;
    }
    const own = routes.isLocal(dst) ? dst : null;
    const path = routes.output(query(src, { src: own, tos: p.tos, protocol: IPPROTO_ICMP, mark: this.ns.sysctl.fwmark_reflect ? p.mark : 0 }));
    if (typeof path === 'number') return;
    if (routes.addressType(dst) === RTN_BROADCAST) return;
    if (path.type !== RTN_LOCAL && !(type === ICMP_DEST_UNREACH && code === 4) && !this.mayTell(src, type)) return;
    p.off = p.net;
    // As much of the packet as fits into 576 bytes, RFC 1812 4.3.2.3.
    const quote = Math.min(p.length, 576 - 28);
    if (p.end - p.off < quote) p.flatten();
    const r = Packet.make(8 + quote);
    r.buf[r.off] = type;
    r.buf[r.off + 1] = code;
    if (type === ICMP_DEST_UNREACH && code === 4) put16(r.buf, r.off + 6, info);
    else if (type === ICMP_PARAMETERPROB) r.buf[r.off + 4] = info;
    else if (type === ICMP_REDIRECT) writeIp(r.buf, r.off + 4, info);
    r.buf.set(p.buf.subarray(p.net, p.net + quote), r.off + 8);
    put16(r.buf, r.off + 2, checksum(r.buf, r.off, r.end));
    mib.icmp.OutMsgs++;
    count(mib.icmpOut, type);
    r.flow = p.flow;
    r.flowReply = !p.flowReply;
    r.flowState = p.flow === null ? 0 : CT_RELATED;
    ip4.send(r, path, { protocol: IPPROTO_ICMP, ttl: routes.hopLimit(path), tos: (p.tos & 0x1e) | 0xc0, dontFragment: false });
  }

  private mayTell(to: Ip4, type: number): boolean {
    const { icmp_ratelimit, icmp_ratemask } = this.ns.sysctl;
    if (icmp_ratelimit === 0 || !(icmp_ratemask & (1 << type))) return true;
    const now = this.ns.kernel.now();
    if (!this.global.allow(now, 1e6)) {
      this.ns.mib.icmp.OutRateLimitGlobal++;
      return false;
    }
    let host = this.perHost.get(to);
    if (!host) {
      if (this.perHost.size > 1024) this.perHost.clear();
      this.perHost.set(to, (host = new RateLimit(6)));
    }
    if (host.allow(now, icmp_ratelimit * 1e6)) return true;
    this.ns.mib.icmp.OutRateLimitHost++;
    return false;
  }

  redirect(p: Packet, gateway: Ip4): void {
    this.error(p, ICMP_REDIRECT, 1, gateway);
  }
}
