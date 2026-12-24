/** ICMP, RFC 792 and the rules of RFC 1122 3.2.2 and RFC 1812 4.3 about when to send what. */
import {
  ECONNREFUSED, EHOSTDOWN, EHOSTUNREACH, EMSGSIZE, ENETUNREACH, ENONET, ENOPROTOOPT, EOPNOTSUPP, EPROTO,
} from '../kernel/errno.ts';
import { BROADCAST4, isMulticast4, readIp4, writeIp } from './addr.ts';
import type { Ip, Ip4 } from './addr.ts';
import { checksum, get16, put16 } from './checksum.ts';
import { IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_UDPLITE, PACKET_HOST, SO_EE_ORIGIN_ICMP } from './constants.ts';
import type { NetDevice } from './device.ts';
import { RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST } from './fib.ts';
import { count } from './mib.ts';
import type { NetNamespace } from './namespace.ts';
import { Packet } from './packet.ts';
import { CT_RELATED } from './nf/flow.ts';
import { answerOptions, pathWith, timeOfDay } from './options4.ts';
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
  /** What routing learns from it, once somebody knows that the quoted packet is real. */
  news: (() => void) | null;
  /** The packet of ours that the error quotes. */
  quoted: Packet;
}

/** What we as a router told another host, so that it does not hear the same thing for every packet. */
interface Told {
  redirects: number;
  last: number;
  /** Nanoseconds of silence that it can still spend on errors. */
  credit: number;
}
const REDIRECT_PAUSE = 20e6;
const REDIRECT_SILENCE = 20.48e9;

/** Time exceeded because fragments are missing. Nobody hears about that. */
const REASSEMBLY = 1;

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
  private readonly told = new Map<Ip, Told>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  receive(p: Packet, dev: NetDevice, route: number): void {
    const { mib, sysctl } = this.ns;
    mib.icmp.InMsgs++;
    p.flatten();
    const b = p.buf;
    const at = p.transport;
    const damaged = !p.unsummed && checksum(b, at, p.end) !== 0;
    if (damaged) mib.icmp.InCsumErrors++;
    if (damaged || p.end - at < 8) {
      mib.icmp.InErrors++;
      return;
    }
    const type = b[at]!;
    count(mib.icmpIn, type);
    const toAll = route === RTN_BROADCAST || route === RTN_MULTICAST;
    switch (type) {
      case ICMP_ECHO:
        if (sysctl.icmp_echo_ignore_all) return;
        if (toAll && sysctl.icmp_echo_ignore_broadcasts) break;
        this.reply(p, ICMP_ECHOREPLY, b[at + 1]!, b.slice(at + 4, p.end), toAll);
        return;
      case ICMP_TIMESTAMP: {
        if (p.end - at < 12 || (toAll && sysctl.icmp_echo_ignore_broadcasts)) break;
        const body = new Uint8Array(16);
        body.set(b.subarray(at + 4, Math.min(at + 20, p.end)));
        const midnight = timeOfDay(this.ns.kernel.realtime());
        for (const field of [8, 12]) writeIp(body, field, midnight);
        this.reply(p, ICMP_TIMESTAMPREPLY, 0, body, toAll);
        return;
      }
      case ICMP_ECHOREPLY:
        this.ns.raw.pingReply(p, dev);
        return;
      case ICMP_DEST_UNREACH:
      case ICMP_TIME_EXCEEDED:
      case ICMP_PARAMETERPROB:
      case ICMP_SOURCE_QUENCH:
      case ICMP_REDIRECT:
        if (!toAll && this.notice(p, dev, type, b[at + 1]!)) return;
        break;
      default:
        // The others are obsolete, except those that nobody knows.
        if (type <= 18) return;
    }
    mib.icmp.InErrors++;
  }

  private reply(p: Packet, type: number, code: number, body: Uint8Array, toAll: boolean): void {
    const { routes, ip4, mib } = this.ns;
    const options = answerOptions(p);
    if (options === undefined) return;
    // Routes can bring packets here for addresses that are not ours to speak for.
    if (!toAll && !routes.isLocal(p.dst)) return;
    const q = query(p.src, { src: toAll ? null : p.dst, tos: p.tos, mark: this.ns.sysctl.fwmark_reflect ? p.mark : 0, protocol: IPPROTO_ICMP });
    const path = pathWith(routes, q, options);
    if (typeof path === 'number') return;
    const r = Packet.make(4 + body.length);
    r.buf[r.off] = type;
    r.buf[r.off + 1] = code;
    r.buf.set(body, r.off + 4);
    put16(r.buf, r.off + 2, checksum(r.buf, r.off, r.end));
    mib.icmp.OutMsgs++;
    // Every answer counts as an answer to an echo, that is how Linux does it.
    count(mib.icmpOut, ICMP_ECHOREPLY);
    ip4.send(r, path, { protocol: IPPROTO_ICMP, ttl: routes.hopLimit(path), tos: p.tos, dontFragment: false, options });
  }

  /** An error about something we sent. Find out who has to hear it. False when it makes no sense to anybody. */
  private notice(p: Packet, dev: NetDevice, type: number, code: number): boolean {
    const b = p.buf;
    const at = p.transport + 8;
    if (p.end - at < 20) return false;
    const header = (b[at]! & 15) * 4;
    if (b[at]! >> 4 !== 4 || header < 20 || p.end - at < header + 8) return false;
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
    let news: IcmpNotice['news'] = null;
    if (type === ICMP_DEST_UNREACH) {
      const meaning = UNREACHABLE[code];
      if (!meaning) return true;
      [errno, fatal] = meaning;
      if (code === 4) {
        info = get16(b, p.transport + 6);
        const mode = this.ns.sysctl.ip_no_pmtu_disc;
        // 1: only believe that there is a limit. 3: only believe protocols whose numbers cannot be guessed.
        if (mode < 2 || (mode === 3 && quoted.proto === IPPROTO_TCP)) news = () => this.ns.ip4.tooBig(quoted, mode === 1 ? 0 : info);
      }
    } else if (type === ICMP_PARAMETERPROB) {
      errno = EPROTO;
      fatal = true;
      info = b[p.transport + 4]!;
    } else if (type === ICMP_REDIRECT) {
      errno = 0;
      if (code < 4) news = () => this.ns.ip4.acceptRedirect(readIp4(b, p.transport + 4), quoted, p.src as Ip4, dev);
    } else if (type === ICMP_SOURCE_QUENCH || code === REASSEMBLY) errno = 0;
    const n: IcmpNotice = { origin: SO_EE_ORIGIN_ICMP, type, code, errno, fatal, info, from: p.src, dev, news, quoted };
    this.ns.raw.error(n);
    if (quoted.proto === IPPROTO_UDP) return this.ns.udp.error(n);
    if (quoted.proto === IPPROTO_UDPLITE) return this.ns.udplite.error(n);
    if (quoted.proto === IPPROTO_TCP) return this.ns.tcp.error(n);
    if (quoted.proto === IPPROTO_ICMP) this.ns.raw.pingError(n);
    return true;
  }

  /** Tell the sender of `p` that something went wrong with it. `p.net` is its IP header. */
  error(p: Packet, type: number, code: number, info: number, options = answerOptions(p)): void {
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
    if (options === undefined) return;
    const own = routes.isLocal(dst) ? dst : null;
    const path = pathWith(routes, query(src, { src: own, tos: p.tos, protocol: IPPROTO_ICMP, mark: this.ns.sysctl.fwmark_reflect ? p.mark : 0 }), options);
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
    ip4.send(r, path, { protocol: IPPROTO_ICMP, ttl: routes.hopLimit(path), tos: (p.tos & 0x1e) | 0xc0, dontFragment: false, options });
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

  private host(ip: Ip): Told {
    let told = this.told.get(ip);
    if (told) return told;
    if (this.told.size > 1024) this.told.clear();
    this.told.set(ip, (told = { redirects: 0, last: -Infinity, credit: 0 }));
    return told;
  }
  /** We are a router and know no way. A sender hears that once a second, after a burst of five. */
  noRoute(p: Packet, code: number): void {
    const now = this.ns.kernel.now();
    const told = this.host(p.src);
    told.credit = Math.min(5e9, told.credit + now - told.last);
    told.last = now;
    if (told.credit < 1e9) return;
    told.credit -= 1e9;
    this.error(p, ICMP_DEST_UNREACH, code, 0);
  }
  /** There is a shorter way. Who does not listen hears it less and less often, and then no more until it was quiet for a while. */
  redirect(p: Packet, hop: Ip4): void {
    const now = this.ns.kernel.now();
    const told = this.host(p.src);
    if (now - told.last > REDIRECT_SILENCE) told.redirects = 0;
    if (told.redirects < 9) {
      if (told.redirects > 0 && now - told.last < REDIRECT_PAUSE * 2 ** told.redirects) return;
      told.redirects++;
      this.error(p, ICMP_REDIRECT, 1, hop);
    }
    told.last = now;
  }
}
