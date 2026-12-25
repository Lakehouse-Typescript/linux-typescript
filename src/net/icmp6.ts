/** ICMPv6, RFC 4443. */
import { EACCES, ECONNREFUSED, EHOSTUNREACH, EMSGSIZE, ENETUNREACH, EPROTO } from '../kernel/errno.ts';
import { ANY6, isMulticast6, readIp6 } from './addr.ts';
import type { Ip, Ip6 } from './addr.ts';
import { get16, get32, put32 } from './checksum.ts';
import { IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_UDPLITE, PACKET_HOST, SO_EE_ORIGIN_ICMP6 } from './constants.ts';
import type { NetDevice } from './device.ts';
import { RTN_ANYCAST, RTN_LOCAL, RTN_MULTICAST } from './fib.ts';
import { RateLimit } from './icmp.ts';
import type { IcmpNotice } from './icmp.ts';
import { LABEL, REFLECT_ECHO } from './flowlabel.ts';
import { count } from './mib.ts';
import { MLD_QUERY, MLD_REPORT } from './mld.ts';
import type { NetNamespace } from './namespace.ts';
import { skipExtensions } from './offload.ts';
import { checkSum, Packet } from './packet.ts';
import { CT_RELATED } from './nf/flow.ts';
import { query } from './routing.ts';

export const ICMP6_UNREACHABLE = 1;
export const ICMP6_TOO_BIG = 2;
export const ICMP6_TIME_EXCEEDED = 3;
export const ICMP6_PARAM_PROBLEM = 4;
export const ICMP6_ECHO_REQUEST = 128;
export const ICMP6_ECHO_REPLY = 129;

const UNREACHABLE: readonly [errno: number, fatal: boolean][] = [
  [ENETUNREACH, false], [EACCES, true], [EHOSTUNREACH, false], [EHOSTUNREACH, false], [ECONNREFUSED, true], [EACCES, true], [EACCES, true],
];
const ERRORS = 128;

/** An error, or a message that was cut before it says what it is. Of a later fragment nobody can tell. */
function isError(p: Packet): boolean {
  p.flatten();
  const { protocol, at, fragment } = skipExtensions(p.buf, p.net, p.end);
  if (protocol !== IPPROTO_ICMPV6 || (fragment >= 0 && (get16(p.buf, fragment + 2) & 0xfff8) !== 0)) return false;
  return at >= p.end || p.buf[at]! < ERRORS;
}

export class Icmp6 {
  private readonly ns: NetNamespace;
  private readonly perHost = new Map<Ip, RateLimit>();
  /** The types of messages that are sent only now and then. */
  private mask: { text: string; ranges: number[][] } = { text: '', ranges: [] };

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  receive(p: Packet, dev: NetDevice, route: number): void {
    const { mib, raw } = this.ns;
    mib.icmp6.InMsgs++;
    p.flatten();
    const b = p.buf;
    const at = p.transport;
    const damaged = !checkSum(p, IPPROTO_ICMPV6);
    if (damaged) mib.icmp6.InCsumErrors++;
    if (damaged || p.end - at < 8) {
      mib.icmp6.InErrors++;
      return;
    }
    const type = b[at]!;
    count(mib.icmp6In, type);
    if (type < ERRORS) {
      if (!this.notice(p, dev, type, b[at + 1]!)) mib.icmp6.InErrors++;
    } else if (type === ICMP6_ECHO_REQUEST) {
      this.reply(p, dev, route);
    } else if (type === ICMP6_ECHO_REPLY) raw.pingReply(p, dev);
    else if (type === MLD_QUERY || type === MLD_REPORT) this.ns.ip6.mld.receive(p, dev);
    else if (type >= 133 && type <= 137) this.ns.ip6.discovery.receive(p, dev, type);
  }

  /** Send an ICMPv6 message. The checksum covers the addresses, so it is computed last. */
  transmit(p: Packet, src: Ip6 | null, dst: Ip6, dev: NetDevice | null, flow = 0, tos = 0): void {
    const { routes, ip6, mib } = this.ns;
    const path = dst === ANY6 ? -ENETUNREACH : routes.follow6(query(dst, { src, oif: dev?.index ?? 0, protocol: IPPROTO_ICMPV6 }), dst);
    if (typeof path === 'number') {
      mib.ip6.OutNoRoutes++;
      return;
    }
    const { labels } = this.ns;
    if (flow === 0 && labels.wantsAutomatic(null)) flow = labels.automatic(path.src, dst, IPPROTO_ICMPV6, p.buf[p.off]!, p.buf[p.off + 1]!);
    mib.icmp6.OutMsgs++;
    count(mib.icmp6Out, p.buf[p.off]!);
    p.unsummed = true;
    ip6.send(p, path, { protocol: IPPROTO_ICMPV6, ttl: routes.hopLimit(path), tos, dontFragment: false, flow });
  }

  private reply(p: Packet, dev: NetDevice, route: number): void {
    const { sysctl } = this.ns;
    if (sysctl.icmp6_echo_ignore_all || (route === RTN_MULTICAST && sysctl.icmp6_echo_ignore_multicast)) return;
    if (route === RTN_ANYCAST && sysctl.icmp6_echo_ignore_anycast) return;
    const body = p.buf.subarray(p.transport, p.end);
    const r = Packet.make(body.length);
    r.buf.set(body, r.off);
    r.buf[r.off] = ICMP6_ECHO_REPLY;
    const mine = route === RTN_LOCAL || (route === RTN_ANYCAST && sysctl.anycast_src_echo_reply !== 0);
    if (!this.mayTell(p.src as Ip6, ICMP6_ECHO_REPLY)) return;
    if (sysctl.fwmark_reflect6) r.mark = p.mark;
    this.transmit(r, mine ? (p.dst as Ip6) : null, p.src as Ip6, dev === this.ns.lo ? null : dev, sysctl.flowlabel_reflect & REFLECT_ECHO ? get32(p.buf, p.net) & LABEL : 0, p.tos);
  }

  /** An error about something we sent. False when it makes no sense to anybody. */
  private notice(p: Packet, dev: NetDevice, type: number, code: number): boolean {
    const b = p.buf;
    const at = p.transport + 8;
    if (p.end - at < 40 || b[at]! >> 4 !== 6) return false;
    const last = skipExtensions(b, at, p.end);
    if (last.protocol < 0 || p.end - last.at < 4) return false;
    const quoted = new Packet(b, last.at, p.end);
    quoted.net = at;
    quoted.transport = last.at;
    quoted.src = readIp6(b, at + 8);
    quoted.dst = readIp6(b, at + 24);
    quoted.proto = last.protocol;
    quoted.dev = dev;
    let errno = EPROTO;
    let fatal = false;
    const info = get32(b, p.transport + 4);
    let news: IcmpNotice['news'] = null;
    if (type === ICMP6_UNREACHABLE) [errno, fatal] = UNREACHABLE[code] ?? [EPROTO, true];
    else if (type === ICMP6_TOO_BIG) {
      errno = EMSGSIZE;
      news = () => this.ns.ip6.tooBig(quoted, info);
    } else if (type === ICMP6_TIME_EXCEEDED) errno = EHOSTUNREACH;
    else if (type === ICMP6_PARAM_PROBLEM) fatal = true;
    const n: IcmpNotice = { origin: SO_EE_ORIGIN_ICMP6, type, code, errno, fatal, info, from: p.src, dev, news, quoted };
    this.ns.raw.error(n);
    if (quoted.proto === IPPROTO_UDP) return this.ns.udp.error(n);
    if (quoted.proto === IPPROTO_UDPLITE) return this.ns.udplite.error(n);
    if (quoted.proto === IPPROTO_TCP) return this.ns.tcp.error(n);
    if (quoted.proto === IPPROTO_ICMPV6) this.ns.raw.pingError(n);
    return true;
  }

  /** The rules of RFC 4443 2.4 (e) decide who is told about an error. */
  error(p: Packet, type: number, code: number, info: number): void {
    const { routes } = this.ns;
    const src = p.src as Ip6;
    const dst = p.dst as Ip6;
    if (src === ANY6 || isMulticast6(src)) return;
    const aboutMany = isMulticast6(dst) || p.kind !== PACKET_HOST;
    if (aboutMany && type !== ICMP6_TOO_BIG && !(type === ICMP6_PARAM_PROBLEM && code === 2)) return;
    if (isError(p)) return;
    const own = !aboutMany && (routes.isLocal(dst) || routes.isAnycast(dst)) ? dst : null;
    const { dev } = p;
    const oif = dev && dev !== this.ns.lo && src.charCodeAt(0) === 0xfe ? dev : null;
    if (!this.mayTell(src, type)) return;
    p.off = p.net;
    const quote = Math.min(p.length, 1280 - 48);
    if (p.end - p.off < quote) p.flatten();
    const r = Packet.make(8 + quote);
    r.buf[r.off] = type;
    r.buf[r.off + 1] = code;
    put32(r.buf, r.off + 4, info);
    r.buf.set(p.buf.subarray(p.net, p.net + quote), r.off + 8);
    r.flow = p.flow;
    r.flowReply = !p.flowReply;
    r.flowState = p.flow === null ? 0 : CT_RELATED;
    this.transmit(r, own, src, oif);
  }
  private mayTell(to: Ip6, type: number): boolean {
    const { mib, routes, sysctl } = this.ns;
    const { icmp6_ratelimit, icmp6_ratemask } = sysctl;
    if (this.mask.text !== icmp6_ratemask) this.mask = { text: icmp6_ratemask, ranges: icmp6_ratemask.split(',').map((r) => r.split('-').map(Number)) };
    if (!this.mask.ranges.some(([from, last = from]) => type >= from! && type <= last!) || routes.isLocal(to)) return true;
    if (typeof routes.follow6(query(to, { protocol: IPPROTO_ICMPV6 }), to) === 'number') {
      // Nothing can be sent, and it looks like too much was.
      mib.ip6.OutNoRoutes++;
      mib.icmp6.OutRateLimitHost++;
      return false;
    }
    if (icmp6_ratelimit === 0) return true;
    let host = this.perHost.get(to);
    if (!host) {
      if (this.perHost.size > 1024) this.perHost.clear();
      this.perHost.set(to, (host = new RateLimit(6)));
    }
    if (host.allow(this.ns.kernel.now(), icmp6_ratelimit * 1e6)) return true;
    mib.icmp6.OutRateLimitHost++;
    return false;
  }
}
