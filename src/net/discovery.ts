/** Neighbour discovery for IPv6, RFC 4861, and duplicate address detection, RFC 4862. What routers say is in routers.ts. */
import { ALL_NODES, ANY6, inNetwork, isLinkLocal6, isMulticast6, readIp6, solicitedNode, writeIp } from './addr.ts';
import type { Ip6 } from './addr.ts';
import { IPPROTO_ICMPV6 } from './constants.ts';
import { IFA_F_DADFAILED, IFA_F_TENTATIVE } from './device.ts';
import type { Address, NetDevice } from './device.ts';
import { RTN_MULTICAST, RTN_UNICAST } from './fib.ts';
import { count } from './mib.ts';
import type { NetNamespace } from './namespace.ts';
import { NTF_ROUTER, NUD_REACHABLE, NUD_STALE } from './neighbour.ts';
import type { Neighbour } from './neighbour.ts';
import { Packet } from './packet.ts';
import type { Path } from './routing.ts';

export const ROUTER_SOLICIT = 133;
export const ROUTER_ADVERTISE = 134;
const SOLICIT = 135;
const ADVERTISE = 136;
export const REDIRECT = 137;
/** How long each message is before its options. */
const HEAD: Record<number, number> = { [ROUTER_SOLICIT]: 8, [ROUTER_ADVERTISE]: 16, [SOLICIT]: 24, [ADVERTISE]: 24, [REDIRECT]: 40 };
export const SOURCE_MAC = 1;
export const TARGET_MAC = 2;
const NONCE = 14;
const SOLICITED = 0x40;
const OVERRIDE = 0x20;
const ROUTER = 0x80;

export interface Option {
  type: number;
  /** All that follows the type and the length. */
  value: Uint8Array;
}

/** The options that fill the rest of a message. Null when they do not. */
function readOptions(p: Packet, start: number): Option[] | null {
  const out: Option[] = [];
  let at = p.transport + start;
  while (at < p.end) {
    const n = (p.buf[at + 1] ?? 0) * 8;
    if (n === 0 || at + n > p.end) return null;
    out.push({ type: p.buf[at]!, value: p.buf.slice(at + 2, at + n) });
    at += n;
  }
  return out;
}
/** The hardware address that a frame came from. */
const senderOf = (p: Packet): Uint8Array | null => (p.mac >= 0 ? p.buf.slice(p.mac + 6, p.mac + 12) : null);
export const hardwareAddress = (options: Option[], type: number): Uint8Array | null => options.find((o) => o.type === type)?.value.subarray(0, 6) ?? null;

export class Discovery {
  private readonly ns: NetNamespace;
  /** Random numbers by which we know our own questions again. */
  private readonly nonces = new WeakMap<Address, Uint8Array>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  solicit(n: Neighbour): void {
    // The last known address is asked directly before everybody is.
    this.ask(n, n.direct);
  }
  ask(n: Neighbour, direct: Uint8Array | null): void {
    const target = n.ip as Ip6;
    const { dev } = n;
    const src = this.sourceOn(dev, target, n.waiting[0]?.src);
    if (src === null || !dev.framed) return;
    this.send(dev, SOLICIT, src, direct ? target : solicitedNode(target), [0, target], [{ type: SOURCE_MAC, value: dev.address }], direct);
  }
  private sourceOn(dev: NetDevice, target: Ip6, wanted: unknown): Ip6 | null {
    if (typeof wanted === 'string' && dev.address6(wanted) && !(dev.address6(wanted)!.flags & IFA_F_TENTATIVE)) return wanted;
    return this.ns.routes.source6(dev, isLinkLocal6(target) ? target : solicitedNode(target)) ?? null;
  }

  /** Does anyone use this address already? */
  probe(dev: NetDevice, a: Address): void {
    const ip = a.ip as Ip6;
    let nonce: Uint8Array | null = null;
    if (dev.conf6.enhanced_dad || this.ns.sysctl.all6.enhanced_dad) {
      nonce = this.nonces.get(a) ?? this.ns.kernel.random(6);
      this.nonces.set(a, nonce);
    }
    if (dev.framed) this.send(dev, SOLICIT, ANY6, solicitedNode(ip), [0, ip], nonce ? [{ type: NONCE, value: nonce }] : []);
  }

  /** `asked`: someone who knows our hardware address wants to hear that it is still the same. */
  advertise(dev: NetDevice, ip: Ip6, to: Ip6 | null, mac: Uint8Array | null, override: boolean, asked = false): void {
    if (!dev.framed) return;
    const router = dev.conf6.forwarding ? ROUTER : 0;
    const flags = router | (to ? SOLICITED : 0) | (override ? OVERRIDE : 0);
    // Nobody can send from an address that others have as well.
    const src = dev.address6(ip) ? ip : (this.ns.routes.source6(dev, to ?? ip) ?? ip);
    const options = asked && !dev.conf6.force_tllao ? [] : [{ type: TARGET_MAC, value: dev.address }];
    this.send(dev, ADVERTISE, src, to ?? ALL_NODES, [flags, ip], options, mac);
  }

  /** Send a message: a byte of flags, addresses and options. */
  send(dev: NetDevice, type: number, src: Ip6, dst: Ip6, [flags, ...addresses]: [number, ...Ip6[]], options: Option[], mac: Uint8Array | null = null): void {
    // Options come in pieces of 8 bytes.
    const pieces = (o: Option): number => Math.ceil((o.value.length + 2) / 8);
    const p = Packet.make(8 + addresses.length * 16 + options.reduce((n, o) => n + pieces(o) * 8, 0));
    const b = p.buf;
    b[p.off] = type;
    b[p.off + 4] = flags;
    let at = p.off + 8;
    for (const ip of addresses) {
      writeIp(b, at, ip);
      at += 16;
    }
    for (const o of options) {
      b[at] = o.type;
      b[at + 1] = pieces(o);
      b.set(o.value, at + 2);
      at += pieces(o) * 8;
    }
    p.unsummed = true;
    this.ns.mib.icmp6.OutMsgs++;
    count(this.ns.mib.icmp6Out, type);
    // Goes straight to the link. A route lookup would only find what we know already.
    const path: Path = {
      generation: 0, dst, src, dev, hop: dst, gateway: null, type: isMulticast6(dst) ? RTN_MULTICAST : RTN_UNICAST, route: null, mtu: dev.mtu, localDev: null,
      mac: isMulticast6(dst) ? null : mac,
    };
    this.ns.ip6.send(p, path, { protocol: IPPROTO_ICMPV6, ttl: 255, tos: dev.conf6.ndisc_tclass, dontFragment: false, noLoop: true });
  }

  receive(p: Packet, dev: NetDevice, type: number): void {
    const head = HEAD[type]!;
    // Only packets that crossed no router are to be believed.
    if (p.ttl !== 255 || p.end - p.transport < head || p.buf[p.transport + 1] !== 0) return;
    // Nor what somebody hides in pieces, RFC 6980.
    if (p.fragmented && dev.conf6.suppress_frag_ndisc) return;
    const options = readOptions(p, head);
    if (!options) return;
    const { routers } = this.ns.ip6;
    if (type === ROUTER_SOLICIT) return routers.solicited(p.src as Ip6, dev, options);
    if (type === ROUTER_ADVERTISE) return routers.advertised(p, dev, options);
    if (type === REDIRECT) return routers.redirected(p, dev, options);
    if (isMulticast6(readIp6(p.buf, p.transport + 8))) return;
    if (type === SOLICIT) this.solicitation(p, dev, options);
    else this.advertisement(p, dev, options);
  }

  private solicitation(p: Packet, dev: NetDevice, options: Option[]): void {
    const { neighbours } = this.ns.ip6;
    const target = readIp6(p.buf, p.transport + 8);
    const src = p.src as Ip6;
    const mine = dev.address6(target);
    const mac = hardwareAddress(options, SOURCE_MAC);
    const toAll = isMulticast6(p.dst as Ip6);
    if (src === ANY6 && (mac || p.dst !== solicitedNode(target))) return;
    if (!mine) {
      if (!this.ns.anycast.has(dev, target) && !neighbours.proxies.some((x) => x.dev === dev && x.ip === target)) return;
    } else if (mine.flags & IFA_F_TENTATIVE) {
      // Somebody else is checking the same address.
      if (src === ANY6 && !this.isEcho(mine, hardwareAddress(options, NONCE))) this.ns.addresses.duplicateFound(dev, mine, senderOf(p));
      return;
    }
    if (src === ANY6) {
      this.advertise(dev, target, null, null, true);
      return;
    }
    if (mac) neighbours.get(dev, src).hear(mac, NUD_STALE);
    this.advertise(dev, target, src, mac, mine !== undefined && toAll, !toAll);
  }
  /** Some links send back what they get, RFC 7527. */
  private isEcho(a: Address, nonce: Uint8Array | null): boolean {
    const own = this.nonces.get(a);
    return own !== undefined && nonce !== null && own.every((x, i) => x === nonce[i]);
  }

  private advertisement(p: Packet, dev: NetDevice, options: Option[]): void {
    const target = readIp6(p.buf, p.transport + 8);
    const flags = p.buf[p.transport + 4]!;
    const { conf6: conf } = dev;
    if (flags & SOLICITED ? isMulticast6(p.dst as Ip6) : conf.drop_unsolicited_na) return;
    const mine = dev.address6(target);
    if (mine) {
      if (mine.flags & IFA_F_TENTATIVE && !(mine.flags & IFA_F_DADFAILED)) this.ns.addresses.duplicateFound(dev, mine, senderOf(p));
      return;
    }
    const n = this.ns.ip6.neighbours.find(dev, target);
    const given = hardwareAddress(options, TARGET_MAC);
    if (!n) {
      // A router can get ready for the answers to a new host, RFC 9131.
      const how = conf.forwarding ? conf.accept_untracked_na : 0;
      if (!given || how === 0 || (how === 2 && !dev.addresses6.some((a) => inNetwork(p.src, a.ip, a.prefix)))) return;
      this.ns.ip6.neighbours.get(dev, target).hear(given, NUD_STALE, true, (flags & ROUTER) !== 0);
      return;
    }
    const mac = given ?? n.mac;
    if (!mac) return;
    const led = (n.flags & NTF_ROUTER) !== 0;
    n.hear(mac, flags & SOLICITED ? NUD_REACHABLE : NUD_STALE, (flags & OVERRIDE) !== 0 || n.mac === null, (flags & ROUTER) !== 0);
    if (led && !(flags & ROUTER)) this.ns.ip6.routers.resigned(dev, target);
  }
}
