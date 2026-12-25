/** Neighbour discovery for IPv6, RFC 4861, and duplicate address detection, RFC 4862. */
import { ALL_NODES, ANY6, inNetwork, isLinkLocal6, isMulticast6, readIp6, solicitedNode, writeIp } from './addr.ts';
import type { Ip6 } from './addr.ts';
import { put32 } from './checksum.ts';
import { IPPROTO_ICMPV6 } from './constants.ts';
import { IFA_F_DADFAILED, IFA_F_TENTATIVE } from './device.ts';
import type { Address, NetDevice } from './device.ts';
import { RTN_MULTICAST } from './fib.ts';
import { count } from './mib.ts';
import type { NetNamespace } from './namespace.ts';
import { NUD_REACHABLE, NUD_STALE } from './neighbour.ts';
import type { Neighbour } from './neighbour.ts';
import { Packet } from './packet.ts';
import type { Path } from './routing.ts';

const SOLICIT = 135;
const ADVERTISE = 136;
const SOURCE_MAC = 1;
const TARGET_MAC = 2;
const NONCE = 14;
const SOLICITED = 0x40;
const OVERRIDE = 0x20;
const ROUTER = 0x80;

interface Option {
  type: number;
  value: Uint8Array;
}

export class Discovery {
  private readonly ns: NetNamespace;
  /** Random numbers by which we know our own questions again. */
  private readonly nonces = new WeakMap<Address, Uint8Array>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  solicit(n: Neighbour): void {
    const target = n.ip as Ip6;
    const src = this.sourceOn(n.dev, target, n.waiting[0]?.src);
    if (src === null) return;
    // The last known address is asked directly before everybody is.
    const { direct, dev } = n;
    this.send(dev, SOLICIT, 0, src, direct ? target : solicitedNode(target), target, { type: SOURCE_MAC, value: dev.address }, direct);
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
    this.send(dev, SOLICIT, 0, ANY6, solicitedNode(ip), ip, nonce && { type: NONCE, value: nonce }, null);
  }

  /** `asked`: someone who knows our hardware address wants to hear that it is still the same. */
  advertise(dev: NetDevice, ip: Ip6, to: Ip6 | null, mac: Uint8Array | null, override: boolean, asked = false): void {
    const router = dev.conf6.forwarding ? ROUTER : 0;
    const flags = router | (to ? SOLICITED : 0) | (override ? OVERRIDE : 0);
    // Nobody can send from an address that others have as well.
    const src = dev.address6(ip) ? ip : (this.ns.routes.source6(dev, to ?? ip) ?? ip);
    const option = asked && !dev.conf6.force_tllao ? null : { type: TARGET_MAC, value: dev.address };
    this.send(dev, ADVERTISE, flags, src, to ?? ALL_NODES, ip, option, mac);
  }

  private send(dev: NetDevice, type: number, flags: number, src: Ip6, dst: Ip6, target: Ip6, option: Option | null, mac: Uint8Array | null): void {
    if (!dev.framed) return;
    const p = Packet.make(24 + (option ? 8 : 0));
    const b = p.buf;
    b[p.off] = type;
    put32(b, p.off + 4, flags * 0x1000000);
    writeIp(b, p.off + 8, target);
    if (option) {
      b[p.off + 24] = option.type;
      b[p.off + 25] = 1;
      b.set(option.value, p.off + 26);
    }
    p.unsummed = true;
    this.ns.mib.icmp6.OutMsgs++;
    count(this.ns.mib.icmp6Out, type);
    // Goes straight to the link. A route lookup would only find what we know already.
    const path: Path = {
      generation: 0, dst, src, dev, hop: dst, gateway: null, type: RTN_MULTICAST, route: null, mtu: dev.mtu, localDev: null,
      mac: isMulticast6(dst) ? null : mac,
    };
    this.ns.ip6.send(p, path, { protocol: IPPROTO_ICMPV6, ttl: 255, tos: dev.conf6.ndisc_tclass, dontFragment: false, noLoop: true });
  }

  receive(p: Packet, dev: NetDevice, type: number): void {
    // Only packets that crossed no router are to be believed.
    if (p.ttl !== 255 || p.end - p.transport < 24 || p.buf[p.transport + 1] !== 0) return;
    // Nor what somebody hides in pieces, RFC 6980.
    if (p.fragmented && dev.conf6.suppress_frag_ndisc) return;
    if (!this.complete(p) || isMulticast6(readIp6(p.buf, p.transport + 8))) return;
    if (type === SOLICIT) this.solicitation(p, dev);
    else if (type === ADVERTISE) this.advertisement(p, dev);
  }

  /** Whether the options fill the rest of the message. */
  private complete(p: Packet): boolean {
    let at = p.transport + 24;
    while (at < p.end) {
      const n = (p.buf[at + 1] ?? 0) * 8;
      if (n === 0) return false;
      at += n;
    }
    return at === p.end;
  }
  private option(p: Packet, wanted: number): Uint8Array | null {
    for (let at = p.transport + 24; at < p.end; at += p.buf[at + 1]! * 8) if (p.buf[at] === wanted) return p.buf.slice(at + 2, at + 8);
    return null;
  }

  private solicitation(p: Packet, dev: NetDevice): void {
    const { neighbours } = this.ns.ip6;
    const target = readIp6(p.buf, p.transport + 8);
    const src = p.src as Ip6;
    const mine = dev.address6(target);
    const mac = this.option(p, SOURCE_MAC);
    const toAll = isMulticast6(p.dst as Ip6);
    if (src === ANY6 && (mac || p.dst !== solicitedNode(target))) return;
    if (!mine) {
      if (!this.ns.anycast.has(dev, target) && !neighbours.proxies.some((x) => x.dev === dev && x.ip === target)) return;
    } else if (mine.flags & IFA_F_TENTATIVE) {
      // Somebody else is checking the same address.
      if (src === ANY6 && !this.isEcho(mine, this.option(p, NONCE))) this.ns.addresses.duplicateFound(dev, mine);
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

  private advertisement(p: Packet, dev: NetDevice): void {
    const target = readIp6(p.buf, p.transport + 8);
    const flags = p.buf[p.transport + 4]!;
    const { conf6: conf } = dev;
    if (flags & SOLICITED ? isMulticast6(p.dst as Ip6) : conf.drop_unsolicited_na) return;
    const mine = dev.address6(target);
    if (mine) {
      if (mine.flags & IFA_F_TENTATIVE && !(mine.flags & IFA_F_DADFAILED)) this.ns.addresses.duplicateFound(dev, mine);
      return;
    }
    const n = this.ns.ip6.neighbours.find(dev, target);
    const given = this.option(p, TARGET_MAC);
    if (!n) {
      // A router can get ready for the answers to a new host, RFC 9131.
      const how = conf.forwarding ? conf.accept_untracked_na : 0;
      if (!given || how === 0 || (how === 2 && !dev.addresses6.some((a) => inNetwork(p.src, a.ip, a.prefix)))) return;
      const added = this.ns.ip6.neighbours.get(dev, target);
      added.flags = flags & ROUTER;
      added.hear(given, NUD_STALE);
      return;
    }
    const mac = given ?? n.mac;
    if (!mac) return;
    n.flags = flags & ROUTER ? n.flags | 0x80 : n.flags & ~0x80;
    n.hear(mac, flags & SOLICITED ? NUD_REACHABLE : NUD_STALE, (flags & OVERRIDE) !== 0 || n.mac === null);
  }
}
