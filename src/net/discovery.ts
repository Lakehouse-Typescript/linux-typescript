/** Neighbour discovery for IPv6, RFC 4861, and duplicate address detection, RFC 4862. */
import { ANY6, isLinkLocal6, isMulticast6, readIp6, solicitedNode, writeIp } from './addr.ts';
import type { Ip6 } from './addr.ts';
import { put32 } from './checksum.ts';
import { IPPROTO_ICMPV6 } from './constants.ts';
import { IFA_F_DADFAILED, IFA_F_TENTATIVE } from './device.ts';
import type { NetDevice } from './device.ts';
import { RTN_MULTICAST } from './fib.ts';
import { count } from './mib.ts';
import type { NetNamespace } from './namespace.ts';
import { NUD_PROBE, NUD_REACHABLE, NUD_STALE } from './neighbour.ts';
import type { Neighbour } from './neighbour.ts';
import { Packet } from './packet.ts';
import type { Path } from './routing.ts';

const SOLICIT = 135;
const ADVERTISE = 136;
const SOURCE_MAC = 1;
const TARGET_MAC = 2;
const SOLICITED = 0x40;
const OVERRIDE = 0x20;
const ROUTER = 0x80;

export class Discovery {
  private readonly ns: NetNamespace;

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  solicit(n: Neighbour): void {
    const target = n.ip as Ip6;
    const src = this.sourceOn(n.dev, target, n.waiting[0]?.src);
    if (src === null) return;
    // The last known address is asked directly before everybody is.
    const direct = n.state === NUD_PROBE && n.mac !== null;
    this.send(n.dev, SOLICIT, 0, src, direct ? target : solicitedNode(target), target, SOURCE_MAC, direct ? n.mac : null);
  }
  private sourceOn(dev: NetDevice, target: Ip6, wanted: unknown): Ip6 | null {
    if (typeof wanted === 'string' && dev.address6(wanted) && !(dev.address6(wanted)!.flags & IFA_F_TENTATIVE)) return wanted;
    return this.ns.routes.source6(dev, isLinkLocal6(target) ? target : solicitedNode(target)) ?? null;
  }

  /** Does anyone use this address already? */
  probe(dev: NetDevice, ip: Ip6): void {
    this.send(dev, SOLICIT, 0, ANY6, solicitedNode(ip), ip, 0, null);
  }

  advertise(dev: NetDevice, ip: Ip6, to: Ip6 | null, mac: Uint8Array | null, override: boolean): void {
    const router = dev.conf6.forwarding ? ROUTER : 0;
    const flags = router | (to ? SOLICITED : 0) | (override ? OVERRIDE : 0);
    this.send(dev, ADVERTISE, flags, ip, to ?? `\xff\x02${'\0'.repeat(13)}\x01`, ip, TARGET_MAC, mac);
  }

  private send(dev: NetDevice, type: number, flags: number, src: Ip6, dst: Ip6, target: Ip6, option: number, mac: Uint8Array | null): void {
    if (!dev.framed) return;
    const p = Packet.make(24 + (option ? 8 : 0));
    const b = p.buf;
    b[p.off] = type;
    put32(b, p.off + 4, flags * 0x1000000);
    writeIp(b, p.off + 8, target);
    if (option) {
      b[p.off + 24] = option;
      b[p.off + 25] = 1;
      b.set(dev.address, p.off + 26);
    }
    p.unsummed = true;
    this.ns.mib.icmp6.OutMsgs++;
    count(this.ns.mib.icmp6Out, type);
    // Goes straight to the link. A route lookup would only find what we know already.
    const path: Path = {
      generation: 0, dst, src, dev, hop: dst, gateway: null, type: RTN_MULTICAST, route: null, mtu: dev.mtu, localDev: null,
      mac: isMulticast6(dst) ? null : mac,
    };
    this.ns.ip6.send(p, path, { protocol: IPPROTO_ICMPV6, ttl: 255, tos: 0, dontFragment: false, noLoop: true });
  }

  receive(p: Packet, dev: NetDevice, type: number): void {
    // Only packets that crossed no router are to be believed.
    if (p.ttl !== 255 || p.end - p.transport < 24) return;
    if (type === SOLICIT) this.solicitation(p, dev);
    else if (type === ADVERTISE) this.advertisement(p, dev);
  }

  private option(p: Packet, wanted: number): Uint8Array | null {
    let at = p.transport + 24;
    while (at + 8 <= p.end) {
      const n = p.buf[at + 1]! * 8;
      if (n === 0 || at + n > p.end) return null;
      if (p.buf[at] === wanted) return p.buf.slice(at + 2, at + 8);
      at += n;
    }
    return null;
  }

  private solicitation(p: Packet, dev: NetDevice): void {
    const { neighbours } = this.ns.ip6;
    const target = readIp6(p.buf, p.transport + 8);
    const src = p.src as Ip6;
    const mine = dev.address6(target);
    if (!mine) {
      if (!neighbours.proxies.some((x) => x.dev === dev && x.ip === target)) return;
    } else if (mine.flags & IFA_F_TENTATIVE) {
      // Somebody else is checking the same address.
      if (src === ANY6) this.ns.addresses.duplicateFound(dev, mine);
      return;
    }
    const mac = this.option(p, SOURCE_MAC);
    if (src === ANY6) {
      this.advertise(dev, target, null, null, true);
      return;
    }
    if (mac) neighbours.get(dev, src).learn(mac, NUD_STALE);
    this.advertise(dev, target, src, mac, mine !== undefined);
  }

  private advertisement(p: Packet, dev: NetDevice): void {
    const target = readIp6(p.buf, p.transport + 8);
    const flags = p.buf[p.transport + 4]!;
    const mine = dev.address6(target);
    if (mine) {
      if (mine.flags & IFA_F_TENTATIVE && !(mine.flags & IFA_F_DADFAILED)) this.ns.addresses.duplicateFound(dev, mine);
      return;
    }
    const n = this.ns.ip6.neighbours.find(dev, target);
    if (!n) return;
    const mac = this.option(p, TARGET_MAC) ?? n.mac;
    if (!mac) return;
    n.flags = flags & ROUTER ? n.flags | 0x80 : n.flags & ~0x80;
    n.learn(mac, flags & SOLICITED ? NUD_REACHABLE : NUD_STALE, (flags & OVERRIDE) !== 0 || n.mac === null);
  }
}
