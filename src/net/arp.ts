/** ARP, RFC 826. */
import { inNetwork, isLoopback4, isMulticast4, readIp4, writeIp } from './addr.ts';
import type { Ip4 } from './addr.ts';
import { get16, put16 } from './checksum.ts';
import { ETH_P_ARP, PACKET_HOST } from './constants.ts';
import { BROADCAST_MAC } from './device.ts';
import type { NetDevice } from './device.ts';
import { RT_SCOPE_HOST, RT_SCOPE_LINK, RTN_UNICAST } from './fib.ts';
import type { NetNamespace } from './namespace.ts';
import { NUD_REACHABLE, NUD_STALE } from './neighbour.ts';
import type { Neighbour } from './neighbour.ts';
import { HOOK_ARP_IN, HOOK_ARP_OUT, NFPROTO_ARP } from './nf/hooks.ts';
import { Packet } from './packet.ts';
import { query } from './routing.ts';

const REQUEST = 1;
const REPLY = 2;
const SIZE = 28;

export class Arp {
  private readonly ns: NetNamespace;

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  solicit(n: Neighbour): void {
    const to = n.ip as Ip4;
    const { dev } = n;
    const src = this.announceAs(dev, to, n.waiting[0]?.src as Ip4 | undefined);
    this.send(dev, REQUEST, src, to, null, n.direct ?? BROADCAST_MAC);
  }

  /** Which of our addresses to put into a request, see arp_announce in ip-sysctl. */
  private announceAs(dev: NetDevice, to: Ip4, packetSource: Ip4 | undefined): Ip4 {
    const level = Math.max(dev.conf4.arp_announce, this.ns.sysctl.all4.arp_announce);
    if (packetSource && level < 2 && this.ns.routes.isLocal(packetSource) && !isLoopback4(packetSource)) return packetSource;
    return this.ns.routes.sourceFor(dev, to, RT_SCOPE_LINK) ?? 0;
  }

  send(dev: NetDevice, operation: number, src: Ip4, target: Ip4, targetMac: Uint8Array | null, to: Uint8Array): void {
    if (!dev.resolves) return;
    const p = Packet.make(SIZE);
    const b = p.buf;
    const at = p.off;
    put16(b, at, 1);
    put16(b, at + 2, 0x0800);
    b[at + 4] = 6;
    b[at + 5] = 4;
    put16(b, at + 6, operation);
    b.set(dev.address, at + 8);
    writeIp(b, at + 14, src);
    if (targetMac) b.set(targetMac, at + 18);
    writeIp(b, at + 24, target);
    p.net = at;
    const { filter } = this.ns;
    if (filter !== null && !filter.pass(HOOK_ARP_OUT, NFPROTO_ARP, p, null, dev)) return;
    dev.frame(p, ETH_P_ARP, to);
    dev.send(p);
  }

  receive(p: Packet, dev: NetDevice): void {
    if (!dev.resolves) return;
    p.flatten();
    const b = p.buf;
    const at = p.off;
    if (p.length < SIZE || get16(b, at) !== 1 || get16(b, at + 2) !== 0x0800 || b[at + 4] !== 6 || b[at + 5] !== 4) return;
    if (p.kind > 2) return;
    const { filter } = this.ns;
    if (filter !== null && !filter.pass(HOOK_ARP_IN, NFPROTO_ARP, p, dev, null)) return;
    const operation = get16(b, at + 6);
    if (operation !== REQUEST && operation !== REPLY) return;
    const mac = b.slice(at + 8, at + 14);
    const src = readIp4(b, at + 14);
    const target = readIp4(b, at + 24);
    const { ip4, routes } = this.ns;
    const { neighbours } = ip4;
    if ((isLoopback4(target) && !ip4.localnet(dev)) || isMulticast4(target)) return;
    if (src === 0) {
      // A probe for a duplicate, RFC 5227.
      if (operation === REQUEST && this.answersFor(target, src, dev)) this.send(dev, REPLY, target, src, mac, mac);
      return;
    }
    if (operation === REQUEST && ip4.credible(src, dev) && ip4.plausible(src, target, 0, dev)) {
      const proxied = !routes.isLocal(target) && this.proxies(target, dev);
      if (this.answersFor(target, src, dev) || proxied) {
        if (!routes.isBroadcast(src)) neighbours.get(dev, src).hear(mac, NUD_STALE);
        this.send(dev, REPLY, target, src, mac, mac);
        return;
      }
    }
    // Somebody announces itself, RFC 5227 3. That is believed at once.
    const own = src === target && (operation === REQUEST || mac.every((x, i) => x === b[at + 18 + i]));
    const known = neighbours.find(dev, src) ?? ((own || operation === REPLY) && this.welcome(src, dev) ? neighbours.get(dev, src) : undefined);
    if (!known || (!own && known.settled(mac))) return;
    // Only an answer to us proves that both directions work.
    const solicited = operation === REPLY && p.kind === PACKET_HOST;
    known.hear(mac, solicited ? NUD_REACHABLE : NUD_STALE);
  }

  /** Whether to remember hosts that we never asked for, see arp_accept in ip-sysctl. */
  private welcome(src: Ip4, dev: NetDevice): boolean {
    const level = Math.max(dev.conf4.arp_accept, this.ns.sysctl.all4.arp_accept);
    return level === 1 || (level === 2 && dev.addresses4.some((a) => inNetwork(src, a.ip, a.prefix)));
  }

  private answersFor(target: Ip4, src: Ip4, dev: NetDevice): boolean {
    const { routes, sysctl } = this.ns;
    const owner = routes.localDevice(target);
    if (!owner) return false;
    const ignore = Math.max(dev.conf4.arp_ignore, sysctl.all4.arp_ignore);
    if (ignore === 0) return true;
    if (ignore === 8) return false;
    const a = dev.address4(target);
    if (ignore === 1) return a !== undefined;
    if (ignore === 2) return a !== undefined && routes.sourceFor(dev, src, RT_SCOPE_LINK) === target;
    if (ignore === 3) return (owner.address4(target)?.scope ?? 0) !== RT_SCOPE_HOST;
    return true;
  }

  private proxies(target: Ip4, dev: NetDevice): boolean {
    const { routes, sysctl } = this.ns;
    if (this.ns.ip4.neighbours.proxies.some((x) => x.ip === target && (x.dev === dev || !x.dev))) return true;
    if (!(dev.conf4.proxy_arp | sysctl.all4.proxy_arp) || !dev.conf4.forwarding) return false;
    const path = routes.output(query(target, { iif: dev.index }));
    return typeof path !== 'number' && path.type === RTN_UNICAST && path.dev !== dev;
  }

  /** Tell everyone about an address, RFC 5944 4.6. */
  gratuitous(dev: NetDevice, ip: Ip4): void {
    this.send(dev, REQUEST, ip, ip, null, BROADCAST_MAC);
  }
}
