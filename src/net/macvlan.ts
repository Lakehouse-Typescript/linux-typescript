/** Devices that share the hardware of another one: macvlan and ipvlan, see ip-link(8). */
import { Bridge } from './bridge.ts';
import { EBUSY, EINVAL, fail } from '../kernel/errno.ts';
import { fromBytes } from '../lib/bytes.ts';
import { readIp4, readIp6 } from './addr.ts';
import type { Ip } from './addr.ts';
import { ARPHRD_ETHER, ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, IFF_LOOPBACK, IFF_NOARP, PACKET_HOST } from './constants.ts';
import { ETH_HEADER, NetDevice, OPER_DOWN, OPER_LOWERLAYERDOWN, OPER_UP, randomMac } from './device.ts';
import { ethertype } from './packet.ts';
import type { NetNamespace } from './namespace.ts';
import type { Packet } from './packet.ts';

export const MACVLAN_PRIVATE = 1;
export const MACVLAN_VEPA = 2;
export const MACVLAN_BRIDGE = 4;
export const MACVLAN_PASSTHRU = 8;
export const MACVLAN_SOURCE = 16;

export const IPVLAN_L2 = 0;
export const IPVLAN_L3 = 1;
export const IPVLAN_L3S = 2;

/** What both kinds have in common. */
abstract class Tenant extends NetDevice {
  readonly lower: NetDevice;
  private listening = false;

  constructor(ns: NetNamespace, name: string, lower: NetDevice) {
    super(ns, name);
    if (lower.type !== ARPHRD_ETHER || lower.flags & IFF_LOOPBACK || !lower.framed) fail(EINVAL);
    if (lower.master || (lower.intercept && ![...lower.uppers].some((u) => u instanceof Tenant && u.kind === this.kind))) fail(EBUSY);
    this.lower = lower;
    this.mtu = lower.mtu;
  }
  override attach(): void {
    this.lower.uppers.add(this);
    this.lower.intercept = (p) => this.arrived(p);
  }
  override setMtu(mtu: number): void {
    if (mtu > this.lower.mtu) fail(EINVAL);
    super.setMtu(mtu);
  }
  override upChanged(): void {
    // Other devices could sort out by address what comes in, a bridge has to hand over everything.
    if (!(this.lower instanceof Bridge) || this.up === this.listening) return;
    this.listening = this.up;
    this.lower.promiscuous(this.up ? 1 : -1);
  }
  override get carrier(): boolean {
    return this.lower.running;
  }
  override get operState(): number {
    if (this.running) return OPER_UP;
    return this.up ? OPER_LOWERLAYERDOWN : OPER_DOWN;
  }
  override get link(): { index: number; ns: NetNamespace } {
    return { index: this.lower.index, ns: this.lower.ns };
  }
  override get offloads(): boolean {
    return true;
  }
  override removed(): void {
    const { lower } = this;
    if (!lower.uppers.delete(this)) return;
    if (![...lower.uppers].some((u) => u instanceof Tenant)) lower.intercept = null;
  }
  protected siblings(): Tenant[] {
    return [...this.lower.uppers].filter((u): u is Tenant => u instanceof Tenant && u.up);
  }
  /** A frame came in at the shared device. Any one of the tenants is asked, on behalf of all. */
  protected abstract arrived(p: Packet): boolean;

  /** Let another tenant have a frame that starts at `p.mac`. */
  protected give(p: Packet, to: NetDevice): void {
    p.off = p.mac;
    p.kind = PACKET_HOST;
    to.receive(p);
  }
}

export class Macvlan extends Tenant {
  mode: number;
  broadcastQueue = 1000;

  constructor(ns: NetNamespace, name: string, lower: NetDevice, mode: number) {
    super(ns, name, lower);
    this.mode = mode;
    const passing = [...lower.uppers].some((u) => u instanceof Macvlan && u.mode === MACVLAN_PASSTHRU);
    if (passing || (mode === MACVLAN_PASSTHRU && [...lower.uppers].some((u) => u instanceof Macvlan))) fail(EINVAL);
    this.address = mode === MACVLAN_PASSTHRU ? lower.address : randomMac(ns);
    this.addressOrigin = mode === MACVLAN_PASSTHRU ? 2 : 1;
  }
  override get kind(): string {
    return 'macvlan';
  }
  protected override arrived(p: Packet): boolean {
    const all = this.siblings() as Macvlan[];
    if (p.buf[p.mac]! & 1) {
      const from = fromBytes(p.buf, p.mac + 6, p.mac + 12);
      for (const d of all) if (fromBytes(d.address) !== from) d.give(p.copy(), d);
      return false;
    }
    const to = fromBytes(p.buf, p.mac, p.mac + 6);
    const d = all.find((o) => o.mode === MACVLAN_PASSTHRU || fromBytes(o.address) === to);
    if (!d) return false;
    this.give(p, d);
    return true;
  }
  protected override transmit(p: Packet): void {
    if (this.mode === MACVLAN_BRIDGE) {
      const others = this.siblings().filter((d): d is Macvlan => d !== this && d instanceof Macvlan && d.mode === MACVLAN_BRIDGE);
      if (p.buf[p.mac]! & 1) for (const d of others) this.give(p.copy(), d);
      else {
        const to = fromBytes(p.buf, p.mac, p.mac + 6);
        const d = others.find((o) => fromBytes(o.address) === to);
        if (d) return this.give(p, d);
      }
    }
    p.off = p.mac;
    this.lower.send(p);
  }
}

export class Ipvlan extends Tenant {
  readonly mode: number;
  flagsOfMode: number;

  constructor(ns: NetNamespace, name: string, lower: NetDevice, mode: number, flags: number) {
    super(ns, name, lower);
    this.mode = mode;
    this.flagsOfMode = flags;
    this.address = lower.address;
    this.addressOrigin = 2;
    // Without a link layer of its own, there is nobody to ask for addresses.
    if (mode !== IPVLAN_L2) this.flags |= IFF_NOARP;
  }
  override get kind(): string {
    return 'ipvlan';
  }
  /** Tenants are told apart by their network addresses. */
  private owner(ip: Ip | null): Tenant | undefined {
    if (ip === null) return undefined;
    return this.siblings().find((d) => (typeof ip === 'number' ? d.address4(ip) : d.address6(ip)));
  }
  private static target(p: Packet): Ip | null {
    const net = p.mac + ETH_HEADER;
    const type = ethertype(p.buf, p.mac);
    if (type === ETH_P_IP && p.end >= net + 20) return readIp4(p.buf, net + 16);
    if (type === ETH_P_IPV6 && p.end >= net + 40) return readIp6(p.buf, net + 24);
    if (type === ETH_P_ARP && p.end >= net + 28) return readIp4(p.buf, net + 24);
    return null;
  }
  protected override arrived(p: Packet): boolean {
    const d = this.owner(Ipvlan.target(p));
    if (p.buf[p.mac]! & 1) {
      if (this.mode === IPVLAN_L2) for (const o of this.siblings()) if (!d || o === d) this.give(p.copy(), o);
      return false;
    }
    if (!d) return false;
    this.give(p, d);
    return true;
  }
  protected override transmit(p: Packet): void {
    const d = this.owner(Ipvlan.target(p));
    if (d && d !== this) return this.give(p, d);
    if (this.mode === IPVLAN_L2) {
      if (p.buf[p.mac]! & 1) for (const o of this.siblings()) if (o !== this) this.give(p.copy(), o);
      p.off = p.mac;
      this.lower.send(p);
      return;
    }
    // In the L3 modes the network of the shared device decides where a packet goes.
    p.off = p.net = p.mac + ETH_HEADER;
    if (ethertype(p.buf, p.mac) === ETH_P_IP) this.lower.ns.ip4.adopt(p);
  }
}
