/**
 * A learning Ethernet switch, see ip-link(8) and bridge(8). Works after IEEE
 * 802.1D, without the spanning tree protocol, and with the VLAN filtering of 802.1Q.
 */
import { EBUSY, EINVAL, ELOOP, EOPNOTSUPP, fail } from '../kernel/errno.ts';
import { fromBytes, toBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { macKey } from './addr.ts';
import { ARPHRD_ETHER, ETH_P_8021Q, IFF_LOOPBACK, IFF_PROMISC, PACKET_HOST } from './constants.ts';
import { ETH_HEADER, NetDevice, OPER_DOWN, OPER_UNKNOWN, OPER_UP, randomMac } from './device.ts';
import type { Master } from './device.ts';
import type { NetNamespace } from './namespace.ts';
import { HOOK_FORWARD, HOOK_IN, HOOK_OUT, HOOK_POST, HOOK_PRE } from './nf/hooks.ts';
import { behindTags, ethertype, isTagType } from './packet.ts';
import type { Packet } from './packet.ts';

export interface VlanEntry {
  /** Frames without a tag belong to this VLAN. Only one per port. */
  pvid: boolean;
  /** The tag is taken off on the way out. */
  untagged: boolean;
}

export const PORT_DISABLED = 0;
export const PORT_FORWARDING = 3;

export class BridgePort {
  readonly bridge: Bridge;
  readonly dev: NetDevice;
  readonly number: number;
  state = PORT_DISABLED;
  priority = 32;
  cost = 2;
  // Switches of `ip link set type bridge_slave`.
  hairpin = false;
  guard = false;
  rootBlock = false;
  fastLeave = false;
  learning = true;
  flood = true;
  multicastFlood = true;
  broadcastFlood = true;
  isolated = false;
  readonly vlans = new Map<number, VlanEntry>();

  constructor(bridge: Bridge, dev: NetDevice, number: number) {
    this.bridge = bridge;
    this.dev = dev;
    this.number = number;
  }
}

export interface FdbEntry {
  mac: ByteString;
  vlan: number;
  /** Null for the bridge itself. */
  port: BridgePort | null;
  /** An address of the bridge or a port: frames for it stay here. */
  local: boolean;
  /** Set by hand, so it neither ages nor moves. */
  fixed: boolean;
  updated: number;
  used: number;
}

export class Bridge extends NetDevice implements Master {
  readonly ports = new Map<NetDevice, BridgePort>();
  readonly fdb = new Map<ByteString, FdbEntry>();
  /** Seconds after which a learned address is forgotten. */
  ageing = 300;
  forwardDelay = 15;
  helloTime = 2;
  maxAge = 20;
  priority = 0x8000;
  stp = 0;
  groupForwardMask = 0;
  vlanFiltering = false;
  vlanProtocol = ETH_P_8021Q;
  defaultPvid = 1;
  multicastSnooping = 1;
  multicastRouter = 1;
  multicastQuerier = 0;
  callIptables = 0;
  callIp6tables = 0;
  callArptables = 0;
  /** VLANs of the bridge device itself. */
  readonly vlans = new Map<number, VlanEntry>();
  private macChosen = false;
  private mtuChosen = false;
  /** A bridge claims to have a carrier until its first port, or an address of its own, makes it look how things really are. */
  private settled = false;

  constructor(ns: NetNamespace, name: string) {
    super(ns, name);
    this.address = randomMac(ns);
    this.addressOrigin = 1;
    this.vlans.set(1, { pvid: true, untagged: true });
  }
  override get receivesBare(): boolean {
    return true;
  }
  override get kind(): string {
    return 'bridge';
  }
  override get immovable(): boolean {
    return true;
  }
  override get carrier(): boolean {
    if (!this.settled) return true;
    for (const p of this.ports.values()) if (p.state === PORT_FORWARDING) return true;
    return false;
  }
  override get operState(): number {
    if (!this.running) return OPER_DOWN;
    return this.settled ? OPER_UP : OPER_UNKNOWN;
  }
  /** Ports do the work of cutting big segments, if they have to. */
  override get offloads(): boolean {
    return true;
  }

  // ---- ports

  addPort(dev: NetDevice): void {
    if (dev.type !== ARPHRD_ETHER || dev.flags & IFF_LOOPBACK || !dev.framed) fail(EINVAL);
    if (dev instanceof Bridge) fail(ELOOP);
    if (dev.master) fail(EBUSY);
    if (dev.intercept) fail(EBUSY);
    let number = 1;
    const used = new Set([...this.ports.values()].map((p) => p.number));
    while (used.has(number)) number++;
    const port = new BridgePort(this, dev, number);
    if (this.defaultPvid) port.vlans.set(this.defaultPvid, { pvid: true, untagged: true });
    this.ports.set(dev, port);
    dev.master = this;
    dev.intercept = (p) => this.arrived(port, p);
    dev.promiscuous(1);
    dev.allMulti++;
    this.learnFixed(dev.address, port);
    this.adjust();
    const had = this.settled && this.carrier;
    const first = !this.settled;
    this.settled = true;
    const news = this.ns.announcer;
    news?.link(dev, false, 0, 'device');
    news?.link(dev, false, IFF_PROMISC, 'device');
    news?.link(this, false, 0);
    this.updateState(port);
    news?.link(dev, false, 0, 'port');
    if (first || this.carrier !== had) this.linkChanged();
  }
  removePort(dev: NetDevice): void {
    const port = this.ports.get(dev);
    if (!port) return;
    const had = this.carrier;
    const news = this.ns.announcer;
    news?.link(dev, false, IFF_PROMISC);
    news?.leaving(dev);
    this.ports.delete(dev);
    dev.master = null;
    dev.intercept = null;
    dev.promiscuous(-1);
    dev.allMulti--;
    for (const e of [...this.fdb.values()]) if (e.port === port) this.drop(e);
    this.adjust();
    news?.link(dev, false, 0);
    news?.link(this, false, 0);
    if (this.carrier !== had) this.linkChanged();
  }
  private updateState(port: BridgePort): void {
    port.state = port.dev.running ? PORT_FORWARDING : PORT_DISABLED;
    if (port.state === PORT_DISABLED) this.forgetPort(port);
  }
  /** Called when the state of a port changes. */
  override carrierChanged(): void {
    const had = this.carrier;
    for (const p of this.ports.values()) this.updateState(p);
    if (this.carrier !== had) this.linkChanged();
  }
  private linkChanged(): void {
    if (this.up) super.carrierChanged();
  }
  /** The bridge takes the lowest address and the smallest MTU of its ports, unless told otherwise. */
  private adjust(): void {
    const devs = [...this.ports.keys()];
    if (!this.macChosen) {
      const lowest = devs.map((d) => d.address).sort((a, b) => (fromBytes(a) < fromBytes(b) ? -1 : 1))[0] ?? new Uint8Array(6);
      if (fromBytes(lowest) !== fromBytes(this.address)) {
        this.address = lowest;
        this.ns.routes.changed();
      }
    }
    if (this.mtuChosen) return;
    const mtu = devs.length > 0 ? Math.min(...devs.map((d) => d.mtu)) : 1500;
    if (mtu === this.mtu) return;
    this.mtu = mtu;
    this.ns.deviceEdited(this, 'size');
  }
  /** Address or MTU of a port changed. */
  portChanged(dev: NetDevice): void {
    const port = this.ports.get(dev);
    if (!port) return;
    for (const e of [...this.fdb.values()]) if (e.port === port && e.local) this.drop(e);
    this.learnFixed(dev.address, port);
    this.adjust();
  }
  override setAddress(mac: Uint8Array): void {
    const had = this.carrier;
    if (fromBytes(mac) !== fromBytes(this.address)) this.settled = true;
    const old = this.macChosen ? this.fdb.get(this.key(macKey(this.address), 0)) : undefined;
    if (old) this.drop(old);
    super.setAddress(mac);
    this.macChosen = true;
    if (this.index !== 0) this.learnFixed(mac, null);
    if (this.carrier !== had) this.linkChanged();
  }
  override attach(): void {
    if (this.macChosen) this.learnFixed(this.address, null);
  }
  override setMtu(mtu: number): void {
    super.setMtu(mtu);
    this.mtuChosen = true;
  }
  override removed(): void {
    for (const dev of [...this.ports.keys()]) this.removePort(dev);
  }

  // ---- addresses

  private key(mac: ByteString, vlan: number): ByteString {
    return vlan === 0 ? mac : `${mac}${String.fromCharCode(vlan >> 8, vlan & 255)}`;
  }
  private learnFixed(mac: Uint8Array, port: BridgePort | null): void {
    this.setEntry(macKey(mac), 0, port, true, true);
  }
  setEntry(mac: ByteString, vlan: number, port: BridgePort | null, local: boolean, fixed: boolean): FdbEntry {
    const now = this.ns.kernel.now();
    const e: FdbEntry = { mac, vlan, port, local, fixed, updated: now, used: now };
    this.fdb.set(this.key(mac, vlan), e);
    this.ns.announcer?.learned(this, e, false);
    return e;
  }
  private drop(e: FdbEntry): void {
    if (this.fdb.delete(this.key(e.mac, e.vlan))) this.ns.announcer?.learned(this, e, true);
  }
  entry(mac: ByteString, vlan: number): FdbEntry | undefined {
    const e = this.fdb.get(this.key(mac, vlan));
    if (e && !e.fixed && this.ns.kernel.now() - e.updated > this.ageing * 1e9) {
      this.drop(e);
      return undefined;
    }
    return e;
  }
  forgetEntry(mac: ByteString, vlan: number): boolean {
    const e = this.fdb.get(this.key(mac, vlan));
    if (e) this.drop(e);
    return e !== undefined;
  }
  private learn(p: Packet, port: BridgePort, vlan: number): void {
    const mac = macKey(p.buf, p.mac + 6);
    if (p.buf[p.mac + 6]! & 1) return;
    const e = this.fdb.get(this.key(mac, vlan));
    const now = this.ns.kernel.now();
    if (!e) {
      this.setEntry(mac, vlan, port, false, false);
      return;
    }
    if (e.fixed || e.local) return;
    e.updated = now;
    if (e.port === port) return;
    e.port = port;
    this.ns.announcer?.learned(this, e, false);
  }

  // ---- frames

  /** Which VLAN a frame belongs to: 0 when nobody cares, -1 when it is not allowed in. */
  private vlanOf(p: Packet, vlans: Map<number, VlanEntry>): number {
    if (!this.vlanFiltering) return 0;
    let id = p.vlan >= 0 && p.vlanType === ETH_P_8021Q ? p.vlan & 0xfff : 0;
    if (id === 0) for (const [v, e] of vlans) if (e.pvid) id = v;
    return id !== 0 && vlans.has(id) ? id : -1;
  }

  /** A frame came in through a port. Always taken, except when it is for nobody here. */
  private arrived(port: BridgePort, p: Packet): boolean {
    if (port.state !== PORT_FORWARDING || !this.up) return true;
    let first = p.buf[p.mac]!;
    // Addresses 01:80:c2:00:00:0x are for the switch itself, never forwarded.
    if (first === 1 && p.buf[p.mac + 1] === 0x80 && p.buf[p.mac + 2] === 0xc2 && p.buf[p.mac + 3] === 0 && p.buf[p.mac + 4] === 0 && p.buf[p.mac + 5]! < 16) {
      return (this.groupForwardMask & (1 << p.buf[p.mac + 5]!)) === 0;
    }
    if (p.segmentSize === 0 && p.tail === null) p = this.owned(p);
    else p = p.copy();
    const passed = this.filtered(HOOK_PRE, p, port, null);
    if (passed === null) return true;
    p = passed;
    first = p.buf[p.mac]!;
    const vlan = this.vlanOf(p, port.vlans);
    if (vlan < 0) return true;
    if (port.learning) this.learn(p, port, vlan);
    if (first & 1) {
      this.flood(p, port, vlan);
      this.deliver(p, port, vlan);
      return true;
    }
    const mac = macKey(p.buf, p.mac);
    if (mac === macKey(this.address)) {
      this.deliver(p, port, vlan);
      return true;
    }
    const e = this.entry(mac, vlan) ?? (vlan ? this.entry(mac, 0) : undefined);
    if (!e) this.flood(p, port, vlan);
    else if (e.local) this.deliver(p, port, vlan);
    else if (e.port) this.forward(p, port, e.port, vlan);
    return true;
  }
  /** Frames can be shared with a packet socket or the sender, so work on our own. */
  private owned(p: Packet): Packet {
    return p.copy();
  }

  /** Ask the packet filter. Returns what goes on, if anything does. */
  private filtered(hook: number, p: Packet, from: BridgePort | null, to: BridgePort | null): Packet | null {
    const { filter } = this.ns;
    return filter === null ? p : filter.bridge(hook, p, from?.dev ?? null, to?.dev ?? null, this);
  }

  /** Hand a frame to the bridge device, as if it had come in there. */
  private deliver(frame: Packet, from: BridgePort, vlan: number): void {
    const p = this.filtered(HOOK_IN, frame, from, null);
    if (p === null) return;
    if (vlan > 0) {
      const e = this.vlans.get(vlan);
      if (!e) return;
      this.tag(p, vlan, e.untagged);
    }
    p.off = p.mac;
    // The filter for bridged packets has seen it. Now it is a packet for this host.
    p.kind = PACKET_HOST;
    this.receive(p);
  }
  /** Give a frame the tag that says to which VLAN it belongs, or none. */
  private tag(p: Packet, vlan: number, without: boolean): void {
    const ours = p.vlan >= 0 && p.vlanType === ETH_P_8021Q;
    // The tag of another kind belongs to the content.
    if (!ours) p.putTag();
    p.vlan = without ? -1 : (ours ? p.vlan & 0xf000 : 0) | vlan;
    p.vlanType = ETH_P_8021Q;
  }

  private may(from: BridgePort | null, to: BridgePort, vlan: number): boolean {
    if (to.state !== PORT_FORWARDING || (from === to && !to.hairpin)) return false;
    if (from?.isolated && to.isolated) return false;
    return vlan === 0 || to.vlans.has(vlan);
  }
  private forward(frame: Packet, from: BridgePort | null, to: BridgePort, vlan: number): void {
    if (!this.may(from, to, vlan)) return;
    if (frame.segmentSize === 0 && frame.length > to.dev.mtu + 4) {
      if (from) this.stats.rxDropped++;
      return;
    }
    let p = this.filtered(from === null ? HOOK_OUT : HOOK_FORWARD, frame, from, to);
    if (p !== null) p = this.filtered(HOOK_POST, p, null, to);
    if (p === null) return;
    if (vlan > 0) this.tag(p, vlan, to.vlans.get(vlan)!.untagged);
    p.off = p.mac;
    to.dev.send(p);
  }
  private flood(p: Packet, from: BridgePort | null, vlan: number): void {
    const group = p.buf[p.mac]! & 1;
    const everyone = group && p.buf[p.mac]! === 255;
    for (const to of [...this.ports.values()]) {
      if (!this.may(from, to, vlan)) continue;
      if (group ? !(everyone ? to.broadcastFlood : to.multicastFlood) : !to.flood) continue;
      this.forward(p.copy(), from, to, vlan);
    }
  }

  /** This host sends through the bridge device. */
  protected override transmit(p: Packet): void {
    p.off = p.mac + ETH_HEADER;
    p.protocol = ethertype(p.buf, p.mac);
    p.net = behindTags(p.buf, p.off, p.end, p.protocol).at;
    if (this.vlanFiltering && p.vlan < 0 && isTagType(p.protocol) && !p.takeTag()) return;
    const vlan = this.vlanOf(p, this.vlans);
    if (vlan < 0) return;
    if (p.buf[p.mac]! & 1) {
      this.flood(p, null, vlan);
      return;
    }
    const mac = macKey(p.buf, p.mac);
    const e = this.entry(mac, vlan) ?? (vlan ? this.entry(mac, 0) : undefined);
    if (e?.port && !e.local) this.forward(p, null, e.port, vlan);
    else if (!e) this.flood(p, null, vlan);
  }

  /** Forget everything that was learned from a port. */
  forgetPort(port: BridgePort): void {
    for (const e of [...this.fdb.values()]) if (e.port === port && !e.fixed && !e.local) this.drop(e);
  }
  /** New ports start in this VLAN, and those that still use the old one move. */
  setDefaultPvid(id: number): void {
    if (id === this.defaultPvid) return;
    if (id > 4094) fail(EINVAL);
    const old = this.defaultPvid;
    this.defaultPvid = id;
    for (const vlans of [this.vlans, ...[...this.ports.values()].map((p) => p.vlans)]) {
      if (old !== 0 && vlans.get(old)?.pvid) vlans.delete(old);
      if (id !== 0) this.setVlan(vlans, id, true, true);
    }
  }
  setVlan(vlans: Map<number, VlanEntry>, id: number, pvid: boolean, untagged: boolean): void {
    if (id < 1 || id > 4094) fail(EINVAL);
    if (pvid) for (const e of vlans.values()) e.pvid = false;
    vlans.set(id, { pvid, untagged });
  }
  checkProtocol(protocol: number): void {
    if (protocol !== ETH_P_8021Q) fail(EOPNOTSUPP);
  }
}

export const macBytes = (key: ByteString): Uint8Array => toBytes(key);
