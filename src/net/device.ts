/** Network devices: what all of them share, and the simple kinds. */
import { EINVAL, EOPNOTSUPP, fail } from '../kernel/errno.ts';
import { fromBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { ANY6 } from './addr.ts';
import type { Ip, Ip4, Ip6 } from './addr.ts';
import { put16 } from './checksum.ts';
import {
  ARPHRD_ETHER, ARPHRD_LOOPBACK, ETH_P_8021Q, IFF_BROADCAST, IFF_LOOPBACK, IFF_LOWER_UP, IFF_MULTICAST, IFF_NOARP,
  IFF_PROMISC, IFF_RUNNING, IFF_UP, PACKET_BROADCAST, PACKET_HOST, PACKET_MULTICAST, PACKET_OTHERHOST,
} from './constants.ts';
import type { NetNamespace } from './namespace.ts';
import { ethertype } from './packet.ts';
import type { Packet } from './packet.ts';
import { finishAnySum, splitSegments } from './offload.ts';
import { DeviceConf4, DeviceConf6, NeighbourConf } from './conf.ts';

export const ETH_HEADER = 14;
export const BROADCAST_MAC = new Uint8Array(6).fill(255);

// Address flags, see rtnetlink(7).
export const IFA_F_SECONDARY = 0x01;
/** The same bit for IPv6. */
export const IFA_F_TEMPORARY = 0x01;
export const IFA_F_NODAD = 0x02;
export const IFA_F_OPTIMISTIC = 0x04;
export const IFA_F_DADFAILED = 0x08;
export const IFA_F_HOMEADDRESS = 0x10;
export const IFA_F_DEPRECATED = 0x20;
export const IFA_F_TENTATIVE = 0x40;
export const IFA_F_PERMANENT = 0x80;
export const IFA_F_MANAGETEMPADDR = 0x100;
export const IFA_F_NOPREFIXROUTE = 0x200;
export const IFA_F_MCAUTOJOIN = 0x400;
export const IFA_F_STABLE_PRIVACY = 0x800;

// What IFLA_INET6_FLAGS tells about routers.
export const ASKED_ROUTERS = 0x10;
export const HEARD_ROUTER = 0x20;
export const DHCP_MANAGED = 0x40;
export const DHCP_OTHER = 0x80;

export interface Address {
  ip: Ip;
  prefix: number;
  /** Other end of a point-to-point link, else the same as `ip`. */
  peer: Ip;
  broadcast: Ip4 | null;
  scope: number;
  label: string;
  flags: number;
  /** Lifetimes as points of the monotonic clock. */
  validUntil: number;
  preferredUntil: number;
  created: number;
  updated: number;
  /** Who set it, IFA_PROTO. */
  origin: number;
  metric: number;
}

export interface DeviceStats {
  rxPackets: number;
  rxBytes: number;
  rxErrors: number;
  rxDropped: number;
  rxMulticast: number;
  txPackets: number;
  txBytes: number;
  txErrors: number;
  txDropped: number;
  collisions: number;
}

// Operational states, RFC 2863.
export const OPER_UNKNOWN = 0;
export const OPER_DOWN = 2;
export const OPER_LOWERLAYERDOWN = 3;
export const OPER_UP = 6;

/** Something that owns other devices: a bridge and its ports. */
export interface Master extends NetDevice {
  addPort(port: NetDevice): void;
  removePort(port: NetDevice): void;
  /** Address or MTU of a port changed. */
  portChanged(port: NetDevice): void;
}

/** What a run of datagrams may measure to be handed over in one piece. */
const LONGEST_RUN = 65536 - ETH_HEADER;

export abstract class NetDevice {
  ns: NetNamespace;
  index = 0;
  name: string;
  /** IFF_* that are stored. RUNNING and LOWER_UP are worked out. */
  flags = IFF_BROADCAST | IFF_MULTICAST;
  /** Has been switched on, so it got a queueing discipline that it keeps when it is switched off. */
  scheduled = false;
  /** ARPHRD_*. */
  type = ARPHRD_ETHER;
  private largest = 1500;
  minMtu = 68;
  maxMtu = 65535;
  address: Uint8Array = new Uint8Array(6);
  broadcast: Uint8Array = BROADCAST_MAC;
  /** How the address came to be: 0 fixed, 1 random, 3 set by someone. */
  addressOrigin = 0;
  queueLength = 1000;
  alias = '';
  group = 0;
  master: Master | null = null;
  /** It was just switched on, and the link comes up in a moment. */
  starting = false;
  /** How many want to see every frame. */
  promiscuity = 0;
  /** IFF_PROMISC when the administrator asked for it. */
  wantsPromiscuous = 0;
  allMulti = 0;
  carrierChanges = 0;
  /** How many of the changes were for the better. */
  carrierUps = 0;
  /** More names, which may be longer (`ip link property add altname`). */
  readonly altNames: string[] = [];
  /** Queues that were asked for. Only shown, there is one thread anyway. */
  txQueues = 1;
  rxQueues = 1;
  /** IF_LINK_MODE_*. */
  linkMode = 0;
  readonly stats: DeviceStats = {
    rxPackets: 0, rxBytes: 0, rxErrors: 0, rxDropped: 0, rxMulticast: 0,
    txPackets: 0, txBytes: 0, txErrors: 0, txDropped: 0, collisions: 0,
  };
  readonly addresses4: Address[] = [];
  readonly addresses6: Address[] = [];
  conf4!: DeviceConf4;
  conf6!: DeviceConf6;
  neigh4!: NeighbourConf;
  neigh6!: NeighbourConf;
  /** Takes part in IPv6, which needs an MTU of 1280 bytes, and has begun to use it. */
  inet6 = false;
  ready6 = false;
  /** What we know of routers, some of the bits from ASKED_ROUTERS to DHCP_OTHER. */
  flags6 = 0;
  /** The MTU that the last router named. */
  routerMtu = 0;
  /** Second half of the addresses that routers' prefixes lead to, see ip-token(8). */
  token6: Ip6 = ANY6;
  /** Multicast groups and how many joined. */
  readonly groups = new Map<Ip, number>();
  readonly macGroups = new Map<ByteString, number>();
  /** Those of them that a program added to the device itself, `ip maddr add`. */
  readonly staticMacs = new Set<ByteString>();
  /** Takes frames before the protocols do. Returns true when it used the frame. */
  intercept: ((p: Packet) => boolean) | null = null;
  /** VLAN and macvlan devices on top of this one. */
  readonly uppers = new Set<NetDevice>();
  dead = false;

  constructor(ns: NetNamespace, name: string) {
    this.ns = ns;
    this.name = name;
    this.takeDefaults(ns);
  }
  get mtu(): number {
    return this.largest;
  }
  /** IPv6 may use less, but starts from here again. */
  set mtu(v: number) {
    this.largest = this.conf6.mtu = v;
  }
  /** Also a device that moves starts with the settings of its new namespace. */
  takeDefaults(ns: NetNamespace): void {
    this.conf4 = new DeviceConf4(ns.sysctl.default4);
    this.neigh4 = new NeighbourConf(ns.stack.neigh4);
    this.takeDefaults6(ns);
  }
  takeDefaults6(ns: NetNamespace): void {
    this.conf6 = new DeviceConf6(ns.sysctl.default6);
    this.conf6.mtu = this.largest;
    if (this.conf6.stable_secret !== null) this.conf6.addr_gen_mode = 2;
    this.neigh6 = new NeighbourConf(ns.stack.neigh6);
    this.token6 = ANY6;
    this.flags6 = this.routerMtu = 0;
  }

  /** What `ip link add type` calls it, or '' for hardware. */
  get kind(): string {
    return '';
  }
  /** Cannot move to another namespace. */
  get immovable(): boolean {
    return false;
  }
  /** Goes away with its namespace. The others return to the first one. */
  get virtual(): boolean {
    return this.kind !== '';
  }
  get up(): boolean {
    return (this.flags & IFF_UP) !== 0;
  }
  /** Whether a cable is plugged in. */
  get carrier(): boolean {
    return true;
  }
  /** Whether that stays so while the device is down. */
  get keepsCarrier(): boolean {
    return false;
  }
  get running(): boolean {
    return this.up && this.carrier;
  }
  get operState(): number {
    return this.running ? OPER_UP : OPER_DOWN;
  }
  get shownFlags(): number {
    // What sockets and bridges asked for stays hidden.
    const f = (this.flags & ~IFF_PROMISC) | this.wantsPromiscuous;
    return this.running ? f | IFF_LOWER_UP | (this.starting ? 0 : IFF_RUNNING) : f;
  }
  /** Interface index that IFLA_LINK reports, and its namespace when it is another one. */
  get link(): { index: number; ns: NetNamespace } | null {
    return null;
  }
  /** Whether the statistics of what comes in leave the frame header out. */
  get receivesBare(): boolean {
    return false;
  }
  /** Bytes of the frame header that the statistics of what goes out leave out. */
  protected get uncounted(): number {
    return 0;
  }
  /** Frames start with an Ethernet header. */
  get framed(): boolean {
    return true;
  }
  get resolves(): boolean {
    return this.framed && (this.flags & (IFF_NOARP | IFF_LOOPBACK)) === 0;
  }
  /** Accepts TCP segments larger than the MTU and packets without transport checksum. */
  get offloads(): boolean {
    return false;
  }

  /** Put one frame on the wire. `p.off` is where the frame begins. */
  protected abstract transmit(p: Packet): void;

  /** The device is part of its namespace now, so nothing can go wrong with creating it any more. */
  attach(): void {}
  /** Called when the administrator switches the device on or off. */
  upChanged(): void {}
  /** Something below changed state. */
  carrierChanged(): void {
    this.countCarrier();
    this.ns.deviceChanged(this);
    for (const u of this.uppers) if (u.up) u.carrierChanged();
  }
  protected countCarrier(): void {
    this.carrierChanges++;
    if (this.carrier) this.carrierUps++;
  }
  setAddress(mac: Uint8Array): void {
    this.address = mac;
    this.addressOrigin = 3;
  }
  setMtu(mtu: number): void {
    if (mtu < this.minMtu || (this.maxMtu > 0 && mtu > this.maxMtu)) fail(EINVAL);
    this.mtu = mtu;
    for (const u of this.uppers) u.lowerMtu(mtu);
  }
  /** The device that this one sits on takes smaller or larger packets now. */
  protected lowerMtu(mtu: number): void {
    if (this.mtu <= mtu) return;
    this.setMtu(mtu);
    this.ns.deviceEdited(this, 'size');
  }
  /** Last words before the device disappears. */
  removed(): void {}

  /** Send a frame. */
  send(p: Packet): void {
    if (!this.up) {
      this.stats.txDropped++;
      return;
    }
    p.dev = this;
    if (this.ns.filter?.seesDevices) {
      const q = this.ns.filter.passDevice(true, p, this);
      if (q === null) return;
      p = q;
    }
    if (this.ns.taps.active) this.ns.taps.sent(p, this);
    const { offloads } = this;
    const size = p.length - (this.framed ? ETH_HEADER : 0);
    if (p.segmentSize > 0 && (p.run ? !offloads || size > LONGEST_RUN : !offloads && size > this.mtu)) {
      for (const s of splitSegments(p)) {
        this.countSent(s);
        this.transmit(s);
      }
      return;
    }
    if (!offloads && p.unsummed) finishAnySum(p);
    this.countSent(p);
    this.transmit(p);
  }
  protected countSent(p: Packet): void {
    this.stats.txPackets++;
    this.stats.txBytes += p.length - this.uncounted;
  }

  /** Write the link header in front of a network packet. */
  frame(p: Packet, protocol: number, to: Uint8Array, from: Uint8Array = this.address): void {
    p.net = p.off;
    p.protocol = protocol;
    if (!this.framed) {
      p.mac = p.off;
      return;
    }
    p.push(ETH_HEADER);
    p.mac = p.off;
    p.buf.set(to, p.off);
    p.buf.set(from, p.off + 6);
    put16(p.buf, p.off + 12, protocol);
  }

  /** A frame came in. It is looked at later, so that devices can call each other freely. */
  receive(p: Packet): void {
    p.dev = this;
    this.ns.stack.enqueue(p);
  }

  /** Work out the link header of a frame that starts at `p.off`. Leaves `off` at the network header. */
  parse(p: Packet): boolean {
    p.mac = p.off;
    if (!this.framed) {
      if (p.length < 1) return false;
      p.net = p.off;
      return true;
    }
    if (p.end - p.off < ETH_HEADER) p.flatten();
    if (p.length < ETH_HEADER) return false;
    p.kind = this.classify(p.buf, p.off);
    p.protocol = ethertype(p.buf, p.off);
    p.off += ETH_HEADER;
    p.net = p.off;
    return true;
  }

  classify(b: Uint8Array, at: number): number {
    if (b[at]! & 1) {
      for (let i = 0; i < 6; i++) if (b[at + i] !== 255) return PACKET_MULTICAST;
      return PACKET_BROADCAST;
    }
    const a = this.address;
    for (let i = 0; i < 6; i++) if (b[at + i] !== a[i]) return PACKET_OTHERHOST;
    return PACKET_HOST;
  }

  /** More addresses of its own that someone set by hand, `bridge fdb add ... self`. */
  readonly extraMacs = new Set<ByteString>();
  joinMac(mac: Uint8Array): void {
    const key = fromBytes(mac);
    this.macGroups.set(key, (this.macGroups.get(key) ?? 0) + 1);
  }
  leaveMac(mac: Uint8Array): void {
    const key = fromBytes(mac);
    const n = this.macGroups.get(key) ?? 0;
    if (n > 1) this.macGroups.set(key, n - 1);
    else this.macGroups.delete(key);
  }

  /** Someone wants to see every frame (+1), or no longer does (-1). */
  promiscuous(by: number): void {
    this.promiscuity = Math.max(0, this.promiscuity + by);
    if (this.promiscuity > 0) this.flags |= IFF_PROMISC;
    else this.flags &= ~IFF_PROMISC;
  }

  address4(ip: Ip4): Address | undefined {
    return this.addresses4.find((a) => a.ip === ip);
  }
  address6(ip: Ip6): Address | undefined {
    return this.addresses6.find((a) => a.ip === ip);
  }
}

/** A random Ethernet address that is marked as locally administered. */
export function randomMac(ns: NetNamespace): Uint8Array {
  const mac = ns.kernel.random(6);
  mac[0] = (mac[0]! & 0xfe) | 2;
  return mac;
}

export class Loopback extends NetDevice {
  constructor(ns: NetNamespace) {
    super(ns, 'lo');
    this.type = ARPHRD_LOOPBACK;
    this.flags = IFF_LOOPBACK;
    this.mtu = 65536;
    this.minMtu = 0;
    this.maxMtu = 0;
    this.broadcast = new Uint8Array(6);
    this.conf4.disable_policy = this.conf4.disable_xfrm = 1;
    this.conf6.accept_dad = this.conf6.use_tempaddr = -1;
  }
  override get virtual(): boolean {
    return true;
  }
  override get immovable(): boolean {
    return true;
  }
  override get operState(): number {
    return this.running ? OPER_UNKNOWN : OPER_DOWN;
  }
  override get offloads(): boolean {
    return true;
  }
  protected override get uncounted(): number {
    return ETH_HEADER;
  }
  override get receivesBare(): boolean {
    return true;
  }
  protected override transmit(p: Packet): void {
    p.kind = PACKET_HOST;
    this.receive(p);
  }
}

/** Swallows everything. */
export class Dummy extends NetDevice {
  constructor(ns: NetNamespace, name: string) {
    super(ns, name);
    this.flags = IFF_BROADCAST | IFF_NOARP;
    this.address = randomMac(ns);
    this.addressOrigin = 1;
    this.minMtu = 0;
    this.maxMtu = 0;
  }
  override get kind(): string {
    return 'dummy';
  }
  override get operState(): number {
    return this.running ? OPER_UNKNOWN : OPER_DOWN;
  }
  protected override transmit(): void {}
}

/** One end of a virtual cable. */
export class Veth extends NetDevice {
  peer: Veth | null = null;

  constructor(ns: NetNamespace, name: string) {
    super(ns, name);
    this.address = randomMac(ns);
    this.addressOrigin = 1;
    // Born with the cable unplugged.
    this.carrierChanges = 1;
  }
  static pair(ns: NetNamespace, name: string, peerNs: NetNamespace, peerName: string): [Veth, Veth] {
    const a = new Veth(ns, name);
    const b = new Veth(peerNs, peerName);
    a.peer = b;
    b.peer = a;
    return [a, b];
  }
  override get kind(): string {
    return 'veth';
  }
  override get carrier(): boolean {
    return this.up && this.peer !== null && this.peer.up;
  }
  override get operState(): number {
    if (this.running) return OPER_UP;
    return this.up ? OPER_LOWERLAYERDOWN : OPER_DOWN;
  }
  override get link(): { index: number; ns: NetNamespace } {
    return this.peer ? { index: this.peer.index, ns: this.peer.ns } : { index: 0, ns: this.ns };
  }
  override get offloads(): boolean {
    return true;
  }
  override upChanged(): void {
    const { peer } = this;
    if (peer?.up) {
      this.countCarrier();
      peer.carrierChanged();
    }
  }
  protected override transmit(p: Packet): void {
    const { peer } = this;
    if (!peer?.up) {
      this.stats.txDropped++;
      return;
    }
    leaveHost(p);
    peer.receive(p);
  }
  override removed(): void {
    const { peer } = this;
    this.peer = null;
    if (!peer) return;
    peer.peer = null;
    peer.ns.removeDevice(peer);
  }
}

/** Forget what only makes sense on the sending side. */
export function leaveHost(p: Packet): void {
  p.sock = null;
  p.conn = null;
  p.flow = null;
  p.flowReply = false;
  p.flowState = 0;
  p.steered = null;
  p.untracked = false;
  p.zone = 0;
  p.mark = 0;
  p.priority = 0;
  p.stamp = 0n;
  p.trace = false;
}

/** A network card whose cable ends in TypeScript. */
export class Ethernet extends NetDevice {
  /** Gets every frame that is sent. The array belongs to the receiver. */
  onFrame: ((frame: Uint8Array) => void) | null = null;
  private plugged = true;

  constructor(ns: NetNamespace, name: string, mac: Uint8Array) {
    super(ns, name);
    this.address = mac;
  }
  override get carrier(): boolean {
    return this.plugged;
  }
  setCarrier(on: boolean): void {
    if (on === this.plugged) return;
    this.plugged = on;
    this.carrierChanged();
  }
  /** Bring a frame in from outside. */
  deliver(p: Packet): void {
    if (this.up) this.receive(p);
    else this.stats.rxDropped++;
  }
  protected override transmit(p: Packet): void {
    p.putTag();
    this.onFrame?.(p.view());
  }
}

/** Two Ethernet devices joined back to back, without copying. Used by the gateway. */
export class Patch extends NetDevice {
  other: Patch | null = null;
  constructor(ns: NetNamespace, name: string, mac: Uint8Array) {
    super(ns, name);
    this.address = mac;
  }
  static join(a: Patch, b: Patch): void {
    a.other = b;
    b.other = a;
  }
  override get offloads(): boolean {
    return true;
  }
  protected override transmit(p: Packet): void {
    const { other } = this;
    if (!other?.up) return;
    leaveHost(p);
    other.receive(p);
  }
}

/** A VLAN on top of another device, IEEE 802.1Q, or 802.1ad for the outer tag of two. */
export class Vlan extends NetDevice {
  readonly lower: NetDevice;
  readonly id: number;
  /** The type of a frame that says that there is a tag. */
  readonly tag: number;
  /** VLAN_FLAG_*. */
  vlanFlags = 1;

  constructor(ns: NetNamespace, name: string, lower: NetDevice, id: number, tag = ETH_P_8021Q) {
    super(ns, name);
    if (id < 0 || id > 4095) fail(EINVAL);
    if (!lower.framed || lower.type !== ARPHRD_ETHER) fail(EOPNOTSUPP);
    this.lower = lower;
    this.id = id;
    this.tag = tag;
    this.mtu = lower.mtu;
    this.address = lower.address;
    this.addressOrigin = 2;
  }
  override attach(): void {
    this.lower.uppers.add(this);
  }
  override get kind(): string {
    return 'vlan';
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
  protected override transmit(p: Packet): void {
    // One tag at a time can travel outside of the frame.
    p.putTag();
    p.vlan = this.id;
    p.vlanType = this.tag;
    this.lower.send(p);
  }
  /** Finds the VLAN device for a tagged frame and hands it over. */
  static accept(p: Packet, lower: NetDevice): boolean {
    for (const u of lower.uppers) {
      if (!(u instanceof Vlan) || u.id !== (p.vlan & 0xfff) || u.tag !== p.vlanType || !u.up) continue;
      p.vlan = -1;
      p.off = p.mac;
      u.receive(p);
      return true;
    }
    return false;
  }
  override removed(): void {
    this.lower.uppers.delete(this);
  }
}
