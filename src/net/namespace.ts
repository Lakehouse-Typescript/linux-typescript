/** One network: its devices, addresses, routes, neighbours, sockets and settings. See network_namespaces(7). */
import type { UserNamespace } from '../kernel/cred.ts';
import { EBUSY, EEXIST, EINVAL, ENODEV, ERANGE, fail } from '../kernel/errno.ts';
import type { KernelServices } from '../kernel/services.ts';
import { Addresses } from './addresses.ts';
import type { Bridge, FdbEntry } from './bridge.ts';
import type { Ip, Ip6 } from './addr.ts';
import { Anycast } from './anycast.ts';
import { NetSettings } from './conf.ts';
import { AF_INET, AF_INET6, ETH_P_802_2, ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, IFF_RUNNING, IFF_UP, PACKET_MULTICAST, PACKET_OTHERHOST } from './constants.ts';
import { Loopback, OPER_UP, Vlan } from './device.ts';
import type { Address, NetDevice } from './device.ts';
import type { Option } from './discovery.ts';
import type { News, Route, Rule } from './fib.ts';
import { FlowLabels } from './flowlabel.ts';
import type { Groups } from './groups.ts';
import { Ipv4 } from './ipv4.ts';
import { Ipv6 } from './ipv6.ts';
import { Mib } from './mib.ts';
import type { Neighbour } from './neighbour.ts';
import { deviceUevent } from './netlink/uevent.ts';
import type { NetlinkHub } from './netlink/socket.ts';
import type { Netfilter } from './nf/hooks.ts';
import { isTagType } from './packet.ts';
import type { Packet } from './packet.ts';
import { PacketTaps } from './packet-socket.ts';
import { RawSockets } from './raw.ts';
import { Routes } from './routing.ts';
import type { Socket } from './socket.ts';
import { NetStack } from './stack.ts';
import { TcpTable } from './tcp/table.ts';
import { UdpTable } from './udp.ts';
import type { UnixSocket } from './unix.ts';

export type NetconfKey = 'forwarding' | 'rp_filter' | 'mc_forwarding' | 'bc_forwarding' | 'proxy' | 'ignore_routes_with_linkdown';

/** Tells programs that listen on netlink about changes. Only exists while someone listens. */
export interface Announcer {
  /** `changed` are the IFF_* that are new. Of the port of a bridge there are two views. */
  link(dev: NetDevice, gone: boolean, changed: number, views?: 'both' | 'device' | 'port'): void;
  /** Settings that only matter while a device is in use, and only then are news. */
  settled(dev: NetDevice): void;
  address(dev: NetDevice, a: Address, gone: boolean): void;
  /** What sysctl shows below net/ipv4/conf is under a new name. */
  settings(dev: NetDevice): void;
  /** One of the settings that netconf shows has a new value, for a device, all of them (-1) or those to come (-2). */
  setting(family: number, index: number, key: NetconfKey): void;
  /** IPv6 came to a device, or went. */
  inet6Exists(dev: NetDevice, exists: boolean): void;
  /** IPv6 of a device can be used now, or looks different. */
  inet6(dev: NetDevice): void;
  /** The first member of a multicast group came, or the last one left. */
  group(dev: NetDevice, group: Ip, gone: boolean): void;
  anycast(dev: NetDevice, ip: Ip6, since: number, gone: boolean): void;
  route(r: Route, gone: boolean, how?: News): void;
  /** Something in an advertisement of a router that programs may want to know. */
  routerOption(dev: NetDevice, router: Ip6, o: Option): void;
  routerPrefix(dev: NetDevice, net: Ip6, length: number, flags: number, valid: number, preferred: number): void;
  neighbour(n: Neighbour, gone: boolean): void;
  /** A bridge found out where an address is, or forgot it. */
  learned(b: Bridge, e: FdbEntry, gone: boolean): void;
  /** A port is about to leave its bridge. */
  leaving(port: NetDevice): void;
  rule(r: Rule, family: number, gone: boolean): void;
}

export class NetNamespace {
  readonly inum: number;
  readonly kernel: KernelServices;
  /** Capabilities over this network are checked against this user namespace. */
  readonly owner: UserNamespace;
  readonly stack: NetStack;
  readonly sysctl: NetSettings;
  readonly mib = new Mib();
  readonly devices = new Map<number, NetDevice>();
  private lastIndex = 0;
  readonly lo: Loopback;
  readonly routes: Routes;
  readonly addresses: Addresses;
  readonly anycast: Anycast;
  readonly labels: FlowLabels;
  readonly taps: PacketTaps;
  readonly ip4: Ipv4;
  readonly ip6: Ipv6;
  readonly raw: RawSockets;
  readonly udp: UdpTable;
  readonly udplite: UdpTable;
  readonly tcp: TcpTable;
  /** Every open socket, for /proc/net and `ss`. */
  readonly sockets = new Set<Socket>();
  /** Unix sockets with an abstract name. */
  readonly abstractNames = new Map<string, UnixSocket>();
  readonly unixSockets = new Set<UnixSocket>();
  announcer: Announcer | null = null;
  netlink: NetlinkHub | null = null;
  /** Packet filter, connection tracking and NAT. Null as long as nobody asked for any of it. */
  filter: Netfilter | null = null;
  /** Numbers that other namespaces gave to this one and that this one gave to others (`ip netns set`). */
  readonly peerIds = new Map<NetNamespace, number>();
  /** SO_NETNS_COOKIE. */
  readonly cookie: number;
  private uses = 1;
  private readonly atEnd: (() => void)[] = [];

  constructor(inum: number, kernel: KernelServices, owner: UserNamespace) {
    this.inum = inum;
    this.kernel = kernel;
    this.owner = owner;
    this.stack = NetStack.of(kernel);
    this.stack.first ??= this;
    this.stack.namespaces.add(this);
    this.cookie = this.stack.nextCookie();
    this.sysctl = new NetSettings();
    this.routes = new Routes(this);
    this.addresses = new Addresses(this);
    this.anycast = new Anycast(this);
    this.labels = new FlowLabels(this);
    this.taps = new PacketTaps();
    this.ip4 = new Ipv4(this);
    this.ip6 = new Ipv6(this);
    this.raw = new RawSockets(this);
    this.udp = new UdpTable(this);
    this.udplite = new UdpTable(this, true);
    this.tcp = new TcpTable(this);
    this.lo = new Loopback(this);
    this.addDevice(this.lo);
  }

  // ---- lifetime

  /** Processes, sockets and /proc files that use this namespace each hold it. */
  hold(): this {
    this.uses++;
    return this;
  }
  drop(): void {
    if (--this.uses === 0) this.destroy();
  }
  get alive(): boolean {
    return this.uses > 0;
  }
  /** Have something done when the namespace ends. */
  whenDone(fn: () => void): void {
    this.atEnd.push(fn);
  }

  private destroy(): void {
    this.tcp.destroy();
    for (const fn of this.atEnd) fn();
    const home = this.stack.first;
    for (const dev of [...this.devices.values()].reverse()) {
      if (!this.devices.has(dev.index)) continue;
      if (!dev.virtual && home && home !== this && home.alive) this.moveDevice(dev, home, null, true);
      else this.removeDevice(dev, true);
    }
    this.routes.stop();
    this.ip4.destroy();
    this.ip6.destroy();
    this.filter?.destroy();
    this.stack.namespaces.delete(this);
    for (const ns of this.stack.namespaces) ns.peerIds.delete(this);
  }

  /** Who keeps the books about multicast groups. */
  groupsFor(group: Ip): Groups {
    return typeof group === 'number' ? this.ip4.igmp : this.ip6.mld;
  }

  // ---- devices

  byName(name: string): NetDevice | undefined {
    for (const d of this.devices.values()) if (d.name === name || d.altNames.includes(name)) return d;
    return undefined;
  }
  /** Turns a template like `veth%d` into a free name, and checks other names. */
  pickName(name: string): string {
    if (name.length > 15 || name === '' || name === '.' || name === '..' || /[/:\s]/.test(name)) fail(name.length > 15 ? ERANGE : EINVAL);
    const at = name.indexOf('%');
    if (at < 0) return this.byName(name) ? fail(EEXIST) : name;
    if (name.slice(at, at + 2) !== '%d' || name.includes('%', at + 2)) fail(EINVAL);
    for (let i = 0; ; i++) {
      const candidate = name.replace('%d', String(i));
      if (!this.byName(candidate)) return candidate;
    }
  }

  addDevice(dev: NetDevice, index = 0): NetDevice {
    dev.name = this.pickName(dev.name);
    if (index !== 0 && this.devices.has(index)) fail(EBUSY);
    if (index === 0) {
      do this.lastIndex++;
      while (this.devices.has(this.lastIndex));
      index = this.lastIndex;
    }
    dev.index = index;
    dev.ns = this;
    this.devices.set(index, dev);
    this.routes.changed();
    dev.attach();
    deviceUevent(dev, 'add');
    this.announcer?.link(dev, false, 0xffffffff);
    if (dev.mtu >= 1280) this.addresses.open6(dev);
    return dev;
  }

  /** Take a device out of this namespace, without destroying it. */
  private detach(dev: NetDevice): void {
    if (dev.up) this.setUp(dev, false, IFF_RUNNING);
    if (dev.master) dev.master.removePort(dev);
    for (const u of [...dev.uppers]) u.ns.removeDevice(u);
    this.addresses.forget(dev);
    this.ip4.neighbours.flush(dev, 'everything');
    this.ip6.neighbours.flush(dev, 'everything');
    this.ip4.igmp.forget(dev);
    this.ip6.mld.forget(dev);
    dev.groups.clear();
    dev.macGroups.clear();
    dev.staticMacs.clear();
    this.taps.deviceGone(dev);
    this.udp.deviceGone(dev);
    this.routes.labels.deviceGone(dev.index);
    this.devices.delete(dev.index);
    dev.scheduled = false;
    this.routes.changed();
    this.announcer?.link(dev, true, 0xffffffff);
    deviceUevent(dev, 'remove');
  }

  removeDevice(dev: NetDevice, force = false): void {
    if (dev.dead || (dev === this.lo && !force)) return;
    this.detach(dev);
    dev.dead = true;
    dev.removed();
  }

  moveDevice(dev: NetDevice, to: NetNamespace, name: string | null, ending = false): void {
    if (dev === this.lo) fail(EINVAL);
    if (to === this) return;
    let target = name ?? dev.name;
    if (to.byName(target)) target = ending ? to.pickName('dev%d') : fail(EEXIST);
    to.pickName(target);
    this.detach(dev);
    dev.takeDefaults(to);
    dev.name = target;
    to.addDevice(dev, to.devices.has(dev.index) ? 0 : dev.index);
  }

  rename(dev: NetDevice, name: string): void {
    if (name === dev.name) return;
    const before = dev.name;
    dev.name = this.pickName(name);
    deviceUevent(dev, 'move', before);
    this.announcer?.link(dev, false, 0);
    // Labels follow the name, and have to differ from each other.
    dev.addresses4.forEach((a, i) => {
      const colon = a.label.indexOf(':');
      a.label = name + (colon >= 0 ? a.label.slice(colon) : i > 0 ? `:${i + 1}` : '');
      this.announcer?.address(dev, a, false);
    });
    this.announcer?.settings(dev);
  }

  /** `ip link set up` and `down`. `also` are other flags that changed with it. */
  setUp(dev: NetDevice, up: boolean, also = 0): void {
    if (dev.up === up) return;
    if (up) {
      dev.flags |= IFF_UP;
      dev.scheduled = true;
      // Whether it can carry anything is news of its own.
      dev.starting = dev.operState === OPER_UP && !dev.keepsCarrier;
      this.announcer?.link(dev, false, IFF_UP | also);
      const { starting } = dev;
      dev.starting = false;
      this.addresses.up(dev);
      if (starting) this.announcer?.link(dev, false, 0);
      dev.upChanged();
    } else {
      dev.flags &= ~IFF_UP;
      this.announcer?.link(dev, false, IFF_UP | also);
      this.filter?.forget(dev);
      this.addresses.down(dev);
      this.ip4.neighbours.flush(dev, 'everything');
      this.ip6.neighbours.flush(dev, 'everything');
      dev.upChanged();
    }
    for (const u of dev.uppers) if (u.up) u.carrierChanged();
    dev.master?.carrierChanged();
    this.routes.changed();
    this.taps.deviceState(dev, up);
  }

  /** The carrier or another property of the link changed by itself. */
  deviceChanged(dev: NetDevice): void {
    if (dev.up) {
      if (!dev.carrier) {
        if (dev.conf4.arp_evict_nocarrier && this.sysctl.all4.arp_evict_nocarrier) this.ip4.neighbours.flush(dev, 'learned');
        if (dev.conf6.ndisc_evict_nocarrier && this.sysctl.all6.ndisc_evict_nocarrier) this.ip6.neighbours.flush(dev, 'learned');
      }
      this.addresses.carrier(dev);
    }
    if (dev.up) this.announcer?.settled(dev);
    else this.announcer?.link(dev, false, 0);
    dev.master?.carrierChanged();
  }
  /** Somebody set its address, MTU or the like. */
  deviceEdited(dev: NetDevice, what: 'address' | 'size'): void {
    dev.master?.portChanged(dev);
    this.routes.changed();
    this.announcer?.link(dev, false, 0, what === 'address' ? 'both' : 'device');
    if (this.devices.get(dev.index) === dev) this.addresses.sizeChanged(dev);
  }
  neighbourChanged(n: Neighbour, gone: boolean): void {
    this.announcer?.neighbour(n, gone);
  }

  // ---- packets coming in

  input(dev: NetDevice, p: Packet): void {
    if (!dev.up) {
      dev.stats.rxDropped++;
      return;
    }
    if (p.looped) {
      if (p.protocol === ETH_P_IP) this.ip4.receive(p, dev);
      else this.ip6.receive(p, dev);
      return;
    }
    const { stats } = dev;
    stats.rxPackets++;
    if (!dev.receivesBare) stats.rxBytes += p.length;
    if (!dev.parse(p)) {
      stats.rxErrors++;
      return;
    }
    if (dev.receivesBare) stats.rxBytes += p.length;
    if (dev.framed && p.vlan < 0 && isTagType(p.protocol) && !p.takeTag()) return;
    if (p.kind === PACKET_MULTICAST) stats.rxMulticast++;
    // Whoever listens to everything counts as a taker, but not of the inside of a tagged frame.
    const heard = this.taps.active && this.taps.received(p, dev, true) && p.vlan < 0;
    if (this.filter?.seesDevices) {
      const q = this.filter.passDevice(false, p, dev);
      if (q === null) return;
      p = q;
    }
    if (p.vlan >= 0 && Vlan.accept(p, dev)) return;
    if (dev.intercept !== null && dev.intercept(p)) return;
    // The number 0 only gives a priority. Any other belongs to a network that we are not part of.
    while (p.vlan >= 0) {
      const foreign = (p.vlan & 0xfff) !== 0;
      p.vlan = -1;
      if (foreign) p.kind = PACKET_OTHERHOST;
      else if (isTagType(p.protocol) && (!p.takeTag() || Vlan.accept(p, dev))) return;
    }
    const taken = this.taps.active && this.taps.received(p, dev, false);
    if (p.protocol === ETH_P_IP) this.ip4.receive(p, dev);
    else if (p.protocol === ETH_P_IPV6) this.ip6.receive(p, dev);
    else if (p.protocol === ETH_P_ARP) this.ip4.arp.receive(p, dev);
    // Control frames for bridges are for LLC, which has nothing to say here.
    else if (!heard && !taken && p.protocol !== ETH_P_802_2) stats.rxDropped++;
  }

  // ---- things sockets need

  device(index: number): NetDevice {
    return this.devices.get(index) ?? fail(ENODEV);
  }
  neighbours(family: number): Ipv4['neighbours'] {
    return family === AF_INET6 ? this.ip6.neighbours : this.ip4.neighbours;
  }
  /** Settings of the family of an address. */
  familyOf(ip: Ip): number {
    return typeof ip === 'number' ? AF_INET : AF_INET6;
  }
}
