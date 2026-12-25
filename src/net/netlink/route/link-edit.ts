/** RTM_NEWLINK, RTM_SETLINK and RTM_DELLINK: making, changing and removing devices. */
import { CAP_NET_ADMIN } from '../../../kernel/cred.ts';
import { EADDRNOTAVAIL, EAFNOSUPPORT, EEXIST, EINVAL, ELOOP, ENODEV, ENOENT, EOPNOTSUPP, EPERM, ERANGE, ESRCH } from '../../../kernel/errno.ts';
import type { ByteString } from '../../../lib/bytes.ts';
import type { Ip6 } from '../../addr.ts';
import { Bridge } from '../../bridge.ts';
import { AF_BRIDGE, AF_INET, AF_INET6, ARPHRD_ETHER, IFF_ALLMULTI, IFF_LOOPBACK, IFF_NOARP, IFF_PROMISC, IFF_UP } from '../../constants.ts';
import type { DeviceConf4 } from '../../conf.ts';
import { Veth } from '../../device.ts';
import type { NetDevice } from '../../device.ts';
import type { NetNamespace } from '../../namespace.ts';
import { Attributes, refuse } from '../attributes.ts';
import type { Attribute } from '../attributes.ts';
import type { Answer } from '../socket.ts';
import { NLM_F_CREATE, NLM_F_ECHO, NLM_F_EXCL, NLM_F_REPLACE } from '../socket.ts';
import { changePort, kinds } from './kinds.ts';
import type { Creation } from './kinds.ts';
import { BRIDGE_VLAN_PVID, BRIDGE_VLAN_UNTAGGED, findDevice, IFLA, IFLA_INET6_RA_MTU, INFO_DATA, INFO_KIND, INFO_SLAVE_DATA, linkMessage } from './links.ts';
import { namespaceById } from './message.ts';
import type { Handler, Query } from './message.ts';

const NAME_SIZE = 16;
const ALTNAME_SIZE = 128;
const LINK_NETNSID = IFLA.LINK_NETNSID;
/** IFF_* that a program can switch. */
const SETTABLE = 0x1 | 0x4 | 0x20 | 0x80 | 0x100 | 0x200 | 0x1000 | 0x2000 | 0x4000 | 0x8000;

function nameOf(a: Attributes): ByteString {
  const n = a.get(IFLA.IFNAME);
  if (!n) return '';
  if (n.text.length >= NAME_SIZE) refuse(ERANGE, 'Attribute failed policy validation', n.offset);
  return n.text;
}

/** The namespace that IFLA_NET_NS_PID, IFLA_NET_NS_FD or IFLA_TARGET_NETNSID names. */
function targetNamespace(q: Query, a: Attributes): NetNamespace | null {
  const pid = a.get(IFLA.NET_NS_PID);
  const fd = a.get(IFLA.NET_NS_FD);
  const id = a.get(IFLA.IF_NETNSID);
  let ns: NetNamespace | null = null;
  if (pid) ns = q.task.findNetns?.('pid', pid.u32) ?? refuse(ESRCH);
  else if (fd) ns = q.task.findNetns?.('fd', fd.u32) ?? refuse(EINVAL);
  else if (id) ns = namespaceById(q.ns, id.i32);
  if (ns && !q.task.capable(CAP_NET_ADMIN, ns.owner)) refuse(EPERM);
  return ns;
}

// ---- single properties

function setMtu(dev: NetDevice, mtu: number): void {
  if (mtu < dev.minMtu) refuse(EINVAL, 'mtu less than device minimum');
  if (dev.maxMtu > 0 && mtu > dev.maxMtu) refuse(EINVAL, 'mtu greater than device maximum');
  dev.setMtu(mtu);
}
export function setHardwareAddress(dev: NetDevice, mac: Uint8Array): void {
  if (dev.address.length === 0) refuse(EOPNOTSUPP);
  if (mac.length < dev.address.length) refuse(EINVAL);
  mac = mac.slice(0, dev.address.length);
  if (dev.type === ARPHRD_ETHER && (mac[0]! & 1 || mac.every((b) => b === 0))) refuse(EADDRNOTAVAIL);
  dev.setAddress(mac);
  dev.ns.ip4.neighbours.flush(dev, 'all');
  dev.ns.ip6.neighbours.flush(dev, 'all');
}

/** Properties that work the same before a device is known to anybody. */
function configure(dev: NetDevice, a: Attributes): void {
  const mtu = a.get(IFLA.MTU);
  if (mtu) setMtu(dev, mtu.u32);
  const mac = a.get(IFLA.ADDRESS);
  if (mac) setHardwareAddress(dev, mac.bytes);
  const broadcast = a.get(IFLA.BROADCAST);
  if (broadcast) dev.broadcast = broadcast.bytes.slice(0, dev.address.length);
  dev.queueLength = a.get(IFLA.TXQLEN)?.u32 ?? dev.queueLength;
  dev.group = a.get(IFLA.GROUP)?.u32 ?? dev.group;
  dev.linkMode = a.get(IFLA.LINKMODE)?.u8 ?? dev.linkMode;
  const alias = a.get(IFLA.IFALIAS);
  if (alias) dev.alias = alias.text;
}

/** ifi_flags with ifi_change. A change mask of 0 means that all flags are given. */
export function setFlags(dev: NetDevice, flags: number, change: number): void {
  if (flags === 0 && change === 0) return;
  const mask = (change === 0 ? 0xffffffff : change) & SETTABLE;
  const before = dev.flags;
  const shown = dev.shownFlags;
  // Promiscuous mode is counted, because sockets ask for it as well.
  if (mask & IFF_PROMISC && ((flags ^ dev.wantsPromiscuous) & IFF_PROMISC) !== 0) {
    dev.wantsPromiscuous = flags & IFF_PROMISC;
    dev.promiscuous(flags & IFF_PROMISC ? 1 : -1);
  }
  if (mask & IFF_ALLMULTI && ((flags ^ before) & IFF_ALLMULTI) !== 0) dev.allMulti += flags & IFF_ALLMULTI ? 1 : -1;
  const plain = mask & ~(IFF_UP | IFF_PROMISC);
  dev.flags = (dev.flags & ~plain) | (flags & plain);
  const changed = (dev.shownFlags ^ shown) & SETTABLE;
  if (mask & IFF_UP && ((flags ^ before) & IFF_UP) !== 0) dev.ns.setUp(dev, (flags & IFF_UP) !== 0, changed);
  else if (changed) {
    // The bridge does not care who listens.
    const quiet = !dev.up || (changed & ~(IFF_PROMISC | IFF_ALLMULTI)) === 0;
    dev.ns.announcer?.link(dev, false, changed, quiet ? 'device' : 'both');
  }
  if ((dev.flags ^ before) & IFF_NOARP) {
    dev.ns.ip4.neighbours.flush(dev, 'all');
    dev.ns.ip6.neighbours.flush(dev, 'all');
  }
}

export function setMaster(dev: NetDevice, index: number): void {
  if (index === (dev.master?.index ?? 0)) return;
  // The old master lets go first, whatever happens then.
  dev.master?.removePort(dev);
  if (index === 0) return;
  const to = dev.ns.devices.get(index) ?? refuse(EINVAL);
  if (!(to instanceof Bridge)) refuse(EOPNOTSUPP);
  if (dev instanceof Bridge) refuse(ELOOP, 'Can not enslave a bridge to a bridge');
  (to as Bridge).addPort(dev);
}

const IFLA_INET6_TOKEN = 7;
const IFLA_INET6_ADDR_GEN_MODE = 8;

function setInet6(dev: NetDevice, settings: Attribute): void {
  const a = settings.nested;
  if (!dev.inet6) refuse(EAFNOSUPPORT);
  const token = a.get(IFLA_INET6_TOKEN);
  const mode = a.get(IFLA_INET6_ADDR_GEN_MODE);
  for (const x of a.list) {
    if (x.type === IFLA_INET6_RA_MTU) refuse(EINVAL, 'IFLA_INET6_RA_MTU can not be set', x.offset);
    if (x.bytes.length < (x === token ? 16 : 1)) refuse(ERANGE, 'Attribute failed policy validation', x.offset);
    if (x !== token && x !== mode) refuse(EINVAL);
  }
  if (!token && !mode) refuse(EINVAL);
  const conf = dev.conf6;
  if (mode && (mode.u8 > 3 || (mode.u8 === 2 && conf.stable_secret === null))) refuse(EINVAL);
  const { announcer } = dev.ns;
  if (token) {
    if (dev.flags & IFF_LOOPBACK) refuse(EINVAL, 'ipv6: Device is loopback');
    if (dev.flags & IFF_NOARP) refuse(EINVAL, 'ipv6: Device does not do neighbour discovery');
    if (!dev.ns.ip6.routers.believes(dev)) refuse(EINVAL, 'ipv6: Router advertisement is disabled on device');
    if (conf.router_solicitations === 0) refuse(EINVAL, 'Router solicitation is disabled on device');
    dev.token6 = token.ip as Ip6;
  }
  // Unlike the setting in /proc, this waits for the next time that the device is switched on.
  if (mode) conf.addr_gen_mode = mode.u8;
  announcer?.settled(dev);
  if (!token) return;
  dev.ns.ip6.routers.autoconf.renumber(dev);
  dev.ns.ip6.routers.ask(dev);
  announcer?.inet6(dev);
}

function setFamilySettings(dev: NetDevice, a: Attributes): void {
  const inet = a.get(AF_INET)?.nested.get(1);
  if (inet) {
    // Each setting is an attribute of its own here, by its number.
    const keys = Object.keys(DEVCONF4) as (keyof typeof DEVCONF4)[];
    for (const s of inet.nested.list) for (const k of keys) if (DEVCONF4[k] === s.type) dev.conf4[k] = s.u32;
  }
  const inet6 = a.get(AF_INET6);
  if (inet6) setInet6(dev, inet6);
}
/** IPV4_DEVCONF_* that programs set this way. */
const DEVCONF4: Partial<Record<keyof DeviceConf4, number>> = {
  forwarding: 1, proxy_arp: 3, accept_redirects: 4, send_redirects: 6, rp_filter: 8, accept_source_route: 9, log_martians: 11, arp_filter: 13,
  arp_announce: 18, arp_ignore: 19, promote_secondaries: 20, arp_accept: 21, arp_notify: 22, accept_local: 23, src_valid_mark: 24, route_localnet: 26,
};

// ---- changing

/** What is only news while the device is up, even if nothing changes. */
const QUIET = [IFLA.IFALIAS, IFLA.GROUP, IFLA.LINKMODE];

/** Set the plain properties of a device that others know already. */
function edit(dev: NetDevice, a: Attributes): void {
  const { mtu, queueLength } = dev;
  configure(dev, a);
  if (dev.mtu !== mtu || (dev.up && a.has(IFLA.MTU))) dev.ns.deviceEdited(dev, 'size');
  for (const type of [IFLA.ADDRESS, IFLA.BROADCAST]) if (a.has(type)) dev.ns.deviceEdited(dev, 'address');
  if (dev.queueLength !== queueLength) dev.ns.deviceEdited(dev, 'size');
}

function change(q: Query, dev: NetDevice): void {
  const a = q.attributes;
  const ns = targetNamespace(q, a);
  const name = nameOf(a);
  if (ns && ns !== dev.ns) {
    if (dev.immovable) refuse(EINVAL, 'The interface netns is immutable');
    dev.ns.moveDevice(dev, ns, name || null);
  }
  edit(dev, a);
  if (name !== '' && name !== dev.name) dev.ns.rename(dev, name);
  const master = a.get(IFLA.MASTER);
  if (master) setMaster(dev, master.u32);
  setFlags(dev, q.head.getUint32(8, true), q.head.getUint32(12, true));
  const families = a.get(IFLA.AF_SPEC);
  if (families) setFamilySettings(dev, families.nested);
  const info = a.get(IFLA.LINKINFO)?.nested;
  const kindChanged = info !== undefined && changeKind(dev, info);
  if (kindChanged || QUIET.some((type) => a.has(type))) dev.ns.announcer?.settled(dev);
  if (a.has(IFLA.NUM_VF) || a.has(22)) refuse(EOPNOTSUPP);
}

/** Names alone change nothing, and `ip` calls the kind of a port "bridge_slave": what counts is the master it has. */
function changeKind(dev: NetDevice, info: Attributes): boolean {
  const data = info.get(INFO_DATA)?.nested;
  const portData = info.get(INFO_SLAVE_DATA)?.nested;
  if (portData) {
    const port = dev.master instanceof Bridge ? dev.master.ports.get(dev) : undefined;
    changePort(port ?? refuse(EOPNOTSUPP), portData);
  }
  if (data) {
    const apply = info.get(INFO_KIND)?.text === dev.kind ? kinds.get(dev.kind)?.change : undefined;
    (apply ?? refuse(EOPNOTSUPP))(dev, data);
  }
  return data !== undefined || portData !== undefined;
}

// ---- creating

const VETH_INFO_PEER = 1;
const IFINFOMSG = 16;

/** One device with all its properties. For a cable, `plug` is the end that exists already. */
function build(q: Query, a: Attributes, c: Creation, kind: string, index: number, plug: Veth | null): NetDevice {
  const dev = kinds.get(kind)!.create!(c);
  if (plug && dev instanceof Veth) {
    dev.peer = plug;
    plug.peer = dev;
  }
  dev.txQueues = a.get(IFLA.NUM_TX_QUEUES)?.u32 ?? 1;
  dev.rxQueues = a.get(IFLA.NUM_RX_QUEUES)?.u32 ?? 1;
  configure(dev, a);
  if (index < 0) refuse(EINVAL, 'ifindex can\'t be negative');
  c.ns.addDevice(dev, index);
  try {
    const master = a.get(IFLA.MASTER);
    if (master) setMaster(dev, master.u32);
    const families = a.get(IFLA.AF_SPEC);
    if (families) setFamilySettings(dev, families.nested);
  } catch (e) {
    c.ns.removeDevice(dev);
    throw e;
  }
  return dev;
}

function create(q: Query): NetDevice {
  const a = q.attributes;
  const info = a.get(IFLA.LINKINFO)?.nested;
  const kind = info?.get(INFO_KIND)?.text;
  if (kind === undefined) return refuse(EOPNOTSUPP, 'Unknown device type');
  const maker = kinds.get(kind);
  if (!maker?.create) return refuse(EOPNOTSUPP, 'Unknown device type');
  const data = info!.get(INFO_DATA)?.nested ?? null;
  const ns = targetNamespace(q, a) ?? q.ns;
  const linkId = a.get(LINK_NETNSID);
  const linkNs = linkId ? namespaceById(q.ns, linkId.i32) : q.ns;
  const linkIndex = kind === 'veth' ? undefined : a.get(IFLA.LINK)?.u32;
  const link = linkIndex ? (linkNs.devices.get(linkIndex) ?? refuse(ENODEV)) : null;
  const name = nameOf(a);
  if (name !== '' && !name.includes('%') && ns.byName(name)) refuse(EEXIST);
  let plug: Veth | null = null;
  if (kind === 'veth') plug = createPeer(q, data, ns);
  try {
    const dev = build(q, a, { ns, linkNs, name, data, link }, kind, q.head.getInt32(4, true), plug);
    setFlags(dev, q.head.getUint32(8, true), q.head.getUint32(12, true));
    return dev;
  } catch (e) {
    if (plug) {
      if (plug.peer) plug.peer.peer = null;
      plug.peer = null;
      plug.ns.removeDevice(plug);
    }
    throw e;
  }
}

/** The other end of a cable is described inside of the settings, like a request of its own. */
function createPeer(q: Query, data: Attributes | null, home: NetNamespace): Veth {
  const inner = data?.get(VETH_INFO_PEER);
  let a = new Attributes(new Uint8Array(0));
  let index = 0;
  let flags = 0;
  let mask = 0;
  if (inner) {
    if (inner.bytes.length < IFINFOMSG) refuse(EINVAL);
    const head = new DataView(inner.bytes.buffer, inner.bytes.byteOffset);
    index = head.getInt32(4, true);
    flags = head.getUint32(8, true);
    mask = head.getUint32(12, true);
    a = new Attributes(inner.bytes.subarray(IFINFOMSG), inner.offset + 4 + IFINFOMSG);
  }
  const ns = targetNamespace(q, a) ?? home;
  const name = nameOf(a);
  if (name !== '' && !name.includes('%') && ns.byName(name)) refuse(EEXIST);
  const peer = build(q, a, { ns, linkNs: q.ns, name, data: null, link: null }, 'veth', index, null) as Veth;
  setFlags(peer, flags, mask);
  return peer;
}

// ---- handlers

export const newLink: Handler = {
  header: 16,
  run(q): Answer {
    q.needHeader();
    q.admin();
    nameOf(q.attributes);
    const dev = findDevice(q);
    if (dev) {
      if (q.has(NLM_F_EXCL)) refuse(EEXIST);
      if (q.has(NLM_F_REPLACE)) refuse(EOPNOTSUPP);
      change(q, dev);
      return;
    }
    if (!q.has(NLM_F_CREATE)) {
      const group = q.attributes.get(IFLA.GROUP);
      if (q.head.getInt32(4, true) !== 0 || !group) refuse(ENODEV);
      for (const d of [...q.ns.devices.values()]) if (d.group === group.u32) change(q, d);
      return;
    }
    const made = create(q);
    return q.has(NLM_F_ECHO) ? [linkMessage(made)] : undefined;
  },
};

export const setLink: Handler = {
  header: 16,
  run(q): Answer {
    q.needHeader();
    q.admin();
    if (q.family === AF_BRIDGE) return bridgeEdit(q, false);
    if (q.head.getInt32(4, true) === 0 && !q.attributes.has(IFLA.IFNAME) && !q.attributes.has(IFLA.ALT_IFNAME)) refuse(EINVAL);
    change(q, findDevice(q) ?? refuse(ENODEV));
  },
};

export const delLink: Handler = {
  header: 16,
  run(q): Answer {
    q.needHeader();
    q.admin();
    if (q.family === AF_BRIDGE) return bridgeEdit(q, true);
    const other = q.attributes.get(IFLA.IF_NETNSID);
    const ns = other ? namespaceById(q.ns, other.i32) : q.ns;
    const group = q.attributes.get(IFLA.GROUP);
    const dev = findDevice(q, ns);
    const doomed = dev ? [dev] : group && q.head.getInt32(4, true) === 0 ? [...ns.devices.values()].filter((d) => d.group === group.u32) : [];
    if (doomed.length === 0) refuse(q.head.getInt32(4, true) > 0 || q.attributes.has(IFLA.IFNAME) || group ? ENODEV : EINVAL);
    if (doomed.some((d) => d === ns.lo || d.kind === '')) refuse(EOPNOTSUPP);
    for (const d of doomed) ns.removeDevice(d);
  },
};

const IFLA_BRIDGE_FLAGS = 0;
const IFLA_BRIDGE_VLAN_INFO = 2;
const VLAN_RANGE_BEGIN = 8;
const VLAN_RANGE_END = 16;

/** `bridge link set` and `bridge vlan add` or `del`. */
function bridgeEdit(q: Query, remove: boolean): Answer {
  const dev = findDevice(q) ?? refuse(ENODEV);
  const bridge = dev.master instanceof Bridge ? dev.master : dev instanceof Bridge ? dev : null;
  if (!bridge) return refuse(EOPNOTSUPP);
  const port = bridge.ports.get(dev);
  const settings = q.attributes.get(IFLA.PROTINFO);
  if (settings && !remove) {
    if (!port) refuse(EINVAL);
    // Old programs send the state alone, as a single byte.
    if (settings.bytes.length === 1) port.state = settings.u8;
    else changePort(port, settings.nested);
  }
  const spec = q.attributes.get(IFLA.AF_SPEC)?.nested;
  let begin = 0;
  for (const a of spec?.list ?? []) {
    if (a.type === IFLA_BRIDGE_FLAGS || a.type !== IFLA_BRIDGE_VLAN_INFO) continue;
    const flags = a.u16;
    const id = a.bytes[2]! | (a.bytes[3]! << 8);
    const vlans = port ? port.vlans : bridge.vlans;
    if (flags & VLAN_RANGE_BEGIN) {
      begin = id;
      continue;
    }
    for (let v = flags & VLAN_RANGE_END ? begin : id; v <= id; v++) {
      if (remove) vlans.delete(v);
      else bridge.setVlan(vlans, v, (flags & BRIDGE_VLAN_PVID) !== 0, (flags & BRIDGE_VLAN_UNTAGGED) !== 0);
    }
  }
  q.ns.announcer?.link(dev, false, 0);
}

/** RTM_NEWLINKPROP and RTM_DELLINKPROP: alternative names. */
export const linkProperty = (remove: boolean): Handler => ({
  header: 16,
  run(q): Answer {
    q.needHeader();
    q.admin();
    const dev = findDevice(q) ?? refuse(ENODEV);
    for (const a of q.attributes.get(IFLA.PROP_LIST)?.nested.list ?? []) {
      if (a.type !== IFLA.ALT_IFNAME) continue;
      const name = a.text;
      if (name === '' || name.length >= ALTNAME_SIZE) refuse(EINVAL);
      if (remove) {
        const at = dev.altNames.indexOf(name);
        if (at < 0) refuse(ENOENT);
        dev.altNames.splice(at, 1);
      } else {
        if (q.ns.byName(name)) refuse(EEXIST);
        dev.altNames.push(name);
      }
    }
    q.ns.announcer?.settled(dev);
  },
});
