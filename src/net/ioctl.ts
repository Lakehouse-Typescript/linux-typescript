/** The old interface for network settings, as used by ifconfig and route. See netdevice(7), rtnetlink's older sibling, and arp(7). */
import type { TaskContext } from '../kernel/context.ts';
import { CAP_NET_ADMIN } from '../kernel/cred.ts';
import {
  EADDRNOTAVAIL, EBUSY, EEXIST, EINVAL, ENODEV, ENOENT, ENOPKG, ENXIO, EOPNOTSUPP, EPERM, ESRCH, fail,
} from '../kernel/errno.ts';
import type { Task } from '../kernel/task.ts';
import { openNamespace } from '../fs/nsfs.ts';
import { fromBytes, toBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { StructWriter } from '../lib/struct.ts';
import { isAny, network, readIp4, readIp6, writeIp } from './addr.ts';
import type { Ip, Ip4 } from './addr.ts';
import { makeAddress } from './addresses.ts';
import { Bridge } from './bridge.ts';
import { AF_INET, AF_INET6, AF_UNSPEC, ARPHRD_ETHER, IFF_NOARP, IFF_UP } from './constants.ts';
import type { Address, NetDevice } from './device.ts';
import { Veth, Vlan } from './device.ts';
import {
  makeRoute, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTN_LOCAL, RTN_UNICAST, RTN_UNREACHABLE, RTPROT_BOOT,
} from './fib.ts';
import type { Hop, Route } from './fib.ts';
import type { NetNamespace } from './namespace.ts';
import { NUD_NOARP, NUD_PERMANENT, NUD_STALE, NUD_VALID } from './neighbour.ts';
import type { Socket } from './socket.ts';
import { asRefusal } from './netlink/socket.ts';
import { setFlags, setHardwareAddress, setMaster } from './netlink/route/link-edit.ts';
import { prepare } from './netlink/route/routes.ts';

const SIOCADDRT = 0x890b;
const SIOCDELRT = 0x890c;
const SIOCGIFNAME = 0x8910;
const SIOCGIFCONF = 0x8912;
const SIOCSIFPFLAGS = 0x8934;
const SIOCGIFPFLAGS = 0x8935;
/** First of 16 numbers that every driver uses as it likes. */
const SIOCDEVPRIVATE = 0x89f0;
const SIOCGIFFLAGS = 0x8913;
const SIOCSIFFLAGS = 0x8914;
const SIOCGIFADDR = 0x8915;
const SIOCSIFADDR = 0x8916;
const SIOCGIFDSTADDR = 0x8917;
const SIOCSIFDSTADDR = 0x8918;
const SIOCGIFBRDADDR = 0x8919;
const SIOCSIFBRDADDR = 0x891a;
const SIOCGIFNETMASK = 0x891b;
const SIOCSIFNETMASK = 0x891c;
const SIOCGIFMETRIC = 0x891d;
const SIOCSIFMETRIC = 0x891e;
const SIOCGIFMTU = 0x8921;
const SIOCSIFMTU = 0x8922;
const SIOCSIFNAME = 0x8923;
const SIOCSIFHWADDR = 0x8924;
const SIOCGIFHWADDR = 0x8927;
const SIOCGIFSLAVE = 0x8929;
const SIOCADDMULTI = 0x8931;
const SIOCDELMULTI = 0x8932;
const SIOCGIFINDEX = 0x8933;
const SIOCDIFADDR = 0x8936;
const SIOCSIFHWBROADCAST = 0x8937;
const SIOCGIFBR = 0x8940;
const SIOCSIFBR = 0x8941;
const SIOCGIFTXQLEN = 0x8942;
const SIOCSIFTXQLEN = 0x8943;
const SIOCETHTOOL = 0x8946;
const SIOCGSKNS = 0x894c;
const SIOCDARP = 0x8953;
const SIOCGARP = 0x8954;
const SIOCSARP = 0x8955;
const SIOCGIFMAP = 0x8970;
const SIOCGIFVLAN = 0x8982;
const SIOCSIFVLAN = 0x8983;
const SIOCBRADDBR = 0x89a0;
const SIOCBRDELBR = 0x89a1;
const SIOCBRADDIF = 0x89a2;
const SIOCBRDELIF = 0x89a3;

/** struct ifreq: a name and a union. */
const IFNAMSIZ = 16;
const IFREQ = 40;

function admin(task: TaskContext, ns: NetNamespace): void {
  if (!task.capable(CAP_NET_ADMIN, ns.owner)) fail(EPERM);
}

/** Requests that sockets of every family answer. Returns null for those that it does not know. */
export function deviceIoctl(task: TaskContext, s: Socket, request: number, arg: number): number | null {
  if ((request & 0xff00) !== 0x8900) return null;
  try {
    return general(task, s.ns, request, arg) ?? (s.family === AF_INET ? inet(task, s.ns, request, arg) : s.family === AF_INET6 ? inet6(task, s.ns, request, arg) : null);
  } catch (e) {
    return -asRefusal(e).errno;
  }
}

/** A descriptor for a network namespace, for its administrators only. */
export function namespaceFile(task: TaskContext, ns: NetNamespace): number {
  admin(task, ns);
  return openNamespace(task as Task, { kind: 'net', ns });
}

function readName(task: TaskContext, at: number): ByteString {
  const b = task.mem.read(at, IFNAMSIZ);
  const end = b.indexOf(0);
  return fromBytes(b, 0, end < 0 ? IFNAMSIZ - 1 : end);
}
function putName(task: TaskContext, at: number, name: ByteString): void {
  const b = new Uint8Array(IFNAMSIZ);
  b.set(toBytes(name));
  task.mem.write(at, b);
}
/** "eth0:1" is a label of an address of eth0. */
const plain = (name: ByteString): ByteString => (name.includes(':') ? name.slice(0, name.indexOf(':')) : name);

function general(task: TaskContext, ns: NetNamespace, request: number, arg: number): number | null {
  const { mem } = task;
  if (request === SIOCSIFPFLAGS || request === SIOCGIFPFLAGS) return fail(EINVAL);
  if (request >= SIOCDEVPRIVATE && request < SIOCDEVPRIVATE + 16) return fail(EOPNOTSUPP);
  if (request === SIOCGSKNS) return namespaceFile(task, ns);
  if (request === SIOCGIFCONF) return interfaces(task, ns, arg);
  if (request === SIOCGIFNAME) {
    putName(task, arg, (ns.devices.get(mem.readI32(arg + IFNAMSIZ)) ?? fail(ENODEV)).name);
    return 0;
  }
  if (request === SIOCGIFBR || request === SIOCSIFBR) return fail(EOPNOTSUPP);
  if (request === SIOCBRADDBR || request === SIOCBRDELBR) return bridges(task, ns, request, arg);
  if (request === SIOCGIFVLAN || request === SIOCSIFVLAN) return vlans(task, ns, arg);
  if (!DEVICE_REQUESTS.has(request)) return null;
  const name = readName(task, arg);
  const dev = ns.byName(plain(name)) ?? fail(ENODEV);
  const at = arg + IFNAMSIZ;
  if (!READING.has(request)) admin(task, ns);
  switch (request) {
    case SIOCGIFFLAGS: mem.writeU16(at, dev.shownFlags & 0xffff); break;
    case SIOCSIFFLAGS: {
      const flags = mem.readU16(at);
      if (name.includes(':') && !(flags & IFF_UP)) {
        // Switching off an alias takes its address away.
        ns.addresses.remove(dev, dev.addresses4.find((a) => a.label === name) ?? fail(EADDRNOTAVAIL));
        break;
      }
      setFlags(dev, flags, 0xffff);
      break;
    }
    case SIOCGIFMETRIC: mem.writeU32(at, 0); break;
    case SIOCSIFMETRIC: return fail(EOPNOTSUPP);
    case SIOCGIFMTU: mem.writeU32(at, dev.mtu); break;
    case SIOCSIFMTU:
      dev.setMtu(mem.readI32(at));
      dev.ns.deviceEdited(dev, 'size');
      break;
    case SIOCSIFNAME: ns.rename(dev, readName(task, at)); break;
    case SIOCGIFHWADDR: {
      const b = new Uint8Array(16);
      b.set([dev.type & 255, dev.type >> 8]);
      b.set(dev.address.subarray(0, 14), 2);
      mem.write(at, b);
      break;
    }
    case SIOCSIFHWADDR:
      if (mem.readU16(at) !== dev.type) fail(EINVAL);
      setHardwareAddress(dev, mem.read(at + 2, 14).slice());
      dev.ns.deviceEdited(dev, 'address');
      break;
    case SIOCSIFHWBROADCAST:
      if (mem.readU16(at) !== dev.type) fail(EINVAL);
      dev.broadcast = mem.read(at + 2, dev.address.length).slice();
      dev.ns.deviceEdited(dev, 'address');
      break;
    case SIOCGIFSLAVE: return fail(EINVAL);
    case SIOCGIFINDEX: mem.writeU32(at, dev.index); break;
    case SIOCGIFTXQLEN: mem.writeU32(at, dev.queueLength); break;
    case SIOCSIFTXQLEN: {
      const n = mem.readI32(at);
      if (n < 0) fail(EINVAL);
      dev.queueLength = n;
      dev.ns.deviceEdited(dev, 'size');
      break;
    }
    case SIOCGIFMAP: mem.zero(at, 24); break;
    case SIOCADDMULTI:
    case SIOCDELMULTI: {
      if (mem.readU16(at) !== AF_UNSPEC) fail(EINVAL);
      const mac = mem.read(at + 2, 6).slice();
      // However often a program adds an address, it is there once, and removed at once.
      const key = fromBytes(mac);
      if (request === SIOCDELMULTI) {
        if (!dev.staticMacs.delete(key)) fail(ENOENT);
        dev.leaveMac(mac);
      } else if (!dev.staticMacs.has(key)) {
        dev.staticMacs.add(key);
        dev.joinMac(mac);
      }
      break;
    }
    case SIOCBRADDIF:
    case SIOCBRDELIF: {
      if (!(dev instanceof Bridge)) fail(EOPNOTSUPP);
      const port = ns.devices.get(mem.readI32(at)) ?? fail(EINVAL);
      if (request === SIOCBRADDIF && port.master) fail(EBUSY);
      if (request === SIOCBRDELIF && port.master !== dev) fail(EINVAL);
      setMaster(port, request === SIOCBRADDIF ? dev.index : 0);
      break;
    }
    case SIOCETHTOOL: return ethtool(task, dev, mem.readU64(at));
  }
  return 0;
}
const READING = new Set([SIOCGIFFLAGS, SIOCGIFMETRIC, SIOCGIFMTU, SIOCGIFHWADDR, SIOCGIFSLAVE, SIOCGIFINDEX, SIOCGIFTXQLEN, SIOCGIFMAP, SIOCETHTOOL]);
const DEVICE_REQUESTS = new Set([
  ...READING, SIOCSIFFLAGS, SIOCSIFMETRIC, SIOCSIFMTU, SIOCSIFNAME, SIOCSIFHWADDR, SIOCSIFHWBROADCAST, SIOCSIFTXQLEN, SIOCADDMULTI, SIOCDELMULTI,
  SIOCBRADDIF, SIOCBRDELIF,
]);

/** SIOCGIFCONF: every device that has an IPv4 address, one entry per address. */
function interfaces(task: TaskContext, ns: NetNamespace, arg: number): number {
  const { mem } = task;
  const room = mem.readI32(arg);
  const buf = mem.readU64(arg + 8);
  if (room < 0) fail(EINVAL);
  let used = 0;
  for (const dev of [...ns.devices.values()].sort((a, b) => a.index - b.index)) {
    for (const a of dev.addresses4) {
      if (buf !== 0) {
        if (used + IFREQ > room) break;
        const b = new Uint8Array(IFREQ);
        b.set(toBytes(a.label.slice(0, IFNAMSIZ - 1)));
        b[IFNAMSIZ] = AF_INET;
        writeIp(b, IFNAMSIZ + 4, a.ip);
        mem.write(buf + used, b);
      }
      used += IFREQ;
    }
  }
  mem.writeU32(arg, used);
  return 0;
}

function bridges(task: TaskContext, ns: NetNamespace, request: number, arg: number): number {
  admin(task, ns);
  const name = readName(task, arg);
  if (request === SIOCBRADDBR) {
    if (ns.byName(name)) fail(EEXIST);
    ns.addDevice(new Bridge(ns, name));
    return 0;
  }
  const dev = ns.byName(name) ?? fail(ENXIO);
  if (!(dev instanceof Bridge)) fail(EPERM);
  if (dev.up) fail(EBUSY);
  ns.removeDevice(dev);
  return 0;
}

/** `vconfig`, struct vlan_ioctl_args. */
function vlans(task: TaskContext, ns: NetNamespace, arg: number): number {
  const { mem } = task;
  const command = mem.readU32(arg);
  const nameAt = arg + 4;
  const b = mem.read(nameAt, 24);
  const end = b.indexOf(0);
  const dev = ns.byName(fromBytes(b, 0, end < 0 ? 24 : end));
  const value = arg + 28;
  switch (command) {
    case 0: {
      admin(task, ns);
      const id = mem.readI32(value);
      if (!dev) return fail(ENODEV);
      if (id < 0 || id > 4094) fail(EINVAL);
      const name = `${dev.name}.${id}`;
      if (ns.byName(name)) fail(EEXIST);
      ns.addDevice(new Vlan(ns, name, dev, id));
      return 0;
    }
    case 1:
      admin(task, ns);
      if (!(dev instanceof Vlan)) return fail(dev ? EINVAL : ENODEV);
      ns.removeDevice(dev);
      return 0;
    case 2: case 3: case 6: case 7: return 0;
    case 8: {
      if (!(dev instanceof Vlan)) return fail(dev ? EINVAL : ENODEV);
      const out = new Uint8Array(24);
      out.set(toBytes(dev.lower.name));
      mem.write(value, out);
      return 0;
    }
    case 9:
      if (!(dev instanceof Vlan)) return fail(dev ? EINVAL : ENODEV);
      mem.writeU32(value, dev.id);
      return 0;
    default: return fail(ENOPKG);
  }
}

// ---- a little of ethtool(8): there is no hardware behind the devices

const ETHTOOL = {
  GDRVINFO: 3, GLINK: 0xa, GRXCSUM: 0x14, SRXCSUM: 0x15, GTXCSUM: 0x16, STXCSUM: 0x17, GSG: 0x18, SSG: 0x19, GSTRINGS: 0x1b, GSTATS: 0x1d,
  GTSO: 0x1e, STSO: 0x1f, GUFO: 0x21, GGSO: 0x23, SGSO: 0x24, GGRO: 0x2b, SGRO: 0x2c, GSSET_INFO: 0x37,
} as const;
const ETH_SS_STATS = 1;
const PEER_INDEX = 'peer_ifindex';

function ethtool(task: TaskContext, dev: NetDevice, at: number): number {
  const { mem } = task;
  const peer = dev instanceof Veth ? dev.peer : null;
  switch (mem.readU32(at)) {
    case ETHTOOL.GDRVINFO: {
      const w = new Uint8Array(192);
      w.set(toBytes(dev.kind || dev.name));
      w.set(toBytes(dev instanceof Veth ? '1.0' : dev instanceof Bridge ? '2.3' : ''), 32);
      w.set(toBytes('N/A'), 64);
      mem.write(at + 4, w);
      return 0;
    }
    case ETHTOOL.GLINK: mem.writeU32(at + 4, dev.carrier ? 1 : 0); return 0;
    case ETHTOOL.GRXCSUM: case ETHTOOL.GTXCSUM: case ETHTOOL.GSG: case ETHTOOL.GTSO: case ETHTOOL.GGSO: case ETHTOOL.GGRO:
      mem.writeU32(at + 4, dev.offloads ? 1 : 0);
      return 0;
    case ETHTOOL.GUFO: mem.writeU32(at + 4, 0); return 0;
    case ETHTOOL.SRXCSUM: case ETHTOOL.STXCSUM: case ETHTOOL.SSG: case ETHTOOL.STSO: case ETHTOOL.SGSO: case ETHTOOL.SGRO:
      // Whether work is saved between two devices of the same kernel is nobody's business.
      admin(task, dev.ns);
      return 0;
    case ETHTOOL.GSSET_INFO: {
      if (!peer || !(mem.readU64(at + 8) & (1 << ETH_SS_STATS))) return fail(EOPNOTSUPP);
      mem.writeU64(at + 8, 1 << ETH_SS_STATS);
      mem.writeU32(at + 16, 1);
      return 0;
    }
    case ETHTOOL.GSTRINGS: {
      if (!peer || mem.readU32(at + 4) !== ETH_SS_STATS) return fail(EOPNOTSUPP);
      const name = new Uint8Array(32);
      name.set(toBytes(PEER_INDEX));
      mem.writeU32(at + 8, 1);
      mem.write(at + 12, name);
      return 0;
    }
    case ETHTOOL.GSTATS:
      if (!peer) return fail(EOPNOTSUPP);
      mem.writeU32(at + 4, 1);
      mem.writeU64(at + 8, peer.index);
      return 0;
    default: return fail(EOPNOTSUPP);
  }
}

// ---- IPv4 addresses, routes and the ARP cache

const INET_READING = new Set([SIOCGIFADDR, SIOCGIFDSTADDR, SIOCGIFBRDADDR, SIOCGIFNETMASK]);
const INET_REQUESTS = new Set([...INET_READING, SIOCSIFADDR, SIOCSIFDSTADDR, SIOCSIFBRDADDR, SIOCSIFNETMASK]);
const maskOf = (prefix: number): Ip4 => (prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0);
/** Networks of the time before netmasks. */
const classPrefix = (ip: Ip4): number => (ip === 0 ? 0 : ip >>> 31 === 0 ? 8 : ip >>> 30 === 2 ? 16 : ip >>> 29 === 6 ? 24 : 32);

function prefixOf(mask: Ip4): number {
  const n = Math.clz32(~mask);
  return maskOf(n) === mask ? n : fail(EINVAL);
}

function inet(task: TaskContext, ns: NetNamespace, request: number, arg: number): number | null {
  if (request === SIOCADDRT || request === SIOCDELRT) return editRoute(task, ns, request === SIOCADDRT, arg);
  if (request === SIOCDARP || request === SIOCGARP || request === SIOCSARP) return arp(task, ns, request, arg);
  if (!INET_REQUESTS.has(request)) return null;
  const { mem } = task;
  const name = readName(task, arg);
  const dev = ns.byName(plain(name)) ?? fail(ENODEV);
  const at = arg + IFNAMSIZ;
  let a = dev.addresses4.find((x) => x.label === name);
  if (INET_READING.has(request)) {
    if (!a) return fail(EADDRNOTAVAIL);
    const ip = request === SIOCGIFADDR ? a.ip : request === SIOCGIFDSTADDR ? a.peer : request === SIOCGIFBRDADDR ? (a.broadcast ?? 0) : maskOf(a.prefix);
    const b = new Uint8Array(16);
    b[0] = AF_INET;
    writeIp(b, 4, ip);
    mem.write(at, b);
    return 0;
  }
  admin(task, ns);
  const given = mem.read(at, 16);
  if (request !== SIOCSIFNETMASK && given[0] !== AF_INET) fail(EINVAL);
  const ip = readIp4(given, 4);
  if (request === SIOCSIFADDR) {
    if (a) ns.addresses.remove(dev, a);
    if (ip === 0) return 0;
    const prefix = classPrefix(ip);
    a = makeAddress(ns, ip, prefix, { label: name, broadcast: prefix < 31 ? (ip | ~maskOf(prefix)) >>> 0 : null, scope: ip >>> 24 === 127 ? RT_SCOPE_HOST : RT_SCOPE_UNIVERSE });
    ns.addresses.add4(dev, a);
    return 0;
  }
  if (!a) return fail(EADDRNOTAVAIL);
  const change: Partial<Address> = {};
  if (request === SIOCSIFNETMASK) {
    change.prefix = prefixOf(ip);
    // The broadcast address follows the mask, unless someone chose another one.
    if (a.broadcast === ((a.ip as Ip4) | ~maskOf(a.prefix)) >>> 0 && change.prefix < 31) change.broadcast = ((a.ip as Ip4) | ~ip) >>> 0;
  } else if (request === SIOCSIFBRDADDR) change.broadcast = ip;
  else {
    change.peer = ip;
    change.prefix = a.peer === a.ip ? a.prefix : a.prefix;
  }
  // Routes depend on all of it, so take the address out and put it back.
  ns.addresses.remove(dev, a);
  ns.addresses.add4(dev, { ...a, ...change });
  return 0;
}

const RTF_UP = 1;
const RTF_GATEWAY = 2;
const RTF_HOST = 4;
const RTF_MSS = 0x40;
const RTF_WINDOW = 0x80;
const RTF_IRTT = 0x100;
const RTF_REJECT = 0x200;

/** struct rtentry, see linux/route.h. */
function editRoute(task: TaskContext, ns: NetNamespace, add: boolean, arg: number): number {
  admin(task, ns);
  const { mem } = task;
  const b = mem.read(arg, 120).slice();
  const dv = new DataView(b.buffer);
  const flags = dv.getUint16(56, true);
  const metric = dv.getInt16(80, true);
  const name = dv.getBigUint64(88, true);
  if (b[8] !== AF_INET) fail(EINVAL);
  const dst = readIp4(b, 12);
  const gateway = flags & RTF_GATEWAY && (b[24] !== AF_INET || readIp4(b, 28) === 0) ? fail(EINVAL) : readIp4(b, 28);
  const mask = flags & RTF_HOST ? 0xffffffff : readIp4(b, 44);
  if (!(flags & RTF_HOST) && b[40] !== AF_INET && b[40] !== 0 && mask !== 0) fail(EINVAL);
  const prefix = prefixOf(mask);
  if (network(dst, prefix) !== dst) fail(EINVAL);
  const metrics = new Map<number, number>();
  if (flags & RTF_MSS) metrics.set(8, Math.max(1, dv.getUint32(96, true) - 40));
  if (flags & RTF_WINDOW) metrics.set(3, dv.getUint32(104, true));
  if (flags & RTF_IRTT) metrics.set(4, dv.getUint16(112, true) << 3);
  let dev: NetDevice | null = null;
  let prefsrc: Ip | null = null;
  if (name !== 0n) {
    const label = mem.readString(Number(name), IFNAMSIZ);
    dev = ns.byName(plain(label)) ?? fail(ENODEV);
    if (label.includes(':')) prefsrc = (dev.addresses4.find((a) => a.label === label) ?? fail(ENODEV)).ip;
  }
  const reject = (flags & RTF_REJECT) !== 0;
  const hops: Hop[] | null = reject || (!(flags & RTF_GATEWAY) && !dev) ? null : [{ dev, gateway: flags & RTF_GATEWAY ? gateway : null, weight: 1, flags: 0 }];
  let type = reject ? RTN_UNREACHABLE : RTN_UNICAST;
  let scope = reject ? RT_SCOPE_HOST : flags & RTF_GATEWAY ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
  if (!reject && flags & RTF_GATEWAY && ns.routes.isLocal(gateway)) scope = RT_SCOPE_LINK;
  if (type === RTN_UNICAST && dev === ns.lo && add && flags & RTF_HOST && ns.routes.isLocal(dst)) [type, scope] = [RTN_LOCAL, RT_SCOPE_HOST];
  const r = makeRoute(dst, prefix, RT_TABLE_MAIN, type, {
    protocol: RTPROT_BOOT, scope, priority: metric > 0 ? metric - 1 : 0, prefsrc, metrics: metrics.size > 0 ? metrics : null, hops: hops ?? [],
  });
  const fib = ns.routes.fib(AF_INET);
  if (add) {
    // The flag is documented as "route usable". Everything that is added is.
    if (!(flags & RTF_UP) && !reject && !hops) fail(EINVAL);
    prepare(ns, r, hops);
    fib.add(r, { create: true, exclusive: true, replace: false, append: false });
    ns.routes.changed();
    ns.announcer?.route(r, false);
    return 0;
  }
  dropRoute(ns, AF_INET, (o) => o.prefix === prefix && (metric <= 0 || o.priority === metric - 1) && (reject || o.type !== RTN_UNREACHABLE || !hops)
    && (!(flags & RTF_GATEWAY) || o.hops[0]?.gateway === gateway) && (!dev || o.hops[0]?.dev === dev), dst, prefix);
  return 0;
}
function dropRoute(ns: NetNamespace, family: number, fits: (r: Route) => boolean, dst: Ip, prefix: number): void {
  const table = ns.routes.fib(family).table(RT_TABLE_MAIN);
  const r = table.same(dst, prefix).find(fits) ?? fail(ESRCH);
  table.remove(r);
  ns.routes.changed();
  ns.announcer?.route(r, true);
}

const ATF_COM = 2;
const ATF_PERM = 4;
const ATF_PUBL = 8;
const ATF_NETMASK = 0x20;

/** struct arpreq: protocol address, hardware address, flags, netmask, device. See arp(7). */
function arp(task: TaskContext, ns: NetNamespace, request: number, arg: number): number {
  const { mem } = task;
  if (request !== SIOCGARP) admin(task, ns);
  const b = mem.read(arg, 68).slice();
  const dv = new DataView(b.buffer);
  if (b[0] !== AF_INET) fail(EINVAL);
  const ip = readIp4(b, 4);
  const flags = dv.getInt32(32, true);
  if (!(flags & ATF_PUBL) && flags & (ATF_NETMASK | 0x40)) fail(EINVAL);
  const end = b.indexOf(0, 52);
  const name = fromBytes(b, 52, end < 0 ? 68 : end);
  let dev = name === '' ? null : (ns.byName(name) ?? fail(ENODEV));
  const table = ns.ip4.neighbours;
  if (request === SIOCGARP) {
    if (!dev) fail(ENODEV);
    const n = table.find(dev!, ip);
    const state = n?.current() ?? 0;
    if (!n || state & NUD_NOARP) return fail(ENXIO);
    const out = new StructWriter(36);
    out.u16(AF_INET).u16(0).raw(b.subarray(4, 16)).u16(dev!.type).raw(n.mac ?? new Uint8Array(6)).at(32).u32((state & NUD_VALID ? ATF_COM : 0) | (state & NUD_PERMANENT ? ATF_PERM : 0));
    mem.write(arg, out.bytes);
    mem.writeU32(arg + 40, 0xffffffff);
    const label = new Uint8Array(16);
    label.set(toBytes(dev!.name));
    mem.write(arg + 52, label);
    return 0;
  }
  if (flags & ATF_PUBL) {
    const mask = readIp4(b, 40);
    if (mask !== 0 && mask !== 0xffffffff) fail(EINVAL);
    dev ??= routeDevice(ns, ip);
    const at = table.proxies.findIndex((p) => p.dev === dev && p.ip === ip);
    if (request === SIOCDARP) {
      if (at < 0) fail(ENXIO);
      table.proxies.splice(at, 1);
    } else if (at < 0) table.proxies.push({ dev, ip, flags: 0 });
    return 0;
  }
  dev ??= routeDevice(ns, ip);
  if (request === SIOCDARP) {
    const n = table.find(dev, ip);
    if (!n || !(n.current() & ~NUD_NOARP)) return fail(ENXIO);
    table.remove(n);
    return 0;
  }
  if (!(flags & ATF_COM)) fail(EINVAL);
  if (dv.getUint16(16, true) !== dev.type) fail(EINVAL);
  if (dev.flags & IFF_NOARP && dev.type !== ARPHRD_ETHER) fail(EINVAL);
  const n = table.get(dev, ip);
  n.learn(b.slice(18, 18 + dev.address.length), flags & ATF_PERM ? NUD_PERMANENT : NUD_STALE);
  ns.neighbourChanged(n, false);
  return 0;
}
/** The device behind which an address is. */
function routeDevice(ns: NetNamespace, ip: Ip): NetDevice {
  const r = ns.routes.lookup({ dst: ip, src: null, oif: 0, iif: 0, tos: 0, mark: 0, uid: 0, protocol: 0, sport: 0, dport: 0, minScope: RT_SCOPE_LINK });
  if (typeof r === 'number') return fail(-r);
  return r.hops[0]?.dev ?? fail(EINVAL);
}

// ---- IPv6: struct in6_ifreq and struct in6_rtmsg

function inet6(task: TaskContext, ns: NetNamespace, request: number, arg: number): number | null {
  const { mem } = task;
  if (request === SIOCSIFADDR || request === SIOCDIFADDR) {
    admin(task, ns);
    const ip = readIp6(mem.read(arg, 16), 0);
    const prefix = mem.readU32(arg + 16);
    const dev = ns.devices.get(mem.readI32(arg + 20)) ?? fail(ENODEV);
    if (prefix > 128) fail(EINVAL);
    if (request === SIOCSIFADDR) ns.addresses.add6(dev, makeAddress(ns, ip, prefix));
    else ns.addresses.remove(dev, dev.addresses6.find((a) => a.ip === ip && a.prefix === prefix) ?? fail(EADDRNOTAVAIL));
    return 0;
  }
  if (request !== SIOCADDRT && request !== SIOCDELRT) return null;
  admin(task, ns);
  const b = mem.read(arg, 80).slice();
  const dv = new DataView(b.buffer);
  const [dst, src, gateway] = [readIp6(b, 0), readIp6(b, 16), readIp6(b, 32)];
  const [prefix, srcPrefix, metric, flags] = [dv.getUint16(52, true), dv.getUint16(54, true), dv.getUint32(56, true), dv.getUint32(72, true)];
  if (prefix > 128 || srcPrefix > 128) fail(EINVAL);
  const index = dv.getInt32(76, true);
  const dev = index === 0 ? null : (ns.devices.get(index) ?? fail(ENODEV));
  const via = flags & RTF_GATEWAY && !isAny(gateway) ? gateway : null;
  if (request === SIOCDELRT) {
    dropRoute(ns, AF_INET6, (r) => r.prefix === prefix && (!dev || r.hops[0]?.dev === dev) && (via === null || r.hops[0]?.gateway === via) && (metric === 0 || r.priority === metric), network(dst, prefix), prefix);
    return 0;
  }
  const hops: Hop[] = [{ dev, gateway: via, weight: 1, flags: 0 }];
  const r = makeRoute(network(dst, prefix), prefix, RT_TABLE_MAIN, flags & RTF_REJECT ? RTN_UNREACHABLE : RTN_UNICAST, {
    protocol: RTPROT_BOOT, priority: metric, src: srcPrefix > 0 ? src : null, srcPrefix, hops,
  });
  prepare(ns, r, hops);
  ns.routes.fib(AF_INET6).add(r, { create: true, exclusive: true, replace: false, append: false });
  ns.routes.changed();
  ns.announcer?.route(r, false);
  return 0;
}
