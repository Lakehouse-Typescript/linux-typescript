/** Socket options of ip(7) and ipv6(7). */
import type { TaskContext } from '../kernel/context.ts';
import {
  EADDRINUSE, EADDRNOTAVAIL, EINVAL, ENOBUFS, ENODEV, ENOPROTOOPT, ENOTCONN, EPERM, fail,
} from '../kernel/errno.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { ANY6, isMulticast, isMulticast4, readIp4, readIp6, writeIp } from './addr.ts';
import type { Ip } from './addr.ts';
import * as C from './constants.ts';
import type { NetDevice } from './device.ts';
import type { InetSocket, Membership } from './inet.ts';
import { newsBit, setsHeader } from './headers6.ts';
import { programOptions } from './options4.ts';
import { query } from './routing.ts';
import { addressFamily, inetAddress, readInet } from './sockaddr.ts';
import { netAdmin, netRaw } from './sockopt.ts';
import type { OptionInput, OptionValue } from './sockopt.ts';

const flag = (on: boolean): number => (on ? 1 : 0);

/** struct group_filter without its sources, and struct sockaddr_storage. */
const FILTER_SIZE = 144;
const ADDRESS_SIZE = 128;
const MCAST_INCLUDE = 1;

function range(v: number, low: number, high: number): number {
  return v < low || v > high ? fail(EINVAL) : v;
}

// ---- group membership

/** Which interface a group is joined on when the program leaves the choice to us. */
function deviceFor(s: InetSocket, group: Ip, ifindex: number, address: Ip | null): NetDevice {
  if (ifindex !== 0) return s.ns.devices.get(ifindex) ?? fail(ENODEV);
  if (address !== null && address !== 0) return s.ns.routes.localDevice(address) ?? fail(ENODEV);
  const path = s.ns.routes.output(query(group, { oif: s.boundDevice }));
  return typeof path === 'number' ? fail(ENODEV) : path.dev;
}

function join(s: InetSocket, group: Ip, dev: NetDevice, only: Ip | null = null): Membership {
  if (s.membership(group, dev)) fail(EADDRINUSE);
  if (s.memberships.length >= s.ns.sysctl.igmp_max_memberships && typeof group === 'number') fail(ENOBUFS);
  const m: Membership = { group, dev, exclude: only === null, sources: new Set(only === null ? [] : [only]) };
  s.memberships.push(m);
  s.ns.groupsFor(group).join(dev, group, m);
  return m;
}
function leave(s: InetSocket, group: Ip, dev: NetDevice | null): void {
  const i = s.memberships.findIndex((m) => m.group === group && (dev === null || m.dev === dev));
  if (i < 0) fail(EADDRNOTAVAIL);
  const [m] = s.memberships.splice(i, 1);
  if (m!.dev.ns === s.ns) s.ns.groupsFor(group).leave(m!.dev, group, m);
}

/** Joining, leaving, blocking and unblocking single sources, RFC 3678. */
function source(s: InetSocket, group: Ip, dev: NetDevice, src: Ip, what: 'join' | 'leave' | 'block' | 'unblock'): void {
  const m = s.membership(group, dev);
  if (what === 'join') {
    if (!m) {
      join(s, group, dev, src);
      return;
    }
    if (m.exclude) fail(EINVAL);
    if (m.sources.size >= maxSources(s, group)) fail(ENOBUFS);
    if (m.sources.has(src)) fail(EADDRNOTAVAIL);
    m.sources.add(src);
    return s.ns.groupsFor(group).changed(dev, group);
  }
  if (!m) return fail(what === 'leave' ? EADDRNOTAVAIL : EINVAL);
  if (what === 'leave') {
    if (m.exclude) fail(EINVAL);
    if (!m.sources.has(src)) fail(EADDRNOTAVAIL);
    if (m.sources.size === 1) return leave(s, group, dev);
    m.sources.delete(src);
    return s.ns.groupsFor(group).changed(dev, group);
  }
  if (!m.exclude) fail(EINVAL);
  if (what === 'block' && m.sources.size >= maxSources(s, group)) fail(ENOBUFS);
  if (what === 'block' ? m.sources.has(src) : !m.sources.has(src)) fail(EADDRNOTAVAIL);
  if (what === 'block') m.sources.add(src);
  else m.sources.delete(src);
  s.ns.groupsFor(group).changed(dev, group);
}

/** struct ip_mreq or ip_mreqn. */
function readRequest(value: OptionInput): { group: number; address: number; ifindex: number } {
  if (value.length < 8) fail(EINVAL);
  const b = value.bytes(12);
  return { group: readIp4(b, 0), address: readIp4(b, 4), ifindex: b.length >= 12 ? new StructReader(b).at(8).i32() : 0 };
}

function groupOption(s: InetSocket, name: number, value: OptionInput): void {
  switch (name) {
    case C.IP_ADD_MEMBERSHIP: {
      const r = readRequest(value);
      if (!isMulticast4(r.group)) fail(EINVAL);
      join(s, r.group, deviceFor(s, r.group, r.ifindex, r.address));
      return;
    }
    case C.IP_DROP_MEMBERSHIP: {
      const r = readRequest(value);
      let dev: NetDevice | null = null;
      if (r.ifindex !== 0) dev = s.ns.devices.get(r.ifindex) ?? fail(ENODEV);
      else if (r.address !== 0) dev = s.ns.routes.localDevice(r.address) ?? fail(ENODEV);
      leave(s, r.group, dev);
      return;
    }
    case C.IP_ADD_SOURCE_MEMBERSHIP:
    case C.IP_DROP_SOURCE_MEMBERSHIP:
    case C.IP_BLOCK_SOURCE:
    case C.IP_UNBLOCK_SOURCE: {
      const b = value.struct(12).raw(12);
      const group = readIp4(b, 0);
      if (!isMulticast4(group)) fail(EINVAL);
      const what = name === C.IP_ADD_SOURCE_MEMBERSHIP ? 'join' : name === C.IP_DROP_SOURCE_MEMBERSHIP ? 'leave' : name === C.IP_BLOCK_SOURCE ? 'block' : 'unblock';
      source(s, group, deviceFor(s, group, 0, readIp4(b, 4)), readIp4(b, 8), what);
      return;
    }
    case C.MCAST_JOIN_GROUP:
    case C.MCAST_LEAVE_GROUP: {
      const r = value.struct(136);
      const ifindex = r.i32();
      const group = readInet(r.at(8).raw(128), s.family).ip;
      if (!isMulticast(group)) fail(EINVAL);
      if (name === C.MCAST_JOIN_GROUP) join(s, group, deviceFor(s, group, ifindex, null));
      else leave(s, group, ifindex === 0 ? null : deviceFor(s, group, ifindex, null));
      return;
    }
    case C.MCAST_JOIN_SOURCE_GROUP:
    case C.MCAST_LEAVE_SOURCE_GROUP:
    case C.MCAST_BLOCK_SOURCE:
    case C.MCAST_UNBLOCK_SOURCE: {
      const r = value.struct(264);
      const ifindex = r.i32();
      const group = readInet(r.at(8).raw(128), s.family).ip;
      const src = readInet(r.at(136).raw(128), s.family).ip;
      if (!isMulticast(group)) fail(EINVAL);
      const what = name === C.MCAST_JOIN_SOURCE_GROUP ? 'join' : name === C.MCAST_LEAVE_SOURCE_GROUP ? 'leave' : name === C.MCAST_BLOCK_SOURCE ? 'block' : 'unblock';
      source(s, group, deviceFor(s, group, ifindex, null), src, what);
      return;
    }
    default:
      fail(ENOPROTOOPT);
  }
}

// ---- ip(7)

export function setIpOption(task: TaskContext, s: InetSocket, name: number, value: OptionInput): void {
  if (name >= C.IP_ADD_MEMBERSHIP && name <= C.MCAST_MSFILTER && name !== C.IP_MSFILTER && name !== C.MCAST_MSFILTER) return groupOption(s, name, value);
  const v = value.intOrByte();
  const on = v !== 0;
  switch (name) {
    case C.IP_TOS:
      // The lowest two bits belong to congestion notification. TCP looks after them itself.
      s.tos = s.type === C.SOCK_STREAM ? (v & 0xfc) | (s.tos & 3) : v & 0xff;
      s.priority = [0, 0, 0, 0, 2, 2, 2, 2, 6, 6, 6, 6, 4, 4, 4, 4][(v & 0x1e) >> 1]!;
      s.setPath(null);
      break;
    case C.IP_TTL:
      if (value.length < 1) fail(EINVAL);
      if (v !== -1) range(v, 1, 255);
      s.ttl = v;
      break;
    case C.IP_HDRINCL:
      if (s.type !== C.SOCK_RAW) fail(ENOPROTOOPT);
      s.headerIncluded = on;
      break;
    case C.IP_OPTIONS:
      s.ipOptions = programOptions(value.bytes(), netRaw(task, s));
      s.deviceBindingChanged();
      break;
    case C.IP_ROUTER_ALERT:
      if (s.type !== C.SOCK_RAW || s.protocol === C.IPPROTO_RAW) fail(EINVAL);
      if (on === s.routerAlert) fail(on ? EADDRINUSE : ENOBUFS);
      s.routerAlert = on;
      break;
    case C.IP_RECVOPTS:
      s.recvOptions = on;
      break;
    case C.IP_RETOPTS:
      s.returnOptions = on;
      break;
    case C.IP_PKTINFO:
      s.recvPktinfo = on;
      break;
    case C.IP_MTU_DISCOVER:
      s.pmtuMode = range(v, 0, 5);
      // Paths that were looked up in the other mode are stale.
      s.ns.routes.changed();
      break;
    case C.IP_RECVERR:
      s.recvErr = on;
      if (!on) s.errors.length = 0;
      break;
    case C.IP_RECVERR_RFC4884:
      range(v, 0, 1);
      break;
    case C.IP_RECVTTL:
      s.recvTtl = on;
      break;
    case C.IP_RECVTOS:
      s.recvTos = on;
      break;
    case C.IP_RECVORIGDSTADDR:
      s.recvOriginal = on;
      break;
    case C.IP_RECVFRAGSIZE:
      if (s.type !== C.SOCK_RAW && s.type !== C.SOCK_DGRAM) fail(EINVAL);
      s.recvFragmentSize = on;
      break;
    case C.IP_PASSSEC:
    case C.IP_CHECKSUM:
      s.idle[`ip${name}`] = flag(on);
      break;
    case C.IP_FREEBIND:
      if (value.length < 1) fail(EINVAL);
      s.freeBind = on;
      break;
    case C.IP_TRANSPARENT:
      if (on && !netRaw(task, s) && !netAdmin(task, s)) fail(EPERM);
      if (value.length < 1) fail(EINVAL);
      s.transparent = on;
      break;
    case C.IP_MINTTL:
      if (value.length < 1) fail(EINVAL);
      s.minTtl = range(v, 0, 255);
      break;
    case C.IP_NODEFRAG:
      if (s.type !== C.SOCK_RAW) fail(ENOPROTOOPT);
      break;
    case C.IP_BIND_ADDRESS_NO_PORT:
      s.bindWithoutPort = on;
      break;
    case C.IP_LOCAL_PORT_RANGE: {
      const low = v & 0xffff;
      const high = v >>> 16;
      if (value.length !== 4 || (low && high && low > high)) fail(EINVAL);
      s.portRange = v === 0 ? null : [low, high];
      break;
    }
    case C.IP_MULTICAST_TTL:
      if (s.type === C.SOCK_STREAM) fail(EINVAL);
      if (value.length < 1) fail(EINVAL);
      s.multicastTtl = v === -1 ? 1 : range(v, 0, 255);
      break;
    case C.IP_MULTICAST_LOOP:
      if (value.length < 1) fail(EINVAL);
      s.multicastLoop = on;
      break;
    case C.IP_MULTICAST_ALL:
      if (value.length < 1) fail(EINVAL);
      if (v !== 0 && v !== 1) fail(EINVAL);
      s.multicastAll = on;
      break;
    case C.IP_MULTICAST_IF: {
      if (s.type === C.SOCK_STREAM) fail(EINVAL);
      if (value.length < 4) fail(EINVAL);
      const b = value.bytes(12);
      const address = readIp4(b, b.length >= 8 ? 4 : 0);
      const ifindex = b.length >= 12 ? new StructReader(b).at(8).i32() : 0;
      if (ifindex === 0 && address === 0) {
        s.multicastDevice = 0;
        s.multicastSource = null;
        break;
      }
      const dev = ifindex !== 0 ? s.ns.devices.get(ifindex) : s.ns.routes.localDevice(address);
      if (!dev) fail(EADDRNOTAVAIL);
      if (s.boundDevice && s.boundDevice !== dev!.index) fail(EINVAL);
      s.multicastDevice = dev!.index;
      s.multicastSource = address || null;
      break;
    }
    case C.IP_UNICAST_IF: {
      if (value.length !== 4) fail(EINVAL);
      const ifindex = readIp4(value.bytes(4), 0);
      if (ifindex !== 0 && !s.ns.devices.has(ifindex)) fail(EADDRNOTAVAIL);
      s.unicastDevice = ifindex;
      break;
    }
    case C.IP_MSFILTER:
    case C.MCAST_MSFILTER:
      setFilter(s, name, value);
      break;
    default:
      fail(ENOPROTOOPT);
  }
}

/** The sources of a group that a program wants to hear or not to hear, RFC 3678. */
function setFilter(s: InetSocket, name: number, value: OptionInput): void {
  let group: Ip;
  let dev: NetDevice;
  let mode: number;
  const sources: Ip[] = [];
  if (name === C.IP_MSFILTER) {
    if (value.length < 16) fail(EINVAL);
    const b = value.bytes();
    const r = new StructReader(b);
    group = readIp4(b, 0);
    dev = deviceFor(s, group, 0, readIp4(b, 4));
    mode = r.at(8).u32();
    const n = r.u32();
    if (16 + n * 4 > b.length) fail(EINVAL);
    for (let i = 0; i < n; i++) sources.push(readIp4(b, 16 + i * 4));
  } else {
    if (value.length < FILTER_SIZE) fail(EINVAL);
    const r = new StructReader(value.bytes());
    const ifindex = r.i32();
    group = readInet(r.at(8).raw(128), s.family).ip;
    dev = deviceFor(s, group, ifindex, null);
    mode = r.at(136).u32();
    const n = r.u32();
    if (FILTER_SIZE + n * ADDRESS_SIZE > r.bytes.length) fail(EINVAL);
    for (let i = 0; i < n; i++) {
      const b = r.at(FILTER_SIZE + i * ADDRESS_SIZE).raw(ADDRESS_SIZE);
      if (addressFamily(b) !== s.family) fail(EADDRNOTAVAIL);
      sources.push(readInet(b, s.family).ip);
    }
  }
  if (!isMulticast(group) || mode > MCAST_INCLUDE) fail(EINVAL);
  if (sources.length > maxSources(s, group)) fail(ENOBUFS);
  if (mode === MCAST_INCLUDE && sources.length === 0) return leave(s, group, dev);
  const m = s.membership(group, dev) ?? fail(EINVAL);
  m.exclude = mode !== MCAST_INCLUDE;
  m.sources = new Set(sources);
  s.ns.groupsFor(group).changed(dev, group);
}

const maxSources = (s: InetSocket, group: Ip): number => (typeof group === 'number' ? s.ns.sysctl.igmp_max_msf : s.ns.sysctl.mld_max_msf);

/** MCAST_MSFILTER for reading. The program fills in the group and how many sources it has room for. */
function getFilter(s: InetSocket, length: number, input: OptionInput): Uint8Array {
  if (length < FILTER_SIZE) return fail(EINVAL);
  const head = input.bytes(FILTER_SIZE);
  const r = new StructReader(head);
  const ifindex = r.i32();
  const name = r.at(8).raw(ADDRESS_SIZE);
  const group = addressFamily(name) === s.family ? readInet(name, s.family).ip : 0;
  if (!isMulticast(group)) return fail(EINVAL);
  const dev = s.ns.devices.get(ifindex);
  const m = (dev && s.membership(group, dev)) ?? fail(EADDRNOTAVAIL);
  const sources = [...m.sources].slice(0, r.at(140).u32());
  const w = new StructWriter(FILTER_SIZE + sources.length * ADDRESS_SIZE).raw(head.subarray(0, 136));
  w.u32(m.exclude ? 0 : MCAST_INCLUDE).u32(m.sources.size);
  sources.forEach((ip, i) => w.at(FILTER_SIZE + i * ADDRESS_SIZE).raw(inetAddress(s.family, { ip, port: 0, scope: 0 })));
  return w.bytes;
}

export function getIpOption(task: TaskContext, s: InetSocket, name: number, length: number, input: OptionInput): OptionValue {
  const v = readIpOption(s, name, length, input);
  // A small value also fits into a single byte.
  return typeof v === 'number' && length > 0 && length < 4 && v >= 0 && v <= 255 ? new Uint8Array([v]) : v;
}

function readIpOption(s: InetSocket, name: number, length: number, input: OptionInput): OptionValue {
  switch (name) {
    case C.IP_TOS: return s.tos;
    case C.IP_TTL: return s.ttl < 0 ? s.ns.sysctl.ip_default_ttl : s.ttl;
    case C.IP_HDRINCL: return flag(s.headerIncluded);
    case C.IP_OPTIONS: return s.ipOptions ?? new Uint8Array(0);
    case C.IP_ROUTER_ALERT: return flag(s.routerAlert);
    case C.IP_RECVOPTS: return flag(s.recvOptions);
    case C.IP_RETOPTS: return flag(s.returnOptions);
    case C.IP_PKTINFO: return flag(s.recvPktinfo);
    case C.IP_MTU_DISCOVER: return s.pmtuMode;
    case C.IP_RECVERR: return flag(s.recvErr);
    case C.IP_RECVERR_RFC4884: return 0;
    case C.IP_RECVTTL: return flag(s.recvTtl);
    case C.IP_RECVTOS: return flag(s.recvTos);
    case C.IP_RECVORIGDSTADDR: return flag(s.recvOriginal);
    case C.IP_RECVFRAGSIZE: return flag(s.recvFragmentSize);
    case C.IP_PASSSEC:
    case C.IP_CHECKSUM: return s.idle[`ip${name}`] ?? 0;
    case C.IP_NODEFRAG: return 0;
    case C.IP_FREEBIND: return flag(s.freeBind);
    case C.IP_TRANSPARENT: return flag(s.transparent);
    case C.IP_MINTTL: return s.minTtl;
    case C.IP_BIND_ADDRESS_NO_PORT: return flag(s.bindWithoutPort);
    case C.IP_LOCAL_PORT_RANGE: return s.portRange ? s.portRange[0] | (s.portRange[1] << 16) : 0;
    case C.IP_PROTOCOL: return s.protocol;
    case C.IP_MULTICAST_TTL: return s.multicastTtl;
    case C.IP_MULTICAST_LOOP: return flag(s.multicastLoop);
    case C.IP_MULTICAST_ALL: return flag(s.multicastAll);
    case C.IP_MULTICAST_IF: {
      const b = new Uint8Array(4);
      writeIp(b, 0, s.multicastSource ?? 0);
      return b;
    }
    case C.IP_UNICAST_IF: {
      const b = new Uint8Array(4);
      writeIp(b, 0, s.unicastDevice);
      return b;
    }
    case C.IP_MTU: {
      if (s.remoteIp === null || typeof s.remoteIp === 'string') return fail(ENOTCONN);
      return s.pathMtu();
    }
    case C.IP_PKTOPTIONS: {
      if (s.type !== C.SOCK_STREAM) return fail(ENOPROTOOPT);
      return new Uint8Array(0);
    }
    case C.MCAST_MSFILTER: return getFilter(s, length, input);
    case C.IP_MSFILTER: {
      if (length < 16) return fail(EINVAL);
      const b = input.bytes(16);
      const group = readIp4(b, 0);
      if (!isMulticast4(group)) return fail(EINVAL);
      const m = s.membership(group, deviceFor(s, group, 0, readIp4(b, 4))) ?? fail(EADDRNOTAVAIL);
      const room = Math.min(new StructReader(b).at(12).u32(), m.sources.size);
      const w = new StructWriter(16 + room * 4).raw(b.subarray(0, 8)).u32(m.exclude ? 0 : 1).u32(m.sources.size);
      [...m.sources].slice(0, room).forEach((x, i) => writeIp(w.bytes, 16 + i * 4, x));
      return w.bytes;
    }
    // Where a redirected connection wanted to go, see iptables REDIRECT.
    case 80: return s.ns.filter?.originalDestination(s, C.AF_INET) ?? fail(2);
    default: return fail(ENOPROTOOPT);
  }
}

// ---- ipv6(7)

export function setIp6Option(task: TaskContext, s: InetSocket, name: number, value: OptionInput): void {
  if (name >= C.MCAST_JOIN_GROUP && name <= C.MCAST_LEAVE_SOURCE_GROUP) return groupOption(s, name, value);
  const v = value.length >= 4 ? value.int() : 0;
  const on = v !== 0;
  const need = (n: number): void => void (value.length < n && fail(EINVAL));
  switch (name) {
    case C.IPV6_ADDRFORM:
      // An IPv6 socket that talks to an IPv4 address becomes an IPv4 socket for good.
      if (value.length < 4 || v !== C.AF_INET) fail(EINVAL);
      if (s.type === C.SOCK_RAW) fail(ENOPROTOOPT);
      if (s.remoteIp === null) fail(ENOTCONN);
      if (s.v6only || typeof s.remoteIp !== 'number') fail(EADDRNOTAVAIL);
      s.family = C.AF_INET;
      break;
    case C.IPV6_V6ONLY:
      need(4);
      if (s.bound || s.localPort !== 0) fail(EINVAL);
      s.v6only = on;
      break;
    case C.IPV6_UNICAST_HOPS:
      need(4);
      s.hops6 = range(v, -1, 255);
      break;
    case C.IPV6_MULTICAST_HOPS:
      if (s.type === C.SOCK_STREAM) fail(ENOPROTOOPT);
      need(4);
      s.multicastHops6 = v === -1 ? 1 : range(v, 0, 255);
      break;
    case C.IPV6_MULTICAST_LOOP:
      need(4);
      s.multicastLoop6 = range(v, 0, 1) !== 0;
      break;
    case C.IPV6_MULTICAST_ALL:
      need(4);
      s.multicastAll6 = on;
      break;
    case C.IPV6_MULTICAST_IF:
      if (s.type === C.SOCK_STREAM) fail(ENOPROTOOPT);
      need(4);
      if (v !== 0 && !s.ns.devices.has(v)) fail(ENODEV);
      if (s.boundDevice && v !== 0 && s.boundDevice !== v) fail(EINVAL);
      s.multicastDevice6 = v;
      break;
    case C.IPV6_UNICAST_IF: {
      if (value.length !== 4) fail(EINVAL);
      const ifindex = readIp4(value.bytes(4), 0);
      if (ifindex !== 0 && !s.ns.devices.has(ifindex)) fail(EADDRNOTAVAIL);
      s.unicastDevice = ifindex;
      break;
    }
    case C.IPV6_JOIN_GROUP:
    case C.IPV6_LEAVE_GROUP: {
      const b = value.struct(20);
      const group = readIp6(b.bytes, 0);
      const ifindex = b.at(16).i32();
      if (!isMulticast(group)) fail(EINVAL);
      if (name === C.IPV6_JOIN_GROUP) join(s, group, deviceFor(s, group, ifindex, null));
      else leave(s, group, ifindex === 0 ? null : deviceFor(s, group, ifindex, null));
      break;
    }
    case C.MCAST_MSFILTER:
      setFilter(s, name, value);
      break;
    case C.IPV6_ROUTER_ALERT:
      if (s.type !== C.SOCK_RAW) fail(ENOPROTOOPT);
      break;
    case C.IPV6_MTU_DISCOVER:
      need(4);
      s.pmtuMode6 = range(v, 0, 5);
      s.ns.routes.changed();
      break;
    case C.IPV6_MTU:
      need(4);
      if (v && v < 1280) fail(EINVAL);
      break;
    case C.IPV6_RECVERR:
      need(4);
      s.recvErr6 = on;
      if (!on) s.errors.length = 0;
      break;
    case C.IPV6_TCLASS:
      need(4);
      range(v, -1, 255);
      s.tclass = v === -1 ? 0 : v;
      s.setPath(null);
      break;
    case C.IPV6_DONTFRAG:
      need(4);
      s.dontFragment6 = on;
      break;
    case C.IPV6_MINHOPCOUNT:
      need(4);
      s.minHops6 = range(v, 0, 255);
      break;
    case C.IPV6_RECVORIGDSTADDR:
      need(4);
      s.recvOriginal = on;
      break;
    case C.IPV6_FREEBIND:
      need(4);
      s.freeBind = on;
      break;
    case C.IPV6_TRANSPARENT:
      if (on && !netRaw(task, s) && !netAdmin(task, s)) fail(EPERM);
      need(4);
      s.transparent = on;
      break;
    case C.IPV6_AUTOFLOWLABEL:
      s.autoFlowLabel = on;
      break;
    case C.IPV6_HDRINCL:
      if (s.type !== C.SOCK_RAW) fail(ENOPROTOOPT);
      s.headerIncluded = on;
      break;
    case C.IPV6_CHECKSUM:
      return fail(ENOPROTOOPT);
    case C.IPV6_FLOWINFO_SEND:
    case C.IPV6_ADDR_PREFERENCES:
    case 31:
      need(4);
      break;
    case C.IPV6_RTHDR:
      // See headers6.ts. None is what every socket has anyway.
      if (value.length !== 0) fail(EINVAL);
      break;
    case C.IPV6_PKTINFO: {
      if (s.type === C.SOCK_STREAM) fail(ENOPROTOOPT);
      const { src, oif } = value.length === 0 ? { src: ANY6, oif: 0 } : s.readSender6(value.bytes(20));
      s.sender6 = src === ANY6 && oif === 0 ? null : { src: src === ANY6 ? null : src, oif };
      s.setPath(null);
      break;
    }
    default: {
      const bit = newsBit(name);
      if (bit !== 0) {
        need(4);
        s.news6 = on ? s.news6 | bit : s.news6 & ~bit;
        break;
      }
      if (!setsHeader(name)) fail(ENOPROTOOPT);
      // Every station on the way has to look at some of them, so they are not for everybody.
      if (!netRaw(task, s)) fail(EPERM);
      s.headers6 = s.headers6.with(name, value.bytes(value.length));
    }
  }
}

export function getIp6Option(task: TaskContext, s: InetSocket, name: number, length: number, input: OptionInput): OptionValue {
  switch (name) {
    case C.MCAST_MSFILTER: return getFilter(s, length, input);
    case C.IPV6_V6ONLY: return flag(s.v6only);
    case C.IPV6_UNICAST_HOPS: return s.hops6 < 0 ? s.ns.sysctl.all6.hop_limit : s.hops6;
    case C.IPV6_MULTICAST_HOPS: return s.multicastHops6;
    case C.IPV6_MULTICAST_LOOP: return flag(s.multicastLoop6);
    case C.IPV6_MULTICAST_ALL: return flag(s.multicastAll6);
    case C.IPV6_MULTICAST_IF: return s.multicastDevice6;
    case C.IPV6_UNICAST_IF: {
      const b = new Uint8Array(4);
      writeIp(b, 0, s.unicastDevice);
      return b;
    }
    case C.IPV6_MTU_DISCOVER: return s.pmtuMode6;
    case C.IPV6_MTU: return s.remoteIp === null ? fail(ENOTCONN) : s.pathMtu();
    case C.IPV6_RECVERR: return flag(s.recvErr6);
    case C.IPV6_TCLASS: return s.tclass;
    case C.IPV6_DONTFRAG: return flag(s.dontFragment6);
    case C.IPV6_MINHOPCOUNT: return s.minHops6;
    case C.IPV6_RECVORIGDSTADDR: return flag(s.recvOriginal);
    case C.IPV6_FREEBIND: return flag(s.freeBind);
    case C.IPV6_TRANSPARENT: return flag(s.transparent);
    case C.IPV6_AUTOFLOWLABEL: return flag(s.autoFlowLabel);
    case C.IPV6_HDRINCL: return flag(s.headerIncluded);
    case C.IPV6_ADDR_PREFERENCES: return 2;
    case C.IPV6_FLOWINFO_SEND: return 0;
    case C.IPV6_RTHDR: return new Uint8Array(0);
    case C.IPV6_PATHMTU: {
      const w = new StructWriter(32).u16(C.AF_INET6);
      writeIp(w.bytes, 8, typeof s.remoteIp === 'string' ? s.remoteIp : ANY6);
      return w.at(28).u32(s.remoteIp === null ? fail(ENOTCONN) : s.connectedPath().mtu).bytes;
    }
    case 80: return s.ns.filter?.originalDestination(s, C.AF_INET6) ?? fail(2);
    default: {
      const bit = newsBit(name);
      if (bit !== 0) return flag((s.news6 & bit) !== 0);
      return setsHeader(name) ? s.headers6.get(name) : fail(ENOPROTOOPT);
    }
  }
}
