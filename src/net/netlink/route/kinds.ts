/** The kinds of devices that `ip link add type` makes, with their settings. See ip-link(8). */
import { EEXIST, EINVAL, EOPNOTSUPP, ERANGE } from '../../../kernel/errno.ts';
import { Bridge } from '../../bridge.ts';
import type { BridgePort } from '../../bridge.ts';
import { ETH_P_8021AD, ETH_P_8021Q } from '../../constants.ts';
import { Dummy, Veth, Vlan } from '../../device.ts';
import type { NetDevice } from '../../device.ts';
import { Ipvlan, IPVLAN_L3S, Macvlan, MACVLAN_BRIDGE, MACVLAN_PASSTHRU, MACVLAN_PRIVATE, MACVLAN_VEPA } from '../../macvlan.ts';
import type { NetNamespace } from '../../namespace.ts';
import { TunDevice } from '../../tun.ts';
import { Attributes, refuse } from '../attributes.ts';
import type { Writer } from '../attributes.ts';

export interface Creation {
  /** Where the device will live. */
  ns: NetNamespace;
  /** Where IFLA_LINK is looked up. */
  linkNs: NetNamespace;
  name: string;
  data: Attributes | null;
  /** Device of IFLA_LINK. */
  link: NetDevice | null;
}

export interface Kind {
  create?(c: Creation): NetDevice;
  /** `ip link set type`. */
  change?(dev: NetDevice, data: Attributes): void;
  /** Settings for IFLA_INFO_DATA. */
  describe?(w: Writer, dev: NetDevice): void;
}

const needLink = (c: Creation): NetDevice => c.link ?? refuse(EINVAL);

const veth: Kind = {
  // The peer is made by link.ts, because it takes all the attributes of a device again.
  create: (c) => new Veth(c.ns, c.name || 'veth%d'),
};

const dummy: Kind = { create: (c) => new Dummy(c.ns, c.name || 'dummy%d') };

// ---- vlan

const IFLA_VLAN_ID = 1;
const IFLA_VLAN_FLAGS = 2;
const IFLA_VLAN_PROTOCOL = 5;

const vlan: Kind = {
  create(c) {
    const id = c.data?.get(IFLA_VLAN_ID);
    if (!id) refuse(EINVAL, 'VLAN properties not specified');
    const lower = c.link ?? refuse(EINVAL, 'link not specified');
    if (id.u16 >= 4095) refuse(EINVAL, 'Invalid VLAN id');
    const protocol = c.data!.get(IFLA_VLAN_PROTOCOL)?.be16 ?? ETH_P_8021Q;
    if (protocol !== ETH_P_8021Q && protocol !== ETH_P_8021AD) refuse(EOPNOTSUPP, 'Unsupported VLAN protocol');
    for (const u of lower.uppers) if (u instanceof Vlan && u.id === id.u16 && u.tag === protocol) refuse(EEXIST, 'VLAN device already exists');
    const dev = new Vlan(c.ns, c.name || 'vlan%d', lower, id.u16, protocol);
    changeVlan(dev, c.data!);
    return dev;
  },
  change: (dev, data) => changeVlan(dev as Vlan, data),
  describe(w, dev) {
    const d = dev as Vlan;
    w.be16(IFLA_VLAN_PROTOCOL, d.tag).u16(IFLA_VLAN_ID, d.id);
    w.nest(IFLA_VLAN_FLAGS, () => w.w(d.vlanFlags).w(0xffffffff));
  },
};
function changeVlan(dev: Vlan, data: Attributes): void {
  const f = data.get(IFLA_VLAN_FLAGS)?.bytes;
  if (f && f.length >= 8) dev.vlanFlags = (dev.vlanFlags & ~f[4]!) | (f[0]! & f[4]!);
}

// ---- macvlan and ipvlan

const IFLA_MACVLAN_MODE = 1;
const IFLA_MACVLAN_FLAGS = 2;
const IFLA_MACVLAN_MACADDR_COUNT = 6;
const IFLA_MACVLAN_BC_QUEUE_LEN = 7;
const IFLA_MACVLAN_BC_QUEUE_LEN_USED = 8;
const MACVLAN_MODES = [MACVLAN_PRIVATE, MACVLAN_VEPA, MACVLAN_BRIDGE, MACVLAN_PASSTHRU];

function macvlanMode(data: Attributes | null): number {
  const mode = data?.get(IFLA_MACVLAN_MODE)?.u32 ?? MACVLAN_VEPA;
  return MACVLAN_MODES.includes(mode) ? mode : refuse(EINVAL);
}
const macvlan: Kind = {
  create(c) {
    let lower = needLink(c);
    // On top of a sibling means next to it.
    if (lower instanceof Macvlan) lower = lower.lower;
    return new Macvlan(c.ns, c.name || 'macvlan%d', lower, macvlanMode(c.data));
  },
  change(dev, data) {
    if (!data.has(IFLA_MACVLAN_MODE)) return;
    const d = dev as Macvlan;
    const mode = macvlanMode(data);
    if ((mode === MACVLAN_PASSTHRU) !== (d.mode === MACVLAN_PASSTHRU)) refuse(EINVAL);
    d.mode = mode;
  },
  describe(w, dev) {
    const d = dev as Macvlan;
    w.u32(IFLA_MACVLAN_MODE, d.mode).u16(IFLA_MACVLAN_FLAGS, 0).u32(IFLA_MACVLAN_MACADDR_COUNT, 0);
    w.u32(IFLA_MACVLAN_BC_QUEUE_LEN, d.broadcastQueue).u32(IFLA_MACVLAN_BC_QUEUE_LEN_USED, d.broadcastQueue);
  },
};

const IFLA_IPVLAN_MODE = 1;
const IFLA_IPVLAN_FLAGS = 2;

const ipvlan: Kind = {
  create(c) {
    let lower = needLink(c);
    if (lower instanceof Ipvlan) lower = lower.lower;
    const mode = c.data?.get(IFLA_IPVLAN_MODE)?.u16 ?? 1;
    if (mode > IPVLAN_L3S) refuse(EINVAL);
    return new Ipvlan(c.ns, c.name || 'ipvlan%d', lower, mode, c.data?.get(IFLA_IPVLAN_FLAGS)?.u16 ?? 0);
  },
  describe(w, dev) {
    w.u16(IFLA_IPVLAN_MODE, (dev as Ipvlan).mode).u16(IFLA_IPVLAN_FLAGS, (dev as Ipvlan).flagsOfMode);
  },
};

// ---- tun, which only its device file can create

const tun: Kind = {
  create: () => refuse(EOPNOTSUPP, 'tun/tap creation via rtnetlink is not supported.'),
  describe(w, dev) {
    const d = dev as TunDevice;
    if (d.ownerUid >= 0) w.u32(1, d.ownerUid);
    if (d.ownerGid >= 0) w.u32(2, d.ownerGid);
    const flag = (bit: number): number => (d.mode & bit ? 1 : 0);
    w.u8(3, d.mode & 3).u8(4, 1 - flag(0x1000)).u8(5, flag(0x4000)).u8(6, d.persistent ? 1 : 0).u8(7, flag(0x100));
    if (flag(0x100)) w.u32(8, d.queues.length).u32(9, d.idle.size);
  },
};

// ---- bridge

const BR = {
  FORWARD_DELAY: 1, HELLO_TIME: 2, MAX_AGE: 3, AGEING_TIME: 4, STP_STATE: 5, PRIORITY: 6, VLAN_FILTERING: 7, VLAN_PROTOCOL: 8,
  GROUP_FWD_MASK: 9, ROOT_ID: 10, BRIDGE_ID: 11, FDB_FLUSH: 21, MCAST_ROUTER: 22, MCAST_SNOOPING: 23, MCAST_QUERIER: 25,
  NF_CALL_IPTABLES: 36, NF_CALL_IP6TABLES: 37, NF_CALL_ARPTABLES: 38, VLAN_DEFAULT_PVID: 39,
} as const;
const GROUP_ADDRESS = new Uint8Array([1, 0x80, 0xc2, 0, 0, 0]);

const centi = (seconds: number): number => Math.round(seconds * 100);

function changeBridge(b: Bridge, data: Attributes): void {
  const seconds = (type: number, low: number, high: number): number | null => {
    const a = data.get(type);
    if (!a) return null;
    const s = a.u32 / 100;
    return s < low || s > high ? refuse(ERANGE) : s;
  };
  b.forwardDelay = seconds(BR.FORWARD_DELAY, 0, 30) ?? b.forwardDelay;
  b.helloTime = seconds(BR.HELLO_TIME, 1, 10) ?? b.helloTime;
  b.maxAge = seconds(BR.MAX_AGE, 6, 40) ?? b.maxAge;
  b.ageing = seconds(BR.AGEING_TIME, 0, 1e9) ?? b.ageing;
  b.stp = data.get(BR.STP_STATE)?.u32 ?? b.stp;
  b.priority = data.get(BR.PRIORITY)?.u16 ?? b.priority;
  const filtering = data.get(BR.VLAN_FILTERING);
  if (filtering) b.vlanFiltering = filtering.u8 !== 0;
  const protocol = data.get(BR.VLAN_PROTOCOL);
  if (protocol) b.checkProtocol(protocol.be16);
  b.groupForwardMask = data.get(BR.GROUP_FWD_MASK)?.u16 ?? b.groupForwardMask;
  if (data.has(BR.FDB_FLUSH)) for (const [key, e] of b.fdb) if (!e.fixed && !e.local) b.fdb.delete(key);
  b.multicastRouter = data.get(BR.MCAST_ROUTER)?.u8 ?? b.multicastRouter;
  b.multicastSnooping = data.get(BR.MCAST_SNOOPING)?.u8 ?? b.multicastSnooping;
  b.multicastQuerier = data.get(BR.MCAST_QUERIER)?.u8 ?? b.multicastQuerier;
  b.callIptables = data.get(BR.NF_CALL_IPTABLES)?.u8 ?? b.callIptables;
  b.callIp6tables = data.get(BR.NF_CALL_IP6TABLES)?.u8 ?? b.callIp6tables;
  b.callArptables = data.get(BR.NF_CALL_ARPTABLES)?.u8 ?? b.callArptables;
  b.setDefaultPvid(data.get(BR.VLAN_DEFAULT_PVID)?.u16 ?? b.defaultPvid);
}

/** Priority and address, which together name a bridge in the spanning tree. */
function bridgeId(b: Bridge): Uint8Array {
  const id = new Uint8Array(8);
  id[0] = b.priority >> 8;
  id[1] = b.priority & 255;
  id.set(b.address, 2);
  return id;
}

const bridge: Kind = {
  create(c) {
    const b = new Bridge(c.ns, c.name || 'bridge%d');
    if (c.data) changeBridge(b, c.data);
    return b;
  },
  change: (dev, data) => changeBridge(dev as Bridge, data),
  describe(w, dev) {
    const b = dev as Bridge;
    const id = bridgeId(b);
    // The timers of the spanning tree do not run.
    w.u64(16, 0).u64(17, 0).u64(18, 0).u64(19, 0);
    w.u32(BR.FORWARD_DELAY, centi(b.forwardDelay)).u32(BR.HELLO_TIME, centi(b.helloTime)).u32(BR.MAX_AGE, centi(b.maxAge));
    w.u32(BR.AGEING_TIME, centi(b.ageing)).u32(BR.STP_STATE, b.stp).u16(BR.PRIORITY, b.priority);
    w.u8(BR.VLAN_FILTERING, b.vlanFiltering ? 1 : 0).u16(BR.GROUP_FWD_MASK, b.groupForwardMask);
    w.bytes(BR.BRIDGE_ID, id).bytes(BR.ROOT_ID, id).u16(12, 0).u32(13, 0).u8(14, 0).u8(15, 0).bytes(20, GROUP_ADDRESS);
    w.be16(BR.VLAN_PROTOCOL, ETH_P_8021Q).u16(BR.VLAN_DEFAULT_PVID, b.defaultPvid);
    w.nest(46, () => w.w(0).w(0x1f));
    let learned = 0;
    for (const e of b.fdb.values()) if (!e.fixed && !e.local) learned++;
    w.u32(48, learned).u32(49, 0);
    w.u8(BR.MCAST_ROUTER, b.multicastRouter).u8(BR.MCAST_SNOOPING, b.multicastSnooping).u8(24, 0).u8(BR.MCAST_QUERIER, b.multicastQuerier).u8(42, 0);
    w.u32(26, 16).u32(27, 4096).u32(28, 2).u32(29, 2).u8(43, 2).u8(44, 1);
    w.u64(30, 100).u64(31, 26000).u64(32, 25500).u64(33, 12500).u64(34, 1000).u64(35, 3124);
    w.u8(BR.NF_CALL_IPTABLES, b.callIptables).u8(BR.NF_CALL_IP6TABLES, b.callIp6tables).u8(BR.NF_CALL_ARPTABLES, b.callArptables);
  },
};

const PORT = {
  STATE: 1, PRIORITY: 2, COST: 3, MODE: 4, GUARD: 5, PROTECT: 6, FAST_LEAVE: 7, LEARNING: 8, FLOOD: 9, FLUSH: 24, MCAST_FLOOD: 27,
  BCAST_FLOOD: 30, ISOLATED: 33,
} as const;

/** Settings of a port, from `ip link set type bridge_slave` and `bridge link set`. */
export function changePort(p: BridgePort, data: Attributes): void {
  const flag = (type: number, was: boolean): boolean => {
    const a = data.get(type);
    return a ? a.u8 !== 0 : was;
  };
  const state = data.get(PORT.STATE)?.u8;
  if (state !== undefined) p.state = state > 4 ? refuse(EINVAL) : state;
  const priority = data.get(PORT.PRIORITY)?.u16;
  if (priority !== undefined) p.priority = priority > 63 ? refuse(ERANGE) : priority;
  const cost = data.get(PORT.COST)?.u32;
  if (cost !== undefined) p.cost = cost < 1 || cost > 65535 ? refuse(ERANGE) : cost;
  p.hairpin = flag(PORT.MODE, p.hairpin);
  p.guard = flag(PORT.GUARD, p.guard);
  p.rootBlock = flag(PORT.PROTECT, p.rootBlock);
  p.fastLeave = flag(PORT.FAST_LEAVE, p.fastLeave);
  p.learning = flag(PORT.LEARNING, p.learning);
  p.flood = flag(PORT.FLOOD, p.flood);
  p.multicastFlood = flag(PORT.MCAST_FLOOD, p.multicastFlood);
  p.broadcastFlood = flag(PORT.BCAST_FLOOD, p.broadcastFlood);
  p.isolated = flag(PORT.ISOLATED, p.isolated);
  if (data.has(PORT.FLUSH)) p.bridge.forgetPort(p);
}
export function describePort(w: Writer, p: BridgePort): void {
  const bit = (b: boolean): number => (b ? 1 : 0);
  const id = bridgeId(p.bridge);
  const number = (p.priority << 10) | p.number;
  w.u8(PORT.STATE, p.state).u16(PORT.PRIORITY, p.priority).u32(PORT.COST, p.cost).u8(PORT.MODE, bit(p.hairpin)).u8(PORT.GUARD, bit(p.guard));
  w.u8(PORT.PROTECT, bit(p.rootBlock)).u8(PORT.FAST_LEAVE, bit(p.fastLeave)).u8(28, 0).u8(PORT.LEARNING, bit(p.learning)).u8(PORT.FLOOD, bit(p.flood));
  w.u8(PORT.MCAST_FLOOD, bit(p.multicastFlood)).u8(PORT.BCAST_FLOOD, bit(p.broadcastFlood)).u8(10, 0).u8(12, 0).bytes(13, id).bytes(14, id);
  w.u16(15, number).u16(16, 0).u16(17, number).u16(18, p.number).u8(19, 0).u8(20, 0).u8(29, 0).u16(31, 0).u8(32, 0).u8(35, 0).u8(36, 0);
  w.u8(PORT.ISOLATED, bit(p.isolated)).u8(39, 0).u8(40, 0).u8(43, 0).u64(21, 0).u64(22, 0).u64(23, 0).u8(25, 1).u32(37, 512).u32(38, 0).u32(41, 0).u32(42, 0);
}

export const kinds: ReadonlyMap<string, Kind> = new Map([
  ['veth', veth], ['dummy', dummy], ['vlan', vlan], ['macvlan', macvlan], ['ipvlan', ipvlan], ['bridge', bridge], ['tun', tun],
]);
