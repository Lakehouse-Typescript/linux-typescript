/** The smaller parts of rtnetlink: queueing, settings of devices, numbers of namespaces, statistics. */
import { EEXIST, EINVAL, ENODEV, ENOSPC, EOPNOTSUPP, ESRCH } from '../../../kernel/errno.ts';
import { familyOf, ipBits, ipBytes } from '../../addr.ts';
import type { Ip, Ip6 } from '../../addr.ts';
import { Bridge } from '../../bridge.ts';
import { AF_BRIDGE, AF_INET, AF_INET6, AF_UNSPEC } from '../../constants.ts';
import { QUEUED_PACKET } from '../../conf.ts';
import type { DeviceConf4, DeviceConf6, NeighbourConf } from '../../conf.ts';
import type { NetDevice } from '../../device.ts';
import type { Option } from '../../discovery.ts';
import { RT_SCOPE_SITE } from '../../fib.ts';
import type { NetconfKey, NetNamespace } from '../../namespace.ts';
import { refuse, Writer } from '../attributes.ts';
import type { Answer, Reply } from '../socket.ts';
import { queueKind, writeStats64 } from './links.ts';
import {
  GROUP_NSID, namespaceId, RTM_DELANYCAST, RTM_DELMULTICAST, RTM_DELNETCONF, RTM_NEWANYCAST, RTM_NEWMULTICAST, RTM_NEWNDUSEROPT, RTM_NEWNEIGHTBL, RTM_NEWNETCONF,
  RTM_NEWNSID, RTM_NEWPREFIX, RTM_NEWQDISC, RTM_NEWSTATS, ticks,
} from './message.ts';
import type { Handler, Query } from './message.ts';

const byIndex = (ns: NetNamespace): NetDevice[] => [...ns.devices.values()].sort((x, y) => x.index - y.index);

// ---- queueing disciplines: packets leave at once here, so there is only "noqueue"

const TC_H_ROOT = 0xffffffff;

export const getQdisc: Handler = {
  header: 20,
  *dump(q) {
    const only = q.head.getInt32(4, true);
    for (const dev of byIndex(q.ns)) {
      if (!dev.up || (only !== 0 && dev.index !== only)) continue;
      const w = new Writer();
      w.b(0).b(0).h(0).w(dev.index).w(0).w(TC_H_ROOT).w(2);
      w.text(1, queueKind(dev)).u8(12, 0);
      w.nest(7, () => w.nest(1, () => w.raw(new Uint8Array(16))).nest(3, () => w.raw(new Uint8Array(20))));
      w.nest(3, () => w.raw(new Uint8Array(40)));
      yield { type: RTM_NEWQDISC, body: w.finish() };
    }
  },
  run: (q) => refuse(q.ns.devices.has(q.head.getInt32(4, true)) ? EOPNOTSUPP : ENODEV),
};

/** Kinds of things that do not exist here: classes, filters, next hop objects. */
export const nothing = (header: number, errno: number): Handler => ({ header, dump: () => [], run: () => refuse(errno) });
/** Requests to make them. */
export const unsupported = (text = ''): Handler => ({
  header: 0,
  run(q): Answer {
    q.admin();
    refuse(EOPNOTSUPP, text);
  },
});

// ---- settings of devices

const NETCONFA = { IFINDEX: 1, FORWARDING: 2, RP_FILTER: 3, MC_FORWARDING: 4, PROXY_NEIGH: 5, IGNORE_ROUTES_WITH_LINKDOWN: 6, BC_FORWARDING: 8 } as const;
const IFINDEX_ALL = -1;
const IFINDEX_DEFAULT = -2;

function writeConf(family: number, index: number, c: DeviceConf4 | DeviceConf6): Reply {
  const w = new Writer();
  w.b(family).b(0).h(0).u32(NETCONFA.IFINDEX, index).u32(NETCONFA.FORWARDING, c.forwarding);
  if ('rp_filter' in c) {
    w.u32(NETCONFA.RP_FILTER, c.rp_filter).u32(NETCONFA.MC_FORWARDING, c.mc_forwarding).u32(NETCONFA.BC_FORWARDING, c.bc_forwarding);
    w.u32(NETCONFA.PROXY_NEIGH, c.proxy_arp);
  } else w.u32(NETCONFA.MC_FORWARDING, 0).u32(NETCONFA.PROXY_NEIGH, c.proxy_ndp);
  w.u32(NETCONFA.IGNORE_ROUTES_WITH_LINKDOWN, c.ignore_routes_with_linkdown);
  return { type: RTM_NEWNETCONF, body: w.finish() };
}
export function netconfMessage(dev: NetDevice, family: number, gone = false): Reply {
  if (!gone) return writeConf(family, dev.index, family === AF_INET ? dev.conf4 : dev.conf6);
  return { type: RTM_DELNETCONF, body: new Writer().b(family).b(0).h(0).u32(NETCONFA.IFINDEX, dev.index).finish() };
}
const KEYS: Record<NetconfKey, [attribute: number, v4: keyof DeviceConf4, v6: keyof DeviceConf6 | null]> = {
  forwarding: [NETCONFA.FORWARDING, 'forwarding', 'forwarding'], rp_filter: [NETCONFA.RP_FILTER, 'rp_filter', null],
  mc_forwarding: [NETCONFA.MC_FORWARDING, 'mc_forwarding', 'mc_forwarding'], bc_forwarding: [NETCONFA.BC_FORWARDING, 'bc_forwarding', null],
  proxy: [NETCONFA.PROXY_NEIGH, 'proxy_arp', 'proxy_ndp'],
  ignore_routes_with_linkdown: [NETCONFA.IGNORE_ROUTES_WITH_LINKDOWN, 'ignore_routes_with_linkdown', 'ignore_routes_with_linkdown'],
};

// ---- what routers said

const ICMP6_ROUTER_ADVERTISEMENT = 134;
const PREFIX_OPTION = 3;

/** An option of a router advertisement, as it came. */
export function optionMessage(dev: NetDevice, router: Ip6, o: Option): Reply {
  const size = o.value.length + 2;
  const w = new Writer().b(AF_INET6).b(0).h(size).w(dev.index).b(ICMP6_ROUTER_ADVERTISEMENT).b(0).h(0).w(0);
  return { type: RTM_NEWNDUSEROPT, body: w.b(o.type).b(size >> 3).raw(o.value).ip(1, router).finish() };
}
export function prefixMessage(dev: NetDevice, net: Ip6, length: number, flags: number, valid: number, preferred: number): Reply {
  const w = new Writer().b(AF_INET6).b(0).h(0).w(dev.index).b(PREFIX_OPTION).b(length).b(flags).b(0);
  return { type: RTM_NEWPREFIX, body: w.ip(1, net).nest(2, () => w.w(preferred).w(valid)).finish() };
}

/** One setting that somebody changed. */
export function settingMessage(ns: NetNamespace, family: number, index: number, key: NetconfKey): Reply {
  const [attribute, v4, v6] = KEYS[key];
  const c = confOf(ns, family, index);
  const v = 'rp_filter' in c ? c[v4] : (c as DeviceConf6)[v6!];
  return { type: RTM_NEWNETCONF, body: new Writer().b(family).b(0).h(0).u32(NETCONFA.IFINDEX, index).u32(attribute, Number(v)).finish() };
}
function confOf(ns: NetNamespace, family: number, index: number): DeviceConf4 | DeviceConf6 {
  const v4 = family === AF_INET;
  if (index === IFINDEX_ALL) return v4 ? ns.sysctl.all4 : ns.sysctl.all6;
  if (index === IFINDEX_DEFAULT) return v4 ? ns.sysctl.default4 : ns.sysctl.default6;
  const dev = ns.devices.get(index) ?? refuse(EINVAL);
  return v4 ? dev.conf4 : dev.inet6 ? dev.conf6 : refuse(EINVAL);
}
export const getNetconf: Handler = {
  header: 4,
  joined: (q) => q.family === AF_INET || q.family === AF_INET6,
  *dump(q) {
    for (const f of [AF_INET, AF_INET6]) {
      if (!q.wants(f)) continue;
      const devices = byIndex(q.ns).filter((d) => f === AF_INET || d.inet6);
      for (const index of [...devices.map((d) => d.index), IFINDEX_ALL, IFINDEX_DEFAULT]) yield writeConf(f, index, confOf(q.ns, f, index));
    }
  },
  run(q): Answer {
    q.needHeader();
    if (q.family !== AF_INET && q.family !== AF_INET6) refuse(EOPNOTSUPP);
    const index = (q.attributes.get(NETCONFA.IFINDEX) ?? refuse(EINVAL)).i32;
    return [writeConf(q.family, index, confOf(q.ns, q.family, index))];
  },
};

// ---- timing of neighbour resolution

function writeTiming(w: Writer, c: NeighbourConf, index: number): void {
  w.nest(6, () => {
    if (index !== 0) w.u32(1, index);
    w.u32(2, 1).u32(16, c.unres_qlen_bytes).u32(8, Math.floor(c.unres_qlen_bytes / QUEUED_PACKET)).u32(14, c.proxy_qlen).u32(9, c.app_solicit).u32(10, c.ucast_solicit).u32(11, c.mcast_solicit).u32(17, c.mcast_resolicit);
    w.u64(3, c.base_reachable_time_ms).u64(4, c.base_reachable_time_ms).u64(6, c.gc_stale_time * 1000).u64(7, c.delay_first_probe_time * 1000);
    w.u64(5, c.retrans_time_ms).u64(12, c.anycast_delay * 10).u64(13, c.proxy_delay * 10).u64(15, c.locktime * 10).u64(19, c.interval_probe_time_ms);
  });
}
export const getNeighbourTable: Handler = {
  header: 4,
  *dump(q) {
    for (const f of [AF_INET, AF_INET6]) {
      if (q.family !== AF_UNSPEC && q.family !== f) continue;
      const t = q.ns.neighbours(f);
      const c = t.conf;
      const name = f === AF_INET ? 'arp_cache' : 'ndisc_cache';
      const w = new Writer();
      w.b(f).b(0).h(0).text(1, name).u64(8, c.gc_interval * 1000).u32(2, c.gc_thresh1).u32(3, c.gc_thresh2).u32(4, c.gc_thresh3);
      const count = [...t.all()].length;
      w.nest(5, () => w.h(f === AF_INET ? 4 : 16).h(f === AF_INET ? 336 : 392).w(count).w(0).w(0).w(0).w(7).h(0).h(0).w(0));
      w.nest(7, () => w.raw(new Uint8Array(88)));
      writeTiming(w, c, 0);
      yield { type: RTM_NEWNEIGHTBL, body: w.finish() };
      for (const dev of byIndex(q.ns).reverse()) {
        const d = new Writer();
        d.b(f).b(0).h(0).text(1, name);
        writeTiming(d, f === AF_INET ? dev.neigh4 : dev.neigh6, dev.index);
        yield { type: RTM_NEWNEIGHTBL, body: d.finish() };
      }
    }
  },
};

// ---- numbers for other namespaces, see ip-netns(8)

const NETNSA = { NSID: 1, PID: 2, FD: 3, TARGET_NSID: 4 } as const;

function nsidMessage(id: number): Reply {
  return { type: RTM_NEWNSID, body: new Writer().b(0).b(0).h(0).u32(NETNSA.NSID, id).finish() };
}
function peer(q: Query): NetNamespace {
  const pid = q.attributes.get(NETNSA.PID);
  const fd = q.attributes.get(NETNSA.FD);
  if (pid) return q.task.findNetns?.('pid', pid.u32) ?? refuse(ESRCH);
  if (fd) return q.task.findNetns?.('fd', fd.u32) ?? refuse(EINVAL);
  return refuse(EINVAL, 'Peer netns reference is missing');
}
export const newNsid: Handler = {
  header: 4,
  run(q): Answer {
    q.admin();
    const id = (q.attributes.get(NETNSA.NSID) ?? refuse(EINVAL, 'nsid is missing')).i32;
    const other = peer(q);
    if (q.ns.peerIds.has(other)) refuse(EEXIST, 'Peer netns already has a nsid assigned');
    if (id >= 0 && [...q.ns.peerIds.values()].includes(id)) refuse(ENOSPC, 'The specified nsid is already used');
    if (id >= 0) q.ns.peerIds.set(other, id);
    else namespaceId(q.ns, other);
    q.ns.netlink?.publishReply(0, GROUP_NSID, nsidMessage(q.ns.peerIds.get(other)!));
  },
};
export const getNsid: Handler = {
  header: 4,
  *dump(q) {
    for (const id of [...q.ns.peerIds.values()].sort((a, b) => a - b)) yield nsidMessage(id);
  },
  run(q): Answer {
    const known = q.attributes.get(NETNSA.NSID);
    if (known) return [nsidMessage([...q.ns.peerIds.values()].includes(known.i32) ? known.i32 : -1)];
    return [nsidMessage(namespaceId(q.ns, peer(q), false))];
  },
};

// ---- statistics, multicast memberships, multicast database

const IFLA_STATS_LINK_64 = 1;
function statsMessage(dev: NetDevice, mask: number): Reply {
  const w = new Writer();
  w.b(0).b(0).h(0).w(dev.index).w(mask);
  if (mask & 1) writeStats64(w, IFLA_STATS_LINK_64, dev);
  return { type: RTM_NEWSTATS, body: w.finish() };
}
export const getStats: Handler = {
  header: 12,
  joined: () => true,
  *dump(q) {
    const mask = q.head.getUint32(8, true);
    if (mask === 0) refuse(EINVAL, 'Filter mask must be set for stats dump');
    for (const dev of byIndex(q.ns)) yield statsMessage(dev, mask);
  },
  run(q): Answer {
    const mask = q.head.getUint32(8, true);
    if (mask === 0) refuse(EINVAL, 'Filter mask must be set for stats get');
    return [statsMessage(q.ns.devices.get(q.head.getInt32(4, true)) ?? refuse(ENODEV), mask)];
  },
};

/** An address without an end, which nobody has for himself. */
function sharedAddress(type: number, attribute: number, dev: NetDevice, ip: Ip, since: number, scope: number): Reply {
  const w = new Writer();
  w.b(typeof ip === 'number' ? AF_INET : AF_INET6).b(ipBits(ip)).b(0x80).b(scope).w(dev.index);
  w.bytes(attribute, ipBytes(ip)).nest(6, () => w.w(0xffffffff).w(0xffffffff).w(ticks(since)).w(ticks(since)));
  return { type, body: w.finish() };
}
export const groupMessage = (dev: NetDevice, group: Ip, gone: boolean): Reply =>
  sharedAddress(gone ? RTM_DELMULTICAST : RTM_NEWMULTICAST, 7, dev, group, dev.ns.groupsFor(group).since(dev, group), 0);
export const anycastMessage = (dev: NetDevice, ip: Ip6, since: number, gone: boolean): Reply =>
  sharedAddress(gone ? RTM_DELANYCAST : RTM_NEWANYCAST, 5, dev, ip, since, 0);

/** Which device an answer is limited to. Only exact requests can say that. */
function onlyDevice(q: Query): number {
  const index = q.r.sock.strict ? q.head.getInt32(4, true) : 0;
  return index === 0 || q.ns.devices.has(index) ? index : refuse(ENODEV);
}
const siteWide = (ip: Ip): number => (typeof ip === 'string' && ip.charCodeAt(1) === 5 ? RT_SCOPE_SITE : 0);

export const getMulticast: Handler = {
  only: [AF_INET, AF_INET6],
  header: 8,
  filtered: (q) => onlyDevice(q) !== 0,
  joined: () => true,
  *dump(q) {
    const only = onlyDevice(q);
    for (const dev of byIndex(q.ns)) {
      if (only !== 0 && dev.index !== only) continue;
      for (const ip of [...dev.groups.keys()].reverse()) {
        if (familyOf(ip) === q.family) yield sharedAddress(q.r.type, 7, dev, ip, q.ns.groupsFor(ip).since(dev, ip), siteWide(ip));
      }
    }
  },
};
export const getAnycast: Handler = {
  only: [AF_INET6],
  header: 8,
  filtered: (q) => onlyDevice(q) !== 0,
  *dump(q) {
    const only = onlyDevice(q);
    for (const x of q.ns.anycast.all()) if (only === 0 || x.dev.index === only) yield sharedAddress(q.r.type, 5, x.dev, x.ip, x.since, 0);
  },
};

export const getMdb: Handler = {
  header: 8,
  only: [AF_BRIDGE],
  *dump(q) {
    for (const dev of byIndex(q.ns)) {
      if (!(dev instanceof Bridge)) continue;
      // Groups are not tracked: multicast goes to every port.
      yield { type: q.r.type, body: new Writer().b(0).b(0).h(0).w(dev.index).flag(1).finish() };
    }
  },
  run: () => refuse(EINVAL),
};
