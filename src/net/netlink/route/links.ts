/** RTM_GETLINK: how a device looks in messages. The order of the attributes is the one that a real system uses. */
import { ENODEV, EINVAL } from '../../../kernel/errno.ts';
import { Bridge } from '../../bridge.ts';
import type { VlanEntry } from '../../bridge.ts';
import { AF_BRIDGE, AF_INET, AF_INET6, AF_UNSPEC } from '../../constants.ts';
import type { DeviceConf4, DeviceConf6 } from '../../conf.ts';
import type { NetDevice } from '../../device.ts';
import type { NetNamespace } from '../../namespace.ts';
import { refuse, Writer } from '../attributes.ts';
import type { Answer, Reply } from '../socket.ts';
import { describePort, kinds } from './kinds.ts';
import { namespaceById, namespaceId, RTM_DELLINK, RTM_NEWLINK, ticks } from './message.ts';
import type { Handler, Query } from './message.ts';

export const IFLA = {
  ADDRESS: 1, BROADCAST: 2, IFNAME: 3, MTU: 4, LINK: 5, QDISC: 6, STATS: 7, MASTER: 10, PROTINFO: 12, TXQLEN: 13, MAP: 14, OPERSTATE: 16,
  LINKMODE: 17, LINKINFO: 18, NET_NS_PID: 19, IFALIAS: 20, NUM_VF: 21, STATS64: 23, AF_SPEC: 26, GROUP: 27, NET_NS_FD: 28, EXT_MASK: 29,
  PROMISCUITY: 30, NUM_TX_QUEUES: 31, NUM_RX_QUEUES: 32, CARRIER: 33, CARRIER_CHANGES: 35, LINK_NETNSID: 37, PROTO_DOWN: 39,
  GSO_MAX_SEGS: 40, GSO_MAX_SIZE: 41, XDP: 43, IF_NETNSID: 46, CARRIER_UP_COUNT: 47, CARRIER_DOWN_COUNT: 48, NEW_IFINDEX: 49, MIN_MTU: 50,
  MAX_MTU: 51, PROP_LIST: 52, ALT_IFNAME: 53, GRO_MAX_SIZE: 58, TSO_MAX_SIZE: 59, TSO_MAX_SEGS: 60, ALLMULTI: 61, DEVLINK_PORT: 62,
  GSO_IPV4_MAX_SIZE: 63, GRO_IPV4_MAX_SIZE: 64, DPLL_PIN: 65, MAX_PACING: 66, NETNS_IMMUTABLE: 67, HEADROOM: 68, TAILROOM: 69,
} as const;
export const INFO_KIND = 1;
export const INFO_DATA = 2;
export const INFO_SLAVE_KIND = 4;
export const INFO_SLAVE_DATA = 5;

const RTEXT_FILTER_BRVLAN = 2;
const RTEXT_FILTER_BRVLAN_COMPRESSED = 4;
const RTEXT_FILTER_SKIP_STATS = 8;

export const BRIDGE_VLAN_PVID = 2;
export const BRIDGE_VLAN_UNTAGGED = 4;

/** Settings in the order of IPV4_DEVCONF_*, which starts at 1. */
const CONF4: readonly (keyof DeviceConf4)[] = [
  'forwarding', 'mc_forwarding', 'proxy_arp', 'accept_redirects', 'secure_redirects', 'send_redirects', 'shared_media', 'rp_filter',
  'accept_source_route', 'bootp_relay', 'log_martians', 'tag', 'arp_filter', 'medium_id', 'disable_xfrm', 'disable_policy', 'force_igmp_version',
  'arp_announce', 'arp_ignore', 'promote_secondaries', 'arp_accept', 'arp_notify', 'accept_local', 'src_valid_mark', 'proxy_arp_pvlan',
  'route_localnet', 'igmpv2_unsolicited_report_interval', 'igmpv3_unsolicited_report_interval', 'ignore_routes_with_linkdown',
  'drop_unicast_in_l2_multicast', 'drop_gratuitous_arp', 'bc_forwarding', 'arp_evict_nocarrier',
];
/** Settings in the order of DEVCONF_*. Those that do not exist here are shown as 0. */
const CONF6: readonly (keyof DeviceConf6)[] = [
  'forwarding', 'hop_limit', 'mtu', 'accept_ra', 'accept_redirects', 'autoconf', 'dad_transmits', 'router_solicitations', 'router_solicitation_interval',
  'router_solicitation_delay', 'use_tempaddr', 'temp_valid_lft', 'temp_prefered_lft', 'regen_max_retry', 'max_desync_factor', 'max_addresses',
  'force_mld_version', 'accept_ra_defrtr', 'accept_ra_pinfo', 'accept_ra_rtr_pref', 'router_probe_interval', 'accept_ra_rt_info_max_plen', 'proxy_ndp',
  'optimistic_dad', 'accept_source_route', 'mc_forwarding', 'disable_ipv6', 'accept_dad', 'force_tllao', 'ndisc_notify', 'mldv1_unsolicited_report_interval',
  'mldv2_unsolicited_report_interval', 'suppress_frag_ndisc', 'accept_ra_from_local', 'use_optimistic', 'accept_ra_mtu', 'stable_secret', 'use_oif_addrs_only',
  'accept_ra_min_hop_limit', 'ignore_routes_with_linkdown', 'drop_unicast_in_l2_multicast', 'drop_unsolicited_na', 'keep_addr_on_down',
  'router_solicitation_max_interval', 'seg6_enabled', 'seg6_require_hmac', 'enhanced_dad', 'addr_gen_mode', 'disable_policy', 'accept_ra_rt_info_min_plen',
  'ndisc_tclass', 'rpl_seg_enabled', 'ra_defrtr_metric', 'ioam6_enabled', 'ioam6_id', 'ioam6_id_wide', 'ndisc_evict_nocarrier', 'accept_untracked_na',
  'accept_ra_min_lft', 'force_forwarding',
];
/** Times that the messages give in milliseconds. */
const IN_MILLISECONDS = new Set(['router_solicitation_interval', 'router_solicitation_delay', 'router_solicitation_max_interval', 'router_probe_interval']);

/** The counters of struct rtnl_link_stats, in its order. */
function counters(dev: NetDevice): number[] {
  const s = dev.stats;
  const c = [s.rxPackets, s.txPackets, s.rxBytes, s.txBytes, s.rxErrors, s.txErrors, s.rxDropped, s.txDropped, s.rxMulticast, s.collisions];
  while (c.length < 25) c.push(0);
  return c;
}
export function writeStats64(w: Writer, type: number, dev: NetDevice): void {
  w.nest(type, () => counters(dev).forEach((v) => w.x(v)));
}

/** NUL-free name of what schedules the packets of a device. */
export const queueKind = (dev: NetDevice): string => (dev.scheduled ? 'noqueue' : 'noop');

export const IFLA_INET6_RA_MTU = 9;

function writeInet6(w: Writer, dev: NetDevice, stats: boolean): void {
  const c = dev.conf6;
  w.u32(1, (dev.ready6 ? 0x80000000 : 0) + dev.flags6);
  w.nest(5, () => w.w(65535).w(ticks(dev.ns.kernel.now())).w(dev.neigh6.base_reachable_time_ms).w(dev.neigh6.retrans_time_ms));
  w.nest(2, () => {
    for (const key of CONF6) {
      const v = c[key];
      // The secret stays one.
      w.w(typeof v !== 'number' ? 0 : IN_MILLISECONDS.has(key) ? v * 1000 : v);
    }
  });
  if (stats) {
    w.nest(3, () => {
      w.x(38);
      for (let i = 1; i < 38; i++) w.x(0);
    });
    w.nest(6, () => {
      w.x(7);
      for (let i = 1; i < 7; i++) w.x(0);
    });
  }
  w.ip(7, dev.token6).u8(8, c.addr_gen_mode);
  if (dev.routerMtu !== 0) w.u32(IFLA_INET6_RA_MTU, dev.routerMtu);
}
/** What there is to say about IPv6 at a device. */
export function inet6Message(dev: NetDevice): Reply {
  const w = new Writer();
  w.b(AF_INET6).b(0).h(dev.type).w(dev.index).w(dev.shownFlags).w(0).text(IFLA.IFNAME, dev.name);
  if (dev.address.length > 0) w.bytes(IFLA.ADDRESS, dev.address);
  w.u32(IFLA.MTU, dev.mtu);
  if (dev.link) w.u32(IFLA.LINK, dev.link.index);
  w.u8(IFLA.OPERSTATE, dev.operState).nest(IFLA.PROTINFO, () => writeInet6(w, dev, true));
  return { type: RTM_NEWLINK, body: w.finish() };
}

export interface LinkOptions {
  gone?: boolean;
  /** Which flags changed, for notifications. */
  changed?: number;
  mask?: number;
  /** Seen from another namespace, by its number there. */
  targetId?: number;
}

/** What `ip -d link` prints about a device. */
export function linkMessage(dev: NetDevice, o: LinkOptions = {}): Reply {
  const w = new Writer();
  const stats = !((o.mask ?? 0) & RTEXT_FILTER_SKIP_STATS);
  w.b(AF_UNSPEC).b(0).h(dev.type).w(dev.index).w(dev.shownFlags).w(o.changed ?? 0);
  if (o.targetId !== undefined) w.u32(IFLA.IF_NETNSID, o.targetId);
  w.text(IFLA.IFNAME, dev.name).u32(IFLA.TXQLEN, dev.queueLength).u8(IFLA.OPERSTATE, dev.operState).u8(IFLA.LINKMODE, dev.linkMode);
  w.u8(IFLA.NETNS_IMMUTABLE, dev.immovable ? 1 : 0).u32(IFLA.MTU, dev.mtu).u32(IFLA.MIN_MTU, dev.minMtu).u32(IFLA.MAX_MTU, dev.maxMtu);
  w.u32(IFLA.GROUP, dev.group).u32(IFLA.PROMISCUITY, dev.promiscuity).u32(IFLA.ALLMULTI, dev.allMulti).u32(IFLA.NUM_TX_QUEUES, dev.txQueues);
  w.u32(IFLA.GSO_MAX_SEGS, 65535).u32(IFLA.GSO_MAX_SIZE, 65536).u32(IFLA.GRO_MAX_SIZE, 65536).u32(IFLA.GSO_IPV4_MAX_SIZE, 65536);
  w.u32(IFLA.GRO_IPV4_MAX_SIZE, 65536).u32(IFLA.TSO_MAX_SIZE, dev.offloads ? 524280 : 65536).u32(IFLA.TSO_MAX_SEGS, 65535).u32(IFLA.MAX_PACING, 0);
  w.u32(IFLA.NUM_RX_QUEUES, dev.rxQueues);
  if (dev.master) w.u32(IFLA.MASTER, dev.master.index);
  w.u8(IFLA.CARRIER, dev.carrier ? 1 : 0);
  if (dev.alias !== '') w.text(IFLA.IFALIAS, dev.alias);
  w.u32(IFLA.CARRIER_CHANGES, dev.carrierChanges).u32(IFLA.CARRIER_UP_COUNT, dev.carrierUps);
  w.u32(IFLA.CARRIER_DOWN_COUNT, dev.carrierChanges - dev.carrierUps).u16(IFLA.HEADROOM, 0).u16(IFLA.TAILROOM, 0).u8(IFLA.PROTO_DOWN, 0);
  if (dev.address.length > 0) w.bytes(IFLA.ADDRESS, dev.address).bytes(IFLA.BROADCAST, dev.broadcast);
  if (stats) {
    writeStats64(w, IFLA.STATS64, dev);
    w.nest(IFLA.STATS, () => counters(dev).slice(0, 24).forEach((v) => w.w(v % 2 ** 32)));
  }
  w.nest(IFLA.XDP, () => w.u8(2, 0));
  writeInfo(w, dev);
  const { link } = dev;
  if (link) {
    w.u32(IFLA.LINK, link.index);
    if (link.ns !== dev.ns) w.u32(IFLA.LINK_NETNSID, namespaceId(dev.ns, link.ns));
  }
  w.text(IFLA.QDISC, queueKind(dev));
  w.nest(IFLA.AF_SPEC, () => {
    w.nest(AF_INET, () => w.nest(1, () => CONF4.forEach((key) => w.w(dev.conf4[key]))));
    if (dev.inet6) w.nest(AF_INET6, () => writeInet6(w, dev, stats));
  });
  w.bytes(IFLA.MAP, new Uint8Array(32));
  if (dev.altNames.length > 0) w.nest(IFLA.PROP_LIST, () => dev.altNames.forEach((n) => w.text(IFLA.ALT_IFNAME, n)), true);
  w.nest(IFLA.DEVLINK_PORT, () => {}, true).nest(IFLA.DPLL_PIN, () => {}, true);
  return { type: o.gone ? RTM_DELLINK : RTM_NEWLINK, body: w.finish() };
}

function writeInfo(w: Writer, dev: NetDevice): void {
  const port = dev.master instanceof Bridge ? dev.master.ports.get(dev) : undefined;
  if (dev.kind === '' && !port) return;
  w.nest(IFLA.LINKINFO, () => {
    if (dev.kind !== '') {
      w.text(INFO_KIND, dev.kind);
      const describe = kinds.get(dev.kind)?.describe;
      if (describe) w.nest(INFO_DATA, () => describe(w, dev));
    }
    if (port) {
      w.text(INFO_SLAVE_KIND, 'bridge');
      w.nest(INFO_SLAVE_DATA, () => describePort(w, port));
    }
  });
}

/** VLANs of a port or of the bridge itself, alone or as ranges. */
function writeVlans(w: Writer, vlans: Map<number, VlanEntry>, compressed: boolean): void {
  const flags = (e: VlanEntry): number => (e.pvid ? BRIDGE_VLAN_PVID : 0) | (e.untagged ? BRIDGE_VLAN_UNTAGGED : 0);
  const entry = (id: number, f: number): void => void w.nest(2, () => w.h(f).h(id));
  const list = [...vlans].sort((a, b) => a[0] - b[0]);
  for (let i = 0; i < list.length; i++) {
    const [id, e] = list[i]!;
    let last = i;
    if (compressed && !e.pvid) while (list[last + 1]?.[0] === list[last]![0] + 1 && flags(list[last + 1]![1]) === flags(e)) last++;
    if (last === i) entry(id, flags(e));
    else {
      entry(id, flags(e) | 8);
      entry(list[last]![0], flags(e) | 16);
      i = last;
    }
  }
}

/** The view of `bridge link` and `bridge vlan`. */
export function bridgeMessage(dev: NetDevice, mask: number, gone = false): Reply | null {
  const bridge = dev instanceof Bridge ? dev : dev.master instanceof Bridge ? dev.master : null;
  if (!bridge) return null;
  const port = bridge.ports.get(dev);
  const vlans = (mask & (RTEXT_FILTER_BRVLAN | RTEXT_FILTER_BRVLAN_COMPRESSED)) !== 0;
  if (!port && !vlans) return null;
  const w = new Writer();
  w.b(AF_BRIDGE).b(0).h(dev.type).w(dev.index).w(dev.shownFlags).w(0);
  w.text(IFLA.IFNAME, dev.name).u32(IFLA.MASTER, bridge.index).u32(IFLA.MTU, dev.mtu).u8(IFLA.OPERSTATE, dev.operState).bytes(IFLA.ADDRESS, dev.address);
  if (dev.link) w.u32(IFLA.LINK, dev.link.index);
  if (port && !vlans) w.nest(IFLA.PROTINFO, () => describePort(w, port), true);
  if (vlans) w.nest(IFLA.AF_SPEC, () => writeVlans(w, port?.vlans ?? bridge.vlans, (mask & RTEXT_FILTER_BRVLAN_COMPRESSED) !== 0));
  return { type: gone ? RTM_DELLINK : RTM_NEWLINK, body: w.finish() };
}

/** Which device a request is about. */
export function findDevice(q: Query, ns = q.ns): NetDevice | undefined {
  const index = q.head.getInt32(4, true);
  if (index > 0) return ns.devices.get(index);
  if (index < 0) refuse(EINVAL, 'ifindex can not be negative');
  const name = q.attributes.get(IFLA.IFNAME) ?? q.attributes.get(IFLA.ALT_IFNAME);
  return name && ns.byName(name.text);
}

function target(q: Query): { ns: NetNamespace; id?: number } {
  const a = q.attributes.get(IFLA.IF_NETNSID);
  return a ? { ns: namespaceById(q.ns, a.i32), id: a.i32 } : { ns: q.ns };
}

export const getLink: Handler = {
  header: 16,
  filtered: (q) => (q.family !== AF_BRIDGE && (q.attributes.has(IFLA.MASTER) || q.attributes.has(IFLA.LINKINFO)) ? 'entries' : false),
  joined: (q) => q.family === AF_INET6,
  *dump(q) {
    const a = q.attributes;
    const mask = a.get(IFLA.EXT_MASK)?.u32 ?? 0;
    const { ns, id } = target(q);
    const master = a.get(IFLA.MASTER)?.u32;
    const kind = a.get(IFLA.LINKINFO)?.nested.get(INFO_KIND)?.text;
    for (const dev of [...ns.devices.values()].sort((x, y) => x.index - y.index)) {
      if (dev.dead || dev.ns !== ns) continue;
      if (q.family === AF_BRIDGE) {
        const m = bridgeMessage(dev, mask);
        if (m) yield m;
        continue;
      }
      if (q.family === AF_INET6) {
        if (dev.inet6) yield inet6Message(dev);
        continue;
      }
      if (master !== undefined && (dev.master?.index ?? 0) !== master) continue;
      if (kind !== undefined && dev.kind !== kind) continue;
      yield linkMessage(dev, id === undefined ? { mask } : { mask, targetId: id });
    }
  },
  run(q): Answer {
    q.needHeader('Invalid header for get link');
    const { ns, id } = target(q);
    if (q.head.getInt32(4, true) === 0 && !q.attributes.has(IFLA.IFNAME) && !q.attributes.has(IFLA.ALT_IFNAME)) refuse(EINVAL);
    const dev = findDevice(q, ns) ?? refuse(ENODEV);
    const mask = q.attributes.get(IFLA.EXT_MASK)?.u32 ?? 0;
    return [linkMessage(dev, id === undefined ? { mask } : { mask, targetId: id })];
  },
};
