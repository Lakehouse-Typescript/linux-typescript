/**
 * The settings under /proc/sys/net, see "ip-sysctl" in the documentation of the
 * kernel, tcp(7), ip(7) and socket(7). Defaults are those of a real system.
 */
import { takeNumbers } from '../fs/virtual.ts';
import { EINVAL, ENOENT, fail } from '../kernel/errno.ts';
import { loggersOf, NeighbourConf } from './conf.ts';
import type { DeviceConf4, DeviceConf6, NetSettings } from './conf.ts';
import type { NetNamespace } from './namespace.ts';
import { CONGESTION_NAMES } from './tcp/congestion.ts';

export interface NetSysctl {
  /** Below /proc/sys, for example "net/ipv4/ip_forward". */
  path: string;
  /** Text without the final newline. */
  get: () => string;
  /**
   * Takes what a program wrote, and may return how many bytes of it were used.
   * Fails with EINVAL and the like. Null for read-only settings.
   */
  set: ((text: string) => number | void) | null;
}

/** Settings that are kept for whoever asks, but that change nothing here. */
const WITHOUT_EFFECT: Record<string, string> = {
  'bridge/bridge-nf-filter-pppoe-tagged': '0', 'bridge/bridge-nf-filter-vlan-tagged': '0', 'bridge/bridge-nf-pass-vlan-input-dev': '0',
  'core/default_qdisc': 'fq_codel', 'core/netdev_max_backlog': '1000', 'core/netdev_budget': '300', 'core/bpf_jit_enable': '1', 'core/bpf_jit_limit': '264241152',
  'core/busy_poll': '0', 'core/busy_read': '0', 'core/dev_weight': '64', 'core/flow_limit_cpu_bitmap': '0', 'core/flow_limit_table_len': '4096',
  'core/message_burst': '10', 'core/message_cost': '5', 'core/rps_sock_flow_entries': '0', 'core/warnings': '0',
  'core/tstamp_allow_data': '1', 'core/txrehash': '1',
  'ipv4/fib_multipath_hash_fields': '7', 'ipv4/fib_multipath_use_neigh': '0', 'ipv4/fib_notify_on_flag_change': '0', 'ipv4/icmp_echo_enable_probe': '0',
  'ipv4/icmp_errors_use_inbound_ifaddr': '0', 'ipv4/icmp_ignore_bogus_error_responses': '1', 'ipv4/icmp_msgs_burst': '50', 'ipv4/icmp_msgs_per_sec': '1000',
  'ipv4/inet_peer_maxttl': '600', 'ipv4/inet_peer_minttl': '120',
  'ipv4/inet_peer_threshold': '65664', 'ipv4/ip_autobind_reuse': '0', 'ipv4/ip_dynaddr': '0', 'ipv4/ip_early_demux': '1', 'ipv4/ip_forward_update_priority': '1',
  'ipv4/ip_forward_use_pmtu': '0', 'ipv4/ipfrag_low_thresh': '3145728', 'ipv4/ipfrag_max_dist': '64', 'ipv4/nexthop_compat_mode': '1', 'ipv4/raw_l3mdev_accept': '1',
  'ipv4/route/gc_thresh': '-1', 'ipv4/route/max_size': '2147483647', 'ipv4/route/min_adv_mss': '256',
  'ipv4/tcp_adv_win_scale': '1', 'ipv4/tcp_app_win': '31', 'ipv4/tcp_challenge_ack_limit': '2147483647',
  'ipv4/tcp_comp_sack_slack_ns': '100000', 'ipv4/tcp_early_demux': '1', 'ipv4/tcp_fack': '0',
  'ipv4/tcp_fastopen_blackhole_timeout_sec': '0', 'ipv4/tcp_fastopen_key': '00000000-00000000-00000000-00000000', 'ipv4/tcp_frto': '2', 'ipv4/tcp_fwmark_accept': '0',
  'ipv4/tcp_invalid_ratelimit': '500', 'ipv4/tcp_l3mdev_accept': '0', 'ipv4/tcp_limit_output_bytes': '4194304', 'ipv4/tcp_low_latency': '0',
  'ipv4/tcp_max_orphans': '65536', 'ipv4/tcp_max_reordering': '300', 'ipv4/tcp_mem': '95136\t126848\t190272', 'ipv4/tcp_min_rtt_wlen': '300', 'ipv4/tcp_min_tso_segs': '2',
  'ipv4/tcp_mtu_probe_floor': '48', 'ipv4/tcp_mtu_probing': '0', 'ipv4/tcp_no_metrics_save': '0', 'ipv4/tcp_no_ssthresh_metrics_save': '1',
  'ipv4/tcp_pacing_ca_ratio': '120', 'ipv4/tcp_pacing_ss_ratio': '200', 'ipv4/tcp_probe_interval': '600', 'ipv4/tcp_probe_threshold': '8', 'ipv4/tcp_reflect_tos': '0',
  'ipv4/tcp_retrans_collapse': '1', 'ipv4/tcp_shrink_window': '0', 'ipv4/tcp_thin_linear_timeouts': '0', 'ipv4/tcp_tso_win_divisor': '3',
  'ipv4/tcp_workaround_signed_windows': '0', 'ipv4/udp_early_demux': '1', 'ipv4/udp_l3mdev_accept': '0', 'ipv4/udp_mem': '190272\t253696\t380544',
  'ipv4/xfrm4_gc_thresh': '32768',
  'ipv6/anycast_src_echo_reply': '0', 'ipv6/auto_flowlabels': '1', 'ipv6/flowlabel_consistency': '1', 'ipv6/flowlabel_reflect': '0', 'ipv6/flowlabel_state_ranges': '0',
  'ipv6/fwmark_reflect': '0', 'ipv6/idgen_delay': '1', 'ipv6/idgen_retries': '3', 'ipv6/ip6frag_high_thresh': '4194304', 'ipv6/ip6frag_low_thresh': '3145728',
  'ipv6/ip_nonlocal_bind': '0', 'ipv6/max_dst_opts_length': '2147483647', 'ipv6/max_dst_opts_number': '8', 'ipv6/max_hbh_length': '2147483647',
  'ipv6/max_hbh_opts_number': '8', 'ipv6/route/gc_elasticity': '9', 'ipv6/route/gc_interval': '30',
  'ipv6/route/gc_min_interval': '0', 'ipv6/route/gc_thresh': '1024', 'ipv6/route/gc_timeout': '60', 'ipv6/route/max_size': '2147483647',
  'ipv6/route/min_adv_mss': '1220', 'ipv6/route/mtu_expires': '600', 'ipv6/xfrm6_gc_thresh': '32768',
  'netfilter/nf_conntrack_events': '2', 'netfilter/nf_conntrack_expect_max': '4096', 'netfilter/nf_conntrack_helper': '0',
  'netfilter/nf_conntrack_log_invalid': '0', 'netfilter/nf_conntrack_tcp_ignore_invalid_rst': '0',
};

type Scalars<T> = { [K in keyof T]: T[K] extends number ? K : never }[keyof T] & string;

/** Settings that are one number, by directory. */
const CORE: Scalars<NetSettings>[] = ['somaxconn', 'rmem_default', 'rmem_max', 'wmem_default', 'wmem_max', 'optmem_max'];
const IPV4: Scalars<NetSettings>[] = [
  'ip_default_ttl', 'ip_nonlocal_bind', 'ip_no_pmtu_disc', 'ipfrag_time', 'ipfrag_high_thresh', 'icmp_echo_ignore_all',
  'icmp_echo_ignore_broadcasts', 'icmp_ratelimit', 'icmp_ratemask', 'igmp_max_memberships', 'igmp_max_msf', 'igmp_qrv',
  'igmp_link_local_mcast_reports', 'fwmark_reflect', 'fib_multipath_hash_policy', 'tcp_window_scaling',
  'tcp_timestamps', 'tcp_sack', 'tcp_dsack', 'tcp_comp_sack_delay_ns', 'tcp_comp_sack_nr', 'tcp_ecn', 'tcp_ecn_fallback', 'tcp_fastopen', 'tcp_fin_timeout', 'tcp_keepalive_time', 'tcp_keepalive_intvl', 'tcp_keepalive_probes',
  'tcp_syn_retries', 'tcp_syn_linear_timeouts', 'tcp_synack_retries', 'tcp_retries1', 'tcp_retries2', 'tcp_orphan_retries', 'tcp_max_syn_backlog',
  'tcp_max_tw_buckets', 'tcp_tw_reuse', 'tcp_tw_reuse_delay', 'tcp_abort_on_overflow', 'tcp_syncookies', 'tcp_stdurg', 'tcp_rfc1337', 'tcp_moderate_rcvbuf',
  'tcp_slow_start_after_idle', 'tcp_notsent_lowat', 'tcp_autocorking', 'tcp_recovery', 'tcp_early_retrans', 'tcp_reordering', 'tcp_min_snd_mss', 'tcp_base_mss',
  'tcp_rto_min_us', 'tcp_rto_max_ms', 'udp_rmem_min', 'udp_wmem_min',
];
const IPV6: Scalars<NetSettings>[] = ['mld_max_msf', 'mld_qrv'];
const NETFILTER: Scalars<NetSettings>[] = [
  'nf_conntrack_max', 'nf_conntrack_generic_timeout', 'nf_conntrack_icmp_timeout', 'nf_conntrack_icmpv6_timeout', 'nf_conntrack_udp_timeout',
  'nf_conntrack_udp_timeout_stream', 'nf_conntrack_tcp_timeout_syn_sent', 'nf_conntrack_tcp_timeout_syn_recv', 'nf_conntrack_tcp_timeout_established',
  'nf_conntrack_tcp_timeout_fin_wait', 'nf_conntrack_tcp_timeout_close_wait', 'nf_conntrack_tcp_timeout_last_ack', 'nf_conntrack_tcp_timeout_time_wait',
  'nf_conntrack_tcp_timeout_close', 'nf_conntrack_tcp_timeout_max_retrans', 'nf_conntrack_tcp_timeout_unacknowledged', 'nf_conntrack_tcp_loose',
  'nf_conntrack_tcp_be_liberal', 'nf_conntrack_acct', 'nf_conntrack_timestamp', 'nf_conntrack_checksum', 'nf_conntrack_tcp_max_retrans',
];
type Limits = readonly [min: number, max: number];
const INT: Limits = [-2147483648, 2147483647];
/** Of 64 bits, as near as a number can get. */
const BIGGEST = 2 ** 64 - 2048;
const each = (limits: Limits, names: string): Record<string, Limits> => Object.fromEntries(names.split(' ').map((n) => [n, limits]));
/** The smallest and the largest number that a real system takes, by the last part of the name. Without an entry it is any int. */
const LIMITS: Record<string, Limits> = {
  ...each([0, 1], 'tstamp_allow_data txrehash fib_multipath_use_neigh icmp_echo_enable_probe icmp_echo_ignore_all icmp_echo_ignore_broadcasts '
    + 'icmp_errors_use_inbound_ifaddr icmp_ignore_bogus_error_responses ip_autobind_reuse ip_forward_update_priority nexthop_compat_mode raw_l3mdev_accept '
    + 'tcp_autocorking tcp_ecn_fallback tcp_l3mdev_accept tcp_no_ssthresh_metrics_save tcp_reflect_tos tcp_shrink_window udp_l3mdev_accept nf_conntrack_acct '
    + 'nf_conntrack_checksum nf_conntrack_tcp_be_liberal nf_conntrack_tcp_ignore_invalid_rst nf_conntrack_tcp_loose nf_conntrack_timestamp'),
  ...each([0, 2], 'fib_notify_on_flag_change tcp_ecn tcp_tw_reuse nf_conntrack_events'),
  ...each([0, 255], 'fwmark_reflect igmp_link_local_mcast_reports ip_dynaddr ip_early_demux ip_forward_use_pmtu ip_no_pmtu_disc ip_nonlocal_bind '
    + 'tcp_abort_on_overflow tcp_comp_sack_nr tcp_dsack tcp_early_demux tcp_fack tcp_frto tcp_fwmark_accept tcp_keepalive_probes tcp_moderate_rcvbuf '
    + 'tcp_mtu_probing tcp_no_metrics_save tcp_orphan_retries tcp_recovery tcp_retrans_collapse tcp_retries1 tcp_retries2 tcp_rfc1337 tcp_sack '
    + 'tcp_slow_start_after_idle tcp_stdurg tcp_synack_retries tcp_syncookies tcp_thin_linear_timeouts tcp_timestamps tcp_tso_win_divisor '
    + 'tcp_window_scaling tcp_workaround_signed_windows udp_early_demux nf_conntrack_log_invalid nf_conntrack_tcp_max_retrans'),
  // Seconds, which become ticks of a clock in an int.
  ...each([-8589934, 8589934], 'ipfrag_time ip6frag_time base_reachable_time delay_first_probe_time gc_stale_time mtu_expires tcp_fin_timeout tcp_keepalive_intvl '
    + 'tcp_keepalive_time nf_conntrack_generic_timeout nf_conntrack_icmp_timeout nf_conntrack_icmpv6_timeout nf_conntrack_udp_timeout nf_conntrack_udp_timeout_stream '
    + 'nf_conntrack_tcp_timeout_syn_sent nf_conntrack_tcp_timeout_syn_recv nf_conntrack_tcp_timeout_established nf_conntrack_tcp_timeout_fin_wait '
    + 'nf_conntrack_tcp_timeout_close_wait nf_conntrack_tcp_timeout_last_ack nf_conntrack_tcp_timeout_time_wait nf_conntrack_tcp_timeout_close '
    + 'nf_conntrack_tcp_timeout_max_retrans nf_conntrack_tcp_timeout_unacknowledged'),
  ...each([0, INT[1]], 'optmem_max somaxconn icmp_msgs_burst icmp_msgs_per_sec ipfrag_max_dist app_solicit mcast_solicit ucast_solicit mcast_resolicit proxy_qlen '
    + 'unres_qlen_bytes tcp_fastopen_blackhole_timeout_sec icmp_ratelimit ratelimit base_reachable_time_ms retrans_time_ms tcp_invalid_ratelimit anycast_delay '
    + 'locktime proxy_delay retrans_time'),
  ...each([1, INT[1]], 'igmp_qrv mld_qrv tcp_max_reordering tcp_rto_min_us udp_rmem_min udp_wmem_min interval_probe_time_ms'),
  ...each([1, 255], 'ip_default_ttl tcp_min_tso_segs'),
  ...each([48, 65535], 'tcp_min_snd_mss tcp_mtu_probe_floor'),
  ...each([0, 1000], 'tcp_pacing_ca_ratio tcp_pacing_ss_ratio'),
  ...each([0, BIGGEST], 'tcp_comp_sack_delay_ns tcp_comp_sack_slack_ns'),
  ...each([2304, INT[1]], 'rmem_default rmem_max'), ...each([4608, INT[1]], 'wmem_default wmem_max'),
  fib_multipath_hash_policy: [0, 3], fib_multipath_hash_fields: [1, 4095], ipfrag_low_thresh: [0, 4194304], ipfrag_high_thresh: [3145728, BIGGEST],
  min_pmtu: [68, INT[1]], tcp_adv_win_scale: [-31, 31], tcp_app_win: [0, 31], tcp_early_retrans: [0, 4], tcp_min_rtt_wlen: [0, 86400],
  ip_unprivileged_port_start: [0, 65535], tcp_notsent_lowat: [0, 2 ** 32 - 1], tcp_probe_interval: [0, 17179869], tcp_reordering: [1, 300], tcp_rto_max_ms: [1000, 120000],
  tcp_syn_linear_timeouts: [0, 127], tcp_syn_retries: [1, 127], tcp_tw_reuse_delay: [1, 60000], unres_qlen: [0, 1027504],
};
/** Only the first namespace can change these. */
const GLOBAL = new Set(['rmem_default', 'rmem_max', 'wmem_default', 'wmem_max', 'tcp_allowed_congestion_control', 'nf_conntrack_max', 'nf_conntrack_expect_max']);
/** A write is used up to the end of the number, except here and where a number fits into a byte: there it is used whole, whatever follows. */
const USED_WHOLE = new Set(['fib_multipath_hash_fields', 'tcp_notsent_lowat', 'tcp_probe_interval', 'tcp_tw_reuse_delay']);

/** The number at the start of a text, and how much of the text is used. */
function takeNumber(text: string, name: string): [value: number, used: number] {
  const { values, used } = takeNumbers(text, 1);
  const [min, max] = LIMITS[name] ?? INT;
  const v = Number(values[0] ?? fail(EINVAL));
  if (v < min || v > max) fail(EINVAL);
  return [v, (min >= 0 && max <= 255) || USED_WHOLE.has(name) ? text.length : used];
}
/** The first line, or what stands before a zero byte. */
const line = (text: string): string => text.replace(/[\0\n].*$/s, '');

function scalar<T extends object>(path: string, object: T, key: Scalars<T>, changed?: (v: number, before: number) => void): NetSysctl {
  const o = object as Record<string, number>;
  return {
    path,
    get: () => String(o[key]),
    set: (text) => {
      const [v, used] = takeNumber(text, key);
      const before = o[key]!;
      o[key] = v;
      changed?.(v, before);
      return used;
    },
  };
}
/** Several numbers. One that is missing or wrong leaves its place and those behind it as they are. */
function list(path: string, object: number[], min: number): NetSysctl {
  return {
    path,
    get: () => object.join('\t'),
    set: (text) => {
      const { values, used, error } = takeNumbers(text, object.length);
      for (const [i, v] of values.entries()) object[i] = v >= min && v <= INT[1] ? Number(v) : fail(EINVAL);
      return error || values.length === 0 ? fail(EINVAL) : used;
    },
  };
}
/** Two numbers that only make sense together. */
function range(path: string, object: number[], check: (from: number, to: number) => [number, number]): NetSysctl {
  return {
    path,
    get: () => object.join('\t'),
    set: (text) => {
      const { values, used, error } = takeNumbers(text, 2);
      if (error || values.length === 0) fail(EINVAL);
      const [from, to] = check(Number(values[0]), values.length > 1 ? Number(values[1]) : object[1]!);
      object[0] = from;
      object[1] = to;
      return used;
    },
  };
}
/** A list of ports like "80,8000-8080". Neighbours are shown as a range. */
function ports(text: string): string {
  text = text.replace(/\n+$/, '');
  const taken: boolean[] = [];
  const next = /(\w+)(?:-(\w+))?(?:[,\n]|$)/y;
  while (next.lastIndex < text.length) {
    const m = next.exec(text) ?? fail(EINVAL);
    const [from, to] = [m[1]!, m[2] ?? m[1]!].map((n) => Number(takeNumbers(n, 1).values[0] ?? fail(EINVAL))) as [number, number];
    if (to < from || to > 65535) fail(EINVAL);
    for (let i = from; i <= to; i++) taken[i] = true;
  }
  const out: string[] = [];
  for (let i = 0; i < taken.length; i++) {
    if (!taken[i]) continue;
    const from = i;
    while (taken[i + 1]) i++;
    out.push(from === i ? String(i) : `${from}-${i}`);
  }
  return out.join(',');
}
/** Keys as groups of hexadecimal digits: one, or a second one for the time of a change. */
function fastOpenKeys(text: string): string {
  const key = Array(4).fill('([0-9a-f]+)').join('-');
  const m = new RegExp(`^\\s*${key}(?:,\\s*${key}|(?!,))`, 'i').exec(text) ?? fail(EINVAL);
  const digits = m.slice(1).filter(Boolean).map((d) => d.toLowerCase().slice(-8).padStart(8, '0'));
  return [digits.slice(0, 4), digits.slice(4)].filter((k) => k.length > 0).map((k) => k.join('-')).join(',');
}

const made = new WeakMap<NetNamespace, { devices: string; all: NetSysctl[] }>();
/** All settings of a namespace. Programs ask file by file, so the list is kept until a device comes, goes or changes its name. */
export function netSysctls(ns: NetNamespace): NetSysctl[] {
  let devices = '';
  for (const d of ns.devices.values()) devices += `${d.index}/${d.name}/`;
  let have = made.get(ns);
  if (have?.devices !== devices) made.set(ns, (have = { devices, all: make(ns) }));
  return have.all;
}
function make(ns: NetNamespace): NetSysctl[] {
  const s = ns.sysctl;
  const out: NetSysctl[] = [];
  const forward4 = (v: number, before: number): void => {
    if (v === before) return;
    // This one setting speaks for all devices, and it turns a host into a router with other habits, RFC 1812.
    s.default4.forwarding = v;
    if ((v === 0) !== (before === 0)) s.all4.accept_redirects = v === 0 ? 1 : 0;
    for (const d of ns.devices.values()) d.conf4.forwarding = v;
    ns.routes.changed();
  };
  const forward6 = (v: number): void => {
    s.all6.forwarding = s.default6.forwarding = v;
    for (const d of ns.devices.values()) d.conf6.forwarding = v;
    ns.routes.changed();
  };
  const disable6 = (v: number): void => {
    s.all6.disable_ipv6 = s.default6.disable_ipv6 = v;
    for (const d of ns.devices.values()) ns.addresses.switch6(d, v !== 0);
  };

  for (const k of CORE) out.push(scalar(`net/core/${k}`, s, k));
  for (const k of IPV4) out.push(scalar(`net/ipv4/${k}`, s, k));
  for (const k of IPV6) out.push(scalar(`net/ipv6/${k}`, s, k));
  if (ns === ns.stack.first) out.push(scalar('net/netfilter/nf_log_all_netns', s, 'nf_log_all_netns'));
  for (const k of NETFILTER) out.push(scalar(`net/netfilter/${k}`, s, k));
  out.push(
    { path: 'net/netfilter/nf_conntrack_count', get: () => String(ns.filter?.tracked ?? 0), set: null },
    { path: 'net/netfilter/nf_conntrack_buckets', get: () => '65536', set: null },
    ...s.loggers.map((_, family) => ({
      path: `net/netfilter/nf_log/${family}`,
      get: () => s.loggers[family]!,
      set: (text: string) => {
        const wanted = line(text);
        s.loggers[family] = wanted === 'NONE' ? wanted : (loggersOf(family).find((l) => wanted.toLowerCase().startsWith(l)) ?? fail(ENOENT));
      },
    })),
    scalar('net/unix/max_dgram_qlen', s, 'max_dgram_qlen'),
    scalar('net/bridge/bridge-nf-call-iptables', s, 'bridge_nf_call_iptables', (v) => void (s.bridge_nf_call_iptables = v === 0 ? 0 : 1)),
    scalar('net/bridge/bridge-nf-call-ip6tables', s, 'bridge_nf_call_ip6tables', (v) => void (s.bridge_nf_call_ip6tables = v === 0 ? 0 : 1)),
    scalar('net/bridge/bridge-nf-call-arptables', s, 'bridge_nf_call_arptables', (v) => void (s.bridge_nf_call_arptables = v === 0 ? 0 : 1)),
    scalar('net/ipv4/ip_forward', s.all4, 'forwarding', forward4),
    scalar('net/ipv4/route/mtu_expires', s, 'mtu_expires'),
    scalar('net/ipv4/route/min_pmtu', s, 'min_pmtu'),
    { path: 'net/ipv4/route/flush', get: () => '', set: () => ns.routes.lessons.forgetAll() },
    scalar('net/ipv6/bindv6only', s, 'bindv6only'),
    scalar('net/ipv6/ip6frag_time', s, 'ip6frag_time'),
    scalar('net/ipv6/icmp/ratelimit', s, 'icmp6_ratelimit'),
    scalar('net/ipv6/icmp/echo_ignore_all', s, 'icmp6_echo_ignore_all'),
    { path: 'net/ipv6/route/flush', get: () => '', set: () => ns.routes.lessons.forgetAll() },
    scalar('net/ipv4/ip_unprivileged_port_start', s, 'ip_unprivileged_port_start', (v, before) => {
      if (v <= s.ip_local_port_range[0]!) return;
      s.ip_unprivileged_port_start = before;
      fail(EINVAL);
    }),
    range('net/ipv4/ip_local_port_range', s.ip_local_port_range, (from, to) => (from >= Math.max(1, s.ip_unprivileged_port_start) && from <= to && to <= 65535 ? [from, to] : fail(EINVAL))),
    // An empty range is written as "1 0".
    range('net/ipv4/ping_group_range', s.ping_group_range, (from, to) => (from < 0 || from > INT[1] || to < 0 || to >= 2 ** 32 - 1 ? fail(EINVAL) : from > to ? [1, 0] : [from, to])),
    list('net/ipv4/tcp_rmem', s.tcp_rmem, 4096),
    list('net/ipv4/tcp_wmem', s.tcp_wmem, 1),
    {
      path: 'net/ipv4/ip_local_reserved_ports',
      get: () => s.ip_local_reserved_ports,
      set: (text) => void (s.ip_local_reserved_ports = ports(text)),
    },
    {
      path: 'net/ipv4/tcp_congestion_control',
      get: () => s.tcp_congestion_control,
      set: (text) => void (s.tcp_congestion_control = CONGESTION_NAMES.includes(line(text)) ? line(text) : fail(ENOENT)),
    },
    { path: 'net/ipv4/tcp_available_congestion_control', get: () => CONGESTION_NAMES.join(' '), set: null },
    {
      path: 'net/ipv4/tcp_allowed_congestion_control',
      get: () => CONGESTION_NAMES.join(' '),
      set: (text) => void (text.trim().split(/\s+/).every((n) => CONGESTION_NAMES.includes(n)) || fail(ENOENT)),
    },
  );
  for (const [path, value] of Object.entries(WITHOUT_EFFECT)) {
    const { others } = s;
    out.push(kept(`net/${path}`, others, path, value));
  }

  const conf4 = (name: string, c: DeviceConf4, forwarding?: (v: number, before: number) => void): void => {
    for (const k of Object.keys(c) as Scalars<DeviceConf4>[]) {
      out.push(scalar(`net/ipv4/conf/${name}/${k}`, c, k, k === 'forwarding' && forwarding ? forwarding : () => ns.routes.changed()));
    }
  };
  const conf6 = (name: string, c: DeviceConf6, special: Record<string, (v: number) => void>): void => {
    for (const k of Object.keys(c) as Scalars<DeviceConf6>[]) out.push(scalar(`net/ipv6/conf/${name}/${k}`, c, k, special[k] ?? (() => ns.routes.changed())));
  };
  conf4('all', s.all4, forward4);
  conf4('default', s.default4);
  conf6('all', s.all6, { forwarding: forward6, disable_ipv6: disable6 });
  conf6('default', s.default6, {});
  neighbours(out, 'default', s);
  for (const d of ns.devices.values()) {
    // A dot in the name would look like a separator to sysctl(8), which turns slashes into dots.
    conf4(d.name, d.conf4);
    conf6(d.name, d.conf6, { disable_ipv6: (v) => ns.addresses.switch6(d, v !== 0), mtu: (v) => void (d.conf6.mtu = Math.min(v, d.mtu)) });
    neighbours(out, d.name, s);
  }
  for (const o of out) {
    const name = o.path.slice(o.path.lastIndexOf('/') + 1);
    if (name === 'mc_forwarding' || (GLOBAL.has(name) && ns !== ns.stack.first)) o.set = null;
  }
  return out;
}

/** A setting that is only remembered, in the form that it is shown in. */
function kept(path: string, others: Map<string, string>, key: string, value: string): NetSysctl {
  const get = (): string => others.get(key) ?? value;
  const name = path.slice(path.lastIndexOf('/') + 1);
  return {
    path,
    get,
    set: (text) => {
      if (name === 'tcp_fastopen_key') return void others.set(key, fastOpenKeys(text));
      if (!/^-?\d/.test(value)) return void others.set(key, line(text));
      const old = value.includes('\t') ? get().split('\t').map(Number) : null;
      if (old === null) {
        const [v, used] = takeNumber(text, name);
        others.set(key, String(name.startsWith('bridge-nf-') && v !== 0 ? 1 : v));
        return used;
      }
      const several = list(path, old, 0);
      try {
        return several.set!(text);
      } finally {
        others.set(key, several.get());
      }
    },
  };
}

/** All devices share one set, so a change through one name shows everywhere. */
function neighbours(out: NetSysctl[], name: string, s: NetSettings): void {
  for (const [family, c] of [['ipv4', s.neigh4], ['ipv6', s.neigh6]] as const) {
    const dir = `net/${family}/neigh/${name}`;
    for (const k of Object.keys(c) as Scalars<NeighbourConf>[]) {
      const global = k.startsWith('gc_thresh') || k === 'gc_interval';
      if (!global || name === 'default') out.push(scalar(`${dir}/${k}`, c, k));
    }
    // Older names in other units.
    for (const [old, now, factor] of [['base_reachable_time', 'base_reachable_time_ms', 1000], ['retrans_time', 'retrans_time_ms', 10]] as const) {
      const set = (text: string): number => {
        const [v, used] = takeNumber(text, old);
        c[now] = v * factor;
        return used;
      };
      out.push({ path: `${dir}/${old}`, get: () => String(Math.round(c[now] / factor)), set });
    }
    for (const [k, v] of [['anycast_delay', '100'], ['locktime', '100'], ['proxy_delay', '80'], ['proxy_qlen', '64'], ['unres_qlen_bytes', '212992'], ['interval_probe_time_ms', '5000']]) {
      out.push(kept(`${dir}/${k}`, s.others, `${family}/neigh/${k}`, v!));
    }
  }
}
