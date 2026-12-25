/** Settings of a device that show up under /proc/sys/net/ipv4/conf and ipv6/conf. See ip-sysctl in the kernel documentation. */
import type { Ip6 } from './addr.ts';

const INT_MAX = 2147483647;

export class DeviceConf4 {
  accept_local = 0;
  accept_redirects = 1;
  accept_source_route = 0;
  arp_accept = 0;
  arp_announce = 0;
  arp_evict_nocarrier = 1;
  arp_filter = 0;
  arp_ignore = 0;
  arp_notify = 0;
  bc_forwarding = 0;
  bootp_relay = 0;
  disable_policy = 0;
  disable_xfrm = 0;
  drop_gratuitous_arp = 0;
  drop_unicast_in_l2_multicast = 0;
  force_igmp_version = 0;
  forwarding = 0;
  igmpv2_unsolicited_report_interval = 10000;
  igmpv3_unsolicited_report_interval = 1000;
  ignore_routes_with_linkdown = 0;
  log_martians = 0;
  mc_forwarding = 0;
  medium_id = 0;
  promote_secondaries = 0;
  proxy_arp = 0;
  proxy_arp_pvlan = 0;
  route_localnet = 0;
  rp_filter = 0;
  secure_redirects = 1;
  send_redirects = 1;
  shared_media = 1;
  src_valid_mark = 0;
  tag = 0;

  constructor(from?: Partial<DeviceConf4>) {
    if (from) Object.assign(this, from);
  }
}

export class DeviceConf6 {
  accept_dad = 1;
  accept_ra = 1;
  accept_ra_defrtr = 1;
  accept_ra_from_local = 0;
  accept_ra_min_hop_limit = 1;
  accept_ra_min_lft = 0;
  accept_ra_mtu = 1;
  accept_ra_pinfo = 1;
  accept_ra_rt_info_max_plen = 0;
  accept_ra_rt_info_min_plen = 0;
  accept_ra_rtr_pref = 1;
  accept_redirects = 1;
  accept_source_route = 0;
  accept_untracked_na = 0;
  addr_gen_mode = 0;
  autoconf = 1;
  dad_transmits = 1;
  disable_ipv6 = 0;
  disable_policy = 0;
  drop_unicast_in_l2_multicast = 0;
  drop_unsolicited_na = 0;
  enhanced_dad = 1;
  force_forwarding = 0;
  force_mld_version = 0;
  force_tllao = 0;
  forwarding = 0;
  hop_limit = 64;
  ignore_routes_with_linkdown = 0;
  ioam6_enabled = 0;
  ioam6_id = 65535;
  ioam6_id_wide = 4294967295;
  keep_addr_on_down = 0;
  max_addresses = 16;
  max_desync_factor = 600;
  mc_forwarding = 0;
  mldv1_unsolicited_report_interval = 10000;
  mldv2_unsolicited_report_interval = 1000;
  mtu = 1280;
  ndisc_evict_nocarrier = 1;
  ndisc_notify = 0;
  ndisc_tclass = 0;
  optimistic_dad = 0;
  proxy_ndp = 0;
  ra_defrtr_metric = 1024;
  ra_honor_pio_life = 0;
  ra_honor_pio_pflag = 0;
  regen_max_retry = 3;
  regen_min_advance = 2;
  router_probe_interval = 60;
  router_solicitation_delay = 1;
  router_solicitation_interval = 4;
  router_solicitation_max_interval = 3600;
  router_solicitations = -1;
  rpl_seg_enabled = 0;
  seg6_enabled = 0;
  seg6_require_hmac = 0;
  suppress_frag_ndisc = 1;
  temp_prefered_lft = 86400;
  temp_valid_lft = 172800;
  use_oif_addrs_only = 0;
  use_optimistic = 0;
  use_tempaddr = 0;
  /** Secret for addresses that say nothing about the device, RFC 7217. */
  stable_secret: Ip6 | null = null;

  /** Tells one set of settings from the next one of the same device. */
  get serial(): number {
    return this.#serial;
  }
  readonly #serial = ++sets;

  constructor(from: Partial<DeviceConf6> = {}) {
    Object.assign(this, from);
  }
}
let sets = 0;

/** What unres_qlen takes for the size of a packet. */
export const QUEUED_PACKET = 2090;

/** Timing of neighbour resolution, one set per family and device. Times in milliseconds. */
export class NeighbourConf {
  anycast_delay = 100;
  app_solicit = 0;
  base_reachable_time_ms = 30000;
  delay_first_probe_time = 5;
  gc_interval = 30;
  gc_stale_time = 60;
  gc_thresh1 = 128;
  gc_thresh2 = 512;
  gc_thresh3 = 1024;
  interval_probe_time_ms = 5000;
  /** 1 second for IPv4, and IPv6 has none. */
  locktime = 100;
  mcast_solicit = 3;
  mcast_resolicit = 0;
  proxy_delay = 80;
  proxy_qlen = 64;
  retrans_time_ms = 1000;
  ucast_solicit = 3;
  unres_qlen_bytes = 212992;

  constructor(from: Partial<NeighbourConf> = {}) {
    Object.assign(this, from);
  }
}

/** What writes to the kernel log, for the protocol families that have something. */
const SYSLOG: Record<number, string> = { 2: 'nf_log_ipv4', 3: 'nf_log_arp', 5: 'nf_log_netdev', 7: 'nf_log_bridge', 10: 'nf_log_ipv6' };
export const loggersOf = (family: number): string[] => (SYSLOG[family] ? [SYSLOG[family], 'nfnetlink_log'] : ['nfnetlink_log']);

/** Settings of a whole namespace, by their name under /proc/sys/net. */
export class NetSettings {
  readonly all4 = new DeviceConf4();
  readonly default4 = new DeviceConf4({ accept_source_route: 1 });
  readonly all6 = new DeviceConf6({ accept_dad: 0 });
  readonly default6 = new DeviceConf6();
  /** Values of settings that change nothing, once somebody wrote to them. See sysctl.ts. */
  readonly others = new Map<string, string>();
  // net.core
  somaxconn = 4096;
  rmem_default = 212992;
  rmem_max = 212992;
  wmem_default = 212992;
  wmem_max = 212992;
  optmem_max = 131072;

  // net.ipv4
  ip_default_ttl = 64;
  ip_nonlocal_bind = 0;
  ip_no_pmtu_disc = 0;
  ip_local_port_range: [number, number] = [32768, 60999];
  /** Ports that automatic binding leaves alone, as text. */
  ip_local_reserved_ports = '';
  ip_unprivileged_port_start = 1024;
  ipfrag_time = 30;
  ipfrag_high_thresh = 4194304;
  ping_group_range: [number, number] = [1, 0];
  icmp_echo_ignore_all = 0;
  icmp_echo_ignore_broadcasts = 1;
  icmp_ratelimit = 1000;
  icmp_ratemask = 6168;
  igmp_max_memberships = 20;
  igmp_max_msf = 10;
  igmp_qrv = 2;
  igmp_link_local_mcast_reports = 1;
  mld_max_msf = 64;
  mld_qrv = 2;
  mtu_expires = 600;
  min_pmtu = 552;
  fwmark_reflect = 0;
  fib_multipath_hash_policy = 0;
  tcp_congestion_control = 'cubic';
  tcp_window_scaling = 1;
  tcp_timestamps = 1;
  tcp_sack = 1;
  tcp_dsack = 1;
  /** Acknowledgements that only report holes wait this long for the next one, but not more than so many of them. */
  tcp_comp_sack_delay_ns = 1000000;
  tcp_comp_sack_nr = 44;
  /** 1: ask for congestion marks and accept them. 2: only accept. */
  tcp_ecn = 2;
  tcp_ecn_fallback = 1;
  tcp_fastopen = 1;
  tcp_fin_timeout = 60;
  tcp_keepalive_time = 7200;
  tcp_keepalive_intvl = 75;
  tcp_keepalive_probes = 9;
  tcp_syn_retries = 6;
  tcp_syn_linear_timeouts = 4;
  tcp_synack_retries = 5;
  tcp_retries1 = 3;
  tcp_retries2 = 15;
  tcp_orphan_retries = 0;
  tcp_max_syn_backlog = 1024;
  tcp_max_tw_buckets = 65536;
  tcp_tw_reuse = 2;
  /** Milliseconds. */
  tcp_tw_reuse_delay = 1000;
  tcp_abort_on_overflow = 0;
  tcp_syncookies = 1;
  tcp_stdurg = 0;
  tcp_rfc1337 = 0;
  tcp_moderate_rcvbuf = 1;
  tcp_slow_start_after_idle = 1;
  tcp_notsent_lowat = 4294967295;
  tcp_autocorking = 1;
  tcp_recovery = 1;
  tcp_early_retrans = 3;
  tcp_reordering = 3;
  tcp_min_snd_mss = 48;
  tcp_base_mss = 1024;
  tcp_rto_min_us = 200000;
  tcp_rto_max_ms = 120000;
  tcp_rmem: [number, number, number] = [4096, 131072, 6291456];
  tcp_wmem: [number, number, number] = [4096, 16384, 4194304];
  udp_rmem_min = 4096;
  udp_wmem_min = 4096;

  // net.ipv6
  bindv6only = 0;
  ip6_nonlocal_bind = 0;
  fwmark_reflect6 = 0;
  anycast_src_echo_reply = 0;
  auto_flowlabels = 1;
  flowlabel_consistency = 1;
  flowlabel_reflect = 0;
  flowlabel_state_ranges = 0;
  max_dst_opts_number = 8;
  max_dst_opts_length = INT_MAX;
  max_hbh_opts_number = 8;
  max_hbh_length = INT_MAX;
  idgen_retries = 3;
  idgen_delay = 1;
  icmp6_ratelimit = 100;
  /** Types whose rate is limited, as ranges. */
  icmp6_ratemask = '0-1,3-127';
  icmp6_echo_ignore_all = 0;
  icmp6_echo_ignore_multicast = 0;
  icmp6_echo_ignore_anycast = 0;
  icmp6_error_anycast_as_unicast = 0;
  ip6frag_time = 60;

  // net.unix
  max_dgram_qlen = 10;
  /** Who writes down what the kernel itself finds strange, by protocol family. */
  loggers = Array.from({ length: 11 }, (_, family) => SYSLOG[family] ?? 'NONE');
  /** Whether rules of other namespaces may log. Only the first one is asked. */
  nf_log_all_netns = 0;

  // net.bridge
  bridge_nf_call_iptables = 1;
  bridge_nf_call_ip6tables = 1;
  bridge_nf_call_arptables = 1;

  // net.netfilter
  nf_conntrack_max = 262144;
  nf_conntrack_generic_timeout = 600;
  nf_conntrack_icmp_timeout = 30;
  nf_conntrack_icmpv6_timeout = 30;
  nf_conntrack_udp_timeout = 30;
  nf_conntrack_udp_timeout_stream = 120;
  nf_conntrack_tcp_timeout_syn_sent = 120;
  nf_conntrack_tcp_timeout_syn_recv = 60;
  nf_conntrack_tcp_timeout_established = 432000;
  nf_conntrack_tcp_timeout_fin_wait = 120;
  nf_conntrack_tcp_timeout_close_wait = 60;
  nf_conntrack_tcp_timeout_last_ack = 30;
  nf_conntrack_tcp_timeout_time_wait = 120;
  nf_conntrack_tcp_timeout_close = 10;
  nf_conntrack_tcp_timeout_max_retrans = 300;
  nf_conntrack_tcp_timeout_unacknowledged = 300;
  nf_conntrack_tcp_loose = 1;
  nf_conntrack_tcp_be_liberal = 0;
  nf_conntrack_acct = 0;
  nf_conntrack_timestamp = 0;
  nf_conntrack_checksum = 1;
  nf_conntrack_tcp_max_retrans = 3;
}
