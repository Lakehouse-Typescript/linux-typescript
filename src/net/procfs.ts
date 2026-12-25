/** The files of /proc/net, see proc_pid_net(5). Compared with the output of a real system. */
import { ALL_NODES, ALL_NODES_HOST, ANY6 } from './addr.ts';
import type { Ip, Ip4, Ip6 } from './addr.ts';
import { loggersOf } from './conf.ts';
import * as C from './constants.ts';
import {
  routesInOrder, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTAX_ADVMSS, RTAX_RTT, RTAX_WINDOW, RTN_ANYCAST, RTN_LOCAL, RTN_PROHIBIT, RTN_UNREACHABLE,
} from './fib.ts';
import type { Route } from './fib.ts';
import type { Groups } from './groups.ts';
import { ALL_HOSTS } from './igmp.ts';
import type { InetSocket } from './inet.ts';
import type { NetNamespace } from './namespace.ts';
import { NUD_NOARP, NUD_PERMANENT, NUD_VALID } from './neighbour.ts';
import type { Socket } from './socket.ts';
import { TcpSocket } from './tcp/socket.ts';
import type { UdpTable } from './udp.ts';
import type { Conn } from './tcp/conn.ts';
import { WAIT_NOTHING, WAIT_WINDOW } from './tcp/conn.ts';
import { CLOSE_WAIT, ESTABLISHED, FIN_WAIT2, SYN_RECV, TIME_WAIT } from './tcp/states.ts';

const pad = (v: string | number, n: number): string => String(v).padStart(n);
const left = (v: string | number, n: number): string => String(v).padEnd(n);
const hex = (v: number, n: number): string => (v >>> 0).toString(16).toUpperCase().padStart(n, '0');
const low = (v: number, n: number): string => (v >>> 0).toString(16).padStart(n, '0');

/** IPv4 addresses are printed as a number in the byte order of the machine. */
const hexIp4 = (ip: Ip4): string => hex(((ip & 0xff) << 24) | ((ip & 0xff00) << 8) | ((ip >>> 8) & 0xff00) | (ip >>> 24), 8);
/** Same for each of the four words of an IPv6 address. */
function hexIp(ip: Ip): string {
  if (typeof ip === 'number') return hexIp4(ip);
  let out = '';
  for (let i = 0; i < 16; i += 4) out += hex((ip.charCodeAt(i + 3) << 24) | (ip.charCodeAt(i + 2) << 16) | (ip.charCodeAt(i + 1) << 8) | ip.charCodeAt(i), 8);
  return out;
}
const plainIp6 = (ip: Ip): string => [...(ip as string)].map((c) => low(c.charCodeAt(0), 2)).join('');
const zeroLike = (s: { family: number }): Ip => (s.family === C.AF_INET6 ? '\0'.repeat(16) : 0);

/** Programs only compare this number, so a made-up one is as good as an address. */
const pointer = (s: { cookie: number }): string => low(0x5a5a0000 + s.cookie, 16);
const userOf = (ns: NetNamespace, uid: number): number => ns.owner.showUid(uid);
/** Clock ticks, the unit of most times in /proc. */
const ticks = (ns: number): number => Math.max(0, Math.round(ns / 1e7));

// ---- sockets

function endpoints(localIp: Ip, localPort: number, remoteIp: Ip, remotePort: number): string {
  return `${hexIp(localIp)}:${hex(localPort, 4)} ${hexIp(remoteIp)}:${hex(remotePort, 4)}`;
}
const head = (v6: boolean, rest: string): string =>
  v6 ? `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode${rest}` : `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode${rest}`;

function tcpFile(ns: NetNamespace, v6: boolean): string {
  const width = v6 ? 0 : 149;
  const lines = [head(v6, '').padEnd(width)];
  const add = (s: string): void => void lines.push(`${pad(lines.length - 1, 4)}: ${s}`.padEnd(width));
  const family = v6 ? C.AF_INET6 : C.AF_INET;
  for (const s of ns.tcp.allListeners()) {
    if (s.family !== family) continue;
    add(`${endpoints(s.localIp, s.localPort, zeroLike(s), 0)} 0A 00000000:${hex(s.queued[0], 8)} 00:00000000 00000000 ${pad(userOf(ns, s.creator.uid), 5)} ${pad(0, 8)} ${s.inode.ino} ${s.useCount} ${pointer(s)} 100 0 0 10 0`);
  }
  for (const c of ns.tcp.all()) if (c.sock.family === family) add(connLine(ns, c));
  return `${lines.join('\n')}\n`;
}
/** The timer that will fire next, with the numbers that /proc/net/tcp uses: 0 none, 1 retransmit, 2 keepalive, 3 time wait, 4 window probe. */
export function runningTimer(c: Conn): { kind: number; deadline: number } {
  if (c.state === TIME_WAIT || (c.state === FIN_WAIT2 && c.orphan)) return { kind: 3, deadline: c.life.deadline };
  if (c.state === SYN_RECV) return { kind: 1, deadline: c.timer.deadline };
  if (c.waiting !== WAIT_NOTHING) return { kind: c.waiting === WAIT_WINDOW ? 4 : 1, deadline: c.timer.deadline };
  return c.life.active ? { kind: 2, deadline: c.life.deadline } : { kind: 0, deadline: c.now() };
}
function connLine(ns: NetNamespace, c: Conn): string {
  const now = c.now();
  const ends = endpoints(c.localIp, c.localPort, c.remoteIp, c.remotePort);
  const when = (deadline: number): string => hex(ticks(deadline - now), 8);
  const ref = low(0x5b000000 + (c.iss % 0x1000000), 16);
  if (c.state === TIME_WAIT || (c.state === FIN_WAIT2 && c.orphan)) {
    return `${ends} ${hex(c.state, 2)} 00000000:00000000 03:${when(c.life.deadline)} 00000000 ${pad(0, 5)} ${pad(0, 8)} 0 3 ${ref}`;
  }
  const uid = pad(userOf(ns, c.sock.creator.uid), 5);
  if (c.state === SYN_RECV) return `${ends} 03 00000000:00000000 01:${when(c.timer.deadline)} ${hex(c.ack.timeouts, 8)} ${uid} ${pad(0, 8)} 0 0 ${ref}`;
  const { kind, deadline } = runningTimer(c);
  const cork = (c.quick > 0 ? 1 : 0) * 2 + (c.interactive ? 1 : 0);
  const threshold = c.ack.ssthresh > 0x7ffffffe ? -1 : c.ack.ssthresh;
  const inode = c.orphan || c.listener !== null ? 0 : c.sock.inode.ino;
  const uses = c.orphan || c.listener !== null ? 1 : c.sock.useCount;
  return `${ends} ${hex(c.state, 2)} ${hex(c.out.end - c.out.una, 8)}:${hex(c.in.shown, 8)} ${hex(kind, 2)}:${when(deadline)} ${hex(c.ack.timeouts, 8)} ${uid} ${pad(c.keepProbes, 8)} ${inode} ${uses} ${pointer(c.sock)} ${ticks(c.ack.rto())} ${c.in.unread > 0 ? 4 : 0} ${cork} ${c.ack.cwnd} ${threshold}`;
}

/** UDP, raw and ping sockets share a format. */
function datagramFile(ns: NetNamespace, sockets: Iterable<InetSocket>, v6: boolean, wide = false, width = v6 ? 0 : 127): string {
  const shift = wide ? ' ' : '';
  const lines = [(shift + head(v6, ' ref pointer drops')).padEnd(width)];
  // Raw sockets have no port, the protocol stands in its place.
  for (const s of sockets) {
    if ((s.family === C.AF_INET6) !== v6) continue;
    const connected = s.remoteIp !== null;
    const [receive] = s.memory;
    const port = isRaw(s) ? s.protocol : s.localPort;
    lines.push(
      `${shift}${pad(port, 4)}: ${endpoints(s.localIp, port, s.remoteIp ?? zeroLike(s), isRaw(s) ? 0 : s.remotePort)} ${connected ? '01' : '07'} 00000000:${hex(receive, 8)} 00:00000000 00000000 ${pad(userOf(ns, s.creator.uid), 5)} ${pad(0, 8)} ${s.inode.ino} ${s.useCount + 1} ${pointer(s)} ${s.drops}`.padEnd(width),
    );
  }
  return `${lines.join('\n')}\n`;
}

function unixFile(ns: NetNamespace): string {
  let out = 'Num       RefCount Protocol Flags    Type St Inode Path\n';
  for (const s of ns.unixSockets) {
    const state = s.accepting || !s.connected ? 1 : 3;
    // Not accepted yet: there is no inode for it.
    const fresh = s.awaited;
    const name = s.name === null ? '' : ` ${s.name.startsWith('\0') ? `@${s.name.slice(1).replaceAll('\0', '@')}` : s.name}`;
    out += `${pointer(s)}: ${hex(s.useCount + 1, 8)} 00000000 ${hex(s.accepting ? 0x10000 : 0, 8)} ${hex(s.type, 4)} ${hex(fresh ? 2 : state, 2)} ${pad(fresh ? 0 : s.inode.ino, 5)}${name}\n`;
  }
  return out;
}

function packetFile(ns: NetNamespace): string {
  let out = 'sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n';
  for (const s of ns.taps.all()) {
    out += `${pointer(s)} ${left(s.useCount + 1, 6)} ${left(s.type, 4)} ${low(s.wanted, 4)}   ${left(s.boundDevice, 5)} ${s.wanted ? 1 : 0} ${left(s.memory[0], 6)} ${left(userOf(ns, s.creator.uid), 6)} ${left(s.inode.ino, 6)}\n`;
  }
  return out;
}

// ---- devices

function devFile(ns: NetNamespace): string {
  let out = 'Inter-|   Receive                                                |  Transmit\n';
  out += ' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n';
  for (const d of ns.devices.values()) {
    const s = d.stats;
    out += `${pad(d.name, 6)}: ${pad(s.rxBytes, 7)} ${pad(s.rxPackets, 7)} ${pad(s.rxErrors, 4)} ${pad(s.rxDropped, 4)} ${pad(0, 4)} ${pad(0, 5)} ${pad(0, 10)} ${pad(s.rxMulticast, 9)} `;
    out += `${pad(s.txBytes, 8)} ${pad(s.txPackets, 7)} ${pad(s.txErrors, 4)} ${pad(s.txDropped, 4)} ${pad(0, 4)} ${pad(s.collisions, 5)} ${pad(0, 7)} ${pad(0, 10)}\n`;
  }
  return out;
}
const hexMac = (b: Uint8Array): string => [...b].map((x) => low(x, 2)).join('');
const colons = (b: Uint8Array): string => [...b].map((x) => low(x, 2)).join(':');

function devMcast(ns: NetNamespace): string {
  let out = '';
  for (const d of ns.devices.values()) {
    for (const [mac, uses] of d.macGroups) {
      out += `${left(d.index, 4)} ${left(d.name, 15)} ${left(uses, 5)} ${left(d.staticMacs.has(mac) ? 1 : 0, 5)} ${hexMac(Uint8Array.from(mac, (c) => c.charCodeAt(0)))}\n`;
    }
  }
  return out;
}

function igmpFile(ns: NetNamespace): string {
  let out = 'Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n';
  for (const d of ns.devices.values()) {
    if (!d.up) continue;
    // The group of all hosts was the first, and the latest come first.
    const groups = [...d.groups].filter(([ip]) => typeof ip === 'number').reverse();
    groups.sort(([a], [b]) => Number(a === ALL_HOSTS) - Number(b === ALL_HOSTS));
    out += `${d.index}\t${left(d.name, 10)}: ${pad(groups.length, 5)} ${pad(`V${ns.ip4.igmp.version(d)}`, 7)}\n`;
    for (const [ip, users] of groups) out += `\t\t\t\t${hexIp4(ip as Ip4)} ${pad(users, 5)} 0:00000000\t\t0\n`;
  }
  return out;
}
/** How many members of a group want or do not want a source. */
function groupFilters(groups: Groups, width: number, address: (ip: Ip) => string): string {
  let out = `Idx Device ${'MCA'.padStart(width)} ${'SRC'.padStart(width)}    INC    EXC\n`;
  for (const [dev, group, members] of groups.filters()) {
    for (const source of new Set(members.flatMap((m) => [...m.sources]))) {
      const users = members.filter((m) => m.sources.has(source));
      const include = users.filter((m) => !m.exclude).length;
      out += `${pad(dev.index, 3)} ${pad(dev.name, 6)} ${address(group)} ${address(source)} ${pad(include, 6)} ${pad(users.length - include, 6)}\n`;
    }
  }
  return out;
}
function igmp6File(ns: NetNamespace): string {
  let out = '';
  for (const d of ns.devices.values()) {
    for (const [ip, users] of [...d.groups].reverse()) {
      if (typeof ip !== 'string') continue;
      // Nobody hears about the groups of all nodes. The rest was reported before.
      const flags = ip === ALL_NODES ? (ns.addresses.quiet.has(d) ? 8 : 12) : ip === ALL_NODES_HOST ? 8 : 4;
      out += `${left(d.index, 4)} ${left(d.name, 15)} ${plainIp6(ip)} ${pad(users, 5)} ${low(flags, 8).toUpperCase()} 0\n`;
    }
  }
  return out;
}
function anycast6File(ns: NetNamespace): string {
  let out = '';
  for (const { dev, ip, users } of ns.anycast.all()) out += `${left(dev.index, 4)} ${left(dev.name, 15)} ${plainIp6(ip)} ${pad(users, 5)}\n`;
  return out;
}

// ---- addresses, routes, neighbours

const RTF_UP = 1;
const RTF_GATEWAY = 2;
const RTF_HOST = 4;
const RTF_ANYCAST = 0x300000;
const RTF_NONEXTHOP = 0x200000;
const RTF_EXPIRES = 0x400000;
const RTF_LOCAL = 0x80000000;
const RTF_REJECT = 0x200;

function routeFile(ns: NetNamespace): string {
  let out = `${'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT'.padEnd(127)}\n`;
  for (const r of routesInOrder(ns.routes.fib(C.AF_INET).tables.get(RT_TABLE_MAIN))) {
    const [hop] = r.hops;
    const gateway = typeof hop?.gateway === 'number' ? hop.gateway : 0;
    let flags = RTF_UP;
    if (gateway) flags |= RTF_GATEWAY;
    if (r.prefix === 32) flags |= RTF_HOST;
    if (r.type === RTN_UNREACHABLE || r.type === RTN_PROHIBIT) flags |= RTF_REJECT;
    const mask = r.prefix === 0 ? 0 : (-1 << (32 - r.prefix)) >>> 0;
    const advmss = r.metrics?.get(RTAX_ADVMSS) ?? 0;
    out += `${`${hop?.dev?.name ?? '*'}\t${hexIp4(r.dst as Ip4)}\t${hexIp4(gateway)}\t${hex(flags, 4)}\t0\t0\t${r.priority}\t${hexIp4(mask)}\t${advmss ? advmss + 40 : 0}\t${r.metrics?.get(RTAX_WINDOW) ?? 0}\t${(r.metrics?.get(RTAX_RTT) ?? 0) >> 3}`.padEnd(127)}\n`;
  }
  return out;
}

function route6File(ns: NetNamespace): string {
  let out = '';
  const line = (r: Route | null, gateway: Ip6, flags: number, name: string): string =>
    `${plainIp6((r?.dst ?? ANY6) as Ip6)} ${low(r?.prefix ?? 0, 2)} ${plainIp6((r?.src ?? ANY6) as Ip6)} ${low(r?.srcPrefix ?? 0, 2)} ${plainIp6(gateway)} ${low(r?.priority ?? 0xffffffff, 8)} 00000001 00000000 ${low(flags, 8)} ${pad(name, 8)}\n`;
  for (const table of ns.routes.fib6.listed()) {
    const all = routesInOrder(table);
    for (const r of all) {
      for (const hop of r.hops.length > 0 ? r.hops : [null]) {
        let flags = r.type === RTN_ANYCAST ? RTF_UP | RTF_ANYCAST : RTF_UP;
        if (r.type === RTN_LOCAL) flags |= RTF_LOCAL | RTF_NONEXTHOP;
        else if (hop === null || hop.dev === ns.lo) flags = RTF_NONEXTHOP | RTF_REJECT;
        if (hop?.gateway) flags |= RTF_GATEWAY;
        if (r.expires !== 0) flags |= RTF_EXPIRES;
        out += line(r, (hop?.gateway ?? ANY6) as Ip6, flags, hop?.dev?.name ?? 'lo');
      }
    }
    // What answers when nothing else fits.
    if (!all.some((r) => r.prefix === 0)) out += line(null, ANY6, RTF_NONEXTHOP | RTF_REJECT, 'lo');
  }
  return out;
}

/** Places in the table, those with routes, routes made and there, and what routers told us. */
function stats6(ns: NetNamespace): string {
  const all = [...ns.routes.fib6.all()];
  const places = new Set(all.map((r) => `${r.table} ${r.dst} ${r.prefix}`)).size;
  const learned = [...ns.routes.lessons.all()].filter((l) => typeof l.dst === 'string').length;
  return `${[places + 1, places, all.length, all.length, learned, 0, 0].map((n) => low(n, 4)).join(' ')}\n`;
}

/** What `cat /proc/net/fib_trie` is mostly used for: finding the local addresses. */
function fibTrie(ns: NetNamespace): string {
  const types = ['UNSPEC', 'UNICAST', 'LOCAL', 'BROADCAST', 'ANYCAST', 'MULTICAST', 'BLACKHOLE', 'UNREACHABLE', 'PROHIBIT', 'THROW'];
  const scopes = new Map([[0, 'universe'], [200, 'site'], [253, 'link'], [254, 'host'], [255, 'nowhere']]);
  let out = '';
  for (const [id, name] of [[RT_TABLE_MAIN, 'Main'], [RT_TABLE_LOCAL, 'Local']] as const) {
    const routes = routesInOrder(ns.routes.fib(C.AF_INET).tables.get(id));
    out += `${name}:\n`;
    if (routes.length === 0) continue;
    out += '  +-- 0.0.0.0/0 1 0 0\n';
    let last: Ip | null = null;
    for (const r of routes) {
      const ip = r.dst as Ip4;
      if (last !== ip) out += `     |-- ${ip >>> 24}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}\n`;
      last = ip;
      out += `        /${r.prefix} ${scopes.get(r.scope) ?? r.scope} ${types[r.type]}\n`;
    }
  }
  return out;
}

function arpFile(ns: NetNamespace): string {
  let out = 'IP address       HW type     Flags       HW address            Mask     Device\n';
  for (const n of ns.ip4.neighbours.all()) {
    const state = n.current();
    if (state & NUD_NOARP || state === 0) continue;
    const flags = (state & NUD_VALID ? 2 : 0) | (state & NUD_PERMANENT ? 4 : 0);
    const ip = n.ip as Ip4;
    const text = `${ip >>> 24}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}`;
    out += `${left(text, 16)} 0x${left(low(n.dev.type, 1), 10)}0x${left(low(flags, 1), 10)}${left(colons(n.mac ?? new Uint8Array(6)), 21)} *        ${n.dev.name}\n`;
  }
  for (const p of ns.ip4.neighbours.proxies) {
    const ip = p.ip as Ip4;
    const text = `${ip >>> 24}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}`;
    out += `${left(text, 16)} 0x${left(low(p.dev?.type ?? 0, 1), 10)}0x${left('c', 10)}${left('00:00:00:00:00:00', 21)} *        ${p.dev?.name ?? '*'}\n`;
  }
  return out;
}

function ifInet6(ns: NetNamespace): string {
  let out = '';
  for (const d of ns.devices.values()) {
    for (const a of d.addresses6) {
      const scope = a.scope === 254 ? 0x10 : a.scope === 253 ? 0x20 : 0;
      out += `${plainIp6(a.ip)} ${low(d.index, 2)} ${low(a.prefix, 2)} ${low(scope, 2)} ${low(a.flags & 0xff, 2)} ${pad(d.name, 8)}\n`;
    }
  }
  return out;
}

// ---- counters

const twoLines = (name: string, values: Record<string, number>): string =>
  `${name}: ${Object.keys(values).join(' ')}\n${name}: ${Object.values(values).join(' ')}\n`;

const ICMP_TYPES: [string, number][] = [
  ['DestUnreachs', 3], ['TimeExcds', 11], ['ParmProbs', 12], ['SrcQuenchs', 4], ['Redirects', 5], ['Echos', 8], ['EchoReps', 0], ['Timestamps', 13],
  ['TimestampReps', 14], ['AddrMasks', 17], ['AddrMaskReps', 18],
];

const ICMP6_TYPES: [string, number][] = [
  ['DestUnreachs', 1], ['PktTooBigs', 2], ['TimeExcds', 3], ['ParmProblems', 4], ['Echos', 128], ['EchoReplies', 129], ['GroupMembQueries', 130],
  ['GroupMembResponses', 131], ['GroupMembReductions', 132], ['RouterSolicits', 133], ['RouterAdvertisements', 134], ['NeighborSolicits', 135],
  ['NeighborAdvertisements', 136], ['Redirects', 137], ['MLDv2Reports', 143],
];

function snmpFile(ns: NetNamespace): string {
  const { mib } = ns;
  let out = twoLines('Ip', { Forwarding: ns.sysctl.all4.forwarding ? 1 : 2, DefaultTTL: ns.sysctl.ip_default_ttl, ...mib.ip });
  const { InMsgs, InErrors, InCsumErrors, OutMsgs, OutErrors, OutRateLimitGlobal, OutRateLimitHost } = mib.icmp;
  const icmp: Record<string, number> = { InMsgs, InErrors, InCsumErrors };
  for (const [name, type] of ICMP_TYPES) icmp[`In${name}`] = mib.icmpIn.get(type) ?? 0;
  Object.assign(icmp, { OutMsgs, OutErrors, OutRateLimitGlobal, OutRateLimitHost });
  for (const [name, type] of ICMP_TYPES) icmp[`Out${name}`] = mib.icmpOut.get(type) ?? 0;
  out += twoLines('Icmp', icmp);
  const byType: Record<string, number> = {};
  for (const [t, n] of [...mib.icmpIn].sort((a, b) => a[0] - b[0])) byType[`InType${t}`] = n;
  for (const [t, n] of [...mib.icmpOut].sort((a, b) => a[0] - b[0])) byType[`OutType${t}`] = n;
  if (Object.keys(byType).length > 0) out += twoLines('IcmpMsg', byType);
  const { ActiveOpens, PassiveOpens, AttemptFails, EstabResets, InSegs, OutSegs, RetransSegs, InErrs, OutRsts, InCsumErrors: sums } = mib.tcp;
  let CurrEstab = 0;
  for (const c of ns.tcp.all()) if (c.state === ESTABLISHED || c.state === CLOSE_WAIT) CurrEstab++;
  out += twoLines('Tcp', {
    RtoAlgorithm: 1, RtoMin: ns.sysctl.tcp_rto_min_us / 1000, RtoMax: ns.sysctl.tcp_rto_max_ms, MaxConn: -1, ActiveOpens, PassiveOpens, AttemptFails, EstabResets,
    CurrEstab, InSegs, OutSegs, RetransSegs, InErrs, OutRsts, InCsumErrors: sums,
  });
  return out + twoLines('Udp', mib.udp) + twoLines('UdpLite', mib.udplite);
}

function snmp6File(ns: NetNamespace): string {
  const { mib } = ns;
  let out = '';
  const add = (prefix: string, values: Record<string, number>): void => {
    for (const [k, v] of Object.entries(values)) out += `${left(prefix + k, 32)}\t${v}\n`;
  };
  add('Ip6', mib.ip6);
  add('Icmp6', mib.icmp6);
  for (const [name, type] of ICMP6_TYPES) add('Icmp6In', { [name]: mib.icmp6In.get(type) ?? 0 });
  for (const [name, type] of ICMP6_TYPES) add('Icmp6Out', { [name]: mib.icmp6Out.get(type) ?? 0 });
  for (const [t, n] of mib.icmp6In) add('Icmp6', { [`InType${t}`]: n });
  for (const [t, n] of mib.icmp6Out) add('Icmp6', { [`OutType${t}`]: n });
  add('Udp6', mib.udp6);
  add('UdpLite6', mib.udplite6);
  return out;
}

function countOf(ns: NetNamespace, test: (s: Socket) => boolean): number {
  let n = 0;
  for (const s of ns.sockets) if (test(s)) n++;
  return n;
}
/** In pages, as the kernel counts the memory of sockets. */
function pagesOf(ns: NetNamespace, test: (s: Socket) => boolean): number {
  let n = 0;
  for (const s of ns.sockets) if (test(s)) n += s.memory[0] + s.memory[1];
  return Math.ceil(n / 4096);
}
const isTcp = (s: Socket): boolean => s instanceof TcpSocket;
const isUdp = (s: Socket): boolean => s.type === C.SOCK_DGRAM && s.protocol === C.IPPROTO_UDP;
const isLite = (s: Socket): boolean => s.type === C.SOCK_DGRAM && s.protocol === C.IPPROTO_UDPLITE;
const isRaw = (s: Socket): boolean => s.type === C.SOCK_RAW && (s.family === C.AF_INET || s.family === C.AF_INET6);

function sockstat(ns: NetNamespace): string {
  let orphans = 0;
  let inuse = 0;
  // Connections without a socket of a program still take memory.
  let alone = 0;
  for (const c of ns.tcp.all()) {
    if (c.state === TIME_WAIT) continue;
    if (c.orphan) orphans++;
    if (c.orphan || c.listener !== null) alone++;
    if (!c.v6) inuse++;
  }
  for (const s of ns.tcp.allListeners()) if (s.family === C.AF_INET) inuse++;
  const bound = (test: (s: Socket) => boolean) => (s: Socket): boolean => test(s) && (s as InetSocket).localPort !== 0;
  const v4 = (test: (s: Socket) => boolean) => (s: Socket): boolean => s.family === C.AF_INET && test(s);
  return (
    `sockets: used ${ns.sockets.size}\nTCP: inuse ${inuse} orphan ${orphans} tw ${ns.tcp.waiting} alloc ${countOf(ns, isTcp) + alone} mem ${pagesOf(ns, isTcp)}\n` +
    `UDP: inuse ${countOf(ns, v4(bound(isUdp)))} mem ${pagesOf(ns, isUdp)}\n` +
    `UDPLITE: inuse ${countOf(ns, v4(bound(isLite)))}\nRAW: inuse ${countOf(ns, v4(isRaw))}\nFRAG: inuse 0 memory 0\n`
  );
}
function sockstat6(ns: NetNamespace): string {
  const count = (test: (s: Socket) => boolean): number => countOf(ns, (s) => s.family === C.AF_INET6 && test(s));
  let tcp = 0;
  for (const c of ns.tcp.all()) if (c.v6 && c.state !== TIME_WAIT) tcp++;
  for (const s of ns.tcp.allListeners()) if (s.family === C.AF_INET6) tcp++;
  const bound = (test: (s: Socket) => boolean): number => count((s) => test(s) && (s as InetSocket).localPort !== 0);
  return `TCP6: inuse ${tcp}\nUDP6: inuse ${bound(isUdp)}\nUDPLITE6: inuse ${bound(isLite)}\nRAW6: inuse ${count(isRaw)}\nFRAG6: inuse 0 memory 0\n`;
}

/** Name, size of a socket, sockets, pages, header room, abilities. */
function protocols(ns: NetNamespace): string {
  const of = (family: number, test: (s: Socket) => boolean): number => countOf(ns, (s) => s.family === family && test(s));
  const rows: [string, number, number, number | string, number, string][] = [
    ['PACKET', 1600, of(C.AF_PACKET, () => true), 'NI', 0, 'n n n n n n n n n n n n n n n n n n'],
    ['UNIX-STREAM', 1152, of(C.AF_UNIX, (s) => s.type === C.SOCK_STREAM), 'NI', 0, 'y n n n n n n n n n n n n n n n n n'],
    ['UNIX', 1152, of(C.AF_UNIX, (s) => s.type !== C.SOCK_STREAM), 'NI', 0, 'y n n n n n n n n n n n n n n n n n'],
    ['PINGv6', 1200, of(C.AF_INET6, (s) => s.type === C.SOCK_DGRAM && s.protocol === C.IPPROTO_ICMPV6), 'NI', 0, 'y y y n n y n n y y y y y y n y y n'],
    ['RAWv6', 1344, of(C.AF_INET6, isRaw), 'NI', 0, 'y y y n y y y n y y y y y y y y n n'],
    ['UDPv6', 1536, of(C.AF_INET6, isUdp), 'NI', 0, 'y y y n y y y n y y y y n n y y y n'],
    ['TCPv6', 2496, of(C.AF_INET6, isTcp), 'no', 208, 'y y y y y y y y y y y y n y y y y y'],
    ['PING', 1016, of(C.AF_INET, (s) => s.type === C.SOCK_DGRAM && s.protocol === C.IPPROTO_ICMP), 'NI', 0, 'y y y n n y n n y y y y y y n y y n'],
    ['RAW', 1152, of(C.AF_INET, isRaw), 'NI', 0, 'y y y n y y y n y y y y y y y y n n'],
    ['UDP', 1344, of(C.AF_INET, isUdp), 'NI', 0, 'y y y n y y y n y y y y n n y y y n'],
    ['TCP', 2304, of(C.AF_INET, isTcp), 'no', 192, 'y y y y y y y y y y y y n y y y y y'],
    ['NETLINK', 1096, of(C.AF_NETLINK, () => true), 'NI', 0, 'n n n n n n n n n n n n n n n n n n'],
  ];
  let out = 'protocol  size sockets  memory press maxhdr  slab module     cl co di ac io in de sh ss gs se re bi br ha uh gp em\n';
  for (const [name, size, n, press, header, can] of rows) {
    const memory = name.startsWith('TCP') ? pagesOf(ns, isTcp) : name.startsWith('UDP') ? 0 : -1;
    out += `${left(name, 9)} ${pad(size, 4)} ${pad(n, 6)}  ${pad(memory, 6)}   ${left(press, 3)} ${pad(header, 6)}   ${left('yes', 4)} ${left('kernel', 10)} ${can.split(' ').map((c) => ` ${c}`).join(' ')}\n`;
  }
  return out;
}

/** The files by name. Each is made when it is read. */
/** `seen` is the number of a process for whoever looks. */
export function procNetFiles(ns: NetNamespace, seen = (pid: number): number => pid): Record<string, () => string> {
  const udp = (v6: boolean, table: UdpTable) => () => datagramFile(ns, table.all(), v6, !v6);
  return {
    anycast6: () => anycast6File(ns),
    arp: () => arpFile(ns),
    dev: () => devFile(ns),
    dev_mcast: () => devMcast(ns),
    fib_trie: () => fibTrie(ns),
    icmp: () => datagramFile(ns, ns.raw.pings(), false),
    icmp6: () => datagramFile(ns, ns.raw.pings(), true),
    if_inet6: () => ifInet6(ns),
    igmp: () => igmpFile(ns),
    igmp6: () => igmp6File(ns),
    mcfilter: () => groupFilters(ns.ip4.igmp, 10, (ip) => `0x${(ip as Ip4).toString(16).padStart(8, '0')}`),
    mcfilter6: () => groupFilters(ns.ip6.mld, 32, (ip) => plainIp6(ip as Ip6)),
    ip6_flowlabel: () => ns.labels.table(seen, (uid) => userOf(ns, uid)),
    ipv6_route: () => route6File(ns),
    rt6_stats: () => stats6(ns),
    netlink: () => ns.netlink?.table() ?? 'sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n',
    netstat: () => twoLines('TcpExt', ns.mib.tcpExt) + twoLines('IpExt', ns.mib.ipExt),
    packet: () => packetFile(ns),
    protocols: () => protocols(ns),
    psched: () => '000003e8 00000040 000f4240 3b9aca00\n',
    ptype: () => 'Type Device      Function\n0800          ip_rcv\n0806          arp_rcv\n86dd          ipv6_rcv\n',
    raw: () => datagramFile(ns, ns.raw.all(), false, false, 0),
    raw6: () => datagramFile(ns, ns.raw.all(), true),
    route: () => routeFile(ns),
    snmp: () => snmpFile(ns),
    snmp6: () => snmp6File(ns),
    sockstat: () => sockstat(ns),
    sockstat6: () => sockstat6(ns),
    softnet_stat: () => `${'00000000 '.repeat(15).trimEnd()}\n`,
    tcp: () => tcpFile(ns, false),
    tcp6: () => tcpFile(ns, true),
    udp: udp(false, ns.udp),
    udp6: udp(true, ns.udp),
    udplite: udp(false, ns.udplite),
    udplite6: udp(true, ns.udplite),
    unix: () => unixFile(ns),
    'netfilter/nf_log': () => ns.sysctl.loggers.map((name, family) => `${String(family).padStart(2)} ${name} (${loggersOf(family).join(',')})\n`).join(''),
    'netfilter/nfnetlink_log': () => ns.filter?.logGroups() ?? '',
    ...ns.filter?.procFiles(),
  };
}
