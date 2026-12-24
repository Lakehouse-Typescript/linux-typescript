/** Connection tracking: which packets belong together, whatever the protocol. */
import type { Ip } from '../addr.ts';
import { readIp4, readIp6 } from '../addr.ts';
import { get16 } from '../checksum.ts';
import { AF_INET, IFF_LOOPBACK, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_UDPLITE } from '../constants.ts';
import type { NetNamespace } from '../namespace.ts';
import { skipExtensions } from '../offload.ts';
import { checkSum } from '../packet.ts';
import type { Packet } from '../packet.ts';
import {
  CT_ESTABLISHED, CT_NEW, CT_RELATED, Flow, FlowTable, IPS_ASSURED, IPS_CONFIRMED, IPS_FIXED_TIMEOUT, IPS_SEEN_REPLY,
} from './flow.ts';
import type { Side, Tuple } from './flow.ts';
import { HOOK_PRE } from './hooks.ts';
import { TcpTrack } from './track-tcp.ts';

const IPPROTO_GRE = 47;
const IPPROTO_DCCP = 33;
const IPPROTO_SCTP = 132;
/** A UDP exchange that goes on for so long is a stream. */
const STREAM_AFTER = 2e9;

const ICMP_ERRORS = new Set([3, 4, 5, 11, 12]);
/** Requests and the answers to them. */
const ICMP_PAIRS = new Map([[8, 0], [0, 8], [13, 14], [14, 13], [15, 16], [16, 15], [17, 18], [18, 17]]);
const ICMP6_PAIRS = new Map([[128, 129], [129, 128]]);

export const hasPorts = (proto: number): boolean =>
  proto === IPPROTO_TCP || proto === IPPROTO_UDP || proto === IPPROTO_UDPLITE || proto === IPPROTO_SCTP || proto === IPPROTO_DCCP;

/** The tuple of an answer, or null when nobody answers to this. */
export function inverse(t: Tuple): Tuple | null {
  let { sport, dport } = t;
  if (t.proto === IPPROTO_ICMP || t.proto === IPPROTO_ICMPV6) {
    const type = (t.proto === IPPROTO_ICMP ? ICMP_PAIRS : ICMP6_PAIRS).get(dport >> 8);
    if (type === undefined) return null;
    dport = (type << 8) | (dport & 255);
  } else [sport, dport] = [dport, sport];
  return { src: t.dst, dst: t.src, proto: t.proto, sport, dport };
}

export type FlowEvent = 'new' | 'update' | 'destroy';

export class Conntrack {
  readonly ns: NetNamespace;
  readonly flows: FlowTable;
  /** Rules that need to know about connections. Nothing is tracked without them. */
  users = 0;
  onEvent: ((f: Flow, event: FlowEvent, p: Packet | null) => void) | null = null;
  /** Names are those of `conntrack -S`. */
  readonly stats = { found: 0, invalid: 0, insert: 0, insertFailed: 0, drop: 0, earlyDrop: 0, error: 0 };

  constructor(ns: NetNamespace) {
    this.ns = ns;
    this.flows = new FlowTable(ns);
    this.flows.onDeath = (f) => this.ended(f);
  }

  private ended(f: Flow): void {
    if (this.ns.sysctl.nf_conntrack_timestamp) f.stopped = this.ns.kernel.realtime();
    this.onEvent?.(f, 'destroy', null);
  }

  // ---- reading packets

  /** Ports or their equivalent. Returns null when the packet is too short. */
  private ports(b: Uint8Array, at: number, end: number, proto: number): [number, number] | null {
    if (hasPorts(proto)) return end - at < 4 ? null : [get16(b, at), get16(b, at + 2)];
    if (proto === IPPROTO_ICMP || proto === IPPROTO_ICMPV6) return end - at < 8 ? null : [get16(b, at + 4), get16(b, at)];
    return [0, 0];
  }
  private read(p: Packet): Tuple | null {
    if (p.end - p.transport < 20) p.flatten();
    const ports = this.ports(p.buf, p.transport, p.end, p.proto);
    return ports && { src: p.src, dst: p.dst, proto: p.proto, sport: ports[0], dport: ports[1] };
  }
  /** The packet that an ICMP error quotes. */
  readQuoted(p: Packet, family: number): (Tuple & { net: number; transport: number }) | null {
    p.flatten();
    const b = p.buf;
    const net = p.transport + 8;
    let src: Ip;
    let dst: Ip;
    let proto: number;
    let transport: number;
    if (family === AF_INET) {
      if (p.end - net < 20 || b[net]! >> 4 !== 4 || get16(b, net + 6) & 0x1fff) return null;
      [src, dst, proto, transport] = [readIp4(b, net + 12), readIp4(b, net + 16), b[net + 9]!, net + (b[net]! & 15) * 4];
    } else {
      if (p.end - net < 40 || b[net]! >> 4 !== 6) return null;
      const last = skipExtensions(b, net, p.end);
      [src, dst, proto, transport] = [readIp6(b, net + 8), readIp6(b, net + 24), last.protocol, last.at];
    }
    const ports = this.ports(b, transport, p.end, proto);
    return ports && { src, dst, proto, sport: ports[0], dport: ports[1], net, transport };
  }

  private intact(p: Packet, hook: number): boolean {
    if (p.unsummed || hook !== HOOK_PRE || !this.ns.sysctl.nf_conntrack_checksum || (p.dev && p.dev.flags & IFF_LOOPBACK)) return true;
    if (p.proto === IPPROTO_TCP) return checkSum(p, p.proto);
    if (p.proto === IPPROTO_UDP) return get16(p.buf, p.transport + 6) === 0 || checkSum(p, p.proto);
    return true;
  }

  // ---- tracking

  /** Find or begin the connection of a packet. What it is not sure about stays without one, which rules see as `invalid`. */
  track(p: Packet, family: number, hook: number): void {
    // Set for packets that come back through the loopback device, and for errors about a packet that had one.
    if (p.flow !== null || p.untracked) return;
    const t = this.read(p);
    if (!t || !this.intact(p, hook)) {
      this.stats.invalid++;
      return;
    }
    const type = t.dport >> 8;
    if (p.proto === IPPROTO_ICMP && ICMP_ERRORS.has(type)) return this.relate(p, family);
    if (p.proto === IPPROTO_ICMPV6 && type < 128) return this.relate(p, family);
    if (p.proto === IPPROTO_ICMPV6 && type >= 130 && type <= 143) {
      // The link itself: neighbours, routers and group members.
      p.untracked = true;
      return;
    }
    for (;;) {
      const side = this.flows.find(t, p.zone) ?? this.begin(p, family, t);
      if (!side) return;
      if (this.follow(p, side)) return;
      this.flows.remove(side.flow);
    }
  }

  private begin(p: Packet, family: number, t: Tuple): Side | null {
    const back = inverse(t);
    const { sysctl, kernel } = this.ns;
    if (!back) {
      this.stats.invalid++;
      return null;
    }
    let tcp: TcpTrack | null = null;
    if (t.proto === IPPROTO_TCP) {
      tcp = new TcpTrack();
      if (p.end - p.transport < 20 || !tcp.begin(p, sysctl.nf_conntrack_tcp_loose !== 0)) {
        this.stats.invalid++;
        return null;
      }
    }
    if (this.flows.size >= sysctl.nf_conntrack_max && !this.makeRoom()) {
      this.stats.drop++;
      kernel.log(4, 'nf_conntrack: nf_conntrack: table full, dropping packet');
      p.dropped = true;
      return null;
    }
    const r = kernel.random(4);
    const f = new Flow((r[0]! | (r[1]! << 8) | (r[2]! << 16) | (r[3]! << 24)) >>> 0, family, p.zone, t, back, kernel.now());
    f.tcp = tcp;
    f.counted = sysctl.nf_conntrack_acct !== 0;
    if (sysctl.nf_conntrack_timestamp) f.started = kernel.realtime();
    return f.original;
  }
  /** Connections that never got an answer go first when the table is full. */
  private makeRoom(): boolean {
    let looked = 0;
    for (const f of this.flows) {
      if (!(f.status & IPS_ASSURED)) {
        this.stats.earlyDrop++;
        this.flows.remove(f);
        return true;
      }
      if (++looked > 64) break;
    }
    return false;
  }

  /** Returns false when the packet begins a new connection in the place of the old one. */
  private follow(p: Packet, side: Side): boolean {
    const { flow, reply } = side;
    const { sysctl, kernel } = this.ns;
    const before = flow.status;
    if (flow.tcp) {
      const stateBefore = flow.tcp.state;
      const verdict = p.end - p.transport < 20 ? 'invalid' : flow.tcp.see(p, reply, sysctl);
      if (verdict === 'reopen') return false;
      if (verdict === 'invalid') {
        this.stats.invalid++;
        return true;
      }
      if (reply) flow.status |= IPS_SEEN_REPLY;
      if (flow.tcp.complete && flow.status & IPS_SEEN_REPLY) flow.status |= IPS_ASSURED;
      this.extend(flow, flow.policy?.get(flow.tcp.timeoutName) ?? flow.tcp.timeout(sysctl));
      this.attach(p, side, before);
      if (verdict === 'refused') {
        this.flows.remove(flow);
        return true;
      }
      if (flow.status !== before || flow.tcp.state !== stateBefore) this.changed(flow, p);
      return true;
    }
    if (reply) flow.status |= IPS_SEEN_REPLY;
    if (flow.status & IPS_SEEN_REPLY && kernel.now() - flow.born > STREAM_AFTER && side.proto !== IPPROTO_ICMP && side.proto !== IPPROTO_ICMPV6) flow.status |= IPS_ASSURED;
    this.extend(flow, this.idleTime(flow));
    this.attach(p, side, before);
    if (flow.status !== before) this.changed(flow, p);
    return true;
  }
  private changed(f: Flow, p: Packet): void {
    if (f.confirmed) this.onEvent?.(f, 'update', p);
  }
  extend(f: Flow, seconds: number): void {
    if (f.status & IPS_FIXED_TIMEOUT) return;
    this.flows.refresh(f, seconds);
  }
  private idleTime(f: Flow): number {
    const s = this.ns.sysctl;
    const answered = (f.status & IPS_SEEN_REPLY) !== 0;
    const stream = (f.status & IPS_ASSURED) !== 0;
    switch (f.original.proto) {
      case IPPROTO_UDP:
      case IPPROTO_UDPLITE:
        return f.policy?.get(answered ? 'replied' : 'unreplied') ?? (stream ? s.nf_conntrack_udp_timeout_stream : s.nf_conntrack_udp_timeout);
      case IPPROTO_ICMP: return s.nf_conntrack_icmp_timeout;
      case IPPROTO_ICMPV6: return s.nf_conntrack_icmpv6_timeout;
      case IPPROTO_GRE: return stream ? 180 : 30;
      case IPPROTO_SCTP: return stream ? 210 : 30;
      default: return s.nf_conntrack_generic_timeout;
    }
  }

  private attach(p: Packet, side: Side, status: number): void {
    const { flow, reply } = side;
    p.flow = flow;
    p.flowReply = reply;
    p.flowState = reply || status & IPS_SEEN_REPLY ? CT_ESTABLISHED : flow.master ? CT_RELATED : CT_NEW;
    side.packets++;
    side.bytes += p.length - (p.net - p.off);
  }

  /** An ICMP error belongs to the connection of the packet that it quotes. */
  private relate(p: Packet, family: number): void {
    const inner = this.readQuoted(p, family);
    // The quoted packet went the other way.
    const back = inner && inverse(inner);
    const side = back && this.flows.find(back, p.zone);
    if (!side) {
      this.stats.invalid++;
      return;
    }
    p.flow = side.flow;
    p.flowReply = side.reply;
    p.flowState = CT_RELATED;
  }

  /** The packet made it through all rules, so the connection exists from now on. */
  confirm(p: Packet): boolean {
    const f = p.flow;
    if (f === null || f.dead || f.confirmed || p.flowState === CT_RELATED && f.master === null) return true;
    if (!this.flows.insert(f)) {
      this.stats.insertFailed++;
      this.stats.drop++;
      return false;
    }
    f.status |= IPS_CONFIRMED;
    this.onEvent?.(f, 'new', p);
    return true;
  }
}
