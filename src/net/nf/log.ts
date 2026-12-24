/** The `log` expression: lines in the kernel log, or messages to a program that joined a group. */
import { EINVAL, fail } from '../../kernel/errno.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { formatIp, formatMac } from '../addr.ts';
import { get16, get32 } from '../checksum.ts';
import { IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP } from '../constants.ts';
import type { NetNamespace } from '../namespace.ts';
import type { Attributes, Writer } from '../netlink/attributes.ts';
import type { Builder, Make } from './build.ts';
import type { Eval, Expression } from './eval.ts';
import { sender } from './eval.ts';
import type { PacketFilter } from './filter.ts';
import { NFPROTO_IPV4, NFPROTO_IPV6 } from './hooks.ts';

const LOG_WARNING = 4;
const LEVEL_AUDIT = 8;
// NF_LOG_* bits.
const TCP_SEQUENCE = 1;
const TCP_OPTIONS = 2;
const IP_OPTIONS = 4;
const SENDER = 8;
const LINK_HEADER = 32;

const PROTOCOLS: Record<number, string> = { [IPPROTO_ICMP]: 'ICMP', [IPPROTO_TCP]: 'TCP', [IPPROTO_UDP]: 'UDP', [IPPROTO_ICMPV6]: 'ICMPv6', 132: 'SCTP', 136: 'UDPLITE' };
const FLAGS = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR'];
const hex = (n: number, digits: number): string => `0x${n.toString(16).toUpperCase().padStart(digits, '0')}`;
const hexBytes = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).toUpperCase().padStart(2, '0')).join('');

/** One packet in the words of the LOG target, see iptables-extensions(8). */
export function describePacket(e: Eval, prefix: ByteString, flags: number): string {
  const { p, input, output } = e;
  const from = sender(e);
  p.flatten();
  const b = p.buf;
  let s = `${prefix}IN=${input?.name ?? ''} OUT=${output?.name ?? ''} `;
  if (e.physIn) s += `PHYSIN=${e.physIn.name} `;
  if (e.physOut) s += `PHYSOUT=${e.physOut.name} `;
  if (input && !output) {
    const framed = input.framed && p.mac >= 0 && p.net - p.mac >= 14;
    if (flags & LINK_HEADER && framed) s += `MACSRC=${formatMac(b.subarray(p.mac + 6, p.mac + 12))} MACDST=${formatMac(b.subarray(p.mac, p.mac + 6))} MACPROTO=${b[p.mac + 12]!.toString(16).padStart(2, '0')}${b[p.mac + 13]!.toString(16).padStart(2, '0')} `;
    else s += framed ? `MAC=${formatMac(b.subarray(p.mac, p.mac + 14))} ` : 'MAC= ';
  }
  if (e.family === NFPROTO_IPV4) {
    const frag = get16(b, p.net + 6);
    s += `SRC=${formatIp(p.src)} DST=${formatIp(p.dst)} LEN=${get16(b, p.net + 2)} TOS=${hex(p.tos & 0x1e, 2)} PREC=${hex(p.tos & 0xe0, 2)} TTL=${p.ttl} ID=${get16(b, p.net + 4)} `;
    s += `${frag & 0x8000 ? 'CE ' : ''}${frag & 0x4000 ? 'DF ' : ''}${frag & 0x2000 ? 'MF ' : ''}${frag & 0x1fff ? `FRAG:${frag & 0x1fff} ` : ''}`;
    if (flags & IP_OPTIONS && p.transport > p.net + 20) s += `OPT (${hexBytes(b.subarray(p.net + 20, p.transport))}) `;
    if (frag & 0x1fff) return `${s}PROTO=${PROTOCOLS[p.proto] ?? p.proto} `;
  } else if (e.family === NFPROTO_IPV6) {
    s += `SRC=${longIp(b, p.net + 8)} DST=${longIp(b, p.net + 24)} LEN=${get16(b, p.net + 4) + 40} TC=${p.tos} HOPLIMIT=${p.ttl} FLOWLBL=${get32(b, p.net) & 0xfffff} `;
  } else return s;
  s += `PROTO=${PROTOCOLS[p.proto] ?? p.proto} `;
  s += transport(e, flags);
  if (flags & SENDER && from) s += `UID=${from.creator.uid} GID=${from.creator.gid} `;
  if (p.mark !== 0) s += `MARK=0x${p.mark.toString(16)} `;
  return s;
}
const longIp = (b: Uint8Array, at: number): string => Array.from({ length: 8 }, (_, i) => get16(b, at + i * 2).toString(16).padStart(4, '0')).join(':');

function transport({ p }: Eval, flags: number): string {
  const b = p.buf;
  const t = p.transport;
  const size = p.end - t;
  if (p.proto === IPPROTO_TCP) {
    if (size < 20) return `INCOMPLETE [${size} bytes] `;
    const bits = b[t + 13]!;
    let s = `SPT=${get16(b, t)} DPT=${get16(b, t + 2)} `;
    if (flags & TCP_SEQUENCE) s += `SEQ=${get32(b, t + 4)} ACK=${get32(b, t + 8)} `;
    s += `WINDOW=${get16(b, t + 14)} RES=${hex((b[t + 12]! & 15) << 2, 2)} `;
    for (const i of [7, 6, 5, 4, 3, 2, 1, 0]) if (bits & (1 << i)) s += `${FLAGS[i]} `;
    s += `URGP=${get16(b, t + 18)} `;
    const header = (b[t + 12]! >> 4) * 4;
    if (flags & TCP_OPTIONS && header > 20 && size >= header) s += `OPT (${hexBytes(b.subarray(t + 20, t + header))}) `;
    return s;
  }
  if (p.proto === IPPROTO_UDP) return size < 8 ? `INCOMPLETE [${size} bytes] ` : `SPT=${get16(b, t)} DPT=${get16(b, t + 2)} LEN=${get16(b, t + 4)} `;
  if (p.proto === IPPROTO_ICMP || p.proto === IPPROTO_ICMPV6) {
    if (size < 8) return `INCOMPLETE [${size} bytes] `;
    const type = b[t]!;
    const echo = p.proto === IPPROTO_ICMP ? type === 0 || type === 8 : type === 128 || type === 129;
    return `TYPE=${type} CODE=${b[t + 1]} ${echo ? `ID=${get16(b, t + 4)} SEQ=${get16(b, t + 6)} ` : ''}`;
  }
  return '';
}

export function logPacket(ns: NetNamespace, e: Eval, prefix: ByteString, level: number, flags: number): void {
  // Containers must not fill the log of the machine.
  if (ns === ns.stack.first || ns.stack.first?.sysctl.nf_log_all_netns) ns.kernel.log(level, describePacket(e, prefix, flags));
}

class Log implements Expression {
  readonly name = 'log';
  private readonly filter: PacketFilter;
  private readonly group: number;
  private readonly prefix: ByteString;
  private readonly snapLength: number;
  private readonly threshold: number;
  private readonly level: number;
  private readonly flags: number;
  constructor(a: Attributes, b: Builder) {
    this.filter = b.filter;
    this.group = a.get(1)?.be16 ?? -1;
    this.prefix = a.get(2)?.text ?? '';
    this.snapLength = a.get(3)?.be32 ?? -1;
    this.threshold = a.get(4)?.be16 ?? 0;
    if (this.group >= 0 && (a.has(5) || a.has(6))) fail(EINVAL);
    this.level = a.get(5)?.be32 ?? LOG_WARNING;
    this.flags = a.get(6)?.be32 ?? 0;
    if (this.level > LEVEL_AUDIT || this.flags & ~63) fail(EINVAL);
  }
  static make: Make = (a, b) => new Log(a, b);
  run(e: Eval): void {
    if (this.group >= 0) this.filter.watchers.send(e, this.group, this.prefix, this.snapLength, this.threshold);
    else if (this.level !== LEVEL_AUDIT) logPacket(this.filter.ns, e, this.prefix, this.level, this.flags);
  }
  describe(w: Writer): void {
    if (this.prefix !== '') w.text(2, this.prefix);
    if (this.group >= 0) {
      w.be16(1, this.group);
      if (this.snapLength >= 0) w.be32(3, this.snapLength);
      if (this.threshold) w.be16(4, this.threshold);
      return;
    }
    w.be32(5, this.level);
    if (this.flags) w.be32(6, this.flags);
  }
}
export const logExpressions: Record<string, Make> = { log: Log.make };
