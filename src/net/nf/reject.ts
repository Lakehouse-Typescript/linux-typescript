/** Expressions that end the way of a packet: refusing it, and asking a program. */
import { EINVAL, EOPNOTSUPP, fail } from '../../kernel/errno.ts';
import { IPPROTO_TCP } from '../constants.ts';
import type { NetNamespace } from '../namespace.ts';
import type { Attributes, Writer } from '../netlink/attributes.ts';
import type { Builder, Make } from './build.ts';
import { writeRegister } from './build.ts';
import { ACCEPT, DROP } from './eval.ts';
import type { Eval, Expression, Place } from './eval.ts';
import { onlyAt } from './expr-packet.ts';
import { HOOK_FORWARD, HOOK_IN, HOOK_INGRESS, HOOK_OUT, HOOK_PRE, INET_INGRESS, NFPROTO_BRIDGE, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_NETDEV } from './hooks.ts';

const TCP_RST = 1;
const ICMPX_UNREACH = 2;
/** What the codes of `icmpx` mean in ICMP and ICMPv6: no route, port, host, prohibited. */
const ICMPX4 = [0, 3, 1, 13];
const ICMPX6 = [0, 4, 3, 1];

/** Tell the sender that its packet was refused. Null stands for a TCP reset. */
export function refusePacket(ns: NetNamespace, e: Eval, code: number | null): void {
  const { p } = e;
  if (code === null) {
    if (p.proto === IPPROTO_TCP) ns.tcp.refuse(p);
    return;
  }
  p.flatten();
  if (e.family === NFPROTO_IPV4) ns.ip4.icmp.error(p, 3, code, 0);
  else if (e.family === NFPROTO_IPV6) ns.ip6.icmp.error(p, 1, code, 0);
}

class Reject implements Expression {
  readonly name = 'reject';
  private readonly type: number;
  private readonly code: number;
  private readonly hasCode: boolean;
  private readonly ns: NetNamespace;
  constructor(a: Attributes, b: Builder) {
    this.type = a.need(1).be32;
    if (this.type > ICMPX_UNREACH || (this.type === ICMPX_UNREACH && b.family !== NFPROTO_INET && b.family !== NFPROTO_BRIDGE && b.family !== NFPROTO_NETDEV)) fail(EINVAL);
    this.hasCode = this.type !== TCP_RST;
    this.code = this.hasCode ? a.need(2).u8 : 0;
    if (this.type === ICMPX_UNREACH && this.code > 3) fail(EINVAL);
    this.ns = b.ns;
  }
  static make: Make = (a, b) => new Reject(a, b);
  check(at: Place): void {
    if (at.table.family === NFPROTO_BRIDGE) return;
    if (at.table.family === NFPROTO_NETDEV) return onlyAt(at, [HOOK_INGRESS], [NFPROTO_NETDEV]);
    onlyAt(at, [HOOK_IN, HOOK_FORWARD, HOOK_OUT, HOOK_PRE, INET_INGRESS]);
  }
  run(e: Eval): void {
    const v4 = e.family === NFPROTO_IPV4;
    refusePacket(this.ns, e, this.type === TCP_RST ? null : this.type === ICMPX_UNREACH ? (v4 ? ICMPX4 : ICMPX6)[this.code]! : this.code);
    e.code = DROP;
  }
  describe(w: Writer): void {
    w.be32(1, this.type);
    if (this.hasCode) w.u8(2, this.code);
  }
}

const QUEUE_BYPASS = 1;

/** Would hand the packet to a program. There is no such interface, so it is as if none listened. */
class Queue implements Expression {
  readonly name = 'queue';
  private readonly number: number;
  private readonly total: number;
  private readonly flags: number;
  private readonly sreg: number;
  constructor(a: Attributes, b: Builder) {
    this.sreg = a.has(4) ? b.load(a.get(4)!, 2) : -1;
    if (this.sreg < 0 && !a.has(1)) fail(EINVAL);
    this.number = a.get(1)?.be16 ?? 0;
    this.total = a.get(2)?.be16 ?? 1;
    this.flags = a.get(3)?.be16 ?? 0;
    if (this.total === 0 || this.number + this.total > 65536) fail(EINVAL);
    if (this.flags & ~3) fail(EINVAL);
  }
  static make: Make = (a, b) => new Queue(a, b);
  check(at: Place): void {
    if (at.table.family === NFPROTO_NETDEV) fail(EOPNOTSUPP);
  }
  run(e: Eval): void {
    e.code = this.flags & QUEUE_BYPASS ? ACCEPT : DROP;
  }
  describe(w: Writer): void {
    if (this.sreg >= 0) writeRegister(w, 4, this.sreg);
    else w.be16(1, this.number).be16(2, this.total);
    w.be16(3, this.flags);
  }
}

export const finalExpressions: Record<string, Make> = { reject: Reject.make, queue: Queue.make };
