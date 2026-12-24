/** Expressions about connections: what is known about them, and address translation. */
import { EINVAL, EOPNOTSUPP, fail } from '../../kernel/errno.ts';
import { toBytes } from '../../lib/bytes.ts';
import { LOOPBACK4, LOOPBACK6, readIp6, writeIp } from '../addr.ts';
import type { Ip } from '../addr.ts';
import { get16, get32 } from '../checksum.ts';
import type { NetDevice } from '../device.ts';
import { RT_SCOPE_UNIVERSE } from '../fib.ts';
import type { NetNamespace } from '../namespace.ts';
import type { Attributes, Writer } from '../netlink/attributes.ts';
import { query } from '../routing.ts';
import type { Builder, Make } from './build.ts';
import { writeRegister } from './build.ts';
import { ACCEPT, BREAK, DROP } from './eval.ts';
import type { Eval, Expression, Place } from './eval.ts';
import type { PacketFilter } from './filter.ts';
import { CT_INVALID, CT_UNTRACKED } from './flow.ts';
import type { Flow, NatRange, Side } from './flow.ts';
import { HOOK_IN, HOOK_OUT, HOOK_POST, HOOK_PRE, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6 } from './hooks.ts';
import { RANGE_MAP_IPS, RANGE_PROTO_SPECIFIED } from './nat.ts';
import type { Flowtable } from './ruleset.ts';

const CT = {
  STATE: 0, DIRECTION: 1, STATUS: 2, MARK: 3, SECMARK: 4, EXPIRATION: 5, HELPER: 6, L3PROTOCOL: 7, SRC: 8, DST: 9, PROTOCOL: 10, PROTO_SRC: 11,
  PROTO_DST: 12, LABELS: 13, PKTS: 14, BYTES: 15, AVGPKT: 16, ZONE: 17, EVENTMASK: 18, SRC_IP: 19, DST_IP: 20, SRC_IP6: 21, DST_IP6: 22, ID: 23,
} as const;
const { SRC, DST, SRC_IP, DST_IP, SRC_IP6, DST_IP6, PROTO_SRC, PROTO_DST } = CT;
const CT_LENGTH: Record<number, number> = {
  [CT.STATE]: 4, [CT.DIRECTION]: 1, [CT.STATUS]: 4, [CT.MARK]: 4, [CT.SECMARK]: 4, [CT.EXPIRATION]: 4, [CT.HELPER]: 16, [CT.L3PROTOCOL]: 1, [CT.PROTOCOL]: 1,
  [CT.PROTO_SRC]: 2, [CT.PROTO_DST]: 2, [CT.LABELS]: 16, [CT.PKTS]: 8, [CT.BYTES]: 8, [CT.AVGPKT]: 8, [CT.ZONE]: 2, [CT.EVENTMASK]: 4,
  [CT.SRC_IP]: 4, [CT.DST_IP]: 4, [CT.SRC_IP6]: 16, [CT.DST_IP6]: 16, [CT.ID]: 4,
};
/** These only make sense for one direction. */
const NEEDS_DIRECTION: number[] = [SRC, DST, PROTO_SRC, PROTO_DST, SRC_IP, DST_IP, SRC_IP6, DST_IP6];
const MAY_HAVE_DIRECTION: number[] = [CT.PKTS, CT.BYTES, CT.AVGPKT, CT.ZONE];

/** While there is an expression like this, connections are tracked. */
abstract class Tracking {
  protected readonly filter: PacketFilter;
  constructor(b: Builder) {
    this.filter = b.filter;
  }
  attach(): void {
    this.filter.useTracking(1);
  }
  detach(): void {
    this.filter.useTracking(-1);
  }
}

class Connection extends Tracking implements Expression {
  readonly name = 'ct';
  private readonly key: number;
  private readonly dreg: number;
  private readonly direction: number;
  private readonly length: number;

  constructor(a: Attributes, b: Builder) {
    super(b);
    const key = (this.key = a.need(2).be32);
    const wide = b.family === NFPROTO_IPV6 ? 16 : 4;
    const { family } = b;
    if ((key === SRC || key === DST) && family !== NFPROTO_IPV4 && family !== NFPROTO_IPV6) fail(EOPNOTSUPP);
    this.length = (key === SRC || key === DST ? wide : CT_LENGTH[key]) ?? fail(EOPNOTSUPP);
    const d = a.get(3);
    if (NEEDS_DIRECTION.includes(key) ? !d : d && !MAY_HAVE_DIRECTION.includes(key)) fail(EINVAL);
    this.direction = d ? d.u8 : -1;
    if (this.direction > 1) fail(EINVAL);
    this.dreg = b.store(a.need(1), this.length);
  }
  static make: Make = (a, b) => {
    if (a.has(1) && a.has(4)) fail(EINVAL);
    return a.has(4) ? new ConnectionWrite(a, b) : new Connection(a, b);
  };
  override attach(): void {
    super.attach();
    if (this.key === CT.PKTS || this.key === CT.BYTES || this.key === CT.AVGPKT) this.filter.ns.sysctl.nf_conntrack_acct = 1;
  }

  run(e: Eval): void {
    const { p, words, regs } = e;
    const { flow } = p;
    const { dreg, key, direction } = this;
    const word = (v: number): void => words.setUint32(dreg, v, true);
    if (key === CT.STATE) return word(flow ? p.flowState : p.untracked ? CT_UNTRACKED : CT_INVALID);
    if (!flow) {
      e.code = BREAK;
      return;
    }
    const side = flow.side(direction === 1);
    switch (key) {
      case CT.DIRECTION: return word(p.flowReply ? 1 : 0);
      case CT.STATUS: return word(flow.status);
      case CT.MARK: return word(flow.mark);
      case CT.EXPIRATION: return word(flow.confirmed ? Math.max(0, Math.floor((flow.expires - e.now) / 1e6)) : 0);
      case CT.HELPER:
        if (flow.helper === '') e.code = BREAK;
        else {
          regs.fill(0, dreg, dreg + 16);
          regs.set(toBytes(flow.helper.slice(0, 15)), dreg);
        }
        return;
      case CT.L3PROTOCOL: return word(flow.family);
      case CT.PROTOCOL: return word(side.proto);
      case CT.LABELS:
        regs.fill(0, dreg, dreg + 16);
        if (flow.labels) regs.set(flow.labels, dreg);
        return;
      case CT.PKTS: case CT.BYTES: case CT.AVGPKT: return words.setBigUint64(dreg, this.traffic(flow, side), true);
      case CT.ZONE: return word(flow.zone);
      case CT.ID: return word(flow.id);
      case PROTO_SRC: return words.setUint32(dreg, side.sport * 65536);
      case PROTO_DST: return words.setUint32(dreg, side.dport * 65536);
      case SRC: case SRC_IP: case SRC_IP6: return this.address(e, side.src);
      case DST: case DST_IP: case DST_IP6: return this.address(e, side.dst);
      default: return word(0);
    }
  }
  private address(e: Eval, ip: Ip): void {
    if ((typeof ip === 'number' ? 4 : 16) !== this.length) e.code = BREAK;
    else writeIp(e.regs, this.dreg, ip);
  }
  private traffic(f: Flow, side: Side): bigint {
    if (!f.counted) return 0n;
    const packets = this.direction < 0 ? f.original.packets + f.answer.packets : side.packets;
    const bytes = this.direction < 0 ? f.original.bytes + f.answer.bytes : side.bytes;
    return BigInt(this.key === CT.PKTS ? packets : this.key === CT.BYTES ? bytes : packets === 0 ? 0 : Math.floor(bytes / packets));
  }
  describe(w: Writer): void {
    writeRegister(w, 1, this.dreg);
    w.be32(2, this.key);
    if (this.direction >= 0) w.u8(3, this.direction);
  }
}

class ConnectionWrite extends Tracking implements Expression {
  readonly name = 'ct';
  private readonly key: number;
  private readonly sreg: number;
  private readonly direction: number;
  constructor(a: Attributes, b: Builder) {
    super(b);
    this.key = a.need(2).be32;
    this.direction = a.get(3)?.u8 ?? -1;
    if (this.direction > 1) fail(EINVAL);
    if (this.direction >= 0 && this.key !== CT.ZONE) fail(EINVAL);
    if (![CT.MARK, CT.LABELS, CT.ZONE, CT.EVENTMASK].includes(this.key as 3)) fail(EOPNOTSUPP);
    this.sreg = b.load(a.need(4), CT_LENGTH[this.key]!);
  }
  run(e: Eval): void {
    const { flow } = e.p;
    const v = e.words.getUint32(this.sreg, true);
    if (this.key === CT.ZONE) {
      // Only before the packet got its connection.
      if (!flow) e.p.zone = v & 0xffff;
      return;
    }
    if (!flow) return;
    if (this.key === CT.MARK) {
      if (flow.mark !== v) setMark(this.filter, flow, v);
    } else if (this.key === CT.LABELS) flow.labels = e.regs.slice(this.sreg, this.sreg + 16);
  }
  describe(w: Writer): void {
    writeRegister(w, 4, this.sreg);
    w.be32(2, this.key);
    if (this.direction >= 0) w.u8(3, this.direction);
  }
}
export function setMark(filter: PacketFilter, f: Flow, mark: number): void {
  f.mark = mark;
  if (f.confirmed) filter.conntrack.onEvent?.(f, 'update', null);
}

/** Leaves a packet alone, for the sake of speed or because it is odd. */
class NoTrack implements Expression {
  readonly name = 'notrack';
  static make: Make = () => new NoTrack();
  run({ p }: Eval): void {
    if (p.flow === null) p.untracked = true;
  }
  describe(): void {}
}

/** `ct count`: how many connections there are at the same time. */
export class ConnectionLimit extends Tracking implements Expression {
  readonly name = 'connlimit';
  private readonly limit: number;
  private readonly over: boolean;
  private readonly source: Builder;
  readonly flows = new FlowCount();

  constructor(b: Builder, limit: number, over: boolean) {
    super(b);
    this.source = b;
    this.limit = limit;
    this.over = over;
  }
  static make: Make = (a, b) => {
    const flags = a.get(2)?.be32 ?? 0;
    if (flags & ~1) fail(EOPNOTSUPP);
    return new ConnectionLimit(b, a.need(1).be32, (flags & 1) !== 0);
  };
  run(e: Eval): void {
    if (e.p.flow === null) {
      e.code = BREAK;
      return;
    }
    if (this.flows.count(e.p.flow) > this.limit !== this.over) e.code = BREAK;
  }
  describe(w: Writer): void {
    w.be32(1, this.limit).be32(2, this.over ? 1 : 0);
  }
  copy(): ConnectionLimit {
    return new ConnectionLimit(this.source, this.limit, this.over);
  }
}
/** Connections that were seen at one place and still exist. */
export class FlowCount {
  private readonly flows = new Set<Flow>();
  count(f: Flow): number {
    // One that never got confirmed belonged to a packet that was dropped.
    for (const x of this.flows) if (x.dead || !x.confirmed) this.flows.delete(x);
    this.flows.add(f);
    return this.flows.size;
  }
}

// ---- address translation

const SNAT = 0;
const DNAT = 1;

/** Address translation decides once for each connection, in chains of the type that is made for it. */
function onlyForNat(at: Place, hooks: number[]): void {
  if (![NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6].includes(at.table.family) || at.type !== 'nat' || !hooks.includes(at.hook)) fail(EOPNOTSUPP);
}

const portRange = (e: Eval, low: number, high: number): Pick<NatRange, 'fromPort' | 'toPort'> => {
  const fromPort = low < 0 ? 0 : get16(e.regs, low);
  return { fromPort, toPort: high < 0 ? fromPort : get16(e.regs, high) };
};

class Translate extends Tracking implements Expression {
  readonly name = 'nat';
  private readonly type: number;
  private readonly family: number;
  private readonly from: number;
  private readonly to: number;
  private readonly fromPort: number;
  private readonly toPort: number;
  private readonly flags: number;

  constructor(a: Attributes, b: Builder) {
    super(b);
    this.type = a.need(1).be32;
    if (this.type !== SNAT && this.type !== DNAT) fail(EINVAL);
    this.family = a.need(2).be32;
    if (b.family !== NFPROTO_INET && this.family !== b.family) fail(EOPNOTSUPP);
    if (this.family !== NFPROTO_IPV4 && this.family !== NFPROTO_IPV6) fail(EOPNOTSUPP);
    const width = this.family === NFPROTO_IPV4 ? 4 : 16;
    const reg = (type: number, length: number): number => (a.has(type) ? b.load(a.get(type)!, length) : -1);
    this.from = reg(3, width);
    this.to = reg(4, width);
    this.fromPort = reg(5, 2);
    this.toPort = reg(6, 2);
    const flags = a.get(7)?.be32 ?? 0;
    if (flags & ~0x7f) fail(EOPNOTSUPP);
    this.flags = flags | (this.from < 0 ? 0 : RANGE_MAP_IPS) | (this.fromPort < 0 ? 0 : RANGE_PROTO_SPECIFIED);
  }
  static make: Make = (a, b) => new Translate(a, b);
  check(at: Place): void {
    onlyForNat(at, this.type === SNAT ? [HOOK_POST, HOOK_IN] : [HOOK_PRE, HOOK_OUT]);
  }
  run(e: Eval): void {
    const { flow } = e.p;
    if (flow && this.family === e.family) {
      const ip = (at: number): Ip | null => (at < 0 ? null : this.family === NFPROTO_IPV4 ? get32(e.regs, at) : readIp6(e.regs, at));
      const from = ip(this.from);
      this.filter.nat.setup(flow, this.type === SNAT, { from, to: ip(this.to) ?? from, ...portRange(e, this.fromPort, this.toPort), flags: this.flags });
      e.code = ACCEPT;
    }
  }
  describe(w: Writer): void {
    w.be32(1, this.type).be32(2, this.family);
    if (this.from >= 0) {
      writeRegister(w, 3, this.from);
      writeRegister(w, 4, this.to < 0 ? this.from : this.to);
    }
    if (this.fromPort >= 0) {
      writeRegister(w, 5, this.fromPort);
      writeRegister(w, 6, this.toPort < 0 ? this.fromPort : this.toPort);
    }
    if (this.flags !== 0) w.be32(7, this.flags);
  }
}

/** The address that a device would use itself. */
export function ownAddress(ns: NetNamespace, dev: NetDevice, dst: Ip): Ip | null {
  if (typeof dst === 'string') return ns.routes.source6(dev, dst);
  const path = ns.routes.output(query(dst, { oif: dev.index }));
  const hop = typeof path !== 'number' && typeof path.gateway === 'number' ? path.gateway : dst;
  return ns.routes.sourceFor(dev, hop, RT_SCOPE_UNIVERSE);
}
/** Returns false when the device has no address to give. */
export function masquerade(filter: PacketFilter, e: Eval, flags: number, fromPort: number, toPort: number): boolean {
  const { flow } = e.p;
  if (!flow || !e.output) return true;
  const from = ownAddress(filter.ns, e.output, e.p.dst);
  if (from === null) return false;
  flow.masqueradeBy = e.output.index;
  filter.nat.setup(flow, true, { from, to: from, fromPort, toPort, flags: flags | RANGE_MAP_IPS });
  return true;
}
/** To this machine, on the interface where the packet came in. */
export function redirect(filter: PacketFilter, e: Eval, flags: number, fromPort: number, toPort: number): boolean {
  const { flow, dst } = e.p;
  if (!flow) return true;
  const v4 = typeof dst === 'number';
  let to: Ip | undefined;
  if (e.hook === HOOK_OUT) to = v4 ? LOOPBACK4 : LOOPBACK6;
  else to = v4 ? e.input?.addresses4[0]?.ip : (e.input?.addresses6.find((a) => a.scope === RT_SCOPE_UNIVERSE) ?? e.input?.addresses6[0])?.ip;
  if (to === undefined) return false;
  filter.nat.setup(flow, false, { from: to, to, fromPort, toPort, flags: flags | RANGE_MAP_IPS });
  return true;
}

class ToOwnAddress extends Tracking implements Expression {
  readonly name: 'masq' | 'redir';
  private readonly flags: number;
  private readonly fromPort: number;
  private readonly toPort: number;
  constructor(a: Attributes, b: Builder, name: 'masq' | 'redir') {
    super(b);
    this.name = name;
    const [flags, low, high] = name === 'masq' ? [1, 2, 3] : [3, 1, 2];
    const given = a.get(flags!)?.be32 ?? 0;
    if (given & ~0x7f) fail(EOPNOTSUPP);
    this.fromPort = a.has(low!) ? b.load(a.get(low!)!, 2) : -1;
    this.flags = given | (this.fromPort < 0 ? 0 : RANGE_PROTO_SPECIFIED);
    this.toPort = a.has(high!) ? b.load(a.get(high!)!, 2) : -1;
  }
  check(at: Place): void {
    onlyForNat(at, this.name === 'masq' ? [HOOK_POST] : [HOOK_PRE, HOOK_OUT]);
  }
  run(e: Eval): void {
    const { fromPort, toPort } = portRange(e, this.fromPort, this.toPort);
    e.code = (this.name === 'masq' ? masquerade : redirect)(this.filter, e, this.flags, fromPort, toPort) ? ACCEPT : DROP;
  }
  describe(w: Writer): void {
    const [flags, low, high] = this.name === 'masq' ? [1, 2, 3] : [3, 1, 2];
    const show = (): unknown => this.flags !== 0 && w.be32(flags!, this.flags);
    if (this.name === 'masq') show();
    if (this.fromPort >= 0) {
      writeRegister(w, low!, this.fromPort);
      writeRegister(w, high!, this.toPort < 0 ? this.fromPort : this.toPort);
    }
    if (this.name === 'redir') show();
  }
}

/** Would hand the connection to a flowtable, which only exists to be faster. */
class Offload extends Tracking implements Expression {
  readonly name = 'flow_offload';
  private readonly flowtable: Flowtable;
  constructor(a: Attributes, b: Builder) {
    super(b);
    this.flowtable = b.flowtable(a.need(1).text);
  }
  static make: Make = (a, b) => new Offload(a, b);
  override attach(): void {
    super.attach();
    this.flowtable.uses++;
  }
  override detach(): void {
    super.detach();
    this.flowtable.uses--;
  }
  check(at: Place): void {
    if (at.hook !== 2) fail(EOPNOTSUPP);
  }
  run(): void {}
  describe(w: Writer): void {
    w.text(1, this.flowtable.name);
  }
}

export const flowExpressions: Record<string, Make> = {
  ct: Connection.make, notrack: NoTrack.make, connlimit: ConnectionLimit.make, nat: Translate.make, flow_offload: Offload.make,
  masq: (a, b) => new ToOwnAddress(a, b, 'masq'), redir: (a, b) => new ToOwnAddress(a, b, 'redir'),
};
