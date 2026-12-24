/** The packet filter of a namespace: which rules, and what else, a packet meets at each hook. */
import { StructWriter } from '../../lib/struct.ts';
import { formatIp } from '../addr.ts';
import type { Ip } from '../addr.ts';
import { get16 } from '../checksum.ts';
import { AF_INET, AF_INET6, ETH_P_IP, ETH_P_IPV6, IPPROTO_TCP } from '../constants.ts';
import type { NetDevice } from '../device.ts';
import { InetSocket } from '../inet.ts';
import type { NetNamespace } from '../namespace.ts';
import type { Packet } from '../packet.ts';
import type { Socket } from '../socket.ts';
import type { Make } from './build.ts';
import { compatExpressions } from './compat.ts';
import { Conntrack } from './conntrack.ts';
import { DROP, Eval, STOLEN } from './eval.ts';
import { basicExpressions } from './expr-basic.ts';
import { flowExpressions } from './expr-flow.ts';
import { packetExpressions } from './expr-packet.ts';
import { setExpressions } from './expr-set.ts';
import { CT_NEW, IPS_ASSURED, IPS_SEEN_REPLY } from './flow.ts';
import type { Flow, Side } from './flow.ts';
import {
  HOOK_FORWARD, HOOK_IN, HOOK_OUT, HOOK_POST, HOOK_PRE, INET_INGRESS, NFPROTO_BRIDGE, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_NETDEV,
} from './hooks.ts';
import type { Netfilter } from './hooks.ts';
import { logExpressions } from './log.ts';
import { changesSource, Nat } from './nat.ts';
import { finalExpressions } from './reject.ts';
import { runChain, TABLE_DORMANT } from './ruleset.ts';
import type { Chain, Table, Tracer } from './ruleset.ts';
import { TCP_STATE_NAMES } from './track-tcp.ts';
import { LogWatchers } from './watchers.ts';

// Priorities of what is not a rule, see nft(8). Chains sort in between.
const PRI_DEFRAG = -400;
const PRI_TRACK = -200;
const PRI_NAT_DST = -100;
const PRI_NAT_SRC = 100;
const PRI_CONFIRM = Infinity;


interface Step {
  priority: number;
  /** Returns what goes on, or null. */
  run(e: Eval): Packet | null;
}

const EXPRESSIONS = new Map<string, Make>(Object.entries({
  ...basicExpressions, ...packetExpressions, ...flowExpressions, ...setExpressions, ...finalExpressions, ...logExpressions, ...compatExpressions,
}));

const place = (family: number, hook: number): number => family * 8 + hook;

export class PacketFilter implements Netfilter {
  readonly ns: NetNamespace;
  readonly conntrack: Conntrack;
  readonly nat: Nat;
  readonly watchers: LogWatchers;
  readonly expressions = EXPRESSIONS;
  /** In the order in which they were made. */
  tables: Table[] = [];
  /** Counts changes, so that programs notice them. */
  generation = 1;
  tracer: Tracer | null = null;
  /** Lists that extensions of iptables share by name. */
  readonly shared = new Map<string, unknown>();
  private steps = new Map<number, Step[]>();
  private deviceSteps = new Map<string, Step[]>();
  seesBridge = false;
  seesDevices = false;
  private handles = 0;

  constructor(ns: NetNamespace) {
    this.ns = ns;
    this.conntrack = new Conntrack(ns);
    this.nat = new Nat(ns, this.conntrack);
    this.watchers = new LogWatchers();
  }
  static of(ns: NetNamespace): PacketFilter {
    return (ns.filter ??= new PacketFilter(ns)) as PacketFilter;
  }
  destroy(): void {
    this.tables = [];
    this.steps.clear();
    this.conntrack.flows.clear();
  }
  nextHandle(): number {
    return ++this.handles;
  }
  table(family: number, name: string): Table | undefined {
    return this.tables.find((t) => t.family === family && t.name === name);
  }

  /** Something needs connections (+1), or no longer does (-1). */
  useTracking(by: number): void {
    const before = this.conntrack.users > 0;
    this.conntrack.users += by;
    if (before !== this.conntrack.users > 0) this.rebuild();
  }

  // ---- what happens where

  /** Work out the order of everything at each hook, after rules changed. */
  rebuild(): void {
    this.steps = new Map();
    this.deviceSteps = new Map();
    this.seesBridge = this.seesDevices = false;
    const natChains = new Map<number, Chain[]>();
    for (const table of this.tables) {
      if (table.flags & TABLE_DORMANT) continue;
      for (const chain of table.chains.values()) if (chain.base) this.connect(chain, natChains);
    }
    if (this.conntrack.users > 0) {
      for (const family of [NFPROTO_IPV4, NFPROTO_IPV6]) {
        const translates = [0, 1, 2, 3, 4].some((h) => natChains.has(place(family, h)));
        for (const hook of [HOOK_PRE, HOOK_OUT]) {
          this.add(family, hook, { priority: PRI_DEFRAG, run: (e) => this.gather(e) });
          this.add(family, hook, { priority: PRI_TRACK, run: (e) => this.track(e) });
        }
        for (const hook of [HOOK_IN, HOOK_POST]) this.add(family, hook, { priority: PRI_CONFIRM, run: (e) => this.confirm(e) });
        if (!translates) continue;
        for (const hook of [HOOK_PRE, HOOK_IN, HOOK_OUT, HOOK_POST]) {
          const chains = (natChains.get(place(family, hook)) ?? []).sort((a, b) => a.base!.priority - b.base!.priority);
          this.add(family, hook, { priority: changesSource(hook) ? PRI_NAT_SRC : PRI_NAT_DST, run: (e) => this.translate(e, chains) });
        }
      }
    }
    for (const list of [...this.steps.values(), ...this.deviceSteps.values()]) list.sort((a, b) => a.priority - b.priority);
  }
  private add(family: number, hook: number, s: Step): void {
    const list = this.steps.get(place(family, hook));
    if (list) list.push(s);
    else this.steps.set(place(family, hook), [s]);
  }
  private connect(chain: Chain, natChains: Map<number, Chain[]>): void {
    const { type, hook, priority, devices } = chain.base!;
    const { family } = chain.table;
    const step: Step = { priority, run: (e) => this.rules(chain, e) };
    if (family === NFPROTO_NETDEV || (family === NFPROTO_INET && hook === INET_INGRESS)) {
      this.seesDevices = true;
      for (const name of devices) {
        const key = `${family === NFPROTO_NETDEV ? hook : 0}${name}`;
        const list = this.deviceSteps.get(key);
        if (list) list.push(step);
        else this.deviceSteps.set(key, [step]);
      }
      return;
    }
    if (family === NFPROTO_BRIDGE) this.seesBridge = true;
    for (const f of family === NFPROTO_INET ? [NFPROTO_IPV4, NFPROTO_IPV6] : [family]) {
      if (type !== 'nat') {
        this.add(f, hook, step);
        continue;
      }
      const list = natChains.get(place(f, hook));
      if (list) list.push(chain);
      else natChains.set(place(f, hook), [chain]);
    }
  }

  pass(hook: number, family: number, p: Packet, input: NetDevice | null, output: NetDevice | null): Packet | null {
    const steps = this.steps.get(place(family, hook));
    return steps === undefined ? p : this.walk(steps, new Eval(p, hook, family, input, output, this.ns.kernel.now()));
  }
  private walk(steps: Step[], e: Eval): Packet | null {
    for (const s of steps) {
      const next = s.run(e);
      if (next === null) return null;
      e.p = next;
    }
    return e.p;
  }
  /** Rules for one device, before or after everything else. */
  passDevice(egress: boolean, p: Packet, dev: NetDevice): Packet | null {
    const steps = this.deviceSteps.get(`${egress ? 1 : 0}${dev.name}`);
    if (!steps) return p;
    const at = p.off;
    if (p.net >= 0) p.off = p.net;
    const q = this.walk(steps, this.deviceEval(p, egress, dev));
    if (q === p) p.off = at;
    return q;
  }
  private deviceEval(p: Packet, egress: boolean, dev: NetDevice): Eval {
    // Rules can name addresses and ports here, too.
    const family = p.protocol === ETH_P_IP && this.ns.ip4.parse(p, dev) ? NFPROTO_IPV4 : p.protocol === ETH_P_IPV6 && this.ns.ip6.parse(p) ? NFPROTO_IPV6 : NFPROTO_NETDEV;
    return new Eval(p, egress ? 1 : 0, family, egress ? null : dev, egress ? dev : null, this.ns.kernel.now());
  }

  /** A frame within a bridge. IP packets that go from port to port also meet the rules for IP, like with br_netfilter. */
  bridge(hook: number, p: Packet, input: NetDevice | null, output: NetDevice | null, bridge: NetDevice): Packet | null {
    let q: Packet | null = p;
    const family = p.protocol === ETH_P_IP ? NFPROTO_IPV4 : p.protocol === ETH_P_IPV6 ? NFPROTO_IPV6 : 0;
    const { sysctl } = this.ns;
    const routed = hook === HOOK_FORWARD && family !== 0 && (family === NFPROTO_IPV4 ? sysctl.bridge_nf_call_iptables : sysctl.bridge_nf_call_ip6tables) !== 0;
    const steps = this.seesBridge ? this.steps.get(place(NFPROTO_BRIDGE, hook)) : undefined;
    if (!routed && !steps) return p;
    const known = family === NFPROTO_IPV4 ? this.ns.ip4.parse(p, bridge) : family === NFPROTO_IPV6 && this.ns.ip6.parse(p);
    if (steps) q = this.walk(steps, new Eval(p, hook, known ? family : NFPROTO_BRIDGE, input, output, this.ns.kernel.now()));
    if (!routed || !known) return q;
    const { mac } = p;
    for (const h of [HOOK_PRE, HOOK_FORWARD, HOOK_POST]) {
      const list = this.steps.get(place(family, h));
      if (!q || !list) continue;
      const e: Eval = new Eval(q, h, family, h === HOOK_POST ? null : bridge, h === HOOK_PRE ? null : bridge, this.ns.kernel.now());
      e.physIn = input;
      e.physOut = h === HOOK_PRE ? null : output;
      q = this.walk(list, e);
    }
    if (q && q !== p) {
      // Put together from fragments. It needs the frame of the last one.
      q.push(p.net - mac);
      q.mac = q.off;
      q.buf.set(p.buf.subarray(mac, p.net), q.mac);
      q.off = q.net;
    }
    return q;
  }

  // ---- the steps

  private rules(chain: Chain, e: Eval): Packet | null {
    const verdict = runChain(chain, e, this.tracer);
    if (verdict === DROP || verdict === STOLEN) return null;
    return e.p;
  }

  /** Connections are about whole packets. */
  private gather(e: Eval): Packet | null {
    const { p } = e;
    const dev = e.input ?? this.ns.lo;
    if (e.family === NFPROTO_IPV4) {
      if (!(get16(p.buf, p.net + 6) & 0x3fff)) return p;
      const whole = this.ns.ip4.fragments.add(p, dev);
      if (whole) whole.proto = p.proto;
      return whole;
    }
    return p.transport > p.net + 40 ? this.ns.ip6.checkExtensions(p, dev) : p;
  }
  private track(e: Eval): Packet | null {
    this.conntrack.track(e.p, e.family, e.hook);
    return e.p.dropped ? null : e.p;
  }
  private confirm(e: Eval): Packet | null {
    return this.conntrack.confirm(e.p) ? e.p : null;
  }
  private translate(e: Eval, chains: Chain[]): Packet | null {
    const { p } = e;
    const { flow } = p;
    if (!flow) return p;
    const source = changesSource(e.hook);
    const fresh = !flow.confirmed && !p.flowReply && (p.flowState === CT_NEW || flow.master !== null);
    if (fresh && !Nat.decided(flow, source)) {
      for (const chain of chains) {
        if (!this.rules(chain, e)) return null;
        if (Nat.decided(flow, source)) break;
      }
      this.nat.setup(flow, source, null);
    }
    this.nat.translate(p, e.family, source);
    return p;
  }

  // ---- questions from elsewhere

  forget(dev: NetDevice): void {
    // Connections that borrowed the address of an interface cannot go on without it.
    for (const f of [...this.conntrack.flows]) if (f.masqueradeBy === dev.index) this.conntrack.flows.remove(f);
  }
  get tracked(): number {
    return this.conntrack.flows.size;
  }
  originalDestination(s: Socket, family: number): Uint8Array | null {
    if (!(s instanceof InetSocket) || s.protocol !== IPPROTO_TCP || s.remoteIp === null) return null;
    const side = this.conntrack.flows.find({ src: s.localIp, dst: s.remoteIp, proto: IPPROTO_TCP, sport: s.localPort, dport: s.remotePort }, 0);
    if (!side || (typeof side.dst === 'number') !== (family === AF_INET)) return null;
    const { dst, dport } = side.flow.original;
    if (typeof dst === 'number') return new StructWriter(16).u16(AF_INET).u8(dport >> 8).u8(dport & 255).u8(dst >>> 24).u8((dst >> 16) & 255).u8((dst >> 8) & 255).u8(dst & 255).bytes;
    const w = new StructWriter(28).u16(AF_INET6).u8(dport >> 8).u8(dport & 255).u32(0);
    for (let i = 0; i < 16; i++) w.u8(dst.charCodeAt(i));
    return w.bytes;
  }

  logGroups(): string {
    return this.watchers.list();
  }
  procFiles(): Record<string, () => string> {
    if (this.conntrack.users === 0) return {};
    return { nf_conntrack: () => this.listFlows(), 'stat/nf_conntrack': () => this.statistics() };
  }
  private listFlows(): string {
    const now = this.ns.kernel.now();
    let out = '';
    for (const f of this.conntrack.flows) out += `${this.describeFlow(f, now)}\n`;
    return out;
  }
  private describeFlow(f: Flow, now: number): string {
    const names: Record<number, string> = { 1: 'icmp', 6: 'tcp', 17: 'udp', 33: 'dccp', 47: 'gre', 58: 'icmpv6', 132: 'sctp', 136: 'udplite' };
    const { proto } = f.original;
    const left = Math.max(0, Math.floor((f.expires - now) / 1e9));
    const side = (s: Side): string => {
      const icmp = proto === 1 || proto === 58;
      const ports = icmp ? `type=${s.dport >> 8} code=${s.dport & 255} id=${s.sport} ` : names[proto] ? `sport=${s.sport} dport=${s.dport} ` : '';
      return `src=${longForm(s.src)} dst=${longForm(s.dst)} ${ports}${f.counted ? `packets=${s.packets} bytes=${s.bytes} ` : ''}`;
    };
    return `${f.family === AF_INET ? 'ipv4' : 'ipv6'}     ${f.family} ${(names[proto] ?? 'unknown').padEnd(8)} ${proto} ${left} ${f.tcp ? `${TCP_STATE_NAMES[f.tcp.state]} ` : ''}${side(f.original)}`
      + `${f.status & IPS_SEEN_REPLY ? '' : '[UNREPLIED] '}${side(f.answer)}${f.status & IPS_ASSURED ? '[ASSURED] ' : ''}mark=${f.mark} zone=${f.zone}`
      + `${f.started ? ` delta-time=${(this.ns.kernel.realtime() - f.started) / 1000000000n}` : ''} use=2`;
  }
  private statistics(): string {
    const { stats, flows } = this.conntrack;
    const row = [flows.size, 0, 0, 0, stats.invalid, 0, 0, 0, 0, stats.insertFailed, stats.drop, stats.earlyDrop, stats.error, 0, 0, 0, 0];
    const show = row.map((v, i) => (i === 13 ? ' ' : '') + v.toString(16).padStart(8, '0')).join(' ');
    return `entries  clashres found new invalid ignore delete chainlength insert insert_failed drop early_drop icmp_error  expect_new expect_create expect_delete search_restart\n${show}\n`;
  }
}
/** Without shortening, the way that /proc has it. */
const longForm = (ip: Ip): string =>
  typeof ip === 'number' ? formatIp(ip) : Array.from({ length: 8 }, (_, i) => ((ip.charCodeAt(i * 2) << 8) | ip.charCodeAt(i * 2 + 1)).toString(16).padStart(4, '0')).join(':');
