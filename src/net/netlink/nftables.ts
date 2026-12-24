/** Requests of nft(8) and iptables-nft(8). A batch takes effect as a whole or not at all. */
import {
  EBUSY, EEXIST, EINVAL, EMLINK, ENOENT, EOPNOTSUPP, EPERM, ERANGE, fail,
} from '../../kernel/errno.ts';
import { fromBytes, toBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { Builder, checkFrom, writeExpression, writeVerdict } from '../nf/build.ts';
import { BatchNames, Numbered } from '../nf/numbers.ts';
import { ACCEPT } from '../nf/eval.ts';
import type { Expression } from '../nf/eval.ts';
import { VERDICT_TYPE } from '../nf/expr-set.ts';
import type { PacketFilter } from '../nf/filter.ts';
import {
  HOOK_FORWARD, HOOK_IN, HOOK_OUT, HOOK_POST, HOOK_PRE, NFPROTO_ARP, NFPROTO_BRIDGE, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_NETDEV,
} from '../nf/hooks.ts';
import { makeBehaviour, NftObject, objectKey } from '../nf/objects.ts';
import {
  Chain, CHAIN_BASE, CHAIN_BINDING, Flowtable, Rule, Table, TABLE_DORMANT, TABLE_OWNER, TABLE_PERSIST,
} from '../nf/ruleset.ts';
import type { Base } from '../nf/ruleset.ts';
import {
  ELEMENT_CATCHALL, ELEMENT_INTERVAL_END, NftSet, SET_ANONYMOUS, SET_CONCAT, SET_EVAL, SET_INTERVAL, SET_MAP, SET_OBJECT, SET_TIMEOUT,
} from '../nf/sets.ts';
import type { Element } from '../nf/sets.ts';
import { Attributes, Refusal, refuse, Writer } from './attributes.ts';
import type { Attribute } from './attributes.ts';
import { NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE } from './socket.ts';
import type { Answer, NetlinkSocket, Reply } from './socket.ts';

export const SUBSYS_NFTABLES = 10;
const NEWTABLE = 0;
const GETTABLE = 1;
const DELTABLE = 2;
const NEWCHAIN = 3;
const GETCHAIN = 4;
const DELCHAIN = 5;
const NEWRULE = 6;
const GETRULE = 7;
const DELRULE = 8;
const NEWSET = 9;
const GETSET = 10;
const DELSET = 11;
const NEWSETELEM = 12;
const GETSETELEM = 13;
const DELSETELEM = 14;
const NEWGEN = 15;
const GETGEN = 16;
const NEWOBJ = 18;
const GETOBJ = 19;
const DELOBJ = 20;
const GETOBJ_RESET = 21;
const NEWFLOWTABLE = 22;
const GETFLOWTABLE = 23;
const DELFLOWTABLE = 24;
const GETRULE_RESET = 25;
/** Like the DEL messages, but it is fine when there is nothing. */
const DESTROY: Record<number, number> = { 26: DELTABLE, 27: DELCHAIN, 28: DELRULE, 29: DELSET, 30: DELSETELEM, 31: DELOBJ, 32: DELFLOWTABLE };
const GETSETELEM_RESET = 33;

const FAMILIES = [NFPROTO_INET, NFPROTO_IPV4, NFPROTO_ARP, NFPROTO_NETDEV, NFPROTO_BRIDGE, NFPROTO_IPV6];
const IP_FAMILIES = [NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6];
const MAX_NAME = 255;
const MAX_USERDATA = 256;

/** One message of a batch. */
export interface Step {
  type: number;
  flags: number;
  family: number;
  attributes: Attributes;
  sock: NetlinkSocket;
}
/** What to tell others about, once it is certain. */
export interface Event {
  step: Step;
  reply: Reply;
}

function name(a: Attribute, most = MAX_NAME): ByteString {
  const { text } = a;
  return text.length > most ? refuse(ERANGE, 'Attribute failed policy validation', a.offset) : text;
}
function userdata(a: Attribute | undefined): Uint8Array | null {
  if (!a) return null;
  if (a.bytes.length > MAX_USERDATA) refuse(ERANGE, 'Attribute failed policy validation', a.offset);
  return a.bytes.slice();
}
/** Do something and blame an attribute when it fails. */
function blaming<T>(a: Attribute | undefined, what: () => T): T {
  try {
    return what();
  } catch (e) {
    if (a && !(e instanceof Refusal) && typeof (e as { errno?: number }).errno === 'number') throw new Refusal((e as { errno: number }).errno, '', a.offset);
    throw e;
  }
}
const missing = (a: Attribute | undefined): never => refuse(ENOENT, '', a?.offset ?? -1);

/** The first free name for a pattern like `__set%d`. */
function freeName(pattern: ByteString, taken: (n: ByteString) => boolean): ByteString {
  if (!pattern.includes('%d')) return pattern;
  for (let i = 0; ; i++) {
    const n = pattern.replace('%d', String(i));
    if (!taken(n)) return n;
  }
}

// ---- messages

export function header(filter: PacketFilter, family: number): Writer {
  return new Writer().b(family).b(0).n(filter.generation & 0xffff);
}
const message = (type: number, w: Writer, flags = 0): Reply => ({ type: (SUBSYS_NFTABLES << 8) | type, flags, body: w.finish() });

export function describeGeneration(filter: PacketFilter, sock: NetlinkSocket | null, comm: string): Reply {
  const w = header(filter, 0).be32(1, filter.generation);
  return message(NEWGEN, w.be32(2, sock?.port ?? 0).text(3, comm));
}
function describeTable(filter: PacketFilter, t: Table, type = NEWTABLE): Reply {
  const w = header(filter, t.family).text(1, t.name).be32(3, t.uses).be64(4, t.handle).be32(2, t.flags);
  if (t.owner) w.be32(7, t.owner);
  if (t.userdata) w.bytes(6, t.userdata);
  return message(type, w);
}
function describeChain(filter: PacketFilter, c: Chain, type = NEWCHAIN): Reply {
  const w = header(filter, c.table.family).text(1, c.table.name).text(3, c.name).be64(2, c.handle);
  const { base } = c;
  if (base) {
    writeHook(w, 4, base.hook, base.priority, base.devices);
    w.be32(5, base.policy).text(7, base.type);
    const { counter } = base;
    if (counter) w.nest(8, () => w.be64(2, counter.packets).be64(1, counter.bytes));
  }
  const flags = c.flags | (base ? CHAIN_BASE : 0);
  if (flags) w.be32(10, flags);
  w.be32(6, c.uses);
  if (c.userdata) w.bytes(12, c.userdata);
  return message(type, w);
}
function writeHook(w: Writer, type: number, hook: number, priority: number, devices: string[]): void {
  w.nest(type, () => {
    w.be32(1, hook).be32(2, priority);
    if (devices.length === 1 && type === 4) w.text(3, devices[0]!);
    else if (devices.length > 0) w.nest(type === 4 ? 4 : 3, () => devices.forEach((d) => w.text(1, d)));
  });
}
function describeRule(filter: PacketFilter, r: Rule, before: Rule | undefined, type = NEWRULE): Reply {
  const { chain } = r;
  const w = header(filter, chain.table.family).text(1, chain.table.name).text(2, chain.name).be64(3, r.handle);
  if (before) w.be64(6, before.handle);
  w.nest(4, () => r.exprs.forEach((x) => writeExpression(w, 1, x)));
  if (r.userdata) w.bytes(7, r.userdata);
  return message(type, w, NLM_F_APPEND);
}
function describeSet(filter: PacketFilter, s: NftSet, type = NEWSET): Reply {
  const { shape } = s;
  const w = header(filter, s.table.family).text(1, s.table.name).text(2, s.name).be64(16, s.handle);
  if (shape.flags) w.be32(3, shape.flags);
  w.be32(4, shape.keyType).be32(5, shape.keyLength);
  if (shape.flags & SET_MAP) w.be32(6, shape.dataType).be32(7, shape.dataLength);
  if (shape.flags & SET_OBJECT) w.be32(15, shape.objectType);
  if (shape.timeout) w.be64(11, shape.timeout);
  if (shape.gcInterval) w.be32(12, shape.gcInterval);
  if (shape.policy) w.be32(8, shape.policy);
  if (shape.userdata) w.bytes(13, shape.userdata);
  w.nest(9, () => {
    if (shape.size) w.be32(1, shape.size);
    if (shape.fields.length > 1) w.nest(2, () => shape.fields.forEach((n) => w.nest(1, () => w.be32(1, n))));
  });
  if (s.exprs.length === 1) writeExpression(w, 17, s.exprs[0]!);
  else if (s.exprs.length > 1) w.nest(18, () => s.exprs.forEach((x) => writeExpression(w, 1, x)));
  w.be32(20, s.count);
  return message(type, w);
}
function writeElement(w: Writer, s: NftSet, e: Element): void {
  w.nest(1, () => {
    if (!(e.flags & ELEMENT_CATCHALL)) w.nest(1, () => w.bytes(1, toBytes(e.key)));
    if (e.last !== null) w.nest(10, () => w.bytes(1, toBytes(e.last!)));
    if (e.verdict) writeVerdict(w, 2, e.verdict);
    else if (e.data) w.nest(2, () => w.bytes(1, e.data!));
    if (e.exprs.length === 1) writeExpression(w, 7, e.exprs[0]!);
    else if (e.exprs.length > 1) w.nest(11, () => e.exprs.forEach((x) => writeExpression(w, 1, x)));
    if (e.object) w.text(9, e.object.name);
    if (e.flags) w.be32(3, e.flags);
    if (e.timeout) w.be64(4, e.timeout);
    if (e.expires) w.be64(5, Math.max(0, Math.floor((e.expires - s.table.ns.kernel.now()) / 1e6)));
    if (e.userdata) w.bytes(6, e.userdata);
  });
}
function describeElements(filter: PacketFilter, s: NftSet, elements: Element[], type = NEWSETELEM): Reply {
  const w = header(filter, s.table.family).text(1, s.table.name).text(2, s.name);
  w.nest(3, () => elements.forEach((e) => writeElement(w, s, e)));
  return message(type, w);
}
function describeObject(filter: PacketFilter, o: NftObject, type = NEWOBJ): Reply {
  const w = header(filter, o.table.family).text(1, o.table.name).text(2, o.name).be32(3, o.type).be64(6, o.handle).be32(5, o.uses);
  w.nest(4, () => o.behaviour.describe(w));
  if (o.userdata) w.bytes(8, o.userdata);
  return message(type, w, NLM_F_APPEND);
}
function describeFlowtable(filter: PacketFilter, f: Flowtable, type = NEWFLOWTABLE): Reply {
  const w = header(filter, f.table.family).text(1, f.table.name).text(2, f.name).be32(4, f.uses).be64(5, f.handle).be32(7, f.flags);
  writeHook(w, 3, f.hook, f.priority, f.devices);
  return message(type, w, NLM_F_APPEND);
}

// ---- changes

const NAT_HOOKS = [HOOK_PRE, HOOK_IN, HOOK_OUT, HOOK_POST];

/** Everything that a batch did, so that it can be taken back. */
export class Transaction {
  readonly filter: PacketFilter;
  readonly events: Event[] = [];
  private readonly undo: (() => void)[] = [];
  private readonly names = new BatchNames();
  private readonly rules = new Numbered<Rule>();
  /** What stood before a rule that this batch deleted. */
  private readonly before = new Map<Rule, Rule | undefined>();
  private readonly handles: [{ handles: number }, number][];
  /** Look at the whole table after every step that could spoil it. */
  private readonly careful: boolean;

  constructor(filter: PacketFilter, careful: boolean) {
    this.filter = filter;
    this.careful = careful;
    this.handles = [filter, ...filter.tables].map((x) => [x, x.handles]);
  }

  /** Do what one message asks for. */
  apply(step: Step): void {
    this.act(step);
    if (this.careful && (step.type === NEWRULE || step.type === NEWSETELEM)) this.check([this.table(step)]);
  }
  private act(step: Step): void {
    const { type } = step;
    switch (type) {
      case NEWTABLE: return this.newTable(step);
      case DELTABLE: return this.deleteTables(step);
      case NEWCHAIN: return this.newChain(step);
      case DELCHAIN: return this.deleteChain(step);
      case NEWRULE: return this.newRule(step);
      case DELRULE: return this.deleteRules(step);
      case NEWSET: return this.newSet(step);
      case DELSET: return this.deleteSet(step);
      case NEWSETELEM: return this.newElements(step);
      case DELSETELEM: return this.deleteElements(step);
      case NEWOBJ: return this.newObject(step);
      case DELOBJ: return this.deleteObject(step);
      case NEWFLOWTABLE: return this.newFlowtable(step);
      case DELFLOWTABLE: return this.deleteFlowtable(step);
      default: {
        const same = DESTROY[type];
        if (same === undefined) return fail(EINVAL);
        // The table has to be there, though.
        if (same !== DELTABLE) this.table(step);
        try {
          this.act({ ...step, type: same });
        } catch (e) {
          if ((e as { errno?: number }).errno !== ENOENT) throw e;
        }
      }
    }
  }
  /** Take everything back. Numbers that were given out are lost, unless the same will be tried `again`. */
  abort(again = false): void {
    for (const u of this.undo.reverse()) u();
    this.undo.length = 0;
    if (again) for (const [x, n] of this.handles) x.handles = n;
    this.filter.rebuild();
  }
  /** Look at all chains as a whole. */
  check(tables: Iterable<Table> = this.filter.tables): void {
    for (const t of tables) {
      for (const c of t.chains.values()) {
        if (!c.base) continue;
        try {
          checkFrom(c);
        } catch (e) {
          // Only a stack of chains without end has no number of its own.
          const errno = (e as { errno?: number }).errno;
          if (errno === undefined) throw e;
          throw new Refusal(errno === 0 ? EMLINK : errno);
        }
      }
    }
  }

  private change(redo: () => void, undo: () => void): void {
    redo();
    this.undo.push(undo);
  }
  private tell(step: Step, reply: Reply, flags = step.flags & (NLM_F_CREATE | NLM_F_EXCL | (step.type === NEWRULE ? NLM_F_APPEND : 0))): void {
    reply.flags = flags;
    this.events.push({ step, reply });
  }

  /** The table that a message is about. */
  private table(step: Step): Table {
    const a = step.attributes.need(1);
    const t = this.filter.table(step.family, a.text) ?? missing(a);
    if (t.owner !== 0 && t.owner !== step.sock.port) refuse(EPERM, '', a.offset);
    return t;
  }

  private newTable(step: Step): void {
    const { attributes: a, family, flags, sock } = step;
    const n = name(a.need(1));
    const wanted = a.get(2)?.be32 ?? 0;
    const old = this.filter.table(family, n);
    if (old) {
      if (flags & NLM_F_EXCL) refuse(EEXIST, '', a.get(1)!.offset);
      if (flags & NLM_F_REPLACE) fail(EOPNOTSUPP);
      if (!a.has(2) || wanted === old.flags) return;
      if (wanted & ~(TABLE_DORMANT | TABLE_OWNER | TABLE_PERSIST) || (wanted ^ old.flags) & TABLE_OWNER) fail(EOPNOTSUPP);
      const before = old.flags;
      this.change(() => (old.flags = wanted), () => (old.flags = before));
      return this.tell(step, describeTable(this.filter, old));
    }
    if (!FAMILIES.includes(family) || wanted & ~(TABLE_DORMANT | TABLE_OWNER | TABLE_PERSIST)) fail(EOPNOTSUPP);
    const t = new Table(this.filter.ns, family, n, this.filter.nextHandle());
    t.flags = wanted;
    t.userdata = userdata(a.get(6));
    if (wanted & TABLE_OWNER) t.owner = sock.port;
    this.change(() => this.filter.tables.push(t), () => this.filter.tables.splice(this.filter.tables.indexOf(t), 1));
    this.tell(step, describeTable(this.filter, t));
  }
  private deleteTables(step: Step): void {
    const { attributes: a, family } = step;
    let list: Table[];
    if (a.has(4)) list = [this.filter.tables.find((t) => t.family === family && t.handle === Number(a.get(4)!.be64)) ?? missing(a.get(4))];
    else if (a.has(1)) list = [this.table(step)];
    else list = this.filter.tables.filter((t) => (family === 0 || t.family === family) && (t.owner === 0 || t.owner === step.sock.port));
    for (const t of list) this.dropTable(step, t);
  }
  dropTable(step: Step, t: Table): void {
    // Rules first, since they use everything else.
    for (const c of [...t.chains.values()]) for (const r of [...c.rules]) this.dropRule(step, r);
    for (const s of [...t.sets.values()]) this.dropSet(step, s);
    for (const f of [...t.flowtables.values()]) this.dropFlowtable(step, f);
    for (const o of [...t.objects.values()]) this.dropObject(step, o);
    for (const c of [...t.chains.values()]) this.dropChain(step, c);
    const at = this.filter.tables.indexOf(t);
    this.change(() => this.filter.tables.splice(at, 1), () => this.filter.tables.splice(at, 0, t));
    this.tell(step, describeTable(this.filter, t, DELTABLE));
  }

  // ---- chains

  private chain(t: Table, byName: Attribute | undefined, byHandle: Attribute | undefined): Chain {
    if (byHandle) {
      const h = Number(byHandle.be64);
      for (const c of t.chains.values()) if (c.handle === h) return c;
      return missing(byHandle);
    }
    return t.chains.get((byName ?? fail(EINVAL)).text) ?? missing(byName);
  }
  private newChain(step: Step): void {
    const { attributes: a, flags } = step;
    const t = this.table(step);
    const old = a.has(2) ? this.chain(t, undefined, a.get(2)) : a.has(3) ? t.chains.get(name(a.get(3)!)) : undefined;
    let policy = -1;
    if (a.has(5)) {
      if (!(old ? old.base : a.has(4))) refuse(EOPNOTSUPP, '', a.get(5)!.offset);
      policy = a.get(5)!.be32;
      if (policy > ACCEPT) fail(EINVAL);
    }
    const wanted = a.get(10)?.be32 ?? 0;
    if (wanted & ~7) fail(EOPNOTSUPP);
    if (old) {
      if (flags & NLM_F_EXCL) refuse(EEXIST, '', a.get(3)?.offset ?? -1);
      if (flags & NLM_F_REPLACE) fail(EOPNOTSUPP);
      return this.updateChain(step, old, policy);
    }
    if (wanted & CHAIN_BINDING && (!a.has(11) || a.has(3))) fail(EINVAL);
    if (!a.has(3) && !(wanted & CHAIN_BINDING)) fail(EINVAL);
    const n = a.has(3) ? name(a.get(3)!) : freeName('__chain%d', (x) => t.chains.has(x));
    const base = a.has(4) ? this.readBase(t, a, policy) : null;
    if (!base && wanted & CHAIN_BASE) fail(EOPNOTSUPP);
    const c = new Chain(t, n, t.nextHandle());
    c.base = base;
    c.flags = wanted;
    c.userdata = userdata(a.get(12));
    if (a.has(11)) this.names.chains.add(a.get(11)!, c);
    this.change(() => t.chains.set(n, c), () => t.chains.delete(n));
    this.tell(step, describeChain(this.filter, c));
  }
  private readBase(t: Table, a: Attributes, policy: number): Base {
    const h = a.get(4)!;
    const hook = h.nested;
    if (!hook.has(1) || !hook.has(2)) missing(a.get(3));
    const number = hook.get(1)!.be32;
    const priority = hook.get(2)!.be32 | 0;
    const type = a.get(7)?.text ?? 'filter';
    if (!['filter', 'nat', 'route'].includes(type)) missing(a.get(7));
    const { family } = t;
    const ip = IP_FAMILIES.includes(family);
    const hooks = type === 'nat' ? (ip ? NAT_HOOKS : []) : type === 'route' ? (ip ? [HOOK_OUT] : [])
      : family === NFPROTO_ARP || family === NFPROTO_NETDEV ? [0, 1] : family === NFPROTO_INET ? [0, 1, 2, 3, 4, 5] : [HOOK_PRE, HOOK_IN, HOOK_FORWARD, HOOK_OUT, HOOK_POST];
    if (!hooks.includes(number) || (type === 'nat' && priority <= -200)) fail(EOPNOTSUPP);
    const devices = hook.has(3) ? [hook.get(3)!.text] : (hook.get(4)?.nested.list.map((x) => x.text) ?? []);
    const wantsDevice = family === NFPROTO_NETDEV || (family === NFPROTO_INET && number === 5);
    if (!wantsDevice && devices.length > 0) fail(EOPNOTSUPP);
    if (family === NFPROTO_INET && number === 5 && devices.length === 0) fail(EINVAL);
    for (const d of devices) if (!this.filter.ns.byName(d)) fail(ENOENT);
    return { type, hook: number, priority, devices, policy: policy < 0 ? ACCEPT : policy, counter: this.readCounter(a.get(8)) };
  }
  private readCounter(a: Attribute | undefined): Base['counter'] {
    if (!a) return null;
    const x = a.nested;
    return { packets: Number(x.need(2).be64), bytes: Number(x.need(1).be64) };
  }
  private updateChain(step: Step, c: Chain, policy: number): void {
    const { attributes: a } = step;
    const { table: t, base } = c;
    if (a.has(4)) {
      if (!base) refuse(EEXIST, '', a.get(3)?.offset ?? -1);
      const next = this.readBase(t, a, policy);
      if (next.type !== base!.type || next.hook !== base!.hook || next.priority !== base!.priority) fail(EOPNOTSUPP);
    }
    if (a.has(2) && a.has(3) && a.get(3)!.text !== c.name) {
      const [from, to] = [c.name, name(a.get(3)!)];
      if (t.chains.has(to)) refuse(EEXIST, '', a.get(3)!.offset);
      const rename = (x: ByteString, y: ByteString) => (): void => {
        t.chains.delete(x);
        c.name = y;
        t.chains.set(y, c);
      };
      this.change(rename(from, to), rename(to, from));
    }
    if (base) {
      const before = { ...base };
      const counter = a.has(8) ? this.readCounter(a.get(8)) : base.counter;
      this.change(() => Object.assign(base, { policy: policy < 0 ? base.policy : policy, counter }), () => Object.assign(base, before));
    }
    this.tell(step, describeChain(this.filter, c));
  }
  private deleteChain(step: Step): void {
    const { attributes: a } = step;
    const t = this.table(step);
    if (!a.has(2) && !a.has(3)) {
      for (const c of [...t.chains.values()]) for (const r of [...c.rules]) this.dropRule(step, r);
      for (const c of [...t.chains.values()]) this.dropChain(step, c);
      return;
    }
    const c = this.chain(t, a.get(3), a.get(2));
    if (c.references > 0) refuse(EBUSY, '', (a.get(3) ?? a.get(2))!.offset);
    for (const r of [...c.rules]) this.dropRule(step, r);
    this.dropChain(step, c);
  }
  private dropChain(step: Step, c: Chain): void {
    const { chains } = c.table;
    const order = [...chains];
    if (chains.get(c.name) !== c) return;
    this.change(() => chains.delete(c.name), () => {
      chains.clear();
      for (const [n, x] of order) chains.set(n, x);
    });
    this.tell(step, describeChain(this.filter, c, DELCHAIN));
  }

  // ---- rules

  private newRule(step: Step): void {
    const { attributes: a, flags } = step;
    const t = this.table(step);
    const c = a.has(2) ? this.chain(t, a.get(2), undefined) : a.has(11) ? this.names.chain(t, a.get(11)!) ?? missing(a.get(11)) : fail(EINVAL);
    const find = (h: Attribute): Rule => c.rules.find((r) => r.handle === Number(h.be64)) ?? missing(h);
    let replaced: Rule | null = null;
    let beside: Rule | null = null;
    if (a.has(3)) {
      replaced = find(a.get(3)!);
      if (flags & NLM_F_EXCL) refuse(EEXIST, '', a.get(3)!.offset);
      if (!(flags & NLM_F_REPLACE)) fail(EOPNOTSUPP);
    } else {
      if (!(flags & NLM_F_CREATE) || flags & NLM_F_REPLACE) fail(EINVAL);
      if (a.has(6)) beside = find(a.get(6)!);
      else if (a.has(10)) beside = this.rules.find(a.get(10)!, (r) => r.chain === c) ?? missing(a.get(10));
    }
    const data = userdata(a.get(7));
    const b = new Builder(this.filter, t, this.names);
    const compat = a.get(5)?.nested;
    if (compat) {
      b.protocol = compat.get(1)?.be32 ?? 0;
      b.protocolInverted = ((compat.get(2)?.be32 ?? 0) & 2) !== 0;
    }
    const exprs: Expression[] = [];
    for (const x of a.get(4)?.nested.list ?? []) {
      if (exprs.length >= 128) fail(EINVAL);
      exprs.push(b.expression(x));
    }
    // What takes the place of a rule also takes its number.
    const rule = new Rule(c, replaced?.handle ?? t.nextHandle(), exprs, data);
    if (a.has(9)) this.rules.add(a.get(9)!, rule);
    let at: number;
    if (replaced) {
      at = c.rules.indexOf(replaced);
      this.dropRule(step, replaced);
    } else if (beside) {
      let after = (flags & NLM_F_APPEND) !== 0;
      for (; beside && !c.rules.includes(beside); after = true) beside = this.before.get(beside) ?? null;
      at = beside ? c.rules.indexOf(beside) + (after ? 1 : 0) : 0;
    } else at = flags & NLM_F_APPEND ? c.rules.length : 0;
    this.change(() => {
      c.rules.splice(at, 0, rule);
      rule.attach();
    }, () => {
      c.rules.splice(c.rules.indexOf(rule), 1);
      rule.detach();
    });
    // Whoever hears about it needs to know where it went, unless that is the end.
    const event = describeRule(this.filter, rule, at === c.rules.length - 1 ? undefined : c.rules[at - 1]);
    this.tell(step, event, replaced ? NLM_F_CREATE | NLM_F_APPEND : undefined);
  }
  private deleteRules(step: Step): void {
    const { attributes: a } = step;
    const t = this.table(step);
    if (!a.has(2)) {
      for (const c of [...t.chains.values()]) for (const r of [...c.rules]) this.dropRule(step, r);
      return;
    }
    const c = this.chain(t, a.get(2), undefined);
    if (a.has(3)) this.dropRule(step, c.rules.find((r) => r.handle === Number(a.get(3)!.be64)) ?? missing(a.get(3)));
    else if (a.has(9)) this.dropRule(step, this.rules.find(a.get(9)!, (r) => r.chain === c && c.rules.includes(r)) ?? missing(a.get(9)));
    else for (const r of [...c.rules]) this.dropRule(step, r);
  }
  private dropRule(step: Step, r: Rule): void {
    const { rules } = r.chain;
    const at = rules.indexOf(r);
    if (at < 0) return;
    this.before.set(r, rules[at - 1]);
    this.tell(step, describeRule(this.filter, r, undefined, DELRULE));
    const own = r.exprs.map((x) => (x as { set?: NftSet }).set).filter((s) => s && s.shape.flags & SET_ANONYMOUS).map((s) => describeSet(this.filter, s!, DELSET));
    this.change(() => {
      rules.splice(at, 1);
      r.detach();
    }, () => {
      rules.splice(at, 0, r);
      r.attach();
    });
    for (const s of own) this.tell(step, s);
  }

  // ---- sets

  private set(step: Step, t: Table, n: Attribute | undefined, handle?: Attribute, id?: Attribute): NftSet {
    if (handle) {
      for (const s of t.sets.values()) if (s.handle === Number(handle.be64)) return s;
      return missing(handle);
    }
    return (n && t.sets.get(n.text)) ?? (id && this.names.set(t, id)) ?? missing(n);
  }
  private newSet(step: Step): void {
    const { attributes: a, flags } = step;
    if (!a.has(1) || !a.has(2) || !a.has(5) || !a.has(10)) fail(EINVAL);
    const keyLength = a.get(5)!.be32;
    if (keyLength === 0 || keyLength > 64) fail(EINVAL);
    const wanted = a.get(3)?.be32 ?? 0;
    if (wanted & ~0x1ff) fail(EOPNOTSUPP);
    if ((wanted & (SET_MAP | SET_OBJECT)) === (SET_MAP | SET_OBJECT)) fail(EOPNOTSUPP);
    if ((wanted & (SET_INTERVAL | SET_EVAL)) === (SET_INTERVAL | SET_EVAL) && !(wanted & SET_CONCAT)) fail(EOPNOTSUPP);
    let [dataType, dataLength] = [0, 0];
    if (a.has(6)) {
      if (!(wanted & SET_MAP)) fail(EINVAL);
      dataType = a.get(6)!.be32;
      if (dataType >= VERDICT_TYPE && dataType !== VERDICT_TYPE) fail(EINVAL);
      if (dataType === VERDICT_TYPE) dataLength = 16;
      else {
        dataLength = a.get(7)?.be32 ?? fail(EINVAL);
        if (dataLength === 0 || dataLength > 64) fail(EINVAL);
      }
    } else if (wanted & SET_MAP) fail(EINVAL);
    if (a.has(15) !== ((wanted & SET_OBJECT) !== 0)) fail(EINVAL);
    if ((a.has(11) || a.has(12)) && !(wanted & SET_TIMEOUT)) fail(EINVAL);
    const desc = a.get(9)?.nested;
    const fields = desc?.get(2)?.nested.list.map((x) => x.nested.need(1).be32) ?? [];
    if (fields.length > 0 && fields.reduce((n, x) => n + ((x + 3) & ~3), 0) !== keyLength) fail(EINVAL);
    const t = this.table(step);
    const pattern = name(a.get(2)!);
    const old = t.sets.get(pattern);
    if (old) {
      if (flags & NLM_F_EXCL) refuse(EEXIST, '', a.get(2)!.offset);
      if (flags & NLM_F_REPLACE) fail(EOPNOTSUPP);
      const { shape } = old;
      if (shape.flags !== wanted || shape.keyLength !== keyLength || shape.dataType !== dataType || shape.dataLength !== dataLength) refuse(EEXIST, '', a.get(2)!.offset);
      // It keeps the name it has, and gets no number.
      return;
    }
    if (!(flags & NLM_F_CREATE)) missing(a.get(2));
    const n = freeName(pattern, (x) => t.sets.has(x));
    const s = new NftSet(t, n, t.nextHandle(), {
      flags: wanted, keyType: a.get(4)?.be32 ?? 0, keyLength, dataType, dataLength, objectType: a.get(15)?.be32 ?? 0, timeout: Number(a.get(11)?.be64 ?? 0),
      gcInterval: a.get(12)?.be32 ?? 0, policy: a.get(8)?.be32 ?? 0, size: desc?.get(1)?.be32 ?? 0, fields, userdata: userdata(a.get(13)),
    });
    const b = new Builder(this.filter, t, this.names, true);
    const list = a.has(18) ? a.get(18)!.nested.list : a.has(17) ? [a.get(17)!] : [];
    s.exprs = list.map((x) => {
      const made = b.expression(x);
      return made.copy ? made : fail(EOPNOTSUPP);
    });
    this.names.sets.add(a.get(10)!, s);
    this.change(() => s.appear(), () => s.vanish());
    this.tell(step, describeSet(this.filter, s));
  }
  private deleteSet(step: Step): void {
    const { attributes: a } = step;
    const t = this.table(step);
    if (!a.has(2) && !a.has(16)) {
      for (const s of [...t.sets.values()]) if (s.uses === 0) this.dropSet(step, s);
      return;
    }
    const s = this.set(step, t, a.get(2), a.get(16));
    if (s.uses > 0) refuse(EBUSY, '', (a.get(16) ?? a.get(2))!.offset);
    this.dropSet(step, s);
  }
  private dropSet(step: Step, s: NftSet): void {
    if (s.table.sets.get(s.name) !== s) return;
    this.change(() => s.vanish(), () => s.appear());
    this.tell(step, describeSet(this.filter, s, DELSET));
  }

  private newElements(step: Step): void {
    const { attributes: a } = step;
    const t = this.table(step);
    const s = this.set(step, t, a.get(2), undefined, a.get(4));
    if (s.uses > 0 && s.shape.flags & SET_ANONYMOUS) fail(EBUSY);
    const b = new Builder(this.filter, t, this.names, true);
    for (const x of a.need(3).nested.list) {
      const e = blaming(x, () => this.readElement(s, x.nested, b));
      if (blaming(x, () => s.add(e, (step.flags & NLM_F_EXCL) !== 0))) continue;
      this.undo.push(() => s.remove(e));
      this.tell(step, describeElements(this.filter, s, [e]));
    }
  }
  private readKey(s: NftSet, a: Attribute): ByteString {
    const v = a.nested.need(1).bytes;
    return v.length === s.shape.keyLength ? fromBytes(v) : fail(EINVAL);
  }
  private readElement(s: NftSet, a: Attributes, b: Builder): Element {
    const { shape } = s;
    const flags = a.get(3)?.be32 ?? 0;
    if (flags & ~3) fail(EOPNOTSUPP);
    if (flags & ELEMENT_INTERVAL_END && !(shape.flags & SET_INTERVAL)) fail(EINVAL);
    if (((flags & ELEMENT_CATCHALL) !== 0) === a.has(1)) fail(EINVAL);
    if (flags === 3) fail(EINVAL);
    const end = (flags & ELEMENT_INTERVAL_END) !== 0;
    let data: Uint8Array | null = null;
    let verdict: Element['verdict'] = null;
    let object: NftObject | null = null;
    if (shape.flags & SET_MAP && !end) {
      const d = a.need(2).nested;
      if (shape.dataType === VERDICT_TYPE) verdict = b.verdict(d);
      else {
        data = d.need(1).bytes.slice();
        if (data.length !== shape.dataLength) fail(EINVAL);
      }
    } else if (a.has(2)) fail(EINVAL);
    if (shape.flags & SET_OBJECT && !end) object = b.object(shape.objectType, a.need(9).text);
    else if (a.has(9)) fail(EINVAL);
    if ((a.has(4) || a.has(5)) && !(shape.flags & SET_TIMEOUT)) fail(EINVAL);
    const timeout = Number(a.get(4)?.be64 ?? 0);
    const life = Number(a.get(5)?.be64 ?? 0) || timeout || shape.timeout;
    const list = a.has(11) ? a.get(11)!.nested.list : a.has(7) ? [a.get(7)!] : [];
    if (list.length > 0 && s.exprs.length > 0 && list.length !== s.exprs.length) fail(EINVAL);
    const exprs = end ? [] : list.length > 0 ? list.map((x) => b.expression(x)) : s.exprs.map((x) => x.copy!());
    return {
      key: a.has(1) ? this.readKey(s, a.get(1)!) : '', last: a.has(10) ? this.readKey(s, a.get(10)!) : null, flags, data, verdict, object, timeout,
      expires: life && !end ? this.filter.ns.kernel.now() + life * 1e6 : 0, userdata: userdata(a.get(6)), exprs,
    };
  }
  private deleteElements(step: Step): void {
    const { attributes: a } = step;
    const t = this.table(step);
    const s = this.set(step, t, a.get(2), undefined, a.get(4));
    const drop = (e: Element): void => {
      this.change(() => s.remove(e), () => s.restore(e));
      this.tell(step, describeElements(this.filter, s, [e], DELSETELEM));
    };
    if (!a.has(3)) for (const e of [...s]) drop(e);
    else {
      for (const x of a.get(3)!.nested.list) {
        const e = x.nested;
        blaming(x, () => drop(s.get(e.has(1) ? this.readKey(s, e.get(1)!) : '', e.get(3)?.be32 ?? 0) ?? fail(ENOENT)));
      }
    }
  }

  // ---- objects and flowtables

  private newObject(step: Step): void {
    const { attributes: a, flags } = step;
    if (!a.has(3) || !a.has(2) || !a.has(4)) fail(EINVAL);
    const t = this.table(step);
    const type = a.get(3)!.be32;
    const n = name(a.get(2)!);
    const key = objectKey(type, n);
    const make = (): NftObject['behaviour'] => makeBehaviour(type, a.get(4)!.nested, new Builder(this.filter, t, this.names, true));
    const old = t.objects.get(key);
    if (old) {
      if (flags & NLM_F_EXCL) refuse(EEXIST, '', a.get(2)!.offset);
      if (flags & NLM_F_REPLACE) fail(EOPNOTSUPP);
      make();
      return;
    }
    const o = new NftObject(t, type, n, t.nextHandle(), make());
    o.userdata = userdata(a.get(8));
    this.change(() => t.objects.set(key, o), () => t.objects.delete(key));
    this.tell(step, describeObject(this.filter, o));
  }
  private deleteObject(step: Step): void {
    const { attributes: a } = step;
    const t = this.table(step);
    if (!a.has(3) || (!a.has(2) && !a.has(6))) fail(EINVAL);
    const o = a.has(6) ? [...t.objects.values()].find((x) => x.handle === Number(a.get(6)!.be64)) : t.objects.get(objectKey(a.get(3)!.be32, a.get(2)!.text));
    if (!o) return missing(a.get(6) ?? a.get(2));
    if (o.uses > 0) refuse(EBUSY, '', (a.get(6) ?? a.get(2))!.offset);
    this.dropObject(step, o);
  }
  private dropObject(step: Step, o: NftObject): void {
    const { objects } = o.table;
    const key = objectKey(o.type, o.name);
    this.change(() => objects.delete(key), () => objects.set(key, o));
    this.tell(step, describeObject(this.filter, o, DELOBJ));
  }
  private newFlowtable(step: Step): void {
    const { attributes: a, flags } = step;
    if (!a.has(2) || !a.has(3)) fail(EINVAL);
    const t = this.table(step);
    const n = name(a.get(2)!);
    if (t.flowtables.has(n)) {
      if (flags & NLM_F_EXCL) refuse(EEXIST, '', a.get(2)!.offset);
      return;
    }
    if (!IP_FAMILIES.includes(t.family)) fail(EOPNOTSUPP);
    const hook = a.get(3)!.nested;
    if (hook.need(1).be32 !== 0) fail(EOPNOTSUPP);
    const f = new Flowtable(t, n, t.nextHandle());
    f.priority = hook.need(2).be32 | 0;
    f.devices = hook.get(3)?.nested.list.map((x) => x.text) ?? [];
    f.flags = a.get(7)?.be32 ?? 0;
    if (f.flags & ~3 || f.flags & 1) fail(EOPNOTSUPP);
    for (const d of f.devices) if (!this.filter.ns.byName(d)) fail(ENOENT);
    this.change(() => t.flowtables.set(n, f), () => t.flowtables.delete(n));
    this.tell(step, describeFlowtable(this.filter, f));
  }
  private deleteFlowtable(step: Step): void {
    const { attributes: a } = step;
    const t = this.table(step);
    const key = a.get(5) ?? a.get(2) ?? fail(EINVAL);
    const f = (a.has(5) ? [...t.flowtables.values()].find((x) => x.handle === Number(a.get(5)!.be64)) : t.flowtables.get(a.get(2)!.text)) ?? missing(key);
    if (f.uses > 0) refuse(EBUSY, '', key.offset);
    this.dropFlowtable(step, f);
  }
  private dropFlowtable(step: Step, f: Flowtable): void {
    this.change(() => f.table.flowtables.delete(f.name), () => f.table.flowtables.set(f.name, f));
    this.tell(step, describeFlowtable(this.filter, f, DELFLOWTABLE));
  }
}

// ---- questions

/** Everything that programs ask for outside of a batch. */
export function answer(filter: PacketFilter, sock: NetlinkSocket, comm: string, type: number, family: number, a: Attributes, dumping: boolean): Answer {
  const tables = (): Table[] => filter.tables.filter((t) => (family === 0 || t.family === family) && (!a.has(1) || t.name === a.get(1)!.text));
  const table = (): Table => filter.table(family, a.need(1).text) ?? missing(a.get(1));
  switch (type) {
    case GETGEN: return [describeGeneration(filter, sock, comm)];
    case GETTABLE:
      if (dumping) return { dump: filter.tables.filter((t) => family === 0 || t.family === family).map((t) => describeTable(filter, t)) };
      return [describeTable(filter, table())];
    case GETCHAIN: {
      if (dumping) return { dump: tables().flatMap((t) => [...t.chains.values()].map((c) => describeChain(filter, c))) };
      const t = table();
      return [describeChain(filter, t.chains.get(a.need(3).text) ?? missing(a.get(3)))];
    }
    case GETRULE: case GETRULE_RESET: return answerRules(filter, tables, table, a, dumping, type === GETRULE_RESET);
    case GETSET: {
      if (dumping) return { dump: tables().flatMap((t) => [...t.sets.values()].map((s) => describeSet(filter, s))) };
      const t = table();
      return [describeSet(filter, t.sets.get(a.need(2).text) ?? missing(a.get(2)))];
    }
    case GETSETELEM: case GETSETELEM_RESET: return answerElements(filter, table(), a, dumping, type === GETSETELEM_RESET);
    case GETOBJ: case GETOBJ_RESET: {
      const show = (o: NftObject): Reply => {
        const r = describeObject(filter, o);
        if (type === GETOBJ_RESET) o.behaviour.reset?.();
        return r;
      };
      if (dumping) return { dump: tables().flatMap((t) => [...t.objects.values()].filter((o) => !a.has(3) || o.type === a.get(3)!.be32).map(show)) };
      if (!a.has(2) || !a.has(3)) fail(EINVAL);
      const r = show(table().objects.get(objectKey(a.get(3)!.be32, a.get(2)!.text)) ?? missing(a.get(2)));
      return [{ ...r, flags: 0 }];
    }
    case GETFLOWTABLE:
      if (dumping) return { dump: tables().flatMap((t) => [...t.flowtables.values()].map((f) => describeFlowtable(filter, f))) };
      return [{ ...describeFlowtable(filter, table().flowtables.get(a.need(2).text) ?? missing(a.get(2))), flags: 0 }];
    default: return fail(EINVAL);
  }
}
function answerRules(filter: PacketFilter, tables: () => Table[], table: () => Table, a: Attributes, dumping: boolean, reset: boolean): Answer {
  const show = (r: Rule, before: Rule | undefined): Reply => {
    const reply = describeRule(filter, r, before);
    if (reset) for (const x of r.exprs) x.reset?.();
    return reply;
  };
  if (!dumping) {
    const c = table().chains.get(a.need(2).text) ?? missing(a.get(2));
    const at = c.rules.findIndex((r) => r.handle === Number(a.need(3).be64));
    return at < 0 ? missing(a.get(3)) : [{ ...show(c.rules[at]!, c.rules[at - 1]), flags: 0 }];
  }
  const chains = tables().flatMap((t) => [...t.chains.values()]).filter((c) => !a.has(2) || c.name === a.get(2)!.text);
  return { dump: (function* () {
    for (const c of chains) for (let i = 0; i < c.rules.length; i++) yield show(c.rules[i]!, c.rules[i - 1]);
  })() };
}
/** Elements that fit into one message. */
const PER_MESSAGE = 64;
function answerElements(filter: PacketFilter, t: Table, a: Attributes, dumping: boolean, reset: boolean): Answer {
  const s = t.sets.get(a.need(2).text) ?? missing(a.get(2));
  const show = (list: Element[]): Reply => {
    const r = describeElements(filter, s, list);
    if (reset) for (const e of list) for (const x of e.exprs) x.reset?.();
    return r;
  };
  if (dumping) {
    return { dump: (function* () {
      let list: Element[] = [];
      for (const e of s) {
        list.push(e);
        if (list.length < PER_MESSAGE) continue;
        yield show(list);
        list = [];
      }
      if (list.length > 0) yield show(list);
      yield show([]);
    })() };
  }
  return a.need(3).nested.list.map((x) => {
    const e = x.nested;
    const key = fromBytes(e.need(1).nested.need(1).bytes);
    if (key.length !== s.shape.keyLength) refuse(EINVAL, '', x.offset);
    return show([s.covering(key, ((e.get(3)?.be32 ?? 0) & ELEMENT_INTERVAL_END) !== 0) ?? missing(x)]);
  });
}
