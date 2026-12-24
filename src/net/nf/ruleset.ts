/** Tables, chains and rules, see nft(8). */
import type { NetNamespace } from '../namespace.ts';
import { BREAK, CONTINUE, GOTO, JUMP, RETURN } from './eval.ts';
import type { Eval, Expression } from './eval.ts';
import type { NftObject } from './objects.ts';
import { SET_ANONYMOUS } from './sets.ts';
import type { NftSet } from './sets.ts';

export const TABLE_DORMANT = 1;
export const TABLE_OWNER = 2;
export const TABLE_PERSIST = 4;
export const CHAIN_BASE = 1;
export const CHAIN_BINDING = 4;

export class Table {
  readonly ns: NetNamespace;
  readonly family: number;
  readonly name: string;
  readonly handle: number;
  flags = 0;
  userdata: Uint8Array | null = null;
  /** Port of the netlink socket that owns the table, 0 for none. */
  owner = 0;
  readonly chains = new Map<string, Chain>();
  readonly sets = new Map<string, NftSet>();
  /** By type and name, see `objectKey`. */
  readonly objects = new Map<string, NftObject>();
  readonly flowtables = new Map<string, Flowtable>();
  private handles = 0;

  constructor(ns: NetNamespace, family: number, name: string, handle: number) {
    this.ns = ns;
    this.family = family;
    this.name = name;
    this.handle = handle;
  }
  /** Chains, rules, sets and objects of a table are numbered together. */
  nextHandle(): number {
    return ++this.handles;
  }
  get uses(): number {
    let n = this.chains.size + this.objects.size + this.flowtables.size;
    for (const s of this.sets.values()) if (!(s.shape.flags & SET_ANONYMOUS)) n++;
    return n;
  }
}

/** What connects a chain to a hook. */
export interface Base {
  type: string;
  hook: number;
  priority: number;
  devices: string[];
  policy: number;
  counter: { packets: number; bytes: number } | null;
}

export class Chain {
  readonly table: Table;
  name: string;
  readonly handle: number;
  base: Base | null = null;
  flags = 0;
  userdata: Uint8Array | null = null;
  rules: Rule[] = [];
  /** Jumps to it from rules and maps. */
  references = 0;

  constructor(table: Table, name: string, handle: number) {
    this.table = table;
    this.name = name;
    this.handle = handle;
  }
  get uses(): number {
    return this.rules.length + this.references;
  }
  /** Leave the table together with all rules, and come back. */
  vanish(): void {
    if (this.table.chains.get(this.name) !== this) return;
    this.table.chains.delete(this.name);
    for (const r of this.rules) r.detach();
  }
  appear(): void {
    if (this.table.chains.get(this.name) === this) return;
    this.table.chains.set(this.name, this);
    for (const r of this.rules) r.attach();
  }
}

export class Rule {
  readonly chain: Chain;
  readonly handle: number;
  readonly exprs: readonly Expression[];
  readonly userdata: Uint8Array | null;

  constructor(chain: Chain, handle: number, exprs: readonly Expression[], userdata: Uint8Array | null) {
    this.chain = chain;
    this.handle = handle;
    this.exprs = exprs;
    this.userdata = userdata;
  }
  attach(): void {
    for (const x of this.exprs) x.attach?.();
  }
  detach(): void {
    for (const x of this.exprs) x.detach?.();
  }
}

/** Would make forwarding faster in hardware or by skipping rules. Here it is only remembered: packets take the usual way. */
export class Flowtable {
  readonly table: Table;
  readonly name: string;
  readonly handle: number;
  hook = 0;
  priority = 0;
  devices: string[] = [];
  flags = 0;
  uses = 0;

  constructor(table: Table, name: string, handle: number) {
    this.table = table;
    this.name = name;
    this.handle = handle;
  }
}

/** What `nft monitor trace` hears about. */
export type Tracer = (e: Eval, chain: Chain, rule: Rule | null, kind: 'rule' | 'policy', code: number) => void;

/** Send a packet through a base chain and all it jumps to. Returns the final verdict. */
export function runChain(first: Chain, e: Eval, trace: Tracer | null): number {
  const base = first.base!;
  e.traced = false;
  const back: { chain: Chain; next: number }[] = [];
  let chain = first;
  let i = 0;
  for (;;) {
    const { rules } = chain;
    if (i >= rules.length) {
      // Leaving by the end is told too, but not after a `return`.
      if (trace && e.p.trace && i === rules.length) trace(e, chain, null, 'rule', CONTINUE);
      const up = back.pop();
      if (!up) break;
      chain = up.chain;
      i = up.next;
      continue;
    }
    const rule = rules[i++]!;
    const { exprs } = rule;
    e.code = CONTINUE;
    for (let k = 0; k < exprs.length; k++) {
      exprs[k]!.run(e);
      if (e.code !== CONTINUE) break;
    }
    if (e.code === BREAK) continue;
    if (trace && e.p.trace) trace(e, chain, rule, 'rule', e.code);
    if (e.code === CONTINUE) continue;
    if (e.code === RETURN) i = rules.length + 1;
    else if (e.code === JUMP || e.code === GOTO) {
      if (e.code === JUMP) back.push({ chain, next: i });
      chain = e.chain!;
      i = 0;
    } else return e.code;
  }
  if (base.counter) {
    base.counter.packets++;
    base.counter.bytes += e.p.length;
  }
  if (trace && e.p.trace) trace(e, first, null, 'policy', base.policy);
  return base.policy;
}
