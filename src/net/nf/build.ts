/** Turns the attributes of a rule into expressions, and back. */
import { EINVAL, EMLINK, ENODATA, ENOENT, EOPNOTSUPP, EOVERFLOW, ERANGE, Errno, fail } from '../../kernel/errno.ts';
import type { NetNamespace } from '../namespace.ts';
import { Refusal } from '../netlink/attributes.ts';
import type { Attribute, Attributes, Writer } from '../netlink/attributes.ts';
import { ACCEPT, BREAK, CONTINUE, DROP, GOTO, JUMP, QUEUE, REGISTER_BYTES, RETURN } from './eval.ts';
import type { Eval, Expression, Verdict } from './eval.ts';
import { flowHash } from '../fanout.ts';
import type { PacketFilter } from './filter.ts';
import type { NftObject } from './objects.ts';
import type { Chain, Flowtable, Table } from './ruleset.ts';
import type { NftSet } from './sets.ts';

const REG_VERDICT = 0;
/** Registers of 4 bytes begin with this number, those of 16 bytes are 1 to 4. */
const REG32 = 8;
const MAX_DEPTH = 16;

export type Make = (a: Attributes, b: Builder) => Expression;

function registerOffset(a: Attribute): number {
  const r = a.be32;
  if (r >= 1 && r <= 4) return (r - 1) * 16;
  if (r >= REG32 && r < REG32 + 16) return (r - REG32) * 4;
  return fail(ERANGE);
}
export function writeRegister(w: Writer, type: number, offset: number): void {
  w.be32(type, offset < 0 ? REG_VERDICT : offset % 16 === 0 ? offset / 16 + 1 : offset / 4 + REG32);
}
export function writeData(w: Writer, type: number, value: Uint8Array): void {
  w.nest(type, () => w.bytes(1, value));
}
export function writeVerdict(w: Writer, type: number, v: Verdict): void {
  w.nest(type, () =>
    w.nest(2, () => {
      w.be32(1, v.code);
      if (v.chain) w.text(2, v.chain.name);
    }),
  );
}
export function writeExpression(w: Writer, type: number, x: Expression): void {
  w.nest(type, () => {
    w.text(1, x.name);
    w.nest(2, () => x.describe(w));
  });
}

/** Names that were given within the same batch, by number. */
export interface BatchNames {
  sets: Map<number, NftSet>;
  chains: Map<number, Chain>;
}

export class Builder {
  readonly ns: NetNamespace;
  readonly filter: PacketFilter;
  readonly table: Table;
  /** Set for expressions that belong to a set. */
  readonly inSet: boolean;
  readonly names: BatchNames;
  /** Protocol that iptables knows a rule to be for, and whether it is inverted. */
  protocol = 0;
  protocolInverted = false;
  /** Which registers have a value at this point. */
  private readonly known = new Uint8Array(REGISTER_BYTES / 4);

  constructor(filter: PacketFilter, table: Table, names: BatchNames, inSet = false) {
    this.ns = filter.ns;
    this.filter = filter;
    this.table = table;
    this.names = names;
    this.inSet = inSet;
  }
  /** Inet tables see both IP versions, the family of others is fixed. */
  get family(): number {
    return this.table.family;
  }
  readonly flowHash = (e: Eval): number => flowHash(e.p);

  // ---- registers and values

  /** Offset of a register that is read. */
  load(a: Attribute, length: number): number {
    const at = registerOffset(a);
    if (length === 0) fail(EINVAL);
    if (at + length > REGISTER_BYTES) fail(ERANGE);
    for (let i = at >> 2; i < (at + length + 3) >> 2; i++) if (!this.known[i]) fail(ENODATA);
    return at;
  }
  store(a: Attribute, length: number): number {
    const at = registerOffset(a);
    if (length === 0) fail(EINVAL);
    if (at + length > REGISTER_BYTES) fail(ERANGE);
    this.known.fill(1, at >> 2, (at + length + 3) >> 2);
    return at;
  }
  length(a: Attribute): number {
    const n = a.be32;
    return n > 255 ? fail(ERANGE) : n;
  }
  value(data: Attributes): Uint8Array {
    const v = data.get(1);
    if (!v || data.has(2) || v.bytes.length === 0) return fail(EINVAL);
    if (v.bytes.length > 16) fail(EOVERFLOW);
    return v.bytes.slice();
  }
  verdict(data: Attributes): Verdict {
    const v = data.get(2);
    if (!v || data.has(1)) return fail(EINVAL);
    const { nested } = v;
    const code = nested.need(1).be32 | 0;
    switch (code) {
      case ACCEPT: case DROP: case CONTINUE: case BREAK: case RETURN: return { code, chain: null };
      case QUEUE: return fail(EINVAL);
      case JUMP: case GOTO: {
        const name = nested.get(2);
        const id = nested.get(3);
        const chain = name ? this.table.chains.get(name.text) : id ? this.names.chains.get(id.be32) : fail(EINVAL);
        if (!chain) return fail(ENOENT);
        if (chain.base) fail(EOPNOTSUPP);
        return { code, chain };
      }
      default: return fail(EINVAL);
    }
  }

  // ---- other parts of the table

  set(name: Attribute | undefined, id: Attribute | undefined): NftSet {
    const s = (name && this.table.sets.get(name.text)) ?? (id && this.names.sets.get(id.be32));
    return s && s.table === this.table ? s : fail(ENOENT);
  }
  object(type: number, name: string): NftObject {
    return this.table.objects.get(`${type}:${name}`) ?? fail(ENOENT);
  }
  flowtable(name: string): Flowtable {
    return this.table.flowtables.get(name) ?? fail(ENOENT);
  }

  // ---- expressions

  /** An attribute with name and settings of one expression. */
  expression(a: Attribute): Expression {
    try {
      const x = a.nested;
      const make = this.filter.expressions.get(x.need(1).text) ?? fail(ENOENT);
      return make(x.get(2)?.nested ?? x, this);
    } catch (e) {
      // Tell which one it was.
      if (e instanceof Errno) throw new Refusal(e.errno, '', a.offset);
      if (e instanceof Refusal && e.offset < 0) throw new Refusal(e.errno, e.text, a.offset);
      if (e instanceof Refusal && e.text === '') throw new Refusal(e.errno, '', a.offset);
      throw e;
    }
  }
}

/**
 * Check everything that can be reached from a base chain: no loops, not too
 * deep, and only expressions that make sense there. `path` ends up with the
 * rules that led to the trouble.
 */
export function checkFrom(start: Chain, path: object[]): void {
  const base = start.base!;
  const place = { table: start.table, type: base.type, hook: base.hook };
  // Chains that were found to be fine, with the depth of what is below them.
  const done = new Map<Chain, number>();
  const visit = (chain: Chain, depth: number): number => {
    if (depth >= MAX_DEPTH) fail(EMLINK);
    const known = done.get(chain);
    if (known !== undefined) return depth + known >= MAX_DEPTH ? fail(EMLINK) : known;
    let below = 0;
    for (const rule of chain.rules) {
      path.push(rule);
      for (const x of rule.exprs) {
        x.check?.(place);
        if (!x.targets) continue;
        const set = (x as { set?: object }).set;
        if (set) path.push(set);
        for (const next of x.targets()) below = Math.max(below, visit(next, depth + 1) + 1);
        if (set) path.pop();
      }
      path.pop();
    }
    done.set(chain, below);
    return below;
  };
  visit(start, 0);
}
