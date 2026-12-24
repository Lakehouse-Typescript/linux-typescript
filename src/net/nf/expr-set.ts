/** Expressions that use sets, maps and named objects. */
import { EBUSY, EINVAL, EOPNOTSUPP, fail } from '../../kernel/errno.ts';
import { fromBytes } from '../../lib/bytes.ts';
import type { Attribute, Attributes, Writer } from '../netlink/attributes.ts';
import type { Builder, Make } from './build.ts';
import { writeExpression, writeRegister } from './build.ts';
import { BREAK, CONTINUE } from './eval.ts';
import type { Eval, Expression } from './eval.ts';
import { SET_ANONYMOUS, SET_CONSTANT, SET_EVAL, SET_INTERVAL, SET_MAP, SET_OBJECT, SET_TIMEOUT } from './sets.ts';
import type { NftSet } from './sets.ts';
import type { NftObject } from './objects.ts';
import type { Chain } from './ruleset.ts';

export const VERDICT_TYPE = 0xffffff00;

abstract class UsesSet {
  readonly set: NftSet;
  constructor(set: NftSet) {
    this.set = set;
  }
  attach(): void {
    use(this.set, 1);
  }
  detach(): void {
    use(this.set, -1);
  }
}

/** A rule begins to use a set, or stops. */
function use(set: NftSet, by: 1 | -1): void {
  set.uses += by;
  if (by > 0) set.appear();
  // Sets without a name of their own live as long as their rule.
  else if (set.uses === 0 && set.shape.flags & SET_ANONYMOUS) set.vanish();
}

class Lookup extends UsesSet implements Expression {
  readonly name = 'lookup';
  private readonly sreg: number;
  /** -1 for a set, -2 when the map holds verdicts. */
  private readonly dreg: number;
  private readonly inverted: boolean;

  constructor(a: Attributes, b: Builder) {
    super(b.set(a.need(1), a.get(4)));
    const { shape } = this.set;
    this.sreg = b.load(a.need(2), shape.keyLength);
    const flags = a.get(5)?.be32 ?? 0;
    if (flags & ~1) fail(EINVAL);
    this.inverted = (flags & 1) !== 0;
    if (a.has(3)) {
      if (this.inverted || !(shape.flags & SET_MAP)) fail(EINVAL);
      const register = a.get(3)!;
      if (shape.dataType === VERDICT_TYPE) {
        if (register.be32 !== 0) fail(EINVAL);
        this.dreg = -2;
      } else this.dreg = b.store(register, shape.dataLength);
    } else {
      if (shape.flags & SET_MAP) fail(EINVAL);
      this.dreg = -1;
    }
  }
  static make: Make = (a, b) => new Lookup(a, b);
  run(e: Eval): void {
    const x = this.set.lookup(e, this.sreg);
    if ((x === null) !== this.inverted) {
      e.code = BREAK;
      return;
    }
    if (x === null || this.dreg === -1) return;
    if (this.dreg === -2) {
      e.code = x.verdict!.code;
      e.chain = x.verdict!.chain;
      return;
    }
    const data = x.data!;
    if (data.length & 3) e.words.setUint32((this.dreg + data.length) & ~3, 0);
    e.regs.set(data, this.dreg);
  }
  *targets(): Iterable<Chain> {
    if (this.dreg === -2) for (const x of this.set) if (x.verdict?.chain) yield x.verdict.chain;
  }
  describe(w: Writer): void {
    w.text(1, this.set.name);
    writeRegister(w, 2, this.sreg);
    if (this.dreg !== -1) writeRegister(w, 3, this.dreg);
    w.be32(5, this.inverted ? 1 : 0);
  }
}

// 0 adds, unless it is there.
const OP_UPDATE = 1;
const OP_DELETE = 2;

/** Puts what is in the registers into a set. */
class DynamicSet extends UsesSet implements Expression {
  readonly name = 'dynset';
  private readonly op: number;
  private readonly key: number;
  private readonly data: number;
  private readonly timeout: number;
  private readonly flags: number;
  private readonly exprs: Expression[];

  constructor(a: Attributes, b: Builder) {
    super(b.set(a.need(1), a.get(2)));
    const { shape } = this.set;
    if (shape.flags & SET_CONSTANT) fail(EBUSY);
    // Packets must not fill all memory.
    shape.size ||= 65535;
    this.flags = a.get(8)?.be32 ?? 0;
    if (this.flags & ~3) fail(EOPNOTSUPP);
    this.op = a.need(3).be32;
    if (this.op > OP_DELETE) fail(EOPNOTSUPP);
    if (this.op === OP_UPDATE && !(shape.flags & SET_TIMEOUT)) fail(EOPNOTSUPP);
    if (shape.flags & SET_INTERVAL && this.op !== OP_DELETE) fail(EOPNOTSUPP);
    this.timeout = 0;
    if (a.has(6)) {
      if (!(shape.flags & SET_TIMEOUT)) fail(EOPNOTSUPP);
      this.timeout = Number(a.get(6)!.be64);
    }
    this.key = b.load(a.need(4), shape.keyLength);
    this.data = -1;
    if (a.has(5)) {
      if (!(shape.flags & SET_MAP) || shape.dataType === VERDICT_TYPE) fail(EOPNOTSUPP);
      this.data = b.load(a.get(5)!, shape.dataLength);
    } else if (shape.flags & SET_MAP) fail(EINVAL);
    const list: Attribute[] = a.has(9) ? a.get(9)!.nested.list : a.has(7) ? [a.get(7)!] : [];
    if (list.length > 0 && !(shape.flags & SET_EVAL)) fail(EINVAL);
    const { exprs } = this.set;
    if (exprs.length > 0 && list.length > 0 && (list.length !== exprs.length || list.some((x, i) => x.nested.get(1)?.text !== exprs[i]!.name))) fail(EOPNOTSUPP);
    this.exprs = (list.length > 0 ? list.map((x) => b.expression(x)) : exprs.map((x) => x.copy!())).map((x) => (x.copy ? x : fail(EOPNOTSUPP)));
  }
  static make: Make = (a, b) => new DynamicSet(a, b);
  override attach(): void {
    super.attach();
    for (const x of this.exprs) x.attach?.();
  }
  override detach(): void {
    super.detach();
    for (const x of this.exprs) x.detach?.();
  }

  run(e: Eval): void {
    const { set, op } = this;
    const { shape } = set;
    const key = fromBytes(e.regs, this.key, this.key + shape.keyLength);
    let x = set.covering(key);
    if (op === OP_DELETE) {
      if (x) set.remove(x);
      else e.code = BREAK;
      return;
    }
    const timeout = this.timeout || shape.timeout;
    if (!x) {
      if (shape.size > 0 && set.size >= shape.size && !set.makeRoom()) {
        e.code = BREAK;
        return;
      }
      x = {
        key, last: null, flags: 0, data: this.data < 0 ? null : e.regs.slice(this.data, this.data + shape.dataLength), verdict: null, object: null,
        timeout: this.timeout, expires: timeout ? e.now + timeout * 1e6 : 0, userdata: null, exprs: this.exprs.map((y) => y.copy!()),
      };
      set.add(x, false);
    } else if (op === OP_UPDATE && timeout) {
      x.timeout = this.timeout;
      x.expires = e.now + timeout * 1e6;
    }
    for (const y of x.exprs) {
      y.run(e);
      if (e.code !== CONTINUE) return;
    }
    if (this.flags & 1) e.code = BREAK;
  }
  describe(w: Writer): void {
    writeRegister(w, 4, this.key);
    if (this.data >= 0) writeRegister(w, 5, this.data);
    w.be32(3, this.op).text(1, this.set.name).be64(6, this.timeout);
    if (this.set.exprs.length === 0) {
      if (this.exprs.length === 1) writeExpression(w, 7, this.exprs[0]!);
      else if (this.exprs.length > 1) w.nest(9, () => this.exprs.forEach((x) => writeExpression(w, 1, x)));
    }
    w.be32(8, this.flags);
  }
}

/** Uses a named object, or the one that a map has for the packet. */
class ObjectReference implements Expression {
  readonly name = 'objref';
  private readonly object: NftObject | null = null;
  private readonly set: NftSet | null = null;
  private readonly sreg: number = -1;
  constructor(a: Attributes, b: Builder) {
    if (a.has(3)) {
      this.set = b.set(a.get(4), a.get(5));
      if (!(this.set.shape.flags & SET_OBJECT)) fail(EINVAL);
      this.sreg = b.load(a.get(3)!, this.set.shape.keyLength);
    } else this.object = b.object(a.need(1).be32, a.need(2).text);
  }
  static make: Make = (a, b) => new ObjectReference(a, b);
  attach(): void {
    if (this.object) this.object.uses++;
    if (this.set) use(this.set, 1);
  }
  detach(): void {
    if (this.object) this.object.uses--;
    if (this.set) use(this.set, -1);
  }
  run(e: Eval): void {
    const object = this.object ?? this.set!.lookup(e, this.sreg)?.object;
    if (object) object.behaviour.run(e);
    else e.code = BREAK;
  }
  describe(w: Writer): void {
    if (this.object) w.text(2, this.object.name).be32(1, this.object.type);
    else {
      writeRegister(w, 3, this.sreg);
      w.text(4, this.set!.name);
    }
  }
}

export const setExpressions: Record<string, Make> = { lookup: Lookup.make, dynset: DynamicSet.make, objref: ObjectReference.make };
