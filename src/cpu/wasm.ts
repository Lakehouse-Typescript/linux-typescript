/**
 * A small WebAssembly binary assembler.
 *
 * Code is written as statements on a `Fn` (set a local, store, branch, open a
 * block) whose operands are typed expression trees. The value type is part of
 * the TypeScript type, so mixing up i32 and i64 does not compile.
 */

export const I32 = 0x7f;
export const I64 = 0x7e;
export const F32 = 0x7d;
export const F64 = 0x7c;
export const V128 = 0x7b;
export type ValType = typeof I32 | typeof I64 | typeof F32 | typeof F64 | typeof V128;

const enumKind = { op: 0, constI32: 1, constI64: 2, constF32: 3, constF64: 4, get: 5, tee: 6, mem: 7, call: 8, ifElse: 9, lane: 10, select: 11 } as const;
type Kind = (typeof enumKind)[keyof typeof enumKind];

/** A value on the wasm stack. Trees are built by the functions below. */
export interface Expr<T extends ValType = ValType> {
  readonly type: T;
  readonly kind: Kind;
  readonly op: number;
  readonly a: Expr | undefined;
  readonly b: Expr | undefined;
  readonly c: Expr | undefined;
  /** Constant value, local index, memory offset or lane. */
  readonly k: number | bigint;
  readonly align: number;
  readonly args: readonly Expr[] | undefined;
}
export type I32x = Expr<typeof I32>;
export type I64x = Expr<typeof I64>;
export type F32x = Expr<typeof F32>;
export type F64x = Expr<typeof F64>;
export type V128x = Expr<typeof V128>;
export type Local<T extends ValType> = Expr<T>;

function node<T extends ValType>(type: T, kind: Kind, op: number, a?: Expr, b?: Expr, c?: Expr, k: number | bigint = 0, align = 0, args?: readonly Expr[]): Expr<T> {
  return { type, kind, op, a, b, c, k, align, args };
}

const K = enumKind;
const FC = 0xfc000;
const FD = 0xfd000;

const un = <R extends ValType, A extends ValType>(type: R, op: number) => (a: Expr<A>): Expr<R> => node(type, K.op, op, a);
const bin = <R extends ValType, A extends ValType>(type: R, op: number) => (a: Expr<A>, b: Expr<A>): Expr<R> => node(type, K.op, op, a, b);
const load = <R extends ValType>(type: R, op: number, align: number) => (addr: I32x, offset = 0): Expr<R> => node(type, K.mem, op, addr, undefined, undefined, offset, align);

function isConst(e: Expr, value: number): boolean {
  return (e.kind === K.constI32 || e.kind === K.constI64) && e.k === value;
}

const i32add = bin<typeof I32, typeof I32>(I32, 0x6a);
const i64add = bin<typeof I64, typeof I64>(I64, 0x7c);

export const i32 = {
  const: (k: number): I32x => node(I32, K.constI32, 0x41, undefined, undefined, undefined, k | 0),
  load: load(I32, 0x28, 2),
  load8S: load(I32, 0x2c, 0),
  load8U: load(I32, 0x2d, 0),
  load16S: load(I32, 0x2e, 1),
  load16U: load(I32, 0x2f, 1),
  eqz: un<typeof I32, typeof I32>(I32, 0x45),
  eq: bin<typeof I32, typeof I32>(I32, 0x46),
  ne: bin<typeof I32, typeof I32>(I32, 0x47),
  ltS: bin<typeof I32, typeof I32>(I32, 0x48),
  ltU: bin<typeof I32, typeof I32>(I32, 0x49),
  gtS: bin<typeof I32, typeof I32>(I32, 0x4a),
  gtU: bin<typeof I32, typeof I32>(I32, 0x4b),
  leS: bin<typeof I32, typeof I32>(I32, 0x4c),
  leU: bin<typeof I32, typeof I32>(I32, 0x4d),
  geS: bin<typeof I32, typeof I32>(I32, 0x4e),
  geU: bin<typeof I32, typeof I32>(I32, 0x4f),
  clz: un<typeof I32, typeof I32>(I32, 0x67),
  ctz: un<typeof I32, typeof I32>(I32, 0x68),
  popcnt: un<typeof I32, typeof I32>(I32, 0x69),
  add: (a: I32x, b: I32x): I32x => (isConst(b, 0) ? a : isConst(a, 0) ? b : i32add(a, b)),
  sub: bin<typeof I32, typeof I32>(I32, 0x6b),
  mul: bin<typeof I32, typeof I32>(I32, 0x6c),
  divS: bin<typeof I32, typeof I32>(I32, 0x6d),
  divU: bin<typeof I32, typeof I32>(I32, 0x6e),
  remS: bin<typeof I32, typeof I32>(I32, 0x6f),
  remU: bin<typeof I32, typeof I32>(I32, 0x70),
  and: bin<typeof I32, typeof I32>(I32, 0x71),
  or: bin<typeof I32, typeof I32>(I32, 0x72),
  xor: bin<typeof I32, typeof I32>(I32, 0x73),
  shl: bin<typeof I32, typeof I32>(I32, 0x74),
  shrS: bin<typeof I32, typeof I32>(I32, 0x75),
  shrU: bin<typeof I32, typeof I32>(I32, 0x76),
  rotl: bin<typeof I32, typeof I32>(I32, 0x77),
  rotr: bin<typeof I32, typeof I32>(I32, 0x78),
  wrap: un<typeof I32, typeof I64>(I32, 0xa7),
  reinterpret: un<typeof I32, typeof F32>(I32, 0xbc),
  extend8S: un<typeof I32, typeof I32>(I32, 0xc0),
  extend16S: un<typeof I32, typeof I32>(I32, 0xc1),
  truncSatF32S: un<typeof I32, typeof F32>(I32, FC | 0),
  truncSatF32U: un<typeof I32, typeof F32>(I32, FC | 1),
  truncSatF64S: un<typeof I32, typeof F64>(I32, FC | 2),
  truncSatF64U: un<typeof I32, typeof F64>(I32, FC | 3),
};

export const i64 = {
  const: (k: number | bigint): I64x => node(I64, K.constI64, 0x42, undefined, undefined, undefined, typeof k === 'bigint' && k >= -0x80000000n && k <= 0x7fffffffn ? Number(k) : k),
  load: load(I64, 0x29, 3),
  load8S: load(I64, 0x30, 0),
  load8U: load(I64, 0x31, 0),
  load16S: load(I64, 0x32, 1),
  load16U: load(I64, 0x33, 1),
  load32S: load(I64, 0x34, 2),
  load32U: load(I64, 0x35, 2),
  eqz: un<typeof I32, typeof I64>(I32, 0x50),
  eq: bin<typeof I32, typeof I64>(I32, 0x51),
  ne: bin<typeof I32, typeof I64>(I32, 0x52),
  ltS: bin<typeof I32, typeof I64>(I32, 0x53),
  ltU: bin<typeof I32, typeof I64>(I32, 0x54),
  gtS: bin<typeof I32, typeof I64>(I32, 0x55),
  gtU: bin<typeof I32, typeof I64>(I32, 0x56),
  leS: bin<typeof I32, typeof I64>(I32, 0x57),
  leU: bin<typeof I32, typeof I64>(I32, 0x58),
  geS: bin<typeof I32, typeof I64>(I32, 0x59),
  geU: bin<typeof I32, typeof I64>(I32, 0x5a),
  clz: un<typeof I64, typeof I64>(I64, 0x79),
  ctz: un<typeof I64, typeof I64>(I64, 0x7a),
  popcnt: un<typeof I64, typeof I64>(I64, 0x7b),
  add: (a: I64x, b: I64x): I64x => (isConst(b, 0) ? a : isConst(a, 0) ? b : i64add(a, b)),
  sub: bin<typeof I64, typeof I64>(I64, 0x7d),
  mul: bin<typeof I64, typeof I64>(I64, 0x7e),
  divS: bin<typeof I64, typeof I64>(I64, 0x7f),
  divU: bin<typeof I64, typeof I64>(I64, 0x80),
  remS: bin<typeof I64, typeof I64>(I64, 0x81),
  remU: bin<typeof I64, typeof I64>(I64, 0x82),
  and: bin<typeof I64, typeof I64>(I64, 0x83),
  or: bin<typeof I64, typeof I64>(I64, 0x84),
  xor: bin<typeof I64, typeof I64>(I64, 0x85),
  shl: bin<typeof I64, typeof I64>(I64, 0x86),
  shrS: bin<typeof I64, typeof I64>(I64, 0x87),
  shrU: bin<typeof I64, typeof I64>(I64, 0x88),
  rotl: bin<typeof I64, typeof I64>(I64, 0x89),
  rotr: bin<typeof I64, typeof I64>(I64, 0x8a),
  extendS: un<typeof I64, typeof I32>(I64, 0xac),
  extendU: un<typeof I64, typeof I32>(I64, 0xad),
  reinterpret: un<typeof I64, typeof F64>(I64, 0xbd),
  extend8S: un<typeof I64, typeof I64>(I64, 0xc2),
  extend16S: un<typeof I64, typeof I64>(I64, 0xc3),
  extend32S: un<typeof I64, typeof I64>(I64, 0xc4),
  truncSatF32S: un<typeof I64, typeof F32>(I64, FC | 4),
  truncSatF32U: un<typeof I64, typeof F32>(I64, FC | 5),
  truncSatF64S: un<typeof I64, typeof F64>(I64, FC | 6),
  truncSatF64U: un<typeof I64, typeof F64>(I64, FC | 7),
};

export const f32 = {
  /** The constant is given by its bits, so NaNs come out as written. */
  bits: (bits: number): F32x => node(F32, K.constF32, 0x43, undefined, undefined, undefined, bits | 0),
  load: load(F32, 0x2a, 2),
  eq: bin<typeof I32, typeof F32>(I32, 0x5b),
  ne: bin<typeof I32, typeof F32>(I32, 0x5c),
  lt: bin<typeof I32, typeof F32>(I32, 0x5d),
  gt: bin<typeof I32, typeof F32>(I32, 0x5e),
  le: bin<typeof I32, typeof F32>(I32, 0x5f),
  ge: bin<typeof I32, typeof F32>(I32, 0x60),
  abs: un<typeof F32, typeof F32>(F32, 0x8b),
  neg: un<typeof F32, typeof F32>(F32, 0x8c),
  sqrt: un<typeof F32, typeof F32>(F32, 0x91),
  add: bin<typeof F32, typeof F32>(F32, 0x92),
  sub: bin<typeof F32, typeof F32>(F32, 0x93),
  mul: bin<typeof F32, typeof F32>(F32, 0x94),
  div: bin<typeof F32, typeof F32>(F32, 0x95),
  min: bin<typeof F32, typeof F32>(F32, 0x96),
  max: bin<typeof F32, typeof F32>(F32, 0x97),
  convertI32S: un<typeof F32, typeof I32>(F32, 0xb2),
  convertI32U: un<typeof F32, typeof I32>(F32, 0xb3),
  convertI64S: un<typeof F32, typeof I64>(F32, 0xb4),
  convertI64U: un<typeof F32, typeof I64>(F32, 0xb5),
  demote: un<typeof F32, typeof F64>(F32, 0xb6),
  reinterpret: un<typeof F32, typeof I32>(F32, 0xbe),
};

export const f64 = {
  const: (k: number): F64x => {
    scratch.setFloat64(0, k, true);
    return node(F64, K.constF64, 0x44, undefined, undefined, undefined, scratch.getBigUint64(0, true));
  },
  bits: (bits: bigint): F64x => node(F64, K.constF64, 0x44, undefined, undefined, undefined, bits),
  load: load(F64, 0x2b, 3),
  eq: bin<typeof I32, typeof F64>(I32, 0x61),
  ne: bin<typeof I32, typeof F64>(I32, 0x62),
  lt: bin<typeof I32, typeof F64>(I32, 0x63),
  gt: bin<typeof I32, typeof F64>(I32, 0x64),
  le: bin<typeof I32, typeof F64>(I32, 0x65),
  ge: bin<typeof I32, typeof F64>(I32, 0x66),
  abs: un<typeof F64, typeof F64>(F64, 0x99),
  neg: un<typeof F64, typeof F64>(F64, 0x9a),
  ceil: un<typeof F64, typeof F64>(F64, 0x9b),
  floor: un<typeof F64, typeof F64>(F64, 0x9c),
  trunc: un<typeof F64, typeof F64>(F64, 0x9d),
  nearest: un<typeof F64, typeof F64>(F64, 0x9e),
  sqrt: un<typeof F64, typeof F64>(F64, 0x9f),
  add: bin<typeof F64, typeof F64>(F64, 0xa0),
  sub: bin<typeof F64, typeof F64>(F64, 0xa1),
  mul: bin<typeof F64, typeof F64>(F64, 0xa2),
  div: bin<typeof F64, typeof F64>(F64, 0xa3),
  min: bin<typeof F64, typeof F64>(F64, 0xa4),
  max: bin<typeof F64, typeof F64>(F64, 0xa5),
  copysign: bin<typeof F64, typeof F64>(F64, 0xa6),
  convertI32S: un<typeof F64, typeof I32>(F64, 0xb7),
  convertI32U: un<typeof F64, typeof I32>(F64, 0xb8),
  convertI64S: un<typeof F64, typeof I64>(F64, 0xb9),
  convertI64U: un<typeof F64, typeof I64>(F64, 0xba),
  promote: un<typeof F64, typeof F32>(F64, 0xbb),
  reinterpret: un<typeof F64, typeof I64>(F64, 0xbf),
};

/** a * b + c through relaxed SIMD: one rounding if the host has a fused instruction. */
export function relaxedMadd64(a: F64x, b: F64x, c: F64x): F64x {
  const splat = (x: F64x): V128x => node(V128, K.op, FD | 0x14, x);
  return node(F64, K.lane, FD | 0x21, node(V128, K.op, FD | 0x107, splat(a), splat(b), splat(c)));
}
export function relaxedMadd32(a: F32x, b: F32x, c: F32x): F32x {
  const splat = (x: F32x): V128x => node(V128, K.op, FD | 0x13, x);
  return node(F32, K.lane, FD | 0x1f, node(V128, K.op, FD | 0x105, splat(a), splat(b), splat(c)));
}

/** Both sides are evaluated. */
export function select<T extends ValType>(cond: I32x, yes: Expr<T>, no: Expr<T>): Expr<T> {
  return node(yes.type, K.select, 0x1b, yes, no, cond);
}
/** Only one side is evaluated. */
export function ifElse<T extends ValType>(cond: I32x, yes: Expr<T>, no: Expr<T>): Expr<T> {
  return node(yes.type, K.ifElse, 0x04, cond, yes, no);
}
/** Sets the local and yields the value. */
export function tee<T extends ValType>(local: Local<T>, value: Expr<T>): Expr<T> {
  return node(local.type, K.tee, 0x22, value, undefined, undefined, local.k);
}

export interface Func<R extends ValType | 0 = ValType | 0> {
  readonly index: number;
  readonly typeIndex: number;
  readonly result: R;
}
export function call<R extends ValType>(func: Func<R>, ...args: Expr[]): Expr<R> {
  return node(func.result, K.call, 0x10, undefined, undefined, undefined, func.index, 0, args);
}
/** Calls through table 0. `type` comes from ModuleBuilder.type. */
export function callIndirect<R extends ValType>(type: number, result: R, index: I32x, ...args: Expr[]): Expr<R> {
  return node(result, K.call, 0x11, index, undefined, undefined, type, 0, args);
}

const scratch = new DataView(new ArrayBuffer(8));

/** A growing byte buffer that knows LEB128. */
export class Bytes {
  data = new Uint8Array(1024);
  length = 0;

  u8(b: number): void {
    if (this.length === this.data.length) this.grow(1);
    this.data[this.length++] = b;
  }
  private grow(extra: number): void {
    const bigger = new Uint8Array(Math.max(this.data.length * 2, this.length + extra));
    bigger.set(this.data.subarray(0, this.length));
    this.data = bigger;
  }
  append(b: Bytes): void {
    if (this.length + b.length > this.data.length) this.grow(b.length);
    this.data.set(b.data.subarray(0, b.length), this.length);
    this.length += b.length;
  }
  u32(v: number): void {
    v >>>= 0;
    while (v > 127) {
      this.u8((v & 127) | 128);
      v >>>= 7;
    }
    this.u8(v);
  }
  s32(v: number): void {
    for (;;) {
      const b = v & 127;
      v >>= 7;
      if ((v === 0 && !(b & 64)) || (v === -1 && b & 64)) return this.u8(b);
      this.u8(b | 128);
    }
  }
  s64(v: number | bigint): void {
    if (typeof v === 'number') {
      if (v === (v | 0)) return this.s32(v);
      v = BigInt(v);
    }
    v = BigInt.asIntN(64, v);
    for (;;) {
      const b = Number(v & 127n);
      v >>= 7n;
      if ((v === 0n && !(b & 64)) || (v === -1n && b & 64)) return this.u8(b);
      this.u8(b | 128);
    }
  }
  text(s: string): void {
    const raw = new TextEncoder().encode(s);
    this.u32(raw.length);
    for (const b of raw) this.u8(b);
  }
  bytes(): Uint8Array<ArrayBuffer> {
    return this.data.slice(0, this.length);
  }
}

/** A branch target. Its depth is fixed when the block opens. */
export interface Label {
  readonly depth: number;
}

/** The body of one function. */
export class Fn {
  readonly out = new Bytes();
  readonly params: Expr[] = [];
  private readonly localTypes: ValType[] = [];
  private readonly free = new Map<ValType, Local<ValType>[]>();
  private scopes: Local<ValType>[][] = [];
  private depth = 0;
  /** Where the code has branches that go the same way nearly always. */
  private readonly hints: { at: number; taken: boolean }[] = [];

  constructor(params: readonly ValType[]) {
    params.forEach((type, i) => this.params.push(node(type, K.get, 0x20, undefined, undefined, undefined, i)));
  }

  param<T extends ValType>(index: number, type: T): Local<T> {
    const p = this.params[index]!;
    if (p.type !== type) throw new Error(`parameter ${index} has another type`);
    return p as Local<T>;
  }

  local<T extends ValType>(type: T): Local<T> {
    this.localTypes.push(type);
    return node(type, K.get, 0x20, undefined, undefined, undefined, this.params.length + this.localTypes.length - 1);
  }

  /** Temporaries taken inside `body` are free again after it. */
  scoped(body: () => void): void {
    this.scopes.push([]);
    body();
    for (const l of this.scopes.pop()!) {
      const list = this.free.get(l.type);
      if (list) list.push(l);
      else this.free.set(l.type, [l]);
    }
  }
  temp<T extends ValType>(type: T): Local<T> {
    const l = (this.free.get(type)?.pop() ?? this.local(type)) as Local<T>;
    this.scopes[this.scopes.length - 1]?.push(l);
    return l;
  }
  /** Evaluates now and keeps the result in a temporary. */
  keep<T extends ValType>(value: Expr<T>): Local<T> {
    const t = this.temp(value.type);
    this.set(t, value);
    return t;
  }

  // -- expressions ----------------------------------------------------------

  push(e: Expr): void {
    const { out } = this;
    if (e.kind === K.ifElse) {
      this.push(e.a!);
      out.u8(0x04);
      out.u8(e.type);
      this.push(e.b!);
      out.u8(0x05);
      this.push(e.c!);
      out.u8(0x0b);
      return;
    }
    if (e.args) for (const arg of e.args) this.push(arg);
    if (e.a) this.push(e.a);
    if (e.b) this.push(e.b);
    if (e.c) this.push(e.c);
    if (e.op < 0x100) out.u8(e.op);
    else {
      out.u8(e.op >> 12);
      out.u32(e.op & 0xfff);
    }
    switch (e.kind) {
      case K.constI32:
        out.s32(e.k as number);
        break;
      case K.constI64:
        out.s64(e.k);
        break;
      case K.constF32: {
        const bits = e.k as number;
        for (let i = 0; i < 32; i += 8) out.u8((bits >>> i) & 255);
        break;
      }
      case K.constF64: {
        let bits = e.k as bigint;
        for (let i = 0; i < 8; i++, bits >>= 8n) out.u8(Number(bits & 255n));
        break;
      }
      case K.get:
      case K.tee:
        out.u32(e.k as number);
        break;
      case K.call:
        out.u32(e.k as number);
        if (e.op === 0x11) out.u8(0);
        break;
      case K.mem:
        out.u8(e.align);
        out.u32(e.k as number);
        break;
      case K.lane:
        out.u8(e.k as number);
        break;
    }
  }

  // -- statements -----------------------------------------------------------

  set<T extends ValType>(local: Local<T>, value: Expr<T>): void {
    this.push(value);
    this.out.u8(0x21);
    this.out.u32(local.k as number);
  }
  drop(value: Expr): void {
    this.push(value);
    this.out.u8(0x1a);
  }
  call(func: Func<0>, ...args: Expr[]): void {
    for (const arg of args) this.push(arg);
    this.out.u8(0x10);
    this.out.u32(func.index);
  }
  private storeOp(op: number, align: number, addr: I32x, value: Expr, offset: number): void {
    this.push(addr);
    this.push(value);
    this.out.u8(op);
    this.out.u8(align);
    this.out.u32(offset);
  }
  storeI32(addr: I32x, value: I32x, offset = 0): void {
    this.storeOp(0x36, 2, addr, value, offset);
  }
  storeI64(addr: I32x, value: I64x, offset = 0): void {
    this.storeOp(0x37, 3, addr, value, offset);
  }
  storeF32(addr: I32x, value: F32x, offset = 0): void {
    this.storeOp(0x38, 2, addr, value, offset);
  }
  storeF64(addr: I32x, value: F64x, offset = 0): void {
    this.storeOp(0x39, 3, addr, value, offset);
  }
  /** Stores the low 1, 2, 4 or 8 bytes. */
  storeLow(addr: I32x, value: I64x, bytes: number, offset = 0): void {
    if (bytes === 8) return this.storeI64(addr, value, offset);
    if (bytes === 4) return this.storeOp(0x3e, 2, addr, value, offset);
    if (bytes === 2) return this.storeOp(0x3d, 1, addr, value, offset);
    this.storeOp(0x3c, 0, addr, value, offset);
  }
  /** memory.fill */
  fill(addr: I32x, value: I32x, length: I32x): void {
    this.push(addr);
    this.push(value);
    this.push(length);
    this.out.u8(0xfc);
    this.out.u8(11);
    this.out.u8(0);
  }

  openBlock(): Label {
    this.out.u8(0x02);
    this.out.u8(0x40);
    return { depth: ++this.depth };
  }
  openLoop(): Label {
    this.out.u8(0x03);
    this.out.u8(0x40);
    return { depth: ++this.depth };
  }
  close(): void {
    this.depth--;
    this.out.u8(0x0b);
  }
  block(body: (exit: Label) => void): void {
    body(this.openBlock());
    this.close();
  }
  loop(body: (again: Label) => void): void {
    body(this.openLoop());
    this.close();
  }
  /**
   * An `if` that is hardly ever taken. Engines that understand the hint move
   * its code out of the way and keep registers free for the other path.
   */
  unlikely(cond: I32x, yes: () => void, no?: () => void): void {
    this.if(cond, yes, no, true);
  }
  if(cond: I32x, yes: () => void, no?: () => void, isRare = false): void {
    this.push(cond);
    if (isRare) this.hints.push({ at: this.out.length, taken: false });
    this.out.u8(0x04);
    this.out.u8(0x40);
    this.depth++;
    yes();
    if (no) {
      this.out.u8(0x05);
      no();
    }
    this.close();
  }
  br(to: Label): void {
    this.out.u8(0x0c);
    this.out.u32(this.depth - to.depth);
  }
  brIf(to: Label, cond: I32x): void {
    this.push(cond);
    this.out.u8(0x0d);
    this.out.u32(this.depth - to.depth);
  }
  brTable(to: readonly Label[], otherwise: Label, index: I32x): void {
    this.push(index);
    this.out.u8(0x0e);
    this.out.u32(to.length);
    for (const l of to) this.out.u32(this.depth - l.depth);
    this.out.u32(this.depth - otherwise.depth);
  }
  ret(value?: Expr): void {
    if (value) this.push(value);
    this.out.u8(0x0f);
  }
  unreachable(): void {
    this.out.u8(0x00);
  }

  /** Local declarations followed by the code. Adds the hints of this function to those of the module. */
  finish(index: number, hints: Bytes): Bytes {
    if (this.depth !== 0) throw new Error('unbalanced blocks');
    const body = new Bytes();
    const runs: [number, ValType][] = [];
    for (const type of this.localTypes) {
      const last = runs[runs.length - 1];
      if (last && last[1] === type) last[0]++;
      else runs.push([1, type]);
    }
    body.u32(runs.length);
    for (const [count, type] of runs) {
      body.u32(count);
      body.u8(type);
    }
    if (this.hints.length) {
      hints.u32(index);
      hints.u32(this.hints.length);
      for (const { at, taken } of this.hints) {
        // Offsets count from the declarations.
        hints.u32(body.length + at);
        hints.u32(1);
        hints.u8(taken ? 1 : 0);
      }
    }
    body.append(this.out);
    body.u8(0x0b);
    return body;
  }
}

/** Collects functions and imports and writes the binary. Import everything before declaring functions. */
export class ModuleBuilder {
  private readonly types: string[] = [];
  private readonly typeBytes = new Bytes();
  private readonly imports = new Bytes();
  private importCount = 0;
  private importedFuncs = 0;
  private readonly funcTypes: number[] = [];
  private readonly bodies: (Bytes | undefined)[] = [];
  private readonly exports = new Bytes();
  private exportCount = 0;
  private readonly hints = new Bytes();
  private hintedFuncs = 0;
  private readonly elements: { at: number; funcs: number[] }[] = [];

  type(params: readonly ValType[], result: ValType | 0): number {
    const key = `${params.join()}:${result}`;
    const known = this.types.indexOf(key);
    if (known >= 0) return known;
    this.types.push(key);
    this.typeBytes.u8(0x60);
    this.typeBytes.u32(params.length);
    for (const p of params) this.typeBytes.u8(p);
    this.typeBytes.u32(result ? 1 : 0);
    if (result) this.typeBytes.u8(result);
    return this.types.length - 1;
  }

  private importName(module: string, name: string): void {
    this.imports.text(module);
    this.imports.text(name);
    this.importCount++;
  }
  importMemory(module: string, name: string): void {
    this.importName(module, name);
    this.imports.u8(2);
    this.imports.u8(0);
    this.imports.u32(1);
  }
  importTable(module: string, name: string): void {
    this.importName(module, name);
    this.imports.u8(1);
    this.imports.u8(0x70);
    this.imports.u8(0);
    this.imports.u32(1);
  }
  importFunc<R extends ValType | 0>(module: string, name: string, params: readonly ValType[], result: R): Func<R> {
    if (this.funcTypes.length) throw new Error('imports come first');
    this.importName(module, name);
    const typeIndex = this.type(params, result);
    this.imports.u8(0);
    this.imports.u32(typeIndex);
    return { index: this.importedFuncs++, typeIndex, result };
  }

  declare<R extends ValType | 0>(params: readonly ValType[], result: R): Func<R> {
    const typeIndex = this.type(params, result);
    this.funcTypes.push(typeIndex);
    this.bodies.push(undefined);
    return { index: this.importedFuncs + this.funcTypes.length - 1, typeIndex, result };
  }
  define(func: Func, fn: Fn): void {
    const before = this.hints.length;
    this.bodies[func.index - this.importedFuncs] = fn.finish(func.index, this.hints);
    if (this.hints.length > before) this.hintedFuncs++;
  }
  /** Declares and defines in one go. The body can call itself through `self`. */
  func<R extends ValType | 0>(params: readonly ValType[], result: R, body: (f: Fn, self: Func<R>) => void): Func<R> {
    const func = this.declare(params, result);
    const f = new Fn(params);
    f.scoped(() => body(f, func));
    this.define(func, f);
    return func;
  }
  export(name: string, func: Func): void {
    this.exports.text(name);
    this.exports.u8(0);
    this.exports.u32(func.index);
    this.exportCount++;
  }
  /** Puts functions into table 0 when the module is instantiated. */
  element(at: number, funcs: readonly Func[]): void {
    this.elements.push({ at, funcs: funcs.map((f) => f.index) });
  }

  build(): Uint8Array<ArrayBuffer> {
    const out = new Bytes();
    for (const b of [0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]) out.u8(b);
    const section = (id: number, count: number, content: Bytes): void => {
      if (!count) return;
      const head = new Bytes();
      head.u32(count);
      out.u8(id);
      out.u32(head.length + content.length);
      out.append(head);
      out.append(content);
    };
    section(1, this.types.length, this.typeBytes);
    section(2, this.importCount, this.imports);
    const funcs = new Bytes();
    for (const t of this.funcTypes) funcs.u32(t);
    section(3, this.funcTypes.length, funcs);
    section(7, this.exportCount, this.exports);
    const elements = new Bytes();
    for (const { at, funcs: list } of this.elements) {
      elements.u8(0);
      elements.u8(0x41);
      elements.s32(at);
      elements.u8(0x0b);
      elements.u32(list.length);
      for (const f of list) elements.u32(f);
    }
    section(9, this.elements.length, elements);
    if (this.hintedFuncs) {
      const custom = new Bytes();
      custom.text('metadata.code.branch_hint');
      custom.u32(this.hintedFuncs);
      custom.append(this.hints);
      out.u8(0);
      out.u32(custom.length);
      out.append(custom);
    }
    const code = new Bytes();
    this.bodies.forEach((body, i) => {
      if (!body) throw new Error(`function ${i} has no body`);
      code.u32(body.length);
      code.append(body);
    });
    section(10, this.bodies.length, code);
    return out.bytes();
  }
}
