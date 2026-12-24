/** Attributes of netlink messages, see netlink(7) and rtnetlink(7): length, type, value, padding to four bytes. */
import { ERANGE, EINVAL } from '../../kernel/errno.ts';
import { fromBytes, toBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { Ip } from '../addr.ts';
import { get32, put32 } from '../checksum.ts';

const NESTED = 0x8000;
const TYPE_MASK = 0x3fff;

/** A request that is refused, with a text for the person who made it. */
export class Refusal {
  readonly errno: number;
  readonly text: string;
  /** Where in the request the trouble is, or -1. */
  readonly offset: number;
  constructor(errno: number, text = '', offset = -1) {
    this.errno = errno;
    this.text = text;
    this.offset = offset;
  }
}
export function refuse(errno: number, text = '', offset = -1): never {
  throw new Refusal(errno, text, offset);
}

/** One value. The offset within the message is kept for error reports. */
export class Attribute {
  readonly type: number;
  readonly bytes: Uint8Array;
  readonly offset: number;
  constructor(type: number, bytes: Uint8Array, offset: number) {
    this.type = type;
    this.bytes = bytes;
    this.offset = offset;
  }
  private number(size: number): number {
    const b = this.bytes;
    if (b.length < size) refuse(ERANGE, '', this.offset);
    let v = 0;
    for (let i = size - 1; i >= 0; i--) v = v * 256 + b[i]!;
    return v;
  }
  get u8(): number {
    return this.number(1);
  }
  get u16(): number {
    return this.number(2);
  }
  get u32(): number {
    return this.number(4);
  }
  get i32(): number {
    return this.number(4) | 0;
  }
  get u64(): number {
    return this.number(8);
  }
  /** Numbers in network byte order. */
  get be16(): number {
    if (this.bytes.length < 2) refuse(ERANGE, '', this.offset);
    return (this.bytes[0]! << 8) | this.bytes[1]!;
  }
  get be32(): number {
    if (this.bytes.length < 4) refuse(ERANGE, '', this.offset);
    return get32(this.bytes, 0);
  }
  get be64(): bigint {
    if (this.bytes.length < 8) refuse(ERANGE, '', this.offset);
    return (BigInt(get32(this.bytes, 0)) << 32n) | BigInt(get32(this.bytes, 4));
  }
  /** Text up to the first NUL. */
  get text(): ByteString {
    const end = this.bytes.indexOf(0);
    return fromBytes(this.bytes, 0, end < 0 ? this.bytes.length : end);
  }
  /** An address, whose family follows from its length. */
  get ip(): Ip {
    if (this.bytes.length === 4) return get32(this.bytes, 0);
    if (this.bytes.length === 16) return fromBytes(this.bytes);
    return refuse(ERANGE, 'Invalid address length', this.offset);
  }
  get nested(): Attributes {
    return new Attributes(this.bytes, this.offset + 4);
  }
}

/** Attributes by type. When one is repeated, the last counts. */
export class Attributes {
  private readonly map = new Map<number, Attribute>();
  /** In the order of the message, for lists. */
  readonly list: Attribute[] = [];

  constructor(b: Uint8Array, base = 0) {
    let at = 0;
    while (at + 4 <= b.length) {
      const length = b[at]! | (b[at + 1]! << 8);
      const type = (b[at + 2]! | (b[at + 3]! << 8)) & TYPE_MASK;
      if (length < 4 || at + length > b.length) break;
      const a = new Attribute(type, b.subarray(at + 4, at + length), base + at);
      this.map.set(type, a);
      this.list.push(a);
      at += (length + 3) & ~3;
    }
  }
  get(type: number): Attribute | undefined {
    return this.map.get(type);
  }
  has(type: number): boolean {
    return this.map.has(type);
  }
  need(type: number, text = ''): Attribute {
    return this.map.get(type) ?? refuse(EINVAL, text);
  }
}

/** Builds the part of a message behind its header. */
export class Writer {
  private buf = new Uint8Array(256);
  private dv = new DataView(this.buf.buffer);
  length = 0;

  private room(n: number): number {
    const at = this.length;
    if (at + n > this.buf.length) {
      const bigger = new Uint8Array(Math.max(this.buf.length * 2, at + n));
      bigger.set(this.buf);
      this.buf = bigger;
      this.dv = new DataView(bigger.buffer);
    }
    this.length += n;
    return at;
  }
  // Plain fields, for the fixed parts.
  // The place comes first, because making room can replace the buffer.
  b(v: number): this {
    const at = this.room(1);
    this.dv.setUint8(at, v);
    return this;
  }
  h(v: number): this {
    const at = this.room(2);
    this.dv.setUint16(at, v, true);
    return this;
  }
  /** Like `h`, in network byte order. */
  n(v: number): this {
    return this.h(((v & 255) << 8) | ((v >> 8) & 255));
  }
  w(v: number): this {
    const at = this.room(4);
    this.dv.setUint32(at, v >>> 0, true);
    return this;
  }
  x(v: number | bigint): this {
    const at = this.room(8);
    this.dv.setBigUint64(at, BigInt.asUintN(64, BigInt(v)), true);
    return this;
  }
  raw(b: Uint8Array): this {
    const at = this.room(b.length);
    this.buf.set(b, at);
    return this;
  }
  align(): this {
    this.room(-this.length & 3);
    return this;
  }

  private head(type: number, size: number): number {
    const at = this.room(4 + ((size + 3) & ~3));
    this.dv.setUint16(at, 4 + size, true);
    this.dv.setUint16(at + 2, type, true);
    return at + 4;
  }
  u8(type: number, v: number): this {
    const at = this.head(type, 1);
    this.dv.setUint8(at, v);
    return this;
  }
  u16(type: number, v: number): this {
    const at = this.head(type, 2);
    this.dv.setUint16(at, v, true);
    return this;
  }
  u32(type: number, v: number): this {
    const at = this.head(type, 4);
    this.dv.setUint32(at, v >>> 0, true);
    return this;
  }
  u64(type: number, v: number | bigint): this {
    const at = this.head(type, 8);
    this.dv.setBigUint64(at, BigInt.asUintN(64, BigInt(v)), true);
    return this;
  }
  be16(type: number, v: number): this {
    const at = this.head(type, 2);
    this.dv.setUint16(at, v, false);
    return this;
  }
  be32(type: number, v: number): this {
    const at = this.head(type, 4);
    this.dv.setUint32(at, v >>> 0, false);
    return this;
  }
  be64(type: number, v: number | bigint): this {
    const at = this.head(type, 8);
    this.dv.setBigUint64(at, BigInt.asUintN(64, BigInt(v)), false);
    return this;
  }
  bytes(type: number, b: Uint8Array): this {
    const at = this.head(type, b.length);
    this.buf.set(b, at);
    return this;
  }
  /** Text with a NUL at the end. */
  text(type: number, s: ByteString): this {
    return this.bytes(type, toBytes(`${s}\0`));
  }
  ip(type: number, ip: Ip): this {
    if (typeof ip === 'string') return this.bytes(type, toBytes(ip));
    const at = this.head(type, 4);
    put32(this.buf, at, ip);
    return this;
  }
  /** An attribute without a value. */
  flag(type: number): this {
    this.head(type, 0);
    return this;
  }
  /** Attributes inside of an attribute. `marked` sets the flag that newer messages use. */
  nest(type: number, fill: () => void, marked = false): this {
    const at = this.head(marked ? type | NESTED : type, 0) - 4;
    fill();
    this.dv.setUint16(at, this.length - at, true);
    return this;
  }
  finish(): Uint8Array {
    return this.buf.slice(0, this.length);
  }
}
