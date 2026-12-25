/** Builds and reads the little-endian structures of the system call interface. */

export class StructWriter {
  readonly bytes: Uint8Array;
  private readonly dv: DataView;
  pos = 0;

  constructor(size: number) {
    this.bytes = new Uint8Array(size);
    this.dv = new DataView(this.bytes.buffer);
  }
  at(pos: number): this {
    this.pos = pos;
    return this;
  }
  skip(n: number): this {
    this.pos += n;
    return this;
  }
  align(n: number): this {
    this.pos = Math.ceil(this.pos / n) * n;
    return this;
  }
  u8(v: number): this {
    this.dv.setUint8(this.pos, v);
    this.pos += 1;
    return this;
  }
  u16(v: number): this {
    this.dv.setUint16(this.pos, v, true);
    this.pos += 2;
    return this;
  }
  u32(v: number): this {
    this.dv.setUint32(this.pos, v, true);
    this.pos += 4;
    return this;
  }
  /** Big-endian, as in packets. */
  be32(v: number): this {
    this.dv.setUint32(this.pos, v);
    this.pos += 4;
    return this;
  }
  /** A 64-bit value given as number (signed or unsigned, exact below 2**53) or bigint. */
  u64(v: number | bigint): this {
    setU64(this.dv, this.pos, v);
    this.pos += 8;
    return this;
  }
  f32(v: number): this {
    this.dv.setFloat32(this.pos, v, true);
    this.pos += 4;
    return this;
  }
  raw(b: Uint8Array): this {
    this.bytes.set(b, this.pos);
    this.pos += b.length;
    return this;
  }
  /** A fixed-size, NUL-padded byte string. */
  str(s: string, size: number): this {
    const n = Math.min(s.length, size);
    for (let i = 0; i < n; i++) this.bytes[this.pos + i] = s.charCodeAt(i);
    this.pos += size;
    return this;
  }
}

export class StructReader {
  readonly bytes: Uint8Array;
  private readonly dv: DataView;
  pos = 0;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  get left(): number {
    return this.bytes.length - this.pos;
  }
  at(pos: number): this {
    this.pos = pos;
    return this;
  }
  skip(n: number): this {
    this.pos += n;
    return this;
  }
  u8(): number {
    return this.dv.getUint8(this.pos++);
  }
  u16(): number {
    const v = this.dv.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }
  u32(): number {
    const v = this.dv.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }
  be32(): number {
    const v = this.dv.getUint32(this.pos);
    this.pos += 4;
    return v;
  }
  i32(): number {
    const v = this.dv.getInt32(this.pos, true);
    this.pos += 4;
    return v;
  }
  /** Signed 64-bit value as a number. Rounds above 2**53. */
  i64(): number {
    const v = getI64(this.dv, this.pos);
    this.pos += 8;
    return v;
  }
  u64(): number {
    const v = getU64(this.dv, this.pos);
    this.pos += 8;
    return v;
  }
  big(): bigint {
    const v = this.dv.getBigUint64(this.pos, true);
    this.pos += 8;
    return v;
  }
  raw(n: number): Uint8Array {
    const b = this.bytes.subarray(this.pos, this.pos + n);
    this.pos += n;
    return b;
  }
}

export function setU64(dv: DataView, pos: number, v: number | bigint): void {
  if (typeof v === 'bigint') {
    dv.setBigUint64(pos, BigInt.asUintN(64, v), true);
  } else {
    dv.setUint32(pos, v, true); // ToUint32 keeps the low 32 bits, also for negative values
    dv.setUint32(pos + 4, Math.floor(v / 4294967296), true);
  }
}

export function getI64(dv: DataView, pos: number): number {
  return dv.getInt32(pos + 4, true) * 4294967296 + dv.getUint32(pos, true);
}

export function getU64(dv: DataView, pos: number): number {
  return dv.getUint32(pos + 4, true) * 4294967296 + dv.getUint32(pos, true);
}
