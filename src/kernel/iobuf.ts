import { EFAULT, fail } from './errno.ts';

/** The memory of a program, as the kernel reads and writes it. Every method throws EFAULT for bad addresses. */
export interface UserMemory {
  read(addr: number, length: number): Uint8Array;
  readInto(addr: number, dst: Uint8Array): void;
  write(addr: number, data: Uint8Array): void;
  zero(addr: number, length: number): void;
  /** Copies as much as is accessible, returns the number of bytes. Never throws. */
  readSome(addr: number, dst: Uint8Array): number;
  writeSome(addr: number, src: Uint8Array): number;
  readU8(addr: number): number;
  readU16(addr: number): number;
  readU32(addr: number): number;
  readI32(addr: number): number;
  /** Signed 64-bit value as a number, exact below 2**53. */
  readI64(addr: number): number;
  readU64(addr: number): number;
  readBig(addr: number): bigint;
  writeU8(addr: number, v: number): void;
  writeU16(addr: number, v: number): void;
  writeU32(addr: number, v: number): void;
  writeU64(addr: number, v: number | bigint): void;
  /** The call needs all of this range. If part of it has to come from user space first, wait before anything else happens. */
  expect(addr: number, length: number): void;
  /** A NUL-terminated byte string. Throws ENAMETOOLONG when there is no NUL within `max` bytes. */
  readString(addr: number, max?: number, tooLong?: number): string;
}

/**
 * A cursor over memory that a read fills or a write drains. The memory belongs
 * to a program (possibly in several pieces) or to the kernel itself.
 */
export abstract class IoBuf {
  /** Bytes left. */
  abstract get left(): number;
  /**
   * Copy bytes into the buffer (for reads). Returns how many fit, which is less
   * than src.length at the end of the buffer or at an inaccessible page. Throws
   * EFAULT when not even one byte could be stored although there was room.
   */
  abstract put(src: Uint8Array): number;
  /** Copy bytes out of the buffer (for writes). Same rules as put. */
  abstract take(dst: Uint8Array): number;
  /** Skip bytes without looking at them. */
  abstract skip(n: number): void;
  /** Whether every piece begins and ends at a multiple of n, which direct I/O asks for. */
  aligned(n: number): boolean {
    return this.left % n === 0;
  }
  /** Same as put with n zero bytes. */
  putZeros(n: number): number {
    let done = 0;
    while (done < n && this.left > 0) {
      const got = this.put(ZEROS.subarray(0, Math.min(n - done, ZEROS.length)));
      if (got === 0) break;
      done += got;
    }
    return done;
  }
  /** Copy the next n bytes (or all that is left) out into a new array. Throws EFAULT unless all are readable. */
  takeAll(n = this.left): Uint8Array {
    const out = new Uint8Array(Math.min(n, this.left));
    if (out.length > 0 && this.take(out) !== out.length) fail(EFAULT);
    return out;
  }
}

const ZEROS = new Uint8Array(4096);

export class KernelBuf extends IoBuf {
  readonly bytes: Uint8Array;
  pos = 0;

  constructor(bytes: Uint8Array) {
    super();
    this.bytes = bytes;
  }
  override get left(): number {
    return this.bytes.length - this.pos;
  }
  override put(src: Uint8Array): number {
    const n = Math.min(src.length, this.left);
    this.bytes.set(n === src.length ? src : src.subarray(0, n), this.pos);
    this.pos += n;
    return n;
  }
  override take(dst: Uint8Array): number {
    const n = Math.min(dst.length, this.left);
    dst.set(this.bytes.subarray(this.pos, this.pos + n));
    this.pos += n;
    return n;
  }
  override skip(n: number): void {
    this.pos += n;
  }
}

export interface IoVec {
  addr: number;
  length: number;
}

export class UserBuf extends IoBuf {
  private readonly mem: UserMemory;
  private readonly vecs: readonly IoVec[];
  private index = 0;
  private offset = 0;
  private rest: number;
  private begun = false;

  constructor(mem: UserMemory, vecs: readonly IoVec[]) {
    super();
    this.mem = mem;
    this.vecs = vecs;
    this.rest = 0;
    for (const v of vecs) this.rest += v.length;
    this.settle();
  }
  static of(mem: UserMemory, addr: number, length: number): UserBuf {
    return new UserBuf(mem, [{ addr, length }]);
  }
  override get left(): number {
    return this.rest;
  }
  /** Bytes remaining in the current iovec, for files that handle each write separately. */
  get segmentLength(): number {
    return (this.vecs[this.index]?.length ?? 0) - this.offset;
  }
  override aligned(n: number): boolean {
    return this.vecs.every((v) => v.length === 0 || (v.addr % n === 0 && v.length % n === 0));
  }
  /** Step over finished and empty pieces. */
  private settle(): void {
    while (this.index < this.vecs.length && this.offset >= this.vecs[this.index]!.length) {
      this.index++;
      this.offset = 0;
    }
  }
  private advance(n: number): void {
    this.offset += n;
    this.rest -= n;
    this.settle();
  }
  override put(src: Uint8Array): number {
    let done = 0;
    while (done < src.length && this.index < this.vecs.length) {
      const v = this.vecs[this.index]!;
      const n = Math.min(src.length - done, v.length - this.offset);
      const ok = this.mem.writeSome(v.addr + this.offset, done === 0 && n === src.length ? src : src.subarray(done, done + n));
      this.advance(ok);
      done += ok;
      if (ok < n) {
        if (done === 0) fail(EFAULT);
        break;
      }
    }
    return done;
  }
  override take(dst: Uint8Array): number {
    if (!this.begun) {
      for (const v of this.vecs) this.mem.expect(v.addr, v.length);
      this.begun = true;
    }
    const { index, offset, rest } = this;
    let done = 0;
    let whole = false;
    try {
      while (done < dst.length && this.index < this.vecs.length) {
        const v = this.vecs[this.index]!;
        const n = Math.min(dst.length - done, v.length - this.offset);
        const ok = this.mem.readSome(v.addr + this.offset, done === 0 && n === dst.length ? dst : dst.subarray(done, done + n));
        this.advance(ok);
        done += ok;
        if (ok < n) {
          if (done === 0) fail(EFAULT);
          break;
        }
      }
      whole = true;
      return done;
    } finally {
      // Whoever waits for a page and tries again gets the same bytes.
      if (!whole) [this.index, this.offset, this.rest] = [index, offset, rest];
    }
  }
  override skip(n: number): void {
    while (n > 0 && this.index < this.vecs.length) {
      const step = Math.min(n, this.vecs[this.index]!.length - this.offset);
      this.advance(step);
      n -= step;
    }
  }
}
