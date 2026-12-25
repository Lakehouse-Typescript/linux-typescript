/** Buffers that a program hands over in advance, for a request to choose from, see io_uring_setup_buf_ring(3). */
import { EINVAL, ENOBUFS, fail } from '../errno.ts';
import type { IoVec } from '../iobuf.ts';
import { CQE_BUFFER_SHIFT, CQE_F_BUFFER, CQE_F_BUF_MORE } from './abi.ts';
import type { KernelPages, Shared } from './rings.ts';

/** Buffers that a request has in hand. They are only gone once it has used them. */
export interface Choice {
  vecs: IoVec[];
  /** They hold `n` bytes now. Returns what the result says about them. */
  used(n: number): number;
}

export abstract class BufferGroup {
  abstract readonly count: number;
  /** The next buffers for one or for `many`, up to `bytes` bytes (0: as large as they are). Fails when there are none. */
  abstract choose(bytes: number, many: boolean): Choice;
}

/** Most buffers that one request takes at once. */
const MOST = 256;

const flagsFor = (id: number): number => CQE_F_BUFFER | (id * 2 ** CQE_BUFFER_SHIFT);

/** Those of IORING_OP_PROVIDE_BUFFERS. */
export class BufferList extends BufferGroup {
  private readonly list: { addr: number; length: number; id: number }[] = [];
  override get count(): number {
    return this.list.length;
  }
  add(addr: number, length: number, count: number, first: number): void {
    for (let i = 0; i < count; i++) this.list.push({ addr: addr + i * length, length, id: (first + i) & 0xffff });
  }
  remove(count: number): number {
    return this.list.splice(0, count).length;
  }
  override choose(bytes: number, many: boolean): Choice {
    const [b] = this.list;
    if (!b) return fail(ENOBUFS);
    const vecs: IoVec[] = [];
    let left = bytes === 0 ? Infinity : bytes;
    // Measured: no more than two at once.
    for (const { addr, length } of this.list.slice(0, many ? 2 : 1)) {
      if (left <= 0) break;
      vecs.push({ addr, length: Math.min(left, length) });
      left -= length;
    }
    return {
      vecs,
      used: (n) => {
        this.list.splice(this.list.indexOf(b), n > vecs[0]!.length ? 2 : 1);
        return flagsFor(b.id) | 0;
      },
    };
  }
}

/** Those of a ring that the program fills, see IORING_REGISTER_PBUF_RING. */
export class BufferRing extends BufferGroup {
  readonly memory: Shared;
  /** Set when the kernel owns the memory. */
  readonly pages: KernelPages | null;
  readonly entries: number;
  private readonly partly: boolean;
  private readonly least: number;
  /** Buffers taken so far. */
  head = 0;

  constructor(memory: Shared, pages: KernelPages | null, entries: number, partly: boolean, least: number) {
    super();
    this.memory = memory;
    this.pages = pages;
    this.entries = entries;
    this.partly = partly;
    this.least = Math.max(1, least);
  }
  private get tail(): number {
    // It lies where the first entry has its reserved field.
    return this.memory.get(12) >>> 16;
  }
  override get count(): number {
    return (this.tail - this.head) & 0xffff;
  }
  private entry(position: number): { at: number; addr: number; length: number; id: number } {
    const at = (position & (this.entries - 1)) * 16;
    const { memory } = this;
    return { at, addr: memory.get(at) + memory.get(at + 4) * 2 ** 32, length: memory.get(at + 8), id: memory.get(at + 12) & 0xffff };
  }
  override choose(bytes: number, many: boolean): Choice {
    const count = Math.min(this.count, many ? MOST : 1, this.entries);
    if (count === 0) return fail(ENOBUFS);
    const begin = this.head;
    const chosen: { at: number; addr: number; length: number; id: number; use: number }[] = [];
    let left = bytes === 0 ? Infinity : bytes;
    for (let i = 0; i < count && left > 0; i++) {
      const b = this.entry(begin + i);
      const length = Math.min(b.length, left);
      // A part of a buffer would be the end of it.
      if (i > 0 && !this.partly && length < b.length) break;
      left -= length;
      chosen.push({ ...b, use: length });
      if (this.partly && length < b.length) break;
    }
    return { vecs: chosen.map((b) => ({ addr: b.addr, length: b.use })), used: (n) => this.take(chosen, n) };
  }
  private take(chosen: { at: number; addr: number; length: number; id: number; use: number }[], n: number): number {
    const first = flagsFor(chosen[0]!.id);
    if (!this.partly) {
      let left = n;
      do {
        left -= chosen.shift()!.use;
        this.head = (this.head + 1) & 0xffff;
      } while (left > 0 && chosen.length > 0);
      return first | 0;
    }
    // Part of a buffer stays for the next request.
    let left = n;
    for (const b of chosen) {
      const here = Math.min(left, b.length);
      const rest = b.length - here;
      left -= here;
      if (rest >= this.least && rest > 0) {
        this.memory.set(b.at, (b.addr + here) >>> 0);
        this.memory.set(b.at + 4, Math.floor((b.addr + here) / 2 ** 32));
        this.memory.set(b.at + 8, rest);
        return (first | CQE_F_BUF_MORE) | 0;
      }
      this.memory.set(b.at + 8, 0);
      this.head = (this.head + 1) & 0xffff;
      if (left === 0) break;
    }
    return first | 0;
  }
}

export const checkCount = (n: number): number => (n <= 0 || n > 65536 ? fail(EINVAL) : n);
