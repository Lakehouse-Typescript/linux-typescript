/**
 * The two ends of the byte stream. Sequence numbers in here do not wrap: they
 * are ordinary numbers that keep counting, and only their low 32 bits go over
 * the wire. So they can be compared with < and >.
 */
import type { IoBuf } from '../../kernel/iobuf.ts';
import { FIN, SYN } from './header.ts';

/** The full number behind 32 bits from the wire, given one that is near. */
export const near = (reference: number, wire: number): number => reference + ((wire - reference) | 0);

/** A piece of the stream that is sent in one packet (which offloading may cut later). */
export class Segment {
  seq: number;
  data: Uint8Array;
  /** The array behind `data`, which may have room at its end. */
  buffer: Uint8Array;
  used: number;
  /** SYN and FIN each take one sequence number. */
  flags = 0;
  sentAt = 0;
  transmissions = 0;
  /** Wire packets it was counted as. */
  packets = 0;
  sacked = false;
  lost = false;
  /** Sent again, and that copy is still under way. */
  resent = false;
  /** State of the delivery counters when it was sent, for the delivery rate. */
  delivered = 0;
  deliveredAt = 0;

  constructor(seq: number, buffer: Uint8Array, used: number) {
    this.seq = seq;
    this.buffer = buffer;
    this.used = used;
    this.data = used === buffer.length ? buffer : buffer.subarray(0, used);
  }
  get end(): number {
    return this.seq + this.data.length + (this.flags & FIN ? 1 : 0) + (this.flags & SYN ? 1 : 0);
  }
  get inFlight(): boolean {
    return (!this.sacked && !this.lost) || this.resent;
  }
}

const SMALL = 2048;

export class SendQueue {
  private items: Segment[] = [];
  private head = 0;
  /** Position of the first segment that was never sent. */
  private unsent = 0;
  /** Oldest byte that is not acknowledged, and the end of what was written. */
  una: number;
  end: number;
  finQueued = false;

  constructor(start: number) {
    this.una = this.end = start;
  }
  /** Bytes the program wrote that are not acknowledged. */
  get bytes(): number {
    return this.end - this.una;
  }
  get hasUnsent(): boolean {
    return this.unsent < this.items.length;
  }
  get hasSent(): boolean {
    return this.unsent > this.head;
  }
  get unsentBytes(): number {
    const s = this.items[this.unsent];
    return s ? this.end - s.seq : 0;
  }
  peekUnsent(): Segment | undefined {
    return this.items[this.unsent];
  }
  first(): Segment | undefined {
    return this.unsent > this.head ? this.items[this.head] : undefined;
  }
  lastSent(): Segment | undefined {
    return this.unsent > this.head ? this.items[this.unsent - 1] : undefined;
  }
  markSent(): void {
    this.unsent++;
  }
  isLast(s: Segment): boolean {
    return this.items.at(-1) === s;
  }
  /** Segments that were sent and not acknowledged, oldest first. */
  *sent(): Generator<Segment> {
    for (let i = this.head; i < this.unsent; i++) yield this.items[i]!;
  }
  sentAt(i: number): Segment {
    return this.items[this.head + i]!;
  }
  get sentCount(): number {
    return this.unsent - this.head;
  }

  push(s: Segment): void {
    this.items.push(s);
    this.end = s.end;
  }

  /** Take bytes from the program while there is `room`. The last segment is filled up in any case, but none gets longer than `goal`. */
  write(from: IoBuf, room: number, goal: number): number {
    let done = 0;
    while (from.left > 0) {
      const tail = this.unsent < this.items.length ? this.items[this.items.length - 1]! : null;
      const fills = tail !== null && tail.used < goal && tail.flags === 0;
      if (done >= room && !fills) break;
      const want = Math.min(from.left, goal - (fills ? tail.used : 0));
      let n: number;
      if (fills) {
        if (tail.used === tail.buffer.length) this.grow(tail, Math.min(goal, Math.max(SMALL, tail.used * 2, tail.used + want)));
        const space = tail.buffer.subarray(tail.used, Math.min(tail.buffer.length, tail.used + want));
        n = from.take(space);
        tail.used += n;
        tail.data = tail.buffer.subarray(tail.used - tail.data.length - n, tail.used);
        this.end += n;
      } else {
        const buffer = new Uint8Array(want);
        n = from.take(buffer);
        if (n === 0) break;
        this.push(new Segment(this.end, buffer, n));
      }
      done += n;
      if (n === 0) break;
    }
    return done;
  }
  private grow(s: Segment, size: number): void {
    const buffer = new Uint8Array(size);
    buffer.set(s.data);
    s.buffer = buffer;
    s.used = s.data.length;
    s.data = buffer.subarray(0, s.used);
  }

  /** The stream ends here. */
  finish(): void {
    if (this.finQueued) return;
    this.finQueued = true;
    let tail = this.unsent < this.items.length ? this.items[this.items.length - 1]! : null;
    if (tail === null) this.push((tail = new Segment(this.end, new Uint8Array(0), 0)));
    tail.flags |= FIN;
    this.end++;
  }

  /** Cut a segment so that it has `length` bytes, and queue the rest right behind it. */
  split(s: Segment, length: number): void {
    const i = this.items.indexOf(s, this.head);
    const rest = new Segment(s.seq + length, s.data.subarray(length), s.data.length - length);
    rest.flags = s.flags & FIN;
    s.flags &= ~FIN;
    s.data = s.data.subarray(0, length);
    s.buffer = s.data;
    s.used = length;
    rest.sentAt = s.sentAt;
    rest.transmissions = s.transmissions;
    rest.sacked = s.sacked;
    rest.lost = s.lost;
    rest.resent = s.resent;
    rest.delivered = s.delivered;
    rest.deliveredAt = s.deliveredAt;
    this.items.splice(i + 1, 0, rest);
    if (i < this.unsent) this.unsent++;
  }

  /** Put the segment after number `i` into that one. Both were sent before. */
  join(i: number): void {
    const s = this.sentAt(i);
    const [next] = this.items.splice(this.head + i + 1, 1);
    this.unsent--;
    if (next!.data.length > 0) {
      const data = new Uint8Array(s.data.length + next!.data.length);
      data.set(s.data);
      data.set(next!.data, s.data.length);
      s.data = s.buffer = data;
      s.used = data.length;
    }
    s.flags |= next!.flags;
  }

  /** Everything below `ack` arrived. Calls `gone` for each segment that is finished. */
  acknowledge(ack: number, gone: (s: Segment) => void): void {
    while (this.head < this.unsent) {
      const s = this.items[this.head]!;
      if (s.end > ack) {
        // Part of a big segment arrived.
        const n = Math.min(ack - s.seq, s.data.length);
        if (n > 0) {
          s.data = s.data.subarray(n);
          s.seq += n;
        }
        break;
      }
      this.items[this.head++] = undefined as never;
      gone(s);
    }
    this.una = ack;
    if (this.head > 64 && this.head * 2 > this.items.length) {
      this.items = this.items.slice(this.head);
      this.unsent -= this.head;
      this.head = 0;
    }
  }
  clear(): void {
    this.items = [];
    this.head = this.unsent = 0;
    this.una = this.end;
  }
}

interface Chunk {
  seq: number;
  data: Uint8Array;
}
interface Early extends Chunk {
  end: number;
  /** Higher for later arrivals. */
  order: number;
}

export class ReceiveQueue {
  private chunks: Chunk[] = [];
  private head = 0;
  /** Buffer of our own behind the last chunk, into which small pieces are collected. */
  private spare: Uint8Array | null = null;
  private spareUsed = 0;
  /** Next byte expected from the network, and next byte for the program. */
  next = 0;
  copied = 0;
  private early: Early[] = [];
  private order = 0;
  earlyBytes = 0;
  /** Where the stream stops, -1 as long as we do not know, and when we got to know. */
  endAt = -1;
  private endOrder = 0;
  /** The stream has ended. The FIN takes a sequence number but is no data. */
  ended = false;
  /** Someone read up to the end. Until then, `ss` counts the FIN as well. */
  endSeen = false;

  start(at: number): void {
    this.next = this.copied = at;
  }
  finish(): void {
    this.ended = true;
    this.next++;
    this.early = [];
    this.earlyBytes = 0;
  }
  get unread(): number {
    return this.next - this.copied - (this.ended ? 1 : 0);
  }
  /** The queue as `ss` and /proc/net/tcp show it. */
  get shown(): number {
    return this.unread + (this.ended && !this.endSeen ? 1 : 0);
  }
  get hasEarly(): boolean {
    return this.early.length > 0 || this.endAt > this.next;
  }

  /** Data that starts exactly at `next`. */
  append(data: Uint8Array): void {
    const n = data.length;
    if (n === 0) return;
    if (n < 1024) {
      // Many small pieces would cost more in bookkeeping than in bytes.
      if (this.spare !== null && this.spareUsed + n <= this.spare.length && this.chunks.length > this.head) {
        const last = this.chunks[this.chunks.length - 1]!;
        this.spare.set(data, this.spareUsed);
        this.spareUsed += n;
        last.data = this.spare.subarray(this.spareUsed - last.data.length - n, this.spareUsed);
        this.next += n;
        return;
      }
      if (this.chunks.length > this.head) {
        this.spare = new Uint8Array(4096);
        this.spare.set(data);
        this.spareUsed = n;
        data = this.spare.subarray(0, n);
      } else this.spare = null;
    } else this.spare = null;
    this.chunks.push({ seq: this.next, data });
    this.next += n;
  }

  /** Data that is ahead of its turn. Returns the range that was there already, or null. */
  insertEarly(seq: number, data: Uint8Array): [number, number] | null {
    let end = seq + data.length;
    const order = ++this.order;
    let duplicate: [number, number] | null = null;
    let i = this.early.findIndex((e) => e.end > seq);
    if (i < 0) i = this.early.length;
    while (seq < end) {
      const e = this.early[i];
      if (!e || e.seq >= end) {
        this.early.splice(i, 0, { seq, end, data, order });
        this.earlyBytes += end - seq;
        break;
      }
      if (e.seq > seq) {
        const n = e.seq - seq;
        this.early.splice(i, 0, { seq, end: e.seq, data: data.subarray(0, n), order });
        this.earlyBytes += n;
        i++;
        seq += n;
        data = data.subarray(n);
      }
      // The part that both cover.
      const stop = Math.min(end, e.end);
      duplicate = duplicate ? [duplicate[0], stop] : [seq, stop];
      e.order = order;
      data = data.subarray(stop - seq);
      seq = stop;
      i++;
      end = seq + data.length;
    }
    return duplicate;
  }

  endsAt(seq: number): void {
    this.endAt = seq;
    this.endOrder = ++this.order;
  }

  /** Early data whose turn has come. Returns the range that arrived twice, or null. */
  catchUp(): [number, number] | null {
    let twice: [number, number] | null = null;
    while (this.early.length > 0 && this.early[0]!.seq <= this.next) {
      const e = this.early.shift()!;
      this.earlyBytes -= e.end - e.seq;
      if (e.seq < this.next) twice = [twice ? twice[0] : e.seq, Math.min(e.end, this.next)];
      if (e.end > this.next) this.append(e.data.subarray(this.next - e.seq));
    }
    return twice;
  }

  /** The ranges to report, the most recent one first, RFC 2018 section 4. */
  blocks(max: number): number[] {
    const ranges: { from: number; to: number; order: number }[] = [];
    const add = (from: number, to: number, order: number): void => {
      const last = ranges.at(-1);
      if (last && last.to === from) {
        last.to = to;
        last.order = Math.max(last.order, order);
      } else ranges.push({ from, to, order });
    };
    for (const e of this.early) add(e.seq, e.end, e.order);
    if (this.endAt > this.next) add(this.endAt, this.endAt + 1, this.endOrder);
    ranges.sort((a, b) => b.order - a.order);
    return ranges.slice(0, max).flatMap((r) => [r.from, r.to]);
  }

  /** Copy out up to `max` bytes, starting `skip` bytes after the read position. Does not move it. */
  peek(to: IoBuf, skip: number, max: number): number {
    let done = 0;
    const from = this.copied + skip;
    for (let i = this.head; i < this.chunks.length && done < max; i++) {
      const c = this.chunks[i]!;
      const at = from + done - c.seq;
      if (at >= c.data.length) continue;
      const n = Math.min(c.data.length - at, max - done);
      const put = to.put(at === 0 && n === c.data.length ? c.data : c.data.subarray(at, at + n));
      done += put;
      if (put < n) break;
    }
    return done;
  }
  /** The program is done with the next n bytes. */
  consume(n: number): void {
    this.copied += n;
    while (this.head < this.chunks.length) {
      const c = this.chunks[this.head]!;
      if (c.seq + c.data.length > this.copied) break;
      this.chunks[this.head++] = undefined as never;
    }
    if (this.head === this.chunks.length) {
      this.chunks.length = 0;
      this.head = 0;
      this.spare = null;
    } else if (this.head > 64 && this.head * 2 > this.chunks.length) {
      this.chunks = this.chunks.slice(this.head);
      this.head = 0;
    }
  }
  /** The next chunk as it is, for users inside the kernel. */
  front(): Uint8Array | null {
    const c = this.chunks[this.head];
    return c ? c.data.subarray(this.copied - c.seq) : null;
  }
  byteAt(seq: number): number {
    for (let i = this.head; i < this.chunks.length; i++) {
      const c = this.chunks[i]!;
      if (seq < c.seq + c.data.length) return c.data[seq - c.seq]!;
    }
    return 0;
  }
  clear(): void {
    this.chunks = [];
    this.head = 0;
    this.early = [];
    this.earlyBytes = 0;
    this.copied = this.next - (this.ended ? 1 : 0);
    this.spare = null;
  }
}
