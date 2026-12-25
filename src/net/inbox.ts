/** The receive queue of a socket that keeps the borders of its messages. */
import type { TaskContext } from '../kernel/context.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import { POLLIN, POLLRDNORM } from '../kernel/wait.ts';
import { MSG_PEEK, MSG_TRUNC } from './constants.ts';
import type { Message, Socket } from './socket.ts';

export interface Item<T> {
  what: T;
  data: Uint8Array;
  charge: number;
  /** Somebody has peeked at it. */
  seen: boolean;
}

/** Whether a program that is `offset` bytes further with peeking is done with a message. An empty one counts once. */
export function passed(item: { data: Uint8Array; seen: boolean }, offset: number): boolean {
  return offset >= item.data.length && (offset > 0 || item.seen) && (item.data.length > 0 || item.seen);
}

export class Inbox<T> {
  private items: Item<T>[] = [];
  private head = 0;
  /** Memory in use, counted against SO_RCVBUF. */
  charge = 0;
  private readonly socket: Socket;
  /** Fill in the address and control data for a message that was read. */
  private readonly describe: (what: T, m: Message) => void;
  /** Called after a message left the queue. */
  onTaken: ((item: Item<T>, lost: boolean) => void) | null = null;
  /** MSG_TRUNC does not tell how long the message was. */
  hidesLength = false;
  /** Reading returns 0 instead of waiting. */
  ended = false;

  constructor(socket: Socket, describe: (what: T, m: Message) => void) {
    this.socket = socket;
    this.describe = describe;
  }
  get length(): number {
    return this.items.length - this.head;
  }
  peek(): Item<T> | undefined {
    return this.items[this.head];
  }
  *[Symbol.iterator](): Generator<Item<T>> {
    for (let i = this.head; i < this.items.length; i++) yield this.items[i]!;
  }

  /** Returns false and counts a drop when the buffer is full. */
  push(what: T, data: Uint8Array, charge: number): boolean {
    if (this.charge + charge > this.socket.receiveBuffer && this.length > 0) {
      this.socket.drops++;
      return false;
    }
    this.force(what, data, charge);
    return true;
  }
  /** Same without a limit. */
  force(what: T, data: Uint8Array, charge: number): void {
    this.items.push({ what, data, charge, seen: false });
    this.charge += charge;
    this.socket.incoming.wake(POLLIN | POLLRDNORM);
  }
  shift(lost = false): Item<T> {
    const item = this.items[this.head]!;
    this.items[this.head++] = undefined as never;
    if (this.head > 64 && this.head * 2 > this.items.length) {
      this.items = this.items.slice(this.head);
      this.head = 0;
    }
    this.charge -= item.charge;
    this.onTaken?.(item, lost);
    return item;
  }
  clear(): Item<T>[] {
    const rest = this.items.slice(this.head);
    this.items = [];
    this.head = 0;
    this.charge = 0;
    return rest;
  }

  /** The common part of recvmsg. */
  receive(task: TaskContext, m: Message): Maybe<number> {
    return this.attempt(m) ?? this.wait(task, m);
  }
  private attempt(m: Message): number | null {
    const s = this.socket;
    if (s.pendingError !== 0) return -s.takeError();
    if (this.length > 0) {
      const n = this.take(m);
      if (n !== null) return n;
    }
    // A read that does not want to wait hears nothing about the end.
    return this.ended && !m.nonBlocking ? 0 : null;
  }
  private *wait(task: TaskContext, m: Message): Blocking<number> {
    const s = this.socket;
    const deadline = s.readDeadline(m.nonBlocking);
    let e = 0;
    for (;;) {
      const n = this.attempt(m);
      if (n !== null) return n;
      if (e < 0) return e;
      e = yield* s.pause(task, s.incoming, deadline, true);
    }
  }

  /** Null when a program that peeks step by step has seen everything. */
  private take(m: Message): number | null {
    const peek = (m.flags & MSG_PEEK) !== 0;
    const s = this.socket;
    let at = this.head;
    let skip = 0;
    if (peek && s.peekOffset >= 0) {
      skip = s.peekOffset;
      for (let i; (i = this.items[at]) !== undefined && passed(i, skip); at++) skip -= i.data.length;
    }
    const item = this.items[at];
    if (item === undefined) return null;
    const data = skip > 0 ? item.data.subarray(skip) : item.data;
    const room = m.data.left;
    let n = Math.min(room, data.length);
    try {
      if (n > 0) n = m.data.put(n === data.length ? data : data.subarray(0, n));
    } catch (e) {
      // A message whose reader has a bad address is lost, as on a real system.
      if (!peek) this.shift(true);
      throw e;
    }
    if (n < data.length) m.result |= MSG_TRUNC;
    this.describe(item.what, m);
    if (!peek) {
      if (s.peekOffset > 0) s.peekOffset = Math.max(0, s.peekOffset - n);
      this.shift();
    } else {
      item.seen = true;
      if (s.peekOffset >= 0) s.peekOffset += n;
    }
    return m.flags & MSG_TRUNC && !this.hidesLength ? data.length : n;
  }
}
