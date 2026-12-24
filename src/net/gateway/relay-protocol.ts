/**
 * How a browser reaches the network: it has no sockets of its own, so it sends
 * its wishes over one WebSocket to a relay (src/host/net-relay.ts). Each binary
 * message is an operation, a channel number and what belongs to it. All numbers
 * are big-endian.
 *
 *   op u8, channel u32, rest
 *
 * The browser picks channel numbers below 2^31, the relay those above. Data of
 * a connection may only be sent as long as the receiver granted credit, because
 * a WebSocket has no brakes per channel.
 */
import { fromBytes, toBytes } from '../../lib/bytes.ts';

export const OP = {
  /** Open a TCP connection: port u16, address. Answered with OPENED or CLOSED. */
  CONNECT: 1,
  OPENED: 2,
  /** Bytes of a connection. */
  DATA: 3,
  /** Nothing more to send. */
  END: 4,
  /** The receiver took n bytes: n u32. */
  CREDIT: 5,
  /** Give up. */
  ABORT: 6,
  /** The channel is gone: errno u16. */
  CLOSED: 7,
  /** Open a UDP port: 1 for IPv6. */
  UDP: 8,
  /** Port u16, length of the address u8, address, data. In both directions. */
  DATAGRAM: 9,
  /** A question as JSON: {name, type}. */
  RESOLVE: 10,
  /** The answer: {records} or {code}. */
  RESOLVED: 11,
  /** Wait for connections (0) or datagrams (1): kind u8, port u16, address. Answered with LISTENING or CLOSED. */
  LISTEN: 12,
  /** The real port u16. */
  LISTENING: 13,
  /** Somebody connected to a listener: new channel u32, port u16, address. */
  ACCEPTED: 14,
  /** A datagram could not be sent, or nobody took it: errno u16, port u16, address. */
  UNDELIVERED: 15,
} as const;

/** Bytes of a connection that may be under way without having been taken. */
export const WINDOW = 1 << 20;
/** WebSocket subprotocol, which also carries the version. */
export const PROTOCOL = 'linux-ts-net.1';

export class Frame {
  readonly bytes: Uint8Array;
  private readonly dv: DataView;
  private at = 5;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  }
  get op(): number {
    return this.bytes[0]!;
  }
  get channel(): number {
    return this.dv.getUint32(1);
  }
  u8(): number {
    return this.dv.getUint8(this.at++);
  }
  u16(): number {
    this.at += 2;
    return this.dv.getUint16(this.at - 2);
  }
  u32(): number {
    this.at += 4;
    return this.dv.getUint32(this.at - 4);
  }
  text(length = this.bytes.length - this.at): string {
    this.at += length;
    return fromBytes(this.bytes, this.at - length, this.at);
  }
  rest(): Uint8Array {
    return this.bytes.subarray(this.at);
  }
}

/** Numbers are given with their size in bytes, text and data go in as they are. */
export function frame(op: number, channel: number, ...parts: ([size: 1 | 2 | 4, value: number] | string | Uint8Array)[]): Uint8Array {
  const pieces = parts.map((p) => {
    if (typeof p === 'string') return toBytes(p);
    if (p instanceof Uint8Array) return p;
    const [size, value] = p;
    const b = new Uint8Array(size);
    for (let i = 0; i < size; i++) b[i] = value >>> ((size - 1 - i) * 8);
    return b;
  });
  const b = new Uint8Array(5 + pieces.reduce((n, p) => n + p.length, 0));
  new DataView(b.buffer).setUint32(1, channel);
  b[0] = op;
  let at = 5;
  for (const p of pieces) {
    b.set(p, at);
    at += p.length;
  }
  return b;
}
export const datagram = (channel: number, data: Uint8Array, address: string, port: number): Uint8Array =>
  frame(OP.DATAGRAM, channel, [2, port], [1, address.length], address, data);
/** Names may hold anything, JSON travels as UTF-8. */
export const json = (op: number, channel: number, value: unknown): Uint8Array => frame(op, channel, new TextEncoder().encode(JSON.stringify(value)));
export const readJson = (f: Frame): unknown => JSON.parse(new TextDecoder().decode(f.rest()));

/** Counts what may be sent and what was taken. */
export class Credit {
  private available = WINDOW;
  private taken = 0;
  private queue: Uint8Array[] = [];
  private readonly send: (data: Uint8Array) => void;

  constructor(send: (data: Uint8Array) => void) {
    this.send = send;
  }
  /** Sends as much as is allowed and keeps the rest. Returns whether more is welcome. */
  write(data: Uint8Array): boolean {
    this.queue.push(data);
    this.pump();
    return this.queue.length === 0 && this.available > 0;
  }
  /** The other end took n bytes. */
  grant(n: number): void {
    this.available += n;
    this.pump();
  }
  private pump(): void {
    while (this.queue.length > 0 && this.available > 0) {
      const next = this.queue[0]!;
      const n = Math.min(next.length, this.available, 65536);
      this.send(next.subarray(0, n));
      this.available -= n;
      if (n === next.length) this.queue.shift();
      else this.queue[0] = next.subarray(n);
    }
  }
  get empty(): boolean {
    return this.queue.length === 0;
  }
  /** We took n bytes. Returns how much to grant, in portions. */
  took(n: number): number {
    this.taken += n;
    if (this.taken < WINDOW / 4) return 0;
    const all = this.taken;
    this.taken = 0;
    return all;
  }
}
