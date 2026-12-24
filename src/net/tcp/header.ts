/** The TCP header and its options: RFC 9293 3.1 and 3.2, RFC 7323, RFC 2018. */
import { get16, get32, put16, put32 } from '../checksum.ts';

export const FIN = 0x01;
export const SYN = 0x02;
export const RST = 0x04;
export const PSH = 0x08;
export const ACK = 0x10;
export const URG = 0x20;
export const ECE = 0x40;
export const CWR = 0x80;

const OPT_END = 0;
const OPT_NOP = 1;
const OPT_MSS = 2;
const OPT_WSCALE = 3;
const OPT_SACK_OK = 4;
const OPT_SACK = 5;
const OPT_TIMESTAMP = 8;
const OPT_FASTOPEN = 34;

/** A received header. There is only one, because segments are handled one after the other. */
export class Header {
  sport = 0;
  dport = 0;
  seq = 0;
  ack = 0;
  flags = 0;
  window = 0;
  urgent = 0;
  /** Bytes of header including options. */
  size = 0;
  // Options.
  mss = 0;
  wscale = -1;
  sackOk = false;
  hasTime = false;
  time = 0;
  echo = 0;
  /** Pairs of left and right edge. */
  readonly sacks: number[] = [];
  /** Fast open cookie, empty for a request, null without the option. */
  cookie: Uint8Array | null = null;

  /** Returns false for a header that makes no sense. */
  read(b: Uint8Array, at: number, end: number): boolean {
    this.sport = get16(b, at);
    this.dport = get16(b, at + 2);
    this.seq = get32(b, at + 4);
    this.ack = get32(b, at + 8);
    this.size = (b[at + 12]! >> 4) * 4;
    this.flags = b[at + 13]!;
    this.window = get16(b, at + 14);
    this.urgent = get16(b, at + 18);
    this.mss = 0;
    this.wscale = -1;
    this.sackOk = false;
    this.hasTime = false;
    this.sacks.length = 0;
    this.cookie = null;
    if (this.size < 20 || at + this.size > end) return false;
    if (this.size === 20) return true;
    // By far the most common layout.
    if (this.size === 32 && get32(b, at + 20) === 0x0101080a) {
      this.hasTime = true;
      this.time = get32(b, at + 24);
      this.echo = get32(b, at + 28);
      return true;
    }
    this.readOptions(b, at + 20, at + this.size);
    return true;
  }

  private readOptions(b: Uint8Array, at: number, end: number): void {
    while (at < end) {
      const kind = b[at]!;
      if (kind === OPT_END) return;
      if (kind === OPT_NOP) {
        at++;
        continue;
      }
      const n = b[at + 1]!;
      if (at + 1 >= end || n < 2 || at + n > end) return;
      if (kind === OPT_MSS && n === 4) this.mss = get16(b, at + 2);
      else if (kind === OPT_WSCALE && n === 3) this.wscale = Math.min(b[at + 2]!, 14);
      else if (kind === OPT_SACK_OK && n === 2) this.sackOk = true;
      else if (kind === OPT_TIMESTAMP && n === 10) {
        this.hasTime = true;
        this.time = get32(b, at + 2);
        this.echo = get32(b, at + 6);
      } else if (kind === OPT_SACK && n >= 10 && (n - 2) % 8 === 0) {
        for (let i = at + 2; i < at + n; i += 4) this.sacks.push(get32(b, i));
      } else if (kind === OPT_FASTOPEN) this.cookie = b.slice(at + 2, at + n);
      at += n;
    }
  }
}

export interface SynOptions {
  mss: number;
  /** -1 to leave it out. */
  wscale: number;
  sackOk: boolean;
  hasTime: boolean;
  time: number;
  echo: number;
}

/** Options of a SYN, in the order that wastes no padding. Returns the length. */
export function writeSynOptions(b: Uint8Array, at: number, o: SynOptions): number {
  const start = at;
  b[at] = OPT_MSS;
  b[at + 1] = 4;
  put16(b, at + 2, o.mss);
  at += 4;
  if (o.hasTime) {
    if (o.sackOk) {
      b[at] = OPT_SACK_OK;
      b[at + 1] = 2;
    } else b[at] = b[at + 1] = OPT_NOP;
    b[at + 2] = OPT_TIMESTAMP;
    b[at + 3] = 10;
    put32(b, at + 4, o.time);
    put32(b, at + 8, o.echo);
    at += 12;
  } else if (o.sackOk) {
    b[at] = b[at + 1] = OPT_NOP;
    b[at + 2] = OPT_SACK_OK;
    b[at + 3] = 2;
    at += 4;
  }
  if (o.wscale >= 0) {
    b[at] = OPT_NOP;
    b[at + 1] = OPT_WSCALE;
    b[at + 2] = 3;
    b[at + 3] = o.wscale;
    at += 4;
  }
  return at - start;
}

export function writeTime(b: Uint8Array, at: number, time: number, echo: number): void {
  put32(b, at, 0x0101080a);
  put32(b, at + 4, time);
  put32(b, at + 8, echo);
}

/** `edges`: pairs of sequence numbers. */
export function writeSacks(b: Uint8Array, at: number, edges: readonly number[]): void {
  b[at] = b[at + 1] = OPT_NOP;
  b[at + 2] = OPT_SACK;
  b[at + 3] = 2 + edges.length * 4;
  edges.forEach((e, i) => put32(b, at + 4 + i * 4, e >>> 0));
}
