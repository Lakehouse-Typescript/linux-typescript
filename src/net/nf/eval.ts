/** What the expressions of a rule work with: registers, the packet, and a verdict. */
import type { NetDevice } from '../device.ts';
import type { Writer } from '../netlink/attributes.ts';
import type { Packet } from '../packet.ts';
import type { Socket } from '../socket.ts';
import { HOOK_OUT, HOOK_POST, NFPROTO_IPV4, NFPROTO_IPV6 } from './hooks.ts';
import type { Chain, Table } from './ruleset.ts';

export const DROP = 0;
export const ACCEPT = 1;
export const STOLEN = 2;
export const QUEUE = 3;
export const CONTINUE = -1;
export const BREAK = -2;
export const JUMP = -3;
export const GOTO = -4;
export const RETURN = -5;

export interface Verdict {
  code: number;
  chain: Chain | null;
}

/** 16 registers of 4 bytes, or 4 of 16 bytes in the same place. */
export const REGISTER_BYTES = 64;

export class Eval {
  readonly regs = new Uint8Array(REGISTER_BYTES);
  readonly words = new DataView(this.regs.buffer);
  /** CONTINUE goes on with the next expression, BREAK with the next rule, the rest leaves the chain. */
  code = CONTINUE;
  chain: Chain | null = null;
  /** Whether `nft monitor trace` saw the packet itself in this base chain. */
  traced = false;
  p: Packet;
  readonly hook: number;
  /** What kind of packet it is: IPv4, IPv6, ARP, bridge or netdev. */
  readonly family: number;
  readonly input: NetDevice | null;
  readonly output: NetDevice | null;
  /** Ports of a bridge that the packet goes between. */
  physIn: NetDevice | null = null;
  physOut: NetDevice | null = null;
  /** Monotonic nanoseconds. */
  readonly now: number;

  constructor(p: Packet, hook: number, family: number, input: NetDevice | null, output: NetDevice | null, now: number) {
    this.p = p;
    this.hook = hook;
    this.family = family;
    this.input = input;
    this.output = output;
    this.now = now;
  }
  /** Bytes in a layer, or false when the packet ends before. */
  has(at: number, length: number): boolean {
    const { p } = this;
    if (at < 0) return false;
    if (at + length > p.end) {
      if (p.tail === null) return false;
      p.flatten();
      return at + length <= p.end;
    }
    return true;
  }
}

/** Where a chain is used from, to check that an expression makes sense there. */
export interface Place {
  table: Table;
  type: string;
  hook: number;
}

export interface Expression {
  readonly name: string;
  run(e: Eval): void;
  /** Write the attributes that made it. */
  describe(w: Writer): void;
  /** It became part of a rule or set, or left it. Both may happen several times when changes are taken back. */
  attach?(): void;
  detach?(): void;
  /** Throws when a packet at this place cannot have what the expression needs. */
  check?(at: Place): void;
  /** Chains it can jump to. */
  targets?(): Iterable<Chain>;
  /** A fresh one with the same settings, for every element of a set. */
  copy?(): Expression;
  /** Set counters back, for the _RESET requests. */
  reset?(): void;
}

export const isIp = (family: number): boolean => family === NFPROTO_IPV4 || family === NFPROTO_IPV6;
/** Whose packet this is. Only known on the way out. */
export const sender = (e: Eval): Socket | null => (isIp(e.family) && (e.hook === HOOK_OUT || e.hook === HOOK_POST) && !e.p.sock?.ownerless ? e.p.sock : null);
