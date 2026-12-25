/**
 * Classic BPF, the filter language of tcpdump(8) and SO_ATTACH_FILTER. From
 * "The BSD Packet Filter" (McCanne and Jacobson, 1993) and socket(7).
 */
import { EINVAL, fail } from '../kernel/errno.ts';

interface Instruction {
  code: number;
  jt: number;
  jf: number;
  k: number;
}

// Loads from these offsets ask for facts about the packet that are not in its bytes.
const ANCILLARY = 0xfffff000;
const NET_OFFSET = 0xfff00000;
const LINK_OFFSET = 0xffe00000;

export interface FilterContext {
  data: Uint8Array;
  /** Original length, when `data` was shortened. */
  length: number;
  /** The packet from its first header on. `data` is the end of it: a UDP socket sees no IP header there. */
  whole?: Uint8Array;
  /** Where the headers of the network and of the link are, and what TCP or UDP carry. Counted from the start of `data`, so often below 0. */
  net?: number;
  link?: number;
  payload?: number;
  protocol?: number;
  kind?: number;
  ifindex?: number;
  hatype?: number;
  mark?: number;
  vlan?: number;
  vlanType?: number;
}

const MAX_LENGTH = 4096;
const SCRATCH = 16;

export class ClassicFilter {
  private readonly program: Instruction[];
  /** As the program gave it, for SO_GET_FILTER and `ss`. */
  readonly raw: Uint8Array;

  constructor(raw: Uint8Array) {
    const n = raw.length / 8;
    if (n < 1 || n > MAX_LENGTH) fail(EINVAL);
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    this.raw = raw;
    this.program = [];
    for (let i = 0; i < n; i++) {
      this.program.push({ code: dv.getUint16(i * 8, true), jt: raw[i * 8 + 2]!, jf: raw[i * 8 + 3]!, k: dv.getUint32(i * 8 + 4, true) });
    }
    this.check();
  }

  /** Jumps only go forward and stay inside, and every path ends with a return. */
  private check(): void {
    const n = this.program.length;
    for (const [i, { code, jt, jf, k }] of this.program.entries()) {
      switch (code & 7) {
        case 0:
        case 1: {
          const mode = code & 0xe0;
          if (![0x00, 0x20, 0x40, 0x60, 0x80, 0xa0].includes(mode)) fail(EINVAL);
          if (mode === 0x60 && k >= SCRATCH) fail(EINVAL);
          if ((code & 7) === 1 && (mode === 0x40 || mode === 0x20)) fail(EINVAL);
          break;
        }
        case 2:
        case 3:
          if (code > 3 || k >= SCRATCH) fail(EINVAL);
          break;
        case 4: {
          const op = code & 0xf0;
          if (op > 0xa0) fail(EINVAL);
          if ((op === 0x30 || op === 0x90) && !(code & 8) && k === 0) fail(EINVAL);
          if ((op === 0x60 || op === 0x70) && !(code & 8) && k >= 32) fail(EINVAL);
          break;
        }
        case 5: {
          const op = code & 0xf0;
          if (op > 0x40) fail(EINVAL);
          if (op === 0 ? k >= n - i - 1 : jt >= n - i - 1 || jf >= n - i - 1) fail(EINVAL);
          break;
        }
        case 6:
          if (![0x06, 0x16].includes(code)) fail(EINVAL);
          break;
        case 7:
          if (code !== 0x07 && code !== 0x87) fail(EINVAL);
          break;
      }
    }
    if ((this.program[n - 1]!.code & 7) !== 6) fail(EINVAL);
  }

  /** How many bytes of the packet to keep. 0 drops it. */
  run(c: FilterContext): number {
    const { program } = this;
    const m = new Uint32Array(SCRATCH);
    let a = 0;
    let x = 0;
    for (let pc = 0; pc < program.length; pc++) {
      const { code, jt, jf, k } = program[pc]!;
      switch (code & 7) {
        case 0: {
          const mode = code & 0xe0;
          if (mode === 0x00) a = k;
          else if (mode === 0x60) a = m[k]!;
          else if (mode === 0x80) a = c.length >>> 0;
          else {
            const at = mode === 0x40 ? x + k : k;
            const v = load(c, at > 0xffffffff ? at - 0x100000000 : at, code & 0x18);
            if (v < 0) return 0;
            a = v;
          }
          break;
        }
        case 1: {
          const mode = code & 0xe0;
          if (mode === 0x00) x = k;
          else if (mode === 0x60) x = m[k]!;
          else if (mode === 0x80) x = c.length >>> 0;
          else {
            const v = load(c, k, 0x10);
            if (v < 0) return 0;
            x = (v & 15) * 4;
          }
          break;
        }
        case 2:
          m[k] = a;
          break;
        case 3:
          m[k] = x;
          break;
        case 4: {
          const v = code & 8 ? x : k;
          switch (code & 0xf0) {
            case 0x00: a = (a + v) >>> 0; break;
            case 0x10: a = (a - v) >>> 0; break;
            case 0x20: a = Math.imul(a, v) >>> 0; break;
            case 0x30:
              if (v === 0) return 0;
              a = Math.floor(a / v);
              break;
            case 0x40: a = (a | v) >>> 0; break;
            case 0x50: a = (a & v) >>> 0; break;
            case 0x60: a = v > 31 ? 0 : (a << v) >>> 0; break;
            case 0x70: a = v > 31 ? 0 : a >>> v; break;
            case 0x80: a = -a >>> 0; break;
            case 0x90:
              if (v === 0) return 0;
              a %= v;
              break;
            case 0xa0: a = (a ^ v) >>> 0; break;
          }
          break;
        }
        case 5: {
          const v = code & 8 ? x : k;
          let yes: boolean;
          switch (code & 0xf0) {
            case 0x00:
              pc += k;
              continue;
            case 0x10: yes = a === v; break;
            case 0x20: yes = a > v; break;
            case 0x30: yes = a >= v; break;
            default: yes = (a & v) !== 0;
          }
          pc += yes ? jt : jf;
          break;
        }
        case 6:
          return code & 0x10 ? a : k;
        case 7:
          if (code === 0x07) x = a;
          else a = x;
          break;
      }
    }
    return 0;
  }
}

function load(c: FilterContext, at: number, size: number): number {
  let b = c.data;
  if (at >= ANCILLARY) return ancillary(c, at - ANCILLARY);
  if (at >= NET_OFFSET) at = at - NET_OFFSET + (c.net ?? 0);
  else if (at >= LINK_OFFSET) {
    if (c.link === undefined) return -1;
    at += c.link - LINK_OFFSET;
  }
  if (at < 0) {
    if (!c.whole) return -1;
    at += c.whole.length - b.length;
    b = c.whole;
    if (at < 0) return -1;
  }
  if (size === 0x10) return at < b.length ? b[at]! : -1;
  if (size === 0x08) return at + 2 <= b.length ? (b[at]! << 8) | b[at + 1]! : -1;
  return at + 4 <= b.length ? ((b[at]! << 24) | (b[at + 1]! << 16) | (b[at + 2]! << 8) | b[at + 3]!) >>> 0 : -1;
}

function ancillary(c: FilterContext, what: number): number {
  switch (what) {
    case 0: return c.protocol ?? 0;
    case 4: return c.kind ?? 0;
    case 8: return c.ifindex ?? -1;
    case 20: return c.mark ?? 0;
    case 24: return 0;
    case 28: return c.hatype ?? -1;
    case 32: return 0;
    case 36: return 0;
    case 44: return c.vlan !== undefined && c.vlan >= 0 ? c.vlan : 0;
    case 48: return c.vlan !== undefined && c.vlan >= 0 ? 1 : 0;
    case 52: return c.payload ?? 0;
    case 56: return Math.floor(Math.random() * 2 ** 32);
    case 60: return c.vlan !== undefined && c.vlan >= 0 ? (c.vlanType ?? 0) : 0;
    default: return -1;
  }
}
