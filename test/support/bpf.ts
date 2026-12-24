/** An assembler for BPF, RFC 9669, and the layouts of bpf(2). */
import { Puppet } from './puppet.ts';

type Code = number[];
const OPS = { add: 0, sub: 1, mul: 2, div: 3, or: 4, and: 5, lsh: 6, rsh: 7, neg: 8, mod: 9, xor: 10, mov: 11, arsh: 12 } as const;
const JUMPS = { ja: 0, jeq: 1, jgt: 2, jge: 3, jset: 4, jne: 5, jsgt: 6, jsge: 7, jlt: 10, jle: 11, jslt: 12, jsle: 13 } as const;
const SIZES = { 1: 0x10, 2: 0x08, 4: 0, 8: 0x18 } as const;
type Size = keyof typeof SIZES;

export const insn = (op: number, dst = 0, src = 0, off = 0, imm = 0): Code => {
  const v = new DataView(new ArrayBuffer(8));
  v.setUint8(0, op);
  v.setUint8(1, dst | (src << 4));
  v.setInt16(2, off, true);
  v.setInt32(4, imm, true);
  return [...new Uint8Array(v.buffer)];
};
/** With a constant. `w` is 32 or 64. */
export const alu = (op: keyof typeof OPS, dst: number, imm: number, w = 64): Code => insn((OPS[op] << 4) | (w === 64 ? 7 : 4), dst, 0, 0, imm);
/** With a register. */
export const alur = (op: keyof typeof OPS, dst: number, src: number, w = 64): Code => insn((OPS[op] << 4) | 8 | (w === 64 ? 7 : 4), dst, src);
export const mov = (dst: number, imm: number): Code => alu('mov', dst, imm);
export const movr = (dst: number, src: number): Code => alur('mov', dst, src);
export const jump = (op: keyof typeof JUMPS, off: number, dst = 0, imm = 0): Code => insn((JUMPS[op] << 4) | 5, dst, 0, off, imm);
export const load = (size: Size, dst: number, src: number, off = 0): Code => insn(0x61 | SIZES[size], dst, src, off);
export const store = (size: Size, dst: number, src: number, off = 0): Code => insn(0x63 | SIZES[size], dst, src, off);
export const put = (size: Size, dst: number, imm: number, off = 0): Code => insn(0x62 | SIZES[size], dst, 0, off, imm);
export const atomic = (size: Size, op: number, dst: number, src: number, off = 0): Code => insn(0xc3 | SIZES[size], dst, src, off, op);
export const map = (dst: number, fd: number): Code => [...insn(0x18, dst, 1, 0, fd), ...insn(0)];
export const helper = (n: number): Code => insn(0x85, 0, 0, 0, n);
export const call = (off: number): Code => insn(0x85, 0, 1, 0, off);
export const exit = insn(0x95);

const BPF = 280;
/** Attributes: numbers and strings of bytes at their offsets. */
export type Fields = [at: number, value: number | bigint, bytes: 4 | 8][];

export class BpfCalls {
  readonly puppet: Puppet;
  constructor(puppet: Puppet) {
    this.puppet = puppet;
  }
  /** The attributes are the last of the buffers. */
  async call(command: number, fields: Fields, buffers: Uint8Array[] = [], text?: { at: number; value: string }): Promise<{ result: number; attributes: DataView }> {
    const v = new DataView(new ArrayBuffer(168));
    for (const [at, value, bytes] of fields) {
      if (bytes === 4) v.setInt32(at, Number(value), true);
      else v.setBigInt64(at, BigInt(value), true);
    }
    const bytes = new Uint8Array(v.buffer);
    if (text) bytes.set(new TextEncoder().encode(text.value), text.at);
    const result = await this.puppet.call(BPF, [command, bytes, bytes.length], buffers);
    return { result, attributes: v };
  }
  async createMap(type: number, key: number, value: number, entries: number, flags = 0): Promise<number> {
    return (await this.call(0, [[0, type, 4], [4, key, 4], [8, value, 4], [12, entries, 4], [16, flags, 4]])).result;
  }
  /** What the checker says last, when it refuses the program. */
  async load(code: Code, type = 1, place = 0): Promise<{ result: number; why: string }> {
    const log = new Uint8Array(32768);
    const bytes = code.length === 0 ? new Uint8Array(8) : Uint8Array.from(code);
    const { result } = await this.call(5, [[0, type, 4], [4, code.length / 8, 4], [8, Puppet.at(0), 8], [16, Puppet.at(1), 8], [24, 1, 4], [28, log.length, 4], [32, Puppet.at(2), 8], [68, place, 4]], [bytes, new TextEncoder().encode('GPL\0'), log]);
    const lines = new TextDecoder().decode(log.subarray(0, log.indexOf(0))).split('\n').filter((l) => l !== '' && !l.startsWith('processed '));
    return { result, why: result < 0 ? (lines.at(-1) ?? '') : '' };
  }
  /** Runs a program with a packet, returns what the program returned. */
  async run(fd: number, packet: Uint8Array): Promise<number> {
    const { result, attributes } = await this.call(10, [[0, fd, 4], [8, packet.length, 4], [16, Puppet.at(0), 8]], [packet]);
    return result < 0 ? result : attributes.getUint32(4, true);
  }
  async element(command: 1 | 2 | 3 | 4, fd: number, key: Uint8Array, value = new Uint8Array(0), flags = 0): Promise<number> {
    return (await this.call(command, [[0, fd, 4], [8, Puppet.at(0), 8], [16, command === 3 ? 0 : Puppet.at(1), 8], [24, flags, 8]], [key, value])).result;
  }
  /** cmd 8 attaches to a control group, 9 detaches. */
  async attach(group: number, program: number, flags = 0, replaced = 0, place = 6): Promise<number> {
    return (await this.call(8, [[0, group, 4], [4, program, 4], [8, place, 4], [12, flags, 4], [16, replaced, 4]])).result;
  }
  async detach(group: number, program: number, place = 6): Promise<number> {
    return (await this.call(9, [[0, group, 4], [4, program, 4], [8, place, 4]])).result;
  }
  async pin(fd: number, path: string): Promise<number> {
    return (await this.call(6, [[0, Puppet.at(0), 8], [8, fd, 4]], [new TextEncoder().encode(`${path}\0`)])).result;
  }
  async get(path: string, flags = 0): Promise<number> {
    return (await this.call(7, [[0, Puppet.at(0), 8], [12, flags, 4]], [new TextEncoder().encode(`${path}\0`)])).result;
  }
}
