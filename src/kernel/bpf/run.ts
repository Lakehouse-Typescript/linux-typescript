/** Runs BPF programs that the checker let through. */
import type { Cgroup } from '../cgroup.ts';
import type { KernelServices } from '../services.ts';
import { Errno } from '../errno.ts';
import type { Task } from '../task.ts';
import type { Helper } from './helpers.ts';
import {
  ADD, ALU, ALU64, AND, ARSH, ATOMIC, CALL, CALL_LOCAL, CMPXCHG, compare, compute, DIV, END, EXIT, FETCH, FRAME, FROM_REG, IND, JA, JMP, JMP32, JSET, LD, LD_IMM64, LDX, LOAD_ACQ, LSH, MEMSX,
  MOD, MOV, MUL, NEG, OR, reverses, RSH, sizeOf, ST, STACK_SIZE, STORE_REL, STX, SUB, swap, XCHG, XOR,
} from './instructions.ts';
import type { Code } from './instructions.ts';
import type { BpfMap, RingMap } from './maps.ts';
import { FIRST_REGION, readBytes, writeBytes } from './memory.ts';
import type { Region } from './memory.ts';
import type { Program } from './programs.ts';

const CONTEXT = 1;
const STACK = 2;
const HANDLES = 3;
const MOST_FRAMES = 8;
const MOST_TAIL_CALLS = 33;

/** Memory that only one program uses while it runs. */
class Plain implements Region {
  readonly number: number;
  view: DataView;
  constructor(number: number, bytes: Uint8Array) {
    this.number = number;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  get size(): number {
    return this.view.byteLength;
  }
  find(off: number, size: number): number {
    return off < 0 || off + size > this.view.byteLength ? -1 : off;
  }
}

/** Bytes of a packet, and where in them its parts begin. */
export interface Packet {
  bytes: Uint8Array;
  /** What the socket is given. Headers it does not see are in front of it. */
  data: number;
  network: number;
  /** -1 without one. */
  link: number;
}
/** What the program gets to see. */
export interface Input {
  context: Uint8Array;
  packet?: Packet;
  /** The socket that sends the packet or gets it. */
  socket?: { readonly cookie: number; readonly uid: number; readonly group: Cgroup };
}
/** Where maps are found by number, and their values. */
export interface Library {
  readonly kernel: KernelServices;
  mapAt(id: number): BpfMap | undefined;
  mapOfRegion(number: number): BpfMap | undefined;
}

const NOTHING = new Uint8Array(0);
const NO_PACKET: Packet = { bytes: NOTHING, data: 0, network: 0, link: -1 };
/** Offsets from here on count from the network header or the link header, see "Linux Socket Filtering" in the kernel's documentation. */
const FROM_NETWORK = -0x100000;
const FROM_LINK = -0x200000;

export class Machine {
  /** Registers, as 64-bit numbers and as halves. The host is little-endian, like the programs. */
  readonly r = new BigUint64Array(11);
  private readonly half = new Uint32Array(this.r.buffer);
  readonly kernel: KernelServices;
  private readonly library: Library;
  private readonly stack = new Plain(STACK, new Uint8Array(STACK_SIZE * MOST_FRAMES));
  private context = new Plain(CONTEXT, NOTHING);
  private packet = NO_PACKET;
  socket: Input['socket'];
  /** On whose behalf, if there is somebody. */
  task: Task | null = null;
  private next: Program | null = null;
  private region: Region = this.stack;
  busy = false;

  constructor(library: Library) {
    this.library = library;
    this.kernel = library.kernel;
  }

  // ---- for helpers

  word(n: number): number {
    return this.half[n * 2]!;
  }
  map(n: number): BpfMap {
    return this.library.mapAt(this.word(n))!;
  }
  ringOf(region: number): RingMap | null {
    return (this.library.mapOfRegion(region) as RingMap | undefined) ?? null;
  }
  address(region: number, off: number): bigint {
    return (BigInt(region) << 32n) | BigInt(off);
  }
  place(n: number): { region: Region; off: number } {
    return { region: this.regionAt(this.half[n * 2 + 1]!), off: this.half[n * 2]! };
  }
  read(n: number, size: number): Uint8Array {
    if (size === 0) return NOTHING;
    const { region, off } = this.place(n);
    return readBytes(region, off, size);
  }
  write(n: number, bytes: Uint8Array): void {
    const { region, off } = this.place(n);
    this.put(region, off, bytes);
  }
  put(region: Region, off: number, bytes: Uint8Array): void {
    writeBytes(region, off, bytes);
  }
  goOnWith(p: Program): void {
    this.next = p;
  }

  // ---- memory

  private regionAt(number: number): Region {
    if (this.region.number === number) return this.region;
    const found = number === STACK ? this.stack : number === CONTEXT ? this.context : number >= FIRST_REGION ? this.library.mapOfRegion(number)?.region : undefined;
    if (!found) throw new RangeError(`bpf: no memory at ${number}`);
    return (this.region = found);
  }
  private load(dst: number, base: number, off: number, size: number, signed: boolean): void {
    const region = this.regionAt(this.half[base * 2 + 1]!);
    const from = this.half[base * 2]! + off;
    let at = region.find(from, size);
    let { view } = region;
    if (at < 0) {
      const bytes = readBytes(region, from, size);
      view = new DataView(bytes.buffer);
      at = 0;
    }
    const { half } = this;
    if (size === 8) {
      const high = view.getUint32(at + 4, true);
      half[dst * 2] = view.getUint32(at, true);
      half[dst * 2 + 1] = high;
      return;
    }
    const v = size === 4 ? view.getInt32(at, true) : size === 2 ? (signed ? view.getInt16(at, true) : view.getUint16(at, true)) : signed ? view.getInt8(at) : view.getUint8(at);
    half[dst * 2] = v;
    half[dst * 2 + 1] = signed && v < 0 ? -1 : 0;
  }
  private store(base: number, off: number, size: number, low: number, high: number): void {
    const region = this.regionAt(this.half[base * 2 + 1]!);
    const to = this.half[base * 2]! + off;
    let at = region.find(to, size);
    const apart = at < 0;
    const view = apart ? new DataView(new ArrayBuffer(8)) : region.view;
    if (apart) at = 0;
    if (size === 8) {
      view.setUint32(at, low, true);
      view.setUint32(at + 4, high, true);
    } else if (size === 4) view.setUint32(at, low, true);
    else if (size === 2) view.setUint16(at, low, true);
    else view.setUint8(at, low);
    if (apart) writeBytes(region, to, new Uint8Array(view.buffer, 0, size));
  }
  private atomic(imm: number, dst: number, src: number, off: number, size: number): void {
    const { r, half } = this;
    if (imm === LOAD_ACQ) return this.load(dst, src, off, size, false);
    if (imm === STORE_REL) return this.store(dst, off, size, half[src * 2]!, half[src * 2 + 1]!);
    const bits = size === 8 ? 64 : 32;
    const value = BigInt.asUintN(bits, r[src]!);
    const expected = BigInt.asUintN(bits, r[0]!);
    const keep = r[0]!;
    this.load(0, dst, off, size, false);
    const old = r[0]!;
    r[0] = imm === XCHG ? value : imm === CMPXCHG ? (old === expected ? value : old) : compute((imm & ~FETCH) >> 4, old, value, bits, 0);
    const [low, high] = [half[0]!, half[1]!];
    r[0] = keep;
    this.store(dst, off, size, low, high);
    if (imm === CMPXCHG) r[0] = old;
    else if (imm & FETCH) r[src] = old;
  }

  /** Where `size` bytes are that a program counts from `start`, or -1. */
  inPacket(start: 'data' | 'network' | 'link', at: number, size: number): number {
    const { bytes, [start]: from } = this.packet;
    return from < 0 && start === 'link' ? -1 : from + at + size > bytes.length ? -1 : from + at;
  }
  packetBytes(from: number, size: number): Uint8Array {
    return this.packet.bytes.subarray(from, from + size);
  }

  // ---- the program

  /** The result is the lower half of register 0. */
  run(program: Program, input: Input, task: Task | null): number {
    this.context = new Plain(CONTEXT, input.context);
    this.packet = input.packet ?? NO_PACKET;
    this.socket = input.socket;
    this.task = task;
    this.next = null;
    this.region = this.stack;
    this.busy = true;
    try {
      this.r.fill(0n);
      this.r[1] = this.address(CONTEXT, 0);
      this.go(program.code, program.helpers);
      return this.half[0]!;
    } catch (e) {
      if (!(e instanceof RangeError)) throw e;
      // Not possible for a program that was checked. Should it happen, nothing outside was touched.
      this.kernel.log(3, `bpf: program ${program.id} ended: ${e.message}`);
      return 0;
    } finally {
      this.busy = false;
      this.packet = NO_PACKET;
      this.socket = undefined;
      this.task = null;
    }
  }

  private frame(depth: number): void {
    new Uint8Array(this.stack.view.buffer).fill(0, depth * STACK_SIZE, (depth + 1) * STACK_SIZE);
    this.half[FRAME * 2] = (depth + 1) * STACK_SIZE;
    this.half[FRAME * 2 + 1] = STACK;
  }

  private go(code: Code, helpers: ReadonlyMap<number, Helper>): void {
    const { r, half } = this;
    const callers: { code: Code; helpers: ReadonlyMap<number, Helper>; pc: number; kept: BigUint64Array }[] = [];
    let tailCalls = 0;
    this.frame(0);
    for (let pc = 0; ; ) {
      const op = code.op[pc]!;
      const dst = code.dst[pc]!;
      const src = code.src[pc]!;
      const imm = code.imm[pc]!;
      const high = op >> 4;
      switch (op & 7) {
        case ALU: {
          if (high === END) r[dst] = swap(r[dst]!, imm, reverses(op));
          else {
            half[dst * 2] = this.alu32(high, half[dst * 2]!, op & FROM_REG ? half[src * 2]! : imm, code.off[pc]!);
            half[dst * 2 + 1] = 0;
          }
          break;
        }
        case ALU64: {
          if (high === MOV && code.off[pc] === 0) {
            if (op & FROM_REG) r[dst] = r[src]!;
            else {
              half[dst * 2] = imm;
              half[dst * 2 + 1] = imm >> 31;
            }
          } else if (high === END) r[dst] = swap(r[dst]!, imm, true);
          else {
            const b = op & FROM_REG ? r[src]! : BigInt.asUintN(64, BigInt(imm));
            if (high === ADD) r[dst] = r[dst]! + b;
            else r[dst] = compute(high, r[dst]!, b, 64, code.off[pc]!);
          }
          break;
        }
        case LD:
          if (op === LD_IMM64) {
            this.constant(code, pc, dst, src, imm);
            pc += 2;
            continue;
          }
          {
            const k = (op >> 5 === IND ? half[src * 2]! + imm : imm) | 0;
            const size = sizeOf(op);
            const at = k >= 0 ? this.inPacket('data', k, size)
              : k >= FROM_NETWORK ? this.inPacket('network', k - FROM_NETWORK, size)
              : k >= FROM_LINK ? this.inPacket('link', k - FROM_LINK, size)
              : -1;
            if (at < 0) {
              r[0] = 0n;
              return;
            }
            let v = 0;
            for (const b of this.packetBytes(at, size)) v = v * 256 + b;
            half[0] = v;
            half[1] = 0;
          }
          break;
        case LDX:
          this.load(dst, src, code.off[pc]!, sizeOf(op), op >> 5 === MEMSX);
          break;
        case ST:
          this.store(dst, code.off[pc]!, sizeOf(op), imm, imm >> 31);
          break;
        case STX:
          if (op >> 5 === ATOMIC) this.atomic(imm, dst, src, code.off[pc]!, sizeOf(op));
          else this.store(dst, code.off[pc]!, sizeOf(op), half[src * 2]!, half[src * 2 + 1]!);
          break;
        case JMP:
          if (high === JA) {
            pc += code.off[pc]!;
            break;
          }
          if (high === EXIT) {
            const caller = callers.pop();
            if (!caller) return;
            ({ code, helpers, pc } = caller);
            r.set(caller.kept, 6);
            continue;
          }
          if (high === CALL) {
            if (src === CALL_LOCAL) {
              callers.push({ code, helpers, pc: pc + 1, kept: r.slice(6, 11) });
              this.frame(callers.length);
              pc += imm;
              break;
            }
            this.help(helpers.get(imm)!);
            const next = this.next as Program | null;
            if (next) {
              this.next = null;
              if (tailCalls++ < MOST_TAIL_CALLS) {
                ({ code, helpers } = next);
                pc = 0;
                continue;
              }
            }
            break;
          }
          if (high === JSET ? this.anyBit(dst, op & FROM_REG ? src : -1, imm) : compare(high, r[dst]!, op & FROM_REG ? r[src]! : BigInt.asUintN(64, BigInt(imm)), 64)) pc += code.off[pc]!;
          break;
        case JMP32:
          if (high === JA) pc += imm;
          else if (compare(high, BigInt(half[dst * 2]!), BigInt(op & FROM_REG ? half[src * 2]! : imm >>> 0), 32)) pc += code.off[pc]!;
          break;
      }
      pc++;
    }
  }
  private constant(code: Code, pc: number, dst: number, src: number, imm: number): void {
    // A map is known by its number, a value by where it is.
    this.half[dst * 2] = imm;
    this.half[dst * 2 + 1] = src === 0 ? code.imm[pc + 1]! : src === 1 ? HANDLES : code.imm[pc + 1]!;
  }
  private anyBit(dst: number, src: number, imm: number): boolean {
    const { half } = this;
    if (src >= 0) return (half[dst * 2]! & half[src * 2]!) !== 0 || (half[dst * 2 + 1]! & half[src * 2 + 1]!) !== 0;
    return (half[dst * 2]! & imm) !== 0 || (imm < 0 && half[dst * 2 + 1] !== 0);
  }
  private help(h: Helper): void {
    let out: bigint | number;
    try {
      out = h.run(this);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      out = -e.errno;
    }
    if (h.returns !== 'nothing') this.r[0] = typeof out === 'number' ? BigInt(Math.floor(out)) : out;
  }

  private alu32(op: number, a: number, b: number, off: number): number {
    switch (op) {
      case ADD:
        return a + b;
      case SUB:
        return a - b;
      case MUL:
        return Math.imul(a, b);
      case OR:
        return a | b;
      case AND:
        return a & b;
      case XOR:
        return a ^ b;
      case LSH:
        return a << b;
      case RSH:
        return a >>> b;
      case ARSH:
        return a >> b;
      case NEG:
        return -a;
      case MOV:
        return off === 0 ? b : off === 8 ? (b << 24) >> 24 : (b << 16) >> 16;
      case DIV:
        b >>>= 0;
        return b === 0 ? 0 : off ? (a | 0) / (b | 0) : a / b;
      case MOD:
        b >>>= 0;
        return b === 0 ? a : off ? (a | 0) % (b | 0) : a % b;
      default:
        throw new Error(`no arithmetic ${op}`);
    }
  }
}
