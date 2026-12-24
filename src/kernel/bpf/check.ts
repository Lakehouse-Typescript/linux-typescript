/**
 * Decides whether a BPF program may run: it ends, it only touches memory it was
 * given, and it never uses what it did not set. The rules are those of the
 * "eBPF verifier" and "BPF design Q&A" documents, and the messages are the ones
 * that a real system writes into the log. How the checking works is its own.
 *
 * Every path is walked with what is known about each register and each piece of
 * the stack. Where paths meet, what was known there is remembered. A path that
 * comes along with nothing new stops, because what follows was looked at
 * already. One that comes back to where it was itself, with nothing changed,
 * would go round for ever.
 */
import { E2BIG, EACCES, EINVAL } from '../errno.ts';
import type { Arg, Helper } from './helpers.ts';
import {
  ABS, ADD, ALU, ALU64, AND, ATOMIC, CALL, CALL_LOCAL, CMPXCHG, compute, describe, END, EXIT, FETCH, FRAME, FROM_REG, FUNCTION, IND, JA, JEQ, JMP, JMP32, JNE, LD, LD_IMM64, LDX,
  LOAD_ACQ, malformed, MEM, MEMSX, MOV, NEG, OR, signOf, sizeOf, ST, STACK_SIZE, STORE_REL, STX, SUB, swap, reverses, XCHG, XOR,
} from './instructions.ts';
import type { Code } from './instructions.ts';
import { ArrayMap, BLOOM_FILTER, PROG_ARRAY, QUEUE, RDONLY_PROG, RINGBUF, STACK, WRONLY_PROG } from './maps.ts';
import type { BpfMap } from './maps.ts';
import type { ProgramType } from './programs.ts';
import { arithmetic, assume, Num } from './ranges.ts';

/** Steps in all paths together. */
const MOST_STEPS = 1000000;
const MOST_FRAMES = 8;
/** Pointers stay closer than this to where they started. */
const FAR = 1 << 29;
/** States that are remembered per instruction before it gets picky. */
const REMEMBERED = 64;

export class Rejected extends Error {
  readonly errno: number;
  constructor(errno: number, message: string) {
    super(message);
    this.errno = errno;
  }
}
const reject = (errno: number, message: string): never => {
  throw new Rejected(errno, message);
};

type Kind = 'scalar' | 'ctx' | 'fp' | 'map_ptr' | 'map_value' | 'ringbuf_mem';

/** What a register holds. Never changed, only replaced. */
interface Reg {
  readonly kind: Kind;
  /** The number, or what was added to a pointer besides `off`. */
  readonly num: Num;
  readonly off: number;
  readonly map: BpfMap | null;
  /** Bytes of a record. */
  readonly size: number;
  /** Whose stack. */
  readonly frame: number;
  readonly orNull: boolean;
  /** Copies share this number: what turns out about one holds for the others. 0 for none. */
  readonly id: number;
}
const scalar = (num: Num, id = 0): Reg => ({ kind: 'scalar', num, off: 0, map: null, size: 0, frame: 0, orNull: false, id });
const pointer = (kind: Kind, more: Partial<Reg> = {}): Reg => ({ ...scalar(Num.zero), kind, ...more });
const UNKNOWN = scalar(Num.any);
const isPointer = (r: Reg): boolean => r.kind !== 'scalar';
const nameOf = (r: Reg): string => r.kind + (r.orNull ? '_or_null' : '');

/** Eight bytes of a stack. One bit for each byte that was written, and for each that was written with 0. */
interface Slot {
  readonly set: number;
  readonly zero: number;
  /** A register that was stored here as a whole, from byte `at` on. */
  readonly kept: Reg | null;
  readonly at: number;
  readonly size: number;
}
const EMPTY: Slot = { set: 0, zero: 0, kept: null, at: 0, size: 0 };

interface Frame {
  readonly regs: (Reg | null)[];
  /** From the top down: 0 is fp-8. */
  readonly stack: Slot[];
  /** Where the caller goes on. */
  readonly back: number;
}
class State {
  readonly frames: Frame[];
  /** Records that have to be given back, by id, and where they were taken. */
  readonly owed: Map<number, number>;
  constructor(frames: Frame[], owed: Map<number, number>) {
    this.frames = frames;
    this.owed = owed;
  }
  copy(): State {
    return new State(this.frames.map((f) => ({ regs: f.regs.slice(), stack: f.stack.slice(), back: f.back })), new Map(this.owed));
  }
  get top(): Frame {
    return this.frames[this.frames.length - 1]!;
  }
  /** Replace every copy of the registers that `pick` is true for. */
  replace(pick: (r: Reg) => boolean, by: (r: Reg) => Reg | null): void {
    for (const { regs, stack } of this.frames) {
      for (let i = 0; i < FRAME; i++) {
        const r = regs[i];
        if (r && pick(r)) regs[i] = by(r);
      }
      for (let i = 0; i < stack.length; i++) {
        const s = stack[i];
        if (s?.kept && pick(s.kept)) stack[i] = { ...s, kept: by(s.kept) };
      }
    }
  }
}

interface Remembered {
  readonly state: State;
  /** Paths that wait at positions from here on belong to this state. */
  readonly waiting: number;
  done: boolean;
}

/** Lines for the log. Drops what cannot be shown any more, the end counts. */
class Log {
  private readonly lines: string[] = [];
  private gone = 0;
  size = 0;
  /** The most that there was at any time. */
  peak = 0;
  private readonly limit: number;
  constructor(limit: number) {
    this.limit = limit;
  }
  add(line: string): void {
    this.lines.push(line);
    this.size += line.length + 1;
    this.peak = Math.max(this.peak, this.size);
    if (this.lines.length > 20000 && this.size > 4 * this.limit) this.gone += this.lines.splice(0, 10000).length;
  }
  get mark(): [number, number] {
    return [this.gone + this.lines.length, this.size];
  }
  rewind([lines, size]: readonly [number, number]): void {
    this.lines.length = Math.max(0, lines - this.gone);
    this.gone = Math.min(this.gone, lines);
    this.size = size;
  }
  toString(): string {
    return this.lines.map((l) => `${l}\n`).join('');
  }
}

export interface MapUse {
  map: BpfMap;
  offset: number | null;
}
export interface CheckRequest {
  code: Code;
  type: ProgramType;
  /** Map behind a load of a 64-bit constant, and the offset of a value in it. Null for plain numbers. */
  resolve: (pc: number) => MapUse | null;
  helper: (id: number) => Helper | string;
  /** Addresses must not become visible, and nothing unset may be read. */
  strict: boolean;
  aligned: boolean;
  logLevel: number;
  logSize: number;
}
export interface CheckResult {
  /** 0 or an errno. */
  errno: number;
  log: string;
  /** Bytes of the log when it was longest. */
  logSize: number;
  steps: number;
  /** The most that it returns, where there is a limit. */
  most: bigint;
}

export function check(request: CheckRequest): CheckResult {
  const checker = new Checker(request);
  let errno = 0;
  try {
    checker.run();
  } catch (e) {
    if (!(e instanceof Rejected)) throw e;
    errno = e.errno;
    if (request.logLevel & 7) for (const line of e.message.split('\n')) checker.log.add(line);
  }
  const { log, steps } = checker;
  if (request.logLevel) {
    if (request.logLevel & 4) log.add(`stack depth ${checker.depths.join('+') || '0'}`);
    log.add(`processed ${steps} insns (limit ${MOST_STEPS}) max_states_per_insn ${checker.mostPerPlace} total_states ${checker.kept} peak_states ${checker.kept} mark_read 0`);
  }
  return { errno, log: log.toString(), logSize: log.peak, steps, most: checker.most };
}

class Checker {
  private readonly code: Code;
  private readonly q: CheckRequest;
  readonly log: Log;
  steps = 0;
  most = 0n;
  kept = 0;
  mostPerPlace = 0;
  /** First instruction of each function. */
  private functions: number[] = [0];
  /** Bytes of stack that each function uses. */
  depths: number[] = [];
  /** Which registers are read later, one bit each. */
  private live = new Uint16Array(0);
  /** Places that more than one path can reach. */
  private joins = new Uint8Array(0);
  private lastId = 0;
  private readonly maps = new Map<number, MapUse>();

  private readonly seen = new Map<number, Remembered[]>();
  private readonly visits = new Map<number, number>();
  private readonly waiting: { state: State; pc: number; from: number; mark: [number, number] }[] = [];
  /** Remembered states that are not done, the newest last. */
  private readonly open: Remembered[] = [];
  private state = new State([], new Map());
  private pc = 0;

  constructor(q: CheckRequest) {
    this.q = q;
    this.code = q.code;
    this.log = new Log(q.logSize);
  }

  run(): void {
    this.shape();
    this.liveness();
    const regs: (Reg | null)[] = new Array<Reg | null>(11).fill(null);
    regs[1] = pointer('ctx');
    regs[FRAME] = pointer('fp');
    this.state = new State([{ regs, stack: [], back: -1 }], new Map());
    if (this.q.logLevel & 3) this.log.add('0: R1=ctx() R10=fp0');
    this.pc = 0;
    for (;;) {
      this.path();
      const next = this.waiting.pop();
      if (!next) break;
      while (this.open.length > 0 && this.open[this.open.length - 1]!.waiting > this.waiting.length) this.open.pop()!.done = true;
      this.state = next.state;
      this.pc = next.pc;
      if (!(this.q.logLevel & 2)) this.log.rewind(next.mark);
      else this.log.add(`\nfrom ${next.from} to ${next.pc}: ${this.showAll()}`);
    }
    // Only the way to an error is of interest.
    if (!(this.q.logLevel & 2)) this.log.rewind([0, 0]);
    this.stackUse();
  }

  // -------------------------------------------------------------------------
  // The program as a whole
  // -------------------------------------------------------------------------

  /** Functions, jumps, whether everything can be reached, and then each instruction by itself. */
  private shape(): void {
    const { code } = this;
    const n = code.length;
    const starts = new Set([0]);
    for (let i = 0; i < n; i += code.width(i)) {
      if (!code.isLocalCall(i)) continue;
      const to = i + 1 + code.imm[i]!;
      if (to < 0 || to >= n) reject(EINVAL, 'call to invalid destination');
      starts.add(to);
    }
    this.functions = [...starts].sort((a, b) => a - b);
    this.joins = new Uint8Array(n);
    for (const [k, start] of this.functions.entries()) {
      const end = this.functions[k + 1] ?? n;
      for (let i = start; i < end; i += code.width(i)) {
        const to = this.jumpOf(i);
        if (to !== null) {
          if (to < start || to >= end) reject(EINVAL, `jump out of range from insn ${i} to ${to}`);
          this.joins[to] = 1;
        }
        const op = code.op[i]!;
        const last = i + code.width(i) >= end;
        if (last && op !== (JMP | (EXIT << 4)) && op !== (JMP | (JA << 4)) && op !== (JMP32 | (JA << 4))) reject(EINVAL, 'last insn is not an exit or jmp');
      }
    }
    this.demandAllReached();
    for (let i = 0; i < n; i += code.width(i)) {
      const wrong = malformed(code, i);
      if (wrong) reject(EINVAL, wrong);
      const use = code.op[i] === LD_IMM64 ? this.q.resolve(i) : null;
      if (use) this.maps.set(i, use);
    }
  }
  private demandAllReached(): void {
    const { code } = this;
    const reached = new Uint8Array(code.length);
    const todo = [0];
    while (todo.length > 0) {
      const i = todo.pop()!;
      if (reached[i]) continue;
      reached[i] = 1;
      todo.push(...this.following(i));
      if (code.isLocalCall(i)) todo.push(i + 1 + code.imm[i]!);
    }
    for (let i = 0; i < code.length; i += code.width(i)) {
      if (!reached[i]) reject(EINVAL, `unreachable insn ${i}`);
      if (code.width(i) === 2 && reached[i + 1]) reject(EINVAL, `jump into the middle of ldimm64 insn ${i}`);
    }
  }
  /** Where a jump goes, null for other instructions. */
  private jumpOf(i: number): number | null {
    const op = this.code.op[i]!;
    const kind = op & 7;
    const high = op >> 4;
    return (kind === JMP || kind === JMP32) && high !== CALL && high !== EXIT ? this.code.target(i) : null;
  }
  /** What can come after an instruction in the same function. */
  private following(i: number): number[] {
    const op = this.code.op[i]!;
    if (op === (JMP | (EXIT << 4))) return [];
    const to = this.jumpOf(i);
    const next = i + this.code.width(i);
    return to === null ? [next] : op >> 4 === JA ? [to] : [next, to];
  }

  /** What each instruction reads and sets. */
  private effects(i: number): [reads: number, sets: number] {
    const { code } = this;
    const op = code.op[i]!;
    const dst = 1 << code.dst[i]!;
    const src = 1 << code.src[i]!;
    const high = op >> 4;
    switch (op & 7) {
      case ALU:
      case ALU64:
        return [(high === MOV ? 0 : dst) | (op & FROM_REG && high !== END ? src : 0), dst];
      case JMP:
      case JMP32:
        if (high === JA) return [0, 0];
        if (high === EXIT) return [1, 0];
        if (high === CALL) return [0b111110, 0b111111];
        return [dst | (op & FROM_REG ? src : 0), 0];
      case LD:
        return op === LD_IMM64 ? [0, dst] : [(1 << 6) | (op >> 5 === IND ? src : 0), 0b111111];
      case LDX:
        return [src, dst];
      case ST:
        return [dst, 0];
      default: {
        const imm = code.imm[i]!;
        if (op >> 5 === ATOMIC) {
          if (imm === LOAD_ACQ) return [src, dst];
          if (imm === CMPXCHG) return [dst | src | 1, 1];
          if (imm & FETCH) return [dst | src, src];
        }
        return [dst | src, 0];
      }
    }
  }
  private liveness(): void {
    const n = this.code.length;
    const live = new Uint16Array(n);
    const before: number[][] = Array.from({ length: n }, () => []);
    for (let i = 0; i < n; i += this.code.width(i)) for (const j of this.following(i)) before[j]!.push(i);
    const todo = Array.from({ length: n }, (_, i) => i);
    const queued = new Uint8Array(n).fill(1);
    while (todo.length > 0) {
      const i = todo.pop()!;
      queued[i] = 0;
      if (i > 0 && this.code.op[i - 1] === LD_IMM64) continue;
      let after = 0;
      for (const j of this.following(i)) after |= live[j]!;
      const [reads, sets] = this.effects(i);
      const now = reads | (after & ~sets);
      if (now === live[i]) continue;
      live[i] = now;
      for (const j of before[i]!) {
        if (queued[j]) continue;
        queued[j] = 1;
        todo.push(j);
      }
    }
    this.live = live;
  }

  private functionAt(pc: number): number {
    let k = this.functions.length - 1;
    while (this.functions[k]! > pc) k--;
    return k;
  }
  private noteDepth(frame: number, bytes: number): void {
    // Which function a frame belongs to follows from where it is, or where it will go on.
    const at = frame === this.state.frames.length - 1 ? this.pc : this.state.frames[frame + 1]!.back - 1;
    const k = this.functionAt(at);
    this.depths[k] = Math.max(this.depths[k] ?? 0, bytes);
  }
  /** All frames of a chain of calls share the space. */
  private stackUse(): void {
    for (let k = 0; k < this.functions.length; k++) this.depths[k] ??= 0;
    const deepest = (k: number, above: number, calls: number): void => {
      const total = above + Math.max(16, Math.ceil(this.depths[k]! / 16) * 16);
      if (total > STACK_SIZE) reject(EACCES, `combined stack size of ${calls} calls is ${total}. Too large`);
      const end = this.functions[k + 1] ?? this.code.length;
      for (let i = this.functions[k]!; i < end; i++) if (this.code.isLocalCall(i)) deepest(this.functionAt(i + 1 + this.code.imm[i]!), total, calls + 1);
    };
    if (this.functions.length > 1) deepest(0, 0, 1);
  }

  // -------------------------------------------------------------------------
  // One path
  // -------------------------------------------------------------------------

  private path(): void {
    const { code } = this;
    const talk = (this.q.logLevel & 3) !== 0;
    for (;;) {
      if (++this.steps > MOST_STEPS) reject(E2BIG, `BPF program is too large. Processed ${this.steps} insn`);
      const { pc } = this;
      if (this.joins[pc] && this.knownAlready()) return;
      const text = talk ? `${pc}: ${describe(code, pc, (id) => this.helperName(id))}` : '';
      const line = talk ? this.log.mark : null;
      if (talk) this.log.add(text);
      const goes = this.step(pc);
      if (talk) {
        const news = this.showChanges(pc);
        if (news) {
          this.log.rewind(line!);
          this.log.add(`${text.padEnd(37)} ; ${news}`);
        }
      }
      if (!goes) return;
    }
  }
  private helperName(id: number): string {
    const h = this.q.helper(id);
    return typeof h === 'string' ? 'unknown' : `bpf_${h.name}`;
  }

  // ---- registers

  private reg(n: number): Reg {
    return this.state.top.regs[n] ?? reject(EACCES, `R${n} !read_ok`);
  }
  private set(n: number, r: Reg): void {
    if (n === FRAME) reject(EACCES, 'frame pointer is read only');
    this.state.top.regs[n] = r;
  }
  private newId(): number {
    return ++this.lastId;
  }

  /** Does the current instruction, and moves on. False at the end of the path. */
  private step(pc: number): boolean {
    const { code } = this;
    const op = code.op[pc]!;
    const [dst, src, off, imm] = [code.dst[pc]!, code.src[pc]!, code.off[pc]!, code.imm[pc]!];
    const size = sizeOf(op);
    switch (op & 7) {
      case ALU:
      case ALU64:
        this.alu(op, dst, src, off, imm);
        break;
      case LD:
        if (op === LD_IMM64) {
          this.constant(pc, dst, src);
          this.pc = pc + 2;
          return true;
        }
        this.packet(op, src);
        break;
      case LDX: {
        const from = this.reg(src);
        if (dst === FRAME) reject(EACCES, 'frame pointer is read only');
        this.set(dst, this.load(src, from, off, size, op >> 5 === MEMSX));
        break;
      }
      case ST:
        this.store(dst, this.reg(dst), off, size, scalar(Num.of(imm)), -1);
        break;
      case STX: {
        if (op >> 5 === MEM) {
          const value = this.reg(src);
          this.store(dst, this.reg(dst), off, size, value, src);
        } else this.atomic(imm, dst, src, off, size);
        break;
      }
      default:
        return this.jump(pc, op, dst, src, imm);
    }
    this.pc = pc + 1;
    return true;
  }

  private constant(pc: number, dst: number, src: number): void {
    const found = this.maps.get(pc);
    if (!found) {
      if (src === FUNCTION) reject(EINVAL, 'missing btf func_info');
      if (src !== 0) reject(EINVAL, 'unrecognized bpf_ld_imm64 insn');
      this.set(dst, scalar(Num.of(this.code.constant(pc))));
    } else if (found.offset === null) this.set(dst, pointer('map_ptr', { map: found.map }));
    else this.set(dst, pointer('map_value', { map: found.map, off: found.offset }));
  }

  /** BPF_ABS and BPF_IND, the packet loads of classic BPF. */
  private packet(op: number, src: number): void {
    if (!this.q.type.packetLoads) reject(EINVAL, 'BPF_LD_[ABS|IND] instructions not allowed for this program type');
    if (this.reg(6).kind !== 'ctx') reject(EINVAL, 'at the time of BPF_LD_ABS|IND R6 != pointer to skb');
    if (op >> 5 !== ABS) {
      const index = this.reg(src);
      if (isPointer(index)) reject(EACCES, `R${src} type=${nameOf(index)} expected=scalar`);
    }
    // The program ends here when the packet is too short.
    this.demandNothingOwed('BPF_LD_[ABS|IND]');
    const { regs } = this.state.top;
    for (let i = 1; i <= 5; i++) regs[i] = null;
    regs[0] = scalar(Num.bytes(sizeOf(op)));
  }

  // -------------------------------------------------------------------------
  // Arithmetic
  // -------------------------------------------------------------------------

  private alu(op: number, dst: number, src: number, off: number, imm: number): void {
    const { strict } = this.q;
    const bits = (op & 7) === ALU64 ? 64 : 32;
    const high = op >> 4;
    if (high === END || high === NEG) {
      const a = this.reg(dst);
      if (isPointer(a) && strict) reject(EACCES, `R${dst} pointer arithmetic prohibited`);
      const { num } = isPointer(a) ? UNKNOWN : a;
      if (high === NEG) this.set(dst, scalar(arithmetic(NEG, num, Num.zero, bits, 0)));
      else this.set(dst, scalar(num.known ? Num.of(swap(num.value, imm, reverses(op))) : Num.bytes(imm / 8)));
      return;
    }
    const b = op & FROM_REG ? this.reg(src) : scalar(Num.of(imm));
    if (high === MOV) {
      if (dst === FRAME) reject(EACCES, 'frame pointer is read only');
      if (isPointer(b)) {
        if (bits === 64 && off === 0) return this.set(dst, b);
        if (strict) reject(EACCES, bits === 64 ? `R${src} sign-extension part of pointer` : `R${src} partial copy of pointer`);
        return this.set(dst, scalar(arithmetic(MOV, Num.any, Num.any, bits, off)));
      }
      const whole = off === 0 && (bits === 64 || b.num.max <= 0xffffffffn);
      if (whole && op & FROM_REG && !b.num.known) {
        const linked = b.id ? b : scalar(b.num, this.newId());
        this.state.top.regs[src] = linked;
        return this.set(dst, linked);
      }
      return this.set(dst, scalar(whole ? b.num : arithmetic(MOV, Num.any, b.num, bits, off)));
    }
    const a = this.reg(dst);
    if (!isPointer(a) && !isPointer(b)) return this.set(dst, scalar(this.sum(high, a.num, b.num, bits, off)));
    if (dst === FRAME) reject(EACCES, 'frame pointer is read only');
    if (isPointer(a) && isPointer(b)) {
      if (high === SUB && !strict && bits === 64) return this.set(dst, UNKNOWN);
      reject(EACCES, `R${dst} pointer ${signOf(high)} pointer prohibited`);
    }
    if (bits === 32) {
      if (high === SUB && !strict) return this.set(dst, scalar(Num.bytes(4)));
      reject(EACCES, `R${isPointer(a) ? dst : src} 32-bit pointer arithmetic prohibited`);
    }
    if (isPointer(a)) this.set(dst, this.moved(dst, a, b.num, high));
    else {
      if (high === SUB) reject(EACCES, `R${dst} tried to subtract pointer from scalar`);
      this.set(dst, this.moved(dst, b, a.num, high));
    }
  }
  private sum(op: number, a: Num, b: Num, bits: 32 | 64, off: number): Num {
    if (a.known && b.known) return Num.of(compute(op, BigInt.asUintN(bits, a.value), BigInt.asUintN(bits, b.value), bits, off));
    return arithmetic(op, a, b, bits, off);
  }

  /** A pointer with a number added or taken away. */
  private moved(n: number, p: Reg, by: Num, op: number): Reg {
    if (p.orNull) reject(EACCES, `R${n} pointer arithmetic on ${nameOf(p)} prohibited, null-check it first`);
    if (op === AND || op === OR || op === XOR) reject(EACCES, `R${n} bitwise operator ${signOf(op)} on pointer prohibited`);
    if (op !== ADD && op !== SUB) reject(EACCES, `R${n} pointer arithmetic with ${signOf(op)} operator prohibited`);
    if (p.kind === 'map_ptr') {
      if (by.isConstant(0n)) return p;
      reject(EACCES, `R${n} pointer arithmetic on ${p.kind} prohibited`);
    }
    const far = BigInt(FAR);
    if (by.known) {
      const v = by.least;
      if (v >= far || v <= -far) reject(EINVAL, `math between ${p.kind} pointer and ${v} is not allowed`);
    } else if (by.least === -(1n << 63n)) reject(EINVAL, `math between ${p.kind} pointer and register with unbounded min value is not allowed`);
    else if (by.least <= -far) reject(EINVAL, `value ${by.least} makes ${p.kind} pointer be out of bounds`);
    let out: Reg;
    if (by.known) out = { ...p, off: p.off + (op === ADD ? 1 : -1) * Number(by.least) };
    else out = { ...p, num: arithmetic(op, p.num, by, 64, 0), id: 0 };
    if (Math.abs(out.off) >= FAR) reject(EINVAL, `value ${out.off} makes ${p.kind} pointer be out of bounds`);
    if (this.q.strict) this.demandClose(n, out);
    return out;
  }
  /** Without the right to see addresses, pointers may not even be moved out of their memory. */
  private demandClose(n: number, p: Reg): void {
    if (p.kind === 'fp') {
      if (!p.num.known) reject(EACCES, `R${n} variable stack access prohibited for !root, var_off=${bitsOf(p.num)} off=${p.off}`);
      if (p.off > 0 || p.off < -STACK_SIZE) reject(EACCES, `R${n} stack pointer arithmetic goes out of range, prohibited for !root`);
    } else if (p.kind === 'map_value') {
      try {
        this.inBounds(n, p, 0, 1, p.map!.valueSize, 'map value, value_size');
      } catch (e) {
        if (e instanceof Rejected) reject(EACCES, `${e.message}\nR${n} pointer arithmetic of map value goes out of range, prohibited for !root`);
        throw e;
      }
    }
  }

  // -------------------------------------------------------------------------
  // Memory
  // -------------------------------------------------------------------------

  private inBounds(n: number, p: Reg, off: number, size: number, room: number, what: string): void {
    const at = p.off + off;
    const outside = (from: number, which: string): never =>
      reject(EACCES, `invalid access to ${what}=${room} off=${from} size=${size}\nR${n} ${which} value is outside of the allowed memory range`);
    const { least, max } = p.num;
    if (least < 0n && BigInt(at) + least < 0n) reject(EACCES, `R${n} min value is negative, either use unsigned index or do a if (index >=0) check.`);
    const low = at + Number(least);
    if (low < 0 || low + size > room) outside(low, 'min');
    if (max >= BigInt(FAR)) reject(EACCES, `R${n} unbounded memory access, make sure to bounds check any such access`);
    const top = at + Number(max);
    if (top + size > room) outside(top, 'max');
  }
  private demandAligned(p: Reg, off: number, size: number, what: string): void {
    const at = p.off + off;
    const varies = p.num.isConstant(0n) ? 0 : 2 ** p.num.twos % size;
    if (at % size !== 0 || varies !== 0) reject(EACCES, `misaligned ${what}access off ${p.num.known ? `${p.num.least}` : bitsOf(p.num)}+${p.off}+${off} size ${size}`);
  }

  /** Checks an access to anything but the stack and the context. */
  private demandAccess(n: number, p: Reg, off: number, size: number, write: boolean): void {
    if (p.orNull || (p.kind !== 'map_value' && p.kind !== 'ringbuf_mem')) reject(EACCES, `R${n} invalid mem access '${nameOf(p)}'`);
    if (p.kind === 'ringbuf_mem') this.inBounds(n, p, off, size, p.size, 'memory, mem_size');
    else {
      const map = p.map!;
      const barred = write ? RDONLY_PROG : WRONLY_PROG;
      if (map.spec.flags & barred) reject(EACCES, `${write ? 'write into' : 'read from'} map forbidden, value_size=${map.valueSize} off=${p.off + off} size=${size}`);
      this.inBounds(n, p, off, size, map.valueSize, 'map value, value_size');
    }
    if (this.q.aligned) this.demandAligned(p, off, size, 'value ');
  }
  private demandContext(n: number, p: Reg, off: number, size: number, write: boolean): void {
    if (!p.num.known) reject(EACCES, `variable ctx access var_off=${bitsOf(p.num)} disallowed`);
    if (p.off !== 0) reject(EACCES, `dereference of modified ctx ptr R${n} off=${p.off} disallowed`);
    if (!this.q.type.access(off, size, write)) reject(EACCES, `invalid bpf_context access off=${off} size=${size}`);
  }

  private load(n: number, p: Reg, off: number, size: number, signed: boolean): Reg {
    if (p.kind === 'fp') {
      const r = this.fromStack(n, p, off, size);
      return signed && !isPointer(r) ? scalar(arithmetic(MOV, Num.any, r.num, 64, size * 8)) : r;
    }
    if (p.kind === 'ctx') this.demandContext(n, p, off, size, false);
    else this.demandAccess(n, p, off, size, false);
    return scalar(Num.bytes(size, signed));
  }
  /** `from` is the register that the value came from, -1 for constants. */
  private store(n: number, p: Reg, off: number, size: number, value: Reg, from: number): void {
    if (p.kind === 'fp') return this.toStack(n, p, off, size, value);
    if (p.kind === 'ctx') {
      if (isPointer(value) && this.q.strict) reject(EACCES, `R${from} leaks addr into ctx`);
      this.demandContext(n, p, off, size, true);
      return;
    }
    if (isPointer(value) && this.q.strict && !p.orNull && isPointer(p)) reject(EACCES, `R${from} leaks addr into ${p.kind === 'map_value' ? 'map' : 'mem'}`);
    this.demandAccess(n, p, off, size, true);
  }

  private atomic(imm: number, dst: number, src: number, off: number, size: number): void {
    const { strict } = this.q;
    if (imm === LOAD_ACQ) {
      const from = this.reg(src);
      if (from.kind === 'ctx') reject(EACCES, `BPF_ATOMIC loads from R${src} ctx is not allowed`);
      return this.set(dst, this.load(src, from, off, size, false));
    }
    const p = this.reg(dst);
    const value = this.reg(src);
    if (p.kind === 'ctx') reject(EACCES, `BPF_ATOMIC stores into R${dst} ctx is not allowed`);
    if (imm === STORE_REL) return this.store(dst, p, off, size, value, src);
    if (isPointer(value) && strict) reject(EACCES, `R${src} leaks addr into mem`);
    if (imm === CMPXCHG && isPointer(this.reg(0)) && strict) reject(EACCES, 'R0 leaks addr into mem');
    if (p.kind === 'fp') this.demandAligned(p, off, size, 'stack ');
    const old = this.load(dst, p, off, size, false);
    this.store(dst, p, off, size, scalar(Num.bytes(size)), src);
    if (imm === CMPXCHG) this.set(0, isPointer(old) ? UNKNOWN : old);
    else if (imm & FETCH || imm === XCHG) this.set(src, isPointer(old) ? UNKNOWN : old);
  }

  // ---- the stack

  /** The bytes that an access may touch, counted from the frame pointer. */
  private onStack(n: number, p: Reg, off: number, size: number, write: boolean): [from: number, to: number] {
    const word = write ? 'write to' : 'read from';
    if (p.num.known) {
      const at = p.off + off;
      if (at >= 0 || at < -STACK_SIZE || at + size > 0) reject(at < 0 && at >= -STACK_SIZE ? EINVAL : EACCES, `invalid ${word} stack R${n} off=${at} size=${size}`);
      this.noteDepth(p.frame, -at);
      return [at, at + size];
    }
    const varOff = bitsOf(p.num);
    if (this.q.strict) reject(EACCES, `R${n} variable offset stack access prohibited for !root, var_off=${varOff}`);
    const [least, max] = [p.num.least, p.num.most];
    if (least <= -BigInt(FAR) || max >= BigInt(FAR)) reject(EACCES, `invalid unbounded variable-offset ${word} stack R${n}`);
    const [from, to] = [p.off + off + Number(least), p.off + off + Number(max) + size];
    if (from < -STACK_SIZE || to > 0) reject(EINVAL, `invalid variable-offset ${word} stack R${n} var_off=${varOff} off=${p.off + off} size=${size}`);
    this.noteDepth(p.frame, -from);
    return [from, to];
  }
  /** Slot and first byte in it for an offset below the frame pointer. */
  private static place(at: number): [slot: number, byte: number] {
    const slot = Math.floor((-at - 1) / 8);
    return [slot, at + (slot + 1) * 8];
  }

  private fromStack(n: number, p: Reg, off: number, size: number): Reg {
    const [from, to] = this.onStack(n, p, off, size, false);
    const { stack } = this.state.frames[p.frame]!;
    if (p.num.known && from % size !== 0) this.demandAligned(p, off, size, 'stack ');
    let zero = true;
    for (let at = from; at < to; at++) {
      const [slot, byte] = Checker.place(at);
      const s = stack[slot] ?? EMPTY;
      if (!(s.set & (1 << byte)) && this.q.strict) reject(EACCES, `invalid read from stack R${n} off=${p.off + off} size=${size}`);
      zero &&= (s.zero & (1 << byte)) !== 0;
    }
    if (!p.num.known) return zero ? scalar(Num.zero) : scalar(Num.bytes(size));
    const [slot, byte] = Checker.place(from);
    const s = stack[slot] ?? EMPTY;
    if (s.kept && byte < s.at + s.size && byte + size > s.at) {
      if (isPointer(s.kept)) return size === 8 ? s.kept : reject(EACCES, 'invalid size of register fill');
      if (byte === s.at && size === s.size) return size === 8 ? s.kept : scalar(arithmetic(MOV, Num.any, s.kept.num, 32, 0));
      const { num } = s.kept;
      if (byte >= s.at && byte + size <= s.at + s.size && num.known) return scalar(Num.of(BigInt.asUintN(size * 8, num.value >> BigInt((byte - s.at) * 8))));
      if (byte === s.at && size === 4) return scalar(arithmetic(MOV, Num.any, num, 32, 0));
    }
    return zero ? scalar(Num.zero) : scalar(Num.bytes(size));
  }

  private toStack(n: number, p: Reg, off: number, size: number, value: Reg): void {
    const [from, to] = this.onStack(n, p, off, size, true);
    const { stack } = this.state.frames[p.frame]!;
    if (!p.num.known) return this.smudge(stack, from, to, false);
    if (from % size !== 0) this.demandAligned(p, off, size, 'stack ');
    if (isPointer(value) && size < 8 && this.q.strict) reject(EACCES, 'invalid size of register spill');
    if (value.kind === 'fp' && value.frame > p.frame) reject(EINVAL, 'cannot spill pointers to stack into stack frame of the caller');
    const [slot, byte] = Checker.place(from);
    const old = stack[slot] ?? EMPTY;
    const bits = ((1 << size) - 1) << byte;
    const keeps = size === 8 || (size === 4 && !isPointer(value));
    if (old.kept && isPointer(old.kept) && size < 8 && this.q.strict) reject(EACCES, 'attempt to corrupt spilled pointer on stack');
    const apart = old.kept && !isPointer(old.kept) && (byte >= old.at + old.size || byte + size <= old.at);
    for (let i = stack.length; i < slot; i++) stack[i] = EMPTY;
    if (keeps && !isPointer(value) && size === 8 && !value.num.known && !value.id) {
      // What is found out about the copy on the stack holds for the register too.
      value = scalar(value.num, this.newId());
      const { regs } = this.state.top;
      const src = this.code.src[this.pc]!;
      if (this.code.op[this.pc] === (STX | (MEM << 5) | 0x18) && regs[src] && !isPointer(regs[src])) regs[src] = value;
    }
    const zero = !isPointer(value) && value.num.isConstant(0n);
    stack[slot] = {
      set: old.set | bits,
      zero: zero ? old.zero | bits : old.zero & ~bits,
      ...(keeps ? { kept: value, at: byte, size } : apart ? { kept: old.kept, at: old.at, size: old.size } : { kept: null, at: 0, size: 0 }),
    };
  }
  /** Something was written to a part of the stack. `whole`: to every byte of it. */
  private smudge(stack: Slot[], from: number, to: number, whole: boolean): void {
    for (let at = from; at < to; at++) {
      const [slot, byte] = Checker.place(at);
      for (let i = stack.length; i <= slot; i++) stack[i] = EMPTY;
      const s = stack[slot]!;
      const hit = s.kept && byte >= s.at && byte < s.at + s.size;
      stack[slot] = { set: whole ? s.set | (1 << byte) : s.set, zero: s.zero & ~(1 << byte), kept: hit ? null : s.kept, at: hit ? 0 : s.at, size: hit ? 0 : s.size };
    }
  }

  /** Memory that a helper reads or fills. */
  private demandMemory(n: number, p: Reg, size: number, use: 'read' | 'write' | 'fill', exact = true): void {
    if (p.kind === 'fp') {
      const [from, to] = this.onStack(n, p, 0, size, use !== 'read');
      const { stack } = this.state.frames[p.frame]!;
      if (this.q.strict && (use !== 'fill' || !exact)) {
        for (let at = from; at < to; at++) {
          const [slot, byte] = Checker.place(at);
          if ((stack[slot] ?? EMPTY).set & (1 << byte)) continue;
          reject(EACCES, `invalid read from stack R${n} off${at === from ? `=${p.off} size=${size}` : ` ${p.off}+${at - from} size ${size}`}`);
        }
      }
      if (this.q.strict && use === 'read') {
        for (let at = from; at < to; at++) {
          const s = stack[Checker.place(at)[0]];
          if (s?.kept && isPointer(s.kept)) reject(EACCES, `invalid read from stack R${n} off ${p.off}+${at - from} size ${size}`);
        }
      }
      if (use !== 'read') this.smudge(stack, from, to, exact && p.num.known);
      return;
    }
    if (p.orNull || (p.kind !== 'map_value' && p.kind !== 'ringbuf_mem')) {
      reject(EACCES, `R${n} type=${nameOf(p)} expected=fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_`);
    }
    this.demandAccess(n, p, 0, size, use !== 'read');
  }
  // -------------------------------------------------------------------------
  // Jumps and calls
  // -------------------------------------------------------------------------

  private jump(pc: number, op: number, dst: number, src: number, imm: number): boolean {
    const high = op >> 4;
    if (high === JA) {
      this.pc = this.code.target(pc);
      return true;
    }
    if (high === EXIT) return this.leave();
    if (high === CALL) {
      if (src === CALL_LOCAL) this.enter(pc + 1 + imm, pc + 1);
      else if (src !== 0) reject(EINVAL, `kernel btf_id ${imm} is not a function`);
      else {
        this.help(pc, imm);
        this.pc = pc + 1;
      }
      return true;
    }
    const bits = (op & 7) === JMP ? 64 : 32;
    const a = this.reg(dst);
    const b = op & FROM_REG ? this.reg(src) : scalar(Num.of(imm));
    const go = (to: number, change: ((s: State) => void) | null): void => {
      this.waiting.push({ state: this.state.copy(), pc: to, from: pc, mark: this.log.mark });
      change?.(this.waiting[this.waiting.length - 1]!.state);
    };
    const to = this.code.target(pc);
    const next = pc + 1;
    if (isPointer(a) || isPointer(b)) {
      const plain = bits === 64 && !isPointer(b) && b.num.isConstant(0n) && (high === JEQ || high === JNE);
      if (plain && a.orNull) {
        const known = (isNull: boolean) => (s: State): void => this.settleNull(s, a, isNull);
        go(to, known(high === JEQ));
        known(high === JNE)(this.state);
      } else if (plain && (a.kind === 'map_value' || a.kind === 'fp' || a.kind === 'ringbuf_mem' || a.kind === 'map_ptr')) {
        this.pc = high === JEQ ? next : to;
        return true;
      } else {
        if (this.q.strict && !plain) reject(EACCES, `R${isPointer(b) ? src : dst} pointer comparison prohibited`);
        if (to !== next) go(to, null);
      }
      this.pc = next;
      return true;
    }
    const outcome = (taken: boolean): ((s: State) => void) | null => {
      const known = assume(high, taken, a.num, b.num, bits);
      if (!known) return null;
      return (s) => {
        if (known[0] !== a.num) this.learn(s, dst, a, known[0]);
        if (op & FROM_REG && known[1] !== b.num) this.learn(s, src, b, known[1]);
      };
    };
    const [yes, no] = [outcome(true), outcome(false)];
    if (yes && no) {
      go(to, yes);
      no(this.state);
    } else (yes ?? no)?.(this.state);
    this.pc = no ? next : to;
    return true;
  }
  /** More is known about a number now, and about its copies. */
  private learn(s: State, n: number, r: Reg, num: Num): void {
    if (r.id) s.replace((x) => x.id === r.id && x.kind === 'scalar', (x) => ({ ...x, num }));
    else s.top.regs[n] = scalar(num);
  }
  private settleNull(s: State, p: Reg, isNull: boolean): void {
    if (isNull && p.kind === 'ringbuf_mem') s.owed.delete(p.id);
    s.replace((x) => x.id === p.id && x.orNull, (x) => (isNull ? scalar(Num.zero) : { ...x, orNull: false, id: p.kind === 'ringbuf_mem' ? x.id : 0 }));
  }

  private enter(to: number, back: number): void {
    const { frames } = this.state;
    if (frames.length >= MOST_FRAMES) reject(E2BIG, `the call stack of ${frames.length + 1} frames is too deep`);
    const { regs } = this.state.top;
    const inner = new Array<Reg | null>(11).fill(null);
    for (let i = 1; i <= 5; i++) {
      inner[i] = regs[i]!;
      regs[i] = null;
    }
    inner[FRAME] = pointer('fp', { frame: frames.length });
    regs[0] = null;
    frames.push({ regs: inner, stack: [], back });
    this.pc = to;
  }
  private leave(): boolean {
    const { frames } = this.state;
    if (frames.length > 1) {
      const { regs, back } = frames[frames.length - 1]!;
      const r = regs[0] ?? null;
      if (r?.kind === 'fp') reject(EINVAL, 'cannot return stack pointer to the caller');
      frames.pop();
      this.state.top.regs[0] = r;
      this.pc = back;
      return true;
    }
    this.demandNothingOwed('BPF_EXIT instruction in main prog');
    const r = this.reg(0);
    const { returns } = this.q.type;
    if (returns) {
      if (isPointer(r)) reject(EINVAL, `At program exit the register R0 is not a known value (${nameOf(r)})`);
      if (r.num.least < BigInt(returns[0]) || r.num.most > BigInt(returns[1])) {
        reject(EINVAL, `At program exit the register R0 has smin=${r.num.least} smax=${r.num.most} should have been in [${returns[0]}, ${returns[1]}]`);
      }
      if (r.num.most > this.most) this.most = r.num.most;
    } else if (isPointer(r) && this.q.strict) reject(EACCES, 'R0 leaks addr as return value');
    return false;
  }
  private demandNothingOwed(where: string): void {
    for (const [id, at] of this.state.owed) reject(EINVAL, `Unreleased reference id=${id} alloc_insn=${at}\n${where} would lead to reference leak`);
  }

  // ---- helpers

  private help(pc: number, id: number): void {
    const h = this.q.helper(id);
    if (typeof h === 'string') return reject(EINVAL, h);
    const name = `bpf_${h.name}#${id}`;
    let map: BpfMap | null = null;
    let steady = false;
    let size = 0;
    for (const [i, arg] of h.args.entries()) {
      const n = i + 1;
      const r = this.reg(n);
      if (arg === 'any') {
        if (isPointer(r) && this.q.strict) reject(EACCES, `R${n} leaks addr into helper function`);
        continue;
      }
      switch (arg) {
        case 'map':
          if (r.kind !== 'map_ptr') reject(EACCES, `R${n} type=${nameOf(r)} expected=map_ptr`);
          map = r.map!;
          break;
        case 'ctx':
          if (r.kind !== 'ctx') reject(EACCES, `R${n} type=${nameOf(r)} expected=ctx`);
          if (r.off !== 0) reject(EACCES, `dereference of modified ctx ptr R${n} off=${r.off} disallowed`);
          break;
        case 'key':
          if (map!.keySize === 0) reject(EACCES, 'invalid zero-sized read');
          this.demandMemory(n, r, map!.keySize, 'read');
          steady = map instanceof ArrayMap && this.isKeyInside(r, map);
          break;
        case 'value':
          this.demandMemory(n, r, map!.valueSize, 'read');
          break;
        case 'emptyValue':
          this.demandMemory(n, r, map!.valueSize, 'fill');
          break;
        case 'mem':
        case 'emptyMem':
        case 'memOrNull':
          this.demandSized(n, r, arg, this.reg(n + 1), h.args[i + 1]!);
          break;
        case 'size':
        case 'sizeOrZero':
          break;
        case 'constant':
          if (isPointer(r)) reject(EACCES, `R${n} type=${nameOf(r)} expected=scalar`);
          if (!r.num.known) reject(EACCES, `R${n} is not a known constant'`);
          size = Number(r.num.value);
          break;
        case 'out4':
        case 'out8':
          this.demandMemory(n, r, arg === 'out4' ? 4 : 8, 'fill');
          break;
        case 'record':
          if (r.kind !== 'ringbuf_mem' || r.orNull) reject(EACCES, `R${n} type=${nameOf(r)} expected=ringbuf_mem`);
          if (r.off !== 0 || !r.num.isConstant(0n)) reject(EINVAL, `R${n} must have zero offset when passed to release func or trusted arg to kfunc`);
          this.state.owed.delete(r.id);
          this.state.replace((x) => x.kind === 'ringbuf_mem' && x.id === r.id, () => UNKNOWN);
          break;
      }
    }
    if (map) this.demandFit(map, h, name);
    const { regs } = this.state.top;
    for (let i = 0; i <= 5; i++) regs[i] = null;
    switch (h.returns) {
      case 'nothing':
        break;
      case 'value':
        regs[0] = pointer('map_value', { map, orNull: !steady, id: steady ? 0 : this.newId() });
        break;
      case 'record': {
        const ref = this.newId();
        this.state.owed.set(ref, pc);
        regs[0] = pointer('ringbuf_mem', { size, orNull: true, id: ref });
        break;
      }
      default:
        regs[0] = UNKNOWN;
    }
  }
  /** Which maps a helper works with. */
  private demandFit(map: BpfMap, h: Helper, name: string): void {
    if (h.maps ? !h.maps.includes(map.type) : [PROG_ARRAY, RINGBUF, QUEUE, STACK, BLOOM_FILTER].includes(map.type)) {
      reject(EINVAL, h.name === 'tail_call' ? 'expected prog array map for tail call' : `cannot pass map_type ${map.type} into func ${name}`);
    }
    if (map.spec.flags & RDONLY_PROG && h.changes) reject(EACCES, 'write into map forbidden');
    if (map.spec.flags & WRONLY_PROG && !h.changes) reject(EACCES, 'read from map forbidden');
  }
  /** Looking up an index that is always there gives a value every time. */
  private isKeyInside(r: Reg, map: BpfMap): boolean {
    if (r.kind !== 'fp' || !r.num.known || r.off % 4 !== 0) return false;
    const [slot, byte] = Checker.place(r.off);
    const s = this.state.frames[r.frame]!.stack[slot] ?? EMPTY;
    if (((s.zero >> byte) & 15) === 15) return true;
    if (!s.kept || isPointer(s.kept) || !s.kept.num.known || byte < s.at || byte + 4 > s.at + s.size) return false;
    return Number(BigInt.asUintN(32, s.kept.num.value >> BigInt((byte - s.at) * 8))) < map.spec.maxEntries;
  }
  /** A pointer together with the size in the register after it. */
  private demandSized(n: number, p: Reg, arg: Arg, size: Reg, sizeArg: Arg): void {
    if (arg === 'memOrNull' && !isPointer(p) && p.num.isConstant(0n) && !isPointer(size) && size.num.isConstant(0n)) return;
    if (p.kind === 'scalar' || p.kind === 'ctx' || p.kind === 'map_ptr' || p.orNull) this.demandMemory(n, p, 1, 'read');
    if (isPointer(size)) reject(EACCES, `R${n + 1} type=${nameOf(size)} expected=scalar`);
    const { num } = size;
    if (num.least < 0n) reject(EACCES, `R${n + 1} min value is negative, either use unsigned or 'var &= const'`);
    if (num.min === 0n && sizeArg === 'size') reject(EACCES, `R${n + 1} invalid zero-sized read: u64=[${num.min},${num.max}]`);
    if (num.max >= BigInt(FAR)) reject(EACCES, `R${n + 1} unbounded memory access, use 'var &= const' or 'if (var < const)'`);
    if (num.max > 0n) this.demandMemory(n, p, Number(num.max), arg === 'emptyMem' ? 'fill' : 'read', num.known);
  }

  // -------------------------------------------------------------------------
  // What was seen already
  // -------------------------------------------------------------------------

  private knownAlready(): boolean {
    const { pc, state } = this;
    let list = this.seen.get(pc);
    if (!list) this.seen.set(pc, (list = []));
    for (let i = list.length - 1; i >= 0; i--) {
      const old = list[i]!;
      if (old.done) {
        if (this.includes(old.state, state, false)) return true;
      } else if (this.includes(old.state, state, true)) {
        reject(EINVAL, `infinite loop detected at insn ${pc}\ncur state: ${this.showAll()}\nold state: ${this.showAll(old.state)}`);
      }
    }
    const visits = (this.visits.get(pc) ?? 0) + 1;
    this.visits.set(pc, visits);
    if (list.length < REMEMBERED || (visits & (visits - 1)) === 0) {
      const entry = { state: state.copy(), waiting: this.waiting.length, done: false };
      list.push(entry);
      this.open.push(entry);
      this.kept++;
      this.mostPerPlace = Math.max(this.mostPerPlace, list.length);
    }
    return false;
  }

  /** Everything that `now` can be was possible in `old` as well. `same`: and nothing else was. */
  private includes(old: State, now: State, same: boolean): boolean {
    if (old.frames.length !== now.frames.length || old.owed.size !== now.owed.size) return false;
    const ids = new Map<number, number>();
    for (let k = old.frames.length - 1; k >= 0; k--) {
      const [a, b] = [old.frames[k]!, now.frames[k]!];
      if (a.back !== b.back) return false;
      const innermost = k === old.frames.length - 1;
      // Callers get their registers from 6 on back.
      const live = innermost ? this.live[this.pc]! : this.live[old.frames[k + 1]!.back]! & ~0b111111;
      for (let i = 0; i < FRAME; i++) {
        if (!(live & (1 << i))) continue;
        if (!this.covers(a.regs[i] ?? null, b.regs[i] ?? null, ids, same)) return false;
      }
      for (let i = 0; i < Math.max(a.stack.length, b.stack.length); i++) {
        const [x, y] = [a.stack[i] ?? EMPTY, b.stack[i] ?? EMPTY];
        if (x === y) continue;
        if (same && (x.set !== y.set || x.zero !== y.zero)) return false;
        if (this.q.strict && (x.set & ~y.set) !== 0) return false;
        if ((x.zero & ~y.zero) !== 0) return false;
        if (x.kept || (same && y.kept)) {
          if (x.at !== y.at || x.size !== y.size || !this.covers(x.kept, y.kept, ids, same)) return false;
        } else if (y.kept && isPointer(y.kept) && this.q.strict) return false;
      }
    }
    const [mine, theirs] = [[...old.owed.keys()], [...now.owed.keys()]];
    return mine.every((id, i) => ids.get(id) === undefined || ids.get(id) === theirs[i]);
  }
  private covers(a: Reg | null, b: Reg | null, ids: Map<number, number>, same: boolean): boolean {
    if (a === b && (!a || a.id === 0)) return true;
    if (!a) return !same;
    if (!b) return false;
    if (a.kind !== b.kind || a.off !== b.off || a.map !== b.map || a.size !== b.size || a.frame !== b.frame || a.orNull !== b.orNull) {
      // A plain number is less than a pointer only where addresses may be seen.
      return !same && !this.q.strict && a.kind === 'scalar' && isPointer(b) && a.id === 0 && a.num.covers(Num.any);
    }
    if (same ? !a.num.equals(b.num) : !a.num.covers(b.num)) return false;
    if (a.id === 0) return true;
    const known = ids.get(a.id);
    if (known === undefined) {
      ids.set(a.id, b.id === 0 ? -1 : b.id);
      return true;
    }
    return known === b.id;
  }

  // -------------------------------------------------------------------------
  // Text
  // -------------------------------------------------------------------------

  private show(r: Reg): string {
    const shift = r.num.known ? '' : `,off=${r.off},${r.num.toString().slice(7, -1)}`;
    const sizes = r.map ? `ks=${r.map.keySize},vs=${r.map.valueSize}` : '';
    switch (r.kind) {
      case 'scalar':
        return r.num.toString();
      case 'fp':
        return r.num.known ? `fp${r.off}` : `fp(off=${r.off},${r.num.toString().slice(7, -1)})`;
      case 'ctx':
        return r.off ? `ctx(off=${r.off})` : 'ctx()';
      case 'map_ptr':
        return `map_ptr(${sizes})`;
      default: {
        const id = r.orNull ? `id=${r.id},` : '';
        const where = r.num.known && r.off !== 0 ? `,off=${r.off}` : shift;
        return `${nameOf(r)}(${id}${r.map ? sizes : `sz=${r.size}`}${where})`;
      }
    }
  }
  private showSlot(i: number, s: Slot): string {
    const at = `fp-${(i + 1) * 8}=`;
    if (s.kept && s.size === 8) return at + this.show(s.kept);
    let text = '';
    for (let b = 7; b >= 0; b--) text += s.zero & (1 << b) ? '0' : s.set & (1 << b) ? 'm' : '?';
    return at + text;
  }
  private showAll(s = this.state): string {
    const { regs, stack } = s.top;
    const parts = regs.flatMap((r, i) => (r ? [`R${i}=${this.show(r)}`] : []));
    for (const [i, x] of stack.entries()) if (x.set || x.kept) parts.push(this.showSlot(i, x));
    return parts.join(' ');
  }
  /** What the instruction changed. */
  private showChanges(pc: number): string {
    const { code } = this;
    const op = code.op[pc]!;
    const { regs, stack } = this.state.top;
    const kind = op & 7;
    if (kind === JMP || kind === JMP32) {
      const which = op >> 4 === CALL ? 0 : op >> 4 === JA || op >> 4 === EXIT ? -1 : code.dst[pc]!;
      const r = which < 0 ? null : regs[which];
      return r ? `R${which}=${this.show(r)}` : '';
    }
    if (kind === ST || kind === STX) {
      const p = regs[code.dst[pc]!];
      if (p?.kind !== 'fp' || !p.num.known || p.frame !== this.state.frames.length - 1) return '';
      const [slot] = Checker.place(p.off + code.off[pc]!);
      return stack[slot] ? this.showSlot(slot, stack[slot]) : '';
    }
    const n = kind === LD && op !== LD_IMM64 ? 0 : code.dst[pc]!;
    return regs[n] ? `R${n}=${this.show(regs[n])}` : '';
  }
}

/** Which bits can be set, the way the log writes it. */
function bitsOf(n: Num): string {
  if (n.known) return `0x${n.value.toString(16)}`;
  const mask = (1n << BigInt(n.max.toString(2).length)) - 1n;
  return `(0x0; 0x${(mask & ~((1n << BigInt(n.twos)) - 1n)).toString(16)})`;
}
