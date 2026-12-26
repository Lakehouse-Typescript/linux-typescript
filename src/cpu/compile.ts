/**
 * Turns a region into one WebAssembly function.
 *
 * Guest registers live in locals. An entry loads the registers that matter
 * from there on, and every way out stores those that may have changed.
 * The code does not contain guest addresses: the function is told where it
 * was entered and works out its base address from that.
 */
import {
  ACCESS_READ, ACCESS_WRITE, JUMP_CACHE, EXIT_BREAK, EXIT_ECALL, EXIT_FAULT, EXIT_ILLEGAL, STATE_EXIT, STATE_F, STATE_FP_PRECISE, STATE_FRM, STATE_FUEL, STATE_PC, STATE_X, TLB_LOAD, TLB_STORE,
} from './layout.ts';
import { LIBRARY, REGION_PARAMS } from './core.ts';
import { box, BRANCH, canonical32, canonical64, type Context, dynamicRm, exactForm, FAST, fastKey, type HostAddress, jalrTarget, type Library, PLAIN, unbox } from './emit.ts';
import { csrFunction, jumpIndex, tlbIndex } from './interp.ts';
import type { Insn } from './decode.ts';
import { CSR_FRM, OP_INFO, type OpName, RM_DYNAMIC, RM_NEAREST } from './ops.ts';
import { ENTRY_BITS, EXIT_SYNC, JUMP_GEN } from './private.ts';
import { type Block, exitsOf, isTableJump, mayChangeMode, mayLeave, type Region, type RegSet, usesOf } from './region.ts';
import { findPointers, type Group, type Pointers } from './pointers.ts';
import { type Jumps, structure } from './structure.ts';
import { call, F32, f32, type F32x, F64, f64, type F64x, Fn, type Func, I32, i32, type I32x, I64, i64, type I64x, type Label, type Local, type ModuleBuilder, type ValType } from './wasm.ts';

const n32 = i32.const;
const n64 = i64.const;
const zero = n32(0);

/** The core functions as a compiled module sees them. */
export interface Imports extends Library {
  loadSlow: Func<typeof I32>;
  storeSlow: Func<typeof I32>;
  atomicSlow: Func<typeof I32>;
  enterRegion: Func<typeof I64>;
  proceed: Func<typeof I64>;
}

const SIGNATURES: Record<(typeof LIBRARY)[number], [readonly ValType[], ValType]> = {
  mulAdd: [[I64, I64, I64, I32, I32], I64],
  add: [[I64, I64, I32, I32], I64],
  mul: [[I64, I64, I32, I32], I64],
  div: [[I64, I64, I32, I32], I64],
  sqrt: [[I64, I32, I32], I64],
  convert: [[I64, I32, I32], I64],
  toInt: [[I64, I32, I32, I32], I64],
  fromInt: [[I64, I32, I32, I32], I64],
  compare: [[I64, I64, I32, I32], I32],
  minMax: [[I64, I64, I32, I32], I64],
  fma64: [[F64, F64, F64], F64],
  fma32: [[F32, F32, F32], F32],
  classify: [[I64, I32], I64],
  csr: [[I32, I64], I64],
  loadSlow: [[I64, I32], I32],
  storeSlow: [[I64, I64, I32], I32],
  atomicSlow: [[I64, I32, I32], I32],
  enterRegion: [[...REGION_PARAMS, I32], I64],
  proceed: [[I64, I64, I32], I64],
};

export function importCore(m: ModuleBuilder): Imports {
  m.importMemory('env', 'memory');
  const functions = Object.fromEntries(LIBRARY.map((name) => [name, m.importFunc('core', name, ...SIGNATURES[name])]));
  return functions as unknown as Imports;
}

export interface CompileOptions {
  readonly precise: boolean;
  readonly fusedMadd: boolean;
}

export function compileRegion(m: ModuleBuilder, lib: Imports, region: Region, options: CompileOptions): Func<typeof I64> {
  return m.func(REGION_PARAMS, I64, (f) => new RegionCompiler(f, lib, region, options).emit());
}

/** One way out in the middle of a block, shared by the instructions that have the same registers to store. */
interface SideExit {
  readonly dirty: RegSet;
  readonly label: Label;
}

class RegionCompiler implements Context {
  readonly f: Fn;
  readonly lib: Imports;
  readonly fusedMadd: boolean;
  private readonly region: Region;
  private readonly precise: boolean;
  private readonly xs: (Local<typeof I64> | undefined)[] = [];
  private readonly fs: (Local<typeof F64> | undefined)[] = [];
  /** Address of the first page of the region. */
  private readonly base: Local<typeof I64>;
  private readonly fuel: Local<typeof I32>;
  /** For exceptional exits: offset of the instruction and the reason. */
  private readonly leaveAt: Local<typeof I32>;
  private readonly leaveReason: Local<typeof I32>;
  private leaveLabel!: Label;
  /** Where a jump through a register wants to go. */
  private readonly target: Local<typeof I64>;
  private readonly pointers: Pointers;
  /** Host address that the base register of a group points to, 0 if it is not known. */
  private readonly hosts = new Map<Group, Local<typeof I32>>();
  /** Groups whose translation was looked up, or tried to, in this block. */
  private readonly tried = new Set<Group>();
  /** Groups of the block we are in. */
  private groups: (Group | undefined)[] = [];
  /** Registers that this block has already written as boxed singles. */
  private boxed = 0;
  private index = 0;
  private insn!: Insn;
  private at = 0;
  private sideExit: Label | undefined;

  constructor(f: Fn, lib: Imports, region: Region, options: CompileOptions) {
    this.f = f;
    this.lib = lib;
    this.region = region;
    this.precise = options.precise;
    this.fusedMadd = options.fusedMadd;
    this.base = f.local(I64);
    this.fuel = f.local(I32);
    this.leaveAt = f.local(I32);
    this.leaveReason = f.local(I32);
    this.target = f.local(I64);
    this.pointers = findPointers(region);
    for (const group of this.pointers.lasting.values()) this.hosts.set(group, f.local(I32));
  }

  emit(): void {
    const { f, region } = this;
    const { blocks } = region;
    f.set(this.fuel, i32.load(zero, STATE_FUEL));
    f.block((leave) => {
      this.leaveLabel = leave;
      structure(f, { size: blocks.length, successors: (n) => blocks[n]!.successors }, region.entries, {
        enter: (jumps) => this.enter(jumps),
        node: (n, isHead, jumps) => (n === region.table ? this.table(blocks[n]!, isHead, jumps) : this.block(blocks[n]!, isHead, jumps)),
      });
    });
    f.storeI32(zero, this.fuel, STATE_FUEL);
    f.storeI32(zero, this.leaveReason, STATE_EXIT);
    const pc = f.keep(i64.add(this.base, i64.extendU(this.leaveAt)));
    f.storeI64(zero, pc, STATE_PC);
    f.push(i64.or(pc, n64(1)));
  }

  private x(n: number): Local<typeof I64> {
    return (this.xs[n] ??= this.f.local(I64));
  }
  private d(n: number): Local<typeof F64> {
    return (this.fs[n] ??= this.f.local(F64));
  }

  /** Loads what the entry needs and jumps to its block. */
  private enter(jumps: Jumps): void {
    const { f } = this;
    const { blocks, entries } = this.region;
    const stub = (entry: number): void => {
      const block = blocks[entries[entry]!]!;
      f.set(this.base, i64.sub(f.param(0, I64), n64(block.start)));
      this.fill(block.liveIn);
      jumps.to(entries[entry]!);
    };
    if (entries.length > 1) {
      const labels = entries.map(() => f.openBlock()).reverse();
      f.brTable(labels, labels[0]!, f.param(1, I32));
      entries.forEach((_, i) => {
        f.close();
        stub(i);
      });
    } else stub(0);
  }

  private fill(live: RegSet): void {
    const { f } = this;
    eachBit(live.x, (r) => f.set(this.x(r), i64.load(zero, STATE_X + r * 8)));
    eachBit(live.f, (r) => f.set(this.d(r), f64.load(zero, STATE_F + r * 8)));
  }
  private spill(dirty: RegSet): void {
    const { f } = this;
    eachBit(dirty.x, (r) => f.storeI64(zero, this.x(r), STATE_X + r * 8));
    eachBit(dirty.f, (r) => f.storeF64(zero, this.d(r), STATE_F + r * 8));
  }

  /** Back to the dispatcher, which goes on at `pc`. */
  private exit(dirty: RegSet, pc: I64x): void {
    this.spill(dirty);
    this.f.storeI32(zero, this.fuel, STATE_FUEL);
    this.f.ret(pc);
  }

  /** Finds the block for a target that is only known now, or leaves if it is not in this region. */
  private table(block: Block, isHead: boolean, jumps: Jumps): void {
    const { f } = this;
    // As the loops are laid out now, a block that it leads to is always chosen as the head.
    if (isHead) f.unlikely(i32.leS(this.fuel, zero), () => this.exit(block.dirtyIn, this.target));
    const starts = block.successors.map((n) => this.region.blocks[n]!.start);
    const first = starts[0]!;
    const span = starts[starts.length - 1]! - first;
    f.scoped(() => {
      const offset = f.keep(i64.sub(i64.sub(this.target, this.base), n64(first)));
      const labels = starts.map(() => f.openBlock()).reverse();
      const outside = f.openBlock();
      f.brIf(outside, i64.gtU(offset, n64(span)));
      const at = new Map(starts.map((start, i) => [(start - first) / 2, labels[i]!]));
      f.brTable(Array.from({ length: span / 2 + 1 }, (_, i) => at.get(i) ?? outside), outside, i32.shrU(i32.wrap(offset), n32(1)));
      f.close();
      this.exit(block.dirtyIn, this.target);
      for (const n of block.successors) {
        f.close();
        jumps.to(n);
      }
    });
  }

  private block(block: Block, isHead: boolean, jumps: Jumps): void {
    const { f } = this;
    // Ways out in the middle of the block. The set of registers to store only grows.
    const uses = { x: 0, f: 0 };
    const defs = { x: 0, f: 0 };
    const dirty = { ...block.dirtyIn };
    const sets: RegSet[] = [];
    const setOf: number[] = [];
    block.insns.forEach((insn, i) => {
      if (mayLeave(insn, this.precise)) {
        const last = sets[sets.length - 1];
        if (!last || last.x !== dirty.x || last.f !== dirty.f) sets.push({ ...dirty });
        setOf[i] = sets.length - 1;
      }
      usesOf(insn, uses, defs);
      dirty.x |= defs.x;
      dirty.f |= defs.f;
    });
    const exits: SideExit[] = sets.reverse().map((set) => ({ dirty: set, label: f.openBlock() })).reverse();

    if (isHead) f.unlikely(i32.leS(this.fuel, zero), () => this.exit(block.dirtyIn, i64.add(this.base, n64(block.start))));
    f.set(this.fuel, i32.sub(this.fuel, n32(block.insns.length)));
    const last = block.insns.length - 1;
    this.boxed = 0;
    this.groups = this.pointers.of(block);
    this.tried.clear();
    const inBlock = [...new Set(this.groups)].filter((g) => g && !this.hosts.has(g)) as Group[];
    f.scoped(() => {
      for (const group of inBlock) this.hosts.set(group, f.temp(I32));
      this.body(block, exits, setOf, last, jumps);
    });
    for (const group of inBlock) this.hosts.delete(group);
    if (exitsOf(block)[0] === block.end && exitsOf(block).length === 1) this.goOn(block, block.end, jumps);

    for (const { dirty: set } of exits) {
      f.close();
      this.spill(set);
      f.br(this.leaveLabel);
    }
  }

  private body(block: Block, exits: readonly SideExit[], setOf: readonly number[], last: number, jumps: Jumps): void {
    const { f } = this;
    block.insns.forEach((insn, i) => {
      this.insn = insn;
      this.index = i;
      this.at = block.at[i]!;
      this.sideExit = setOf[i] === undefined ? undefined : exits[setOf[i]!]!.label;
      f.scoped(() => {
        if (i !== last || !this.terminator(block, jumps)) this.plain();
      });
    });
  }

  /**
   * Leaves for `target`. If this is a call, it becomes a call here as well:
   * the processor below us predicts returns well, and jumps from a dispatcher
   * badly. When the program comes back to the instruction behind the call, we
   * go on there. When it turns up anywhere else, we return in turn, and
   * somebody further out takes care of it.
   */
  private call(block: Block, target: I64x, jumps: Jumps): void {
    const { f, lib } = this;
    if (!block.returns) return this.exit(block.dirtyOut, target);
    const pc = f.keep(target);
    const depth = f.param(2, I32);
    this.spill(block.dirtyOut);
    f.storeI32(zero, this.fuel, STATE_FUEL);
    f.unlikely(i32.or(i32.eqz(depth), i32.leS(this.fuel, zero)), () => f.ret(pc));
    const back = f.keep(i64.add(this.base, n64(block.end)));
    const gen = f.keep(i32.load(zero, JUMP_GEN));
    const entry = f.keep(jumpIndex(f, pc, gen));
    const word = f.keep(i32.load(entry, JUMP_CACHE + 8));
    const hit = i32.and(i64.eq(i64.load(entry, JUMP_CACHE), pc), i32.eq(i32.load(entry, JUMP_CACHE + 12), gen));
    f.if(i32.and(hit, i32.gtS(word, zero)), () => {
      f.set(pc, call(lib.enterRegion, pc, i32.and(word, n32((1 << ENTRY_BITS) - 1)), i32.sub(depth, n32(1)), i32.shrU(word, n32(ENTRY_BITS))));
    });
    f.unlikely(i64.ne(pc, back), () => {
      f.set(pc, call(lib.proceed, pc, back, i32.sub(depth, n32(1))));
      f.unlikely(i64.ne(pc, back), () => f.ret(pc));
    });
    const next = this.region.blockAt.get(block.end)!;
    f.set(this.fuel, i32.load(zero, STATE_FUEL));
    this.fill(this.region.blocks[next]!.liveIn);
    this.forgetHosts();
    jumps.to(next);
  }

  private goOn(block: Block, offset: number, jumps: Jumps): void {
    const to = this.region.blockAt.get(offset);
    if (to === undefined) this.exit(block.dirtyOut, i64.add(this.base, n64(offset)));
    else jumps.to(to);
  }

  /** Ends the function at the current instruction, once the registers are stored. */
  private leave(reason: I32x, to: Label): void {
    this.f.set(this.leaveAt, n32(this.at));
    this.f.set(this.leaveReason, reason);
    this.f.br(to);
  }

  /** Emits the last instruction of a block if it decides where to go on. */
  private terminator(block: Block, jumps: Jumps): boolean {
    const { f, insn } = this;
    const { name, kind } = OP_INFO[insn.op]!;
    const link = (): void => this.setX(i64.add(this.base, n64(block.end)));
    switch (kind) {
      case 'branch': {
        const [taken, next] = exitsOf(block) as [number, number];
        const cond = BRANCH[name]!(this.x1, this.x2);
        const to = this.region.blockAt.get(taken);
        if (to === undefined) f.if(cond, () => this.exit(block.dirtyOut, i64.add(this.base, n64(taken))));
        else jumps.toIf(cond, to);
        this.goOn(block, next, jumps);
        return true;
      }
      case 'jump': {
        if (name === 'jal') {
          const target = this.at + insn.imm;
          if (insn.rd === 0) this.goOn(block, target, jumps);
          else {
            link();
            this.call(block, i64.add(this.base, n64(target)), jumps);
          }
        } else {
          const { table } = this.region;
          if (table !== undefined && isTableJump(insn)) {
            f.set(this.target, jalrTarget(this));
            jumps.to(table);
            return true;
          }
          const target = f.keep(jalrTarget(this));
          if (insn.rd !== 0) link();
          this.call(block, target, jumps);
        }
        return true;
      }
      case 'system': {
        const reason = { ecall: EXIT_ECALL, ebreak: EXIT_BREAK, fence_i: EXIT_SYNC }[name as string] ?? EXIT_ILLEGAL;
        this.spill(block.dirtyOut);
        if (name === 'fence_i') this.at += insn.length;
        this.leave(n32(reason), this.leaveLabel);
        return true;
      }
      case 'csr':
        if (!mayChangeMode(insn)) return false;
        this.csr();
        // The rest of the region only fits one kind of floating point.
        f.if(i32.ne(i32.ne(i32.load(zero, STATE_FP_PRECISE), zero), n32(this.precise ? 1 : 0)), () => this.exit(block.dirtyOut, i64.add(this.base, n64(block.end))));
        this.goOn(block, block.end, jumps);
        return true;
    }
    return false;
  }

  private plain(): void {
    const { insn } = this;
    const { name, kind, regs, rm } = OP_INFO[insn.op]!;
    if (kind === 'farith') {
      const mode = insn.rm === RM_DYNAMIC ? RM_NEAREST : insn.rm;
      const fast = FAST[fastKey(name, mode)];
      if (!this.precise && fast && (mode === RM_NEAREST || fastKey(name, mode) !== name)) return fast(this);
      return exactForm(name)(this, this.roundingMode(!!rm));
    }
    if (kind === 'csr') return this.csr();
    // Hints: results that go to x0 are not worth computing.
    if (kind === 'alu' && regs[0] === 'x' && insn.rd === 0) return;
    PLAIN[name]!(this);
  }

  private roundingMode(hasField: boolean): I32x {
    const { insn, f } = this;
    if (!hasField || insn.rm !== RM_DYNAMIC) return n32(insn.rm);
    if (!this.precise) return n32(RM_NEAREST);
    const rm = f.keep(dynamicRm());
    f.unlikely(i32.gtU(rm, n32(4)), () => this.leave(n32(EXIT_ILLEGAL), this.sideExit!));
    return rm;
  }

  private csr(): void {
    const { insn, f } = this;
    const { name } = OP_INFO[insn.op]!;
    if (insn.imm === CSR_FRM && !mayChangeMode(insn)) return this.setX(i64.extendU(i32.load(zero, STATE_FRM)));
    // The instruction counter is worked out from the fuel.
    f.storeI32(zero, this.fuel, STATE_FUEL);
    const action = insn.imm | (csrFunction(name as OpName) << 12) | (insn.rd ? 1 << 14 : 0);
    this.setX(call(this.lib.csr, n32(action), name.endsWith('i') ? n64(insn.rs1) : this.x1));
  }

  // -- operands -----------------------------------------------------------------

  get x1(): I64x {
    return this.insn.rs1 ? this.x(this.insn.rs1) : n64(0);
  }
  get x2(): I64x {
    return this.insn.rs2 ? this.x(this.insn.rs2) : n64(0);
  }
  get imm(): I64x {
    return n64(this.insn.imm);
  }
  get imm32(): I32x {
    return n32(this.insn.imm);
  }
  get pc(): I64x {
    return i64.add(this.base, n64(this.at));
  }
  setX(value: I64x): void {
    const { rd } = this.insn;
    if (!rd) return this.f.drop(value);
    this.f.set(this.x(rd), value);
    const group = this.pointers.lasting.get(rd);
    if (!group) return;
    this.f.set(this.hosts.get(group)!, zero);
    this.tried.delete(group);
  }

  private source(n: 1 | 2 | 3): number {
    return n === 1 ? this.insn.rs1 : n === 2 ? this.insn.rs2 : this.insn.rs3;
  }
  bits(n: 1 | 2 | 3): I64x {
    return i64.reinterpret(this.d(this.source(n)));
  }
  double(n: 1 | 2 | 3): F64x {
    return this.d(this.source(n));
  }
  single(n: 1 | 2 | 3): F32x {
    if (this.boxed & (1 << this.source(n))) return f32.reinterpret(i32.wrap(this.bits(n)));
    return unbox(this.f.keep(this.bits(n)));
  }
  setBits(value: I64x): void {
    this.setDouble(f64.reinterpret(value), false);
  }
  setDouble(value: F64x, mayBeNaN: boolean): void {
    this.boxed &= ~(1 << this.insn.rd);
    this.f.set(this.d(this.insn.rd), mayBeNaN ? canonical64(this.f, value) : value);
  }
  setSingle(value: F32x, mayBeNaN: boolean): void {
    this.setBits(box(mayBeNaN ? canonical32(this.f, value) : value));
    this.boxed |= 1 << this.insn.rd;
  }

  // -- memory ---------------------------------------------------------------------

  private orFault(done: I32x): void {
    this.f.unlikely(i32.eqz(done), () => this.leave(n32(EXIT_FAULT), this.sideExit!));
    // The kernel may have moved pages.
    this.forgetHosts();
  }
  private forgetHosts(): void {
    for (const host of this.hosts.values()) this.f.set(host, zero);
  }

  /** The group of this access. The first one in a block looks up the page of all. */
  private group(): Group | undefined {
    const { f } = this;
    const group = this.groups[this.index];
    if (!group || this.tried.has(group)) return group;
    this.tried.add(group);
    const host = this.hosts.get(group)!;
    const lookUp = (): void => {
      const tlb = group.store ? TLB_STORE : TLB_LOAD;
      const va = f.keep(i64.add(this.x1, n64(group.lo)));
      const entry = f.keep(tlbIndex(va));
      f.unlikely(
        i64.gtU(i64.xor(va, i64.load(entry, tlb)), n64(4096 - (group.hi - group.lo))),
        () => f.set(host, zero),
        () => f.set(host, i32.add(i32.wrap(this.x1), i32.load(entry, tlb + 8))),
      );
    };
    // One that lasts may still be known from another block.
    if (this.pointers.lasting.has(group.base)) f.if(i32.eqz(host), lookUp);
    else lookUp();
    return group;
  }

  load(bytes: 1 | 2 | 4 | 8): HostAddress {
    const { f } = this;
    const group = this.group();
    const at = f.temp(I32);
    const single = (): void => {
      const va = f.keep(i64.add(this.x1, this.imm));
      const entry = f.keep(tlbIndex(va));
      f.unlikely(
        i64.gtU(i64.xor(va, i64.load(entry, TLB_LOAD)), n64(4096 - bytes)),
        () => {
          f.set(at, call(this.lib.loadSlow, va, n32(bytes)));
          this.orFault(at);
        },
        () => f.set(at, i32.add(i32.wrap(va), i32.load(entry, TLB_LOAD + 8))),
      );
    };
    if (!group) {
      single();
      return { base: at, offset: 0 };
    }
    const host = this.hosts.get(group)!;
    f.unlikely(i32.eqz(host), single, () => f.set(at, i32.add(host, this.imm32)));
    return { base: at, offset: 0 };
  }

  store(bytes: 1 | 2 | 4 | 8, value: I64x | F64x): void {
    const { f } = this;
    const group = this.group();
    const write = (at: I32x): void => {
      if (value.type === F64) f.storeF64(at, value as F64x);
      else f.storeLow(at, value as I64x, bytes);
    };
    const single = (): void => {
      const va = f.keep(i64.add(this.x1, this.imm));
      const entry = f.keep(tlbIndex(va));
      f.unlikely(
        i64.gtU(i64.xor(va, i64.load(entry, TLB_STORE)), n64(4096 - bytes)),
        () => {
          const raw = value.type === F64 ? i64.reinterpret(value as F64x) : (value as I64x);
          this.orFault(call(this.lib.storeSlow, va, raw, n32(bytes)));
        },
        () => write(i32.add(i32.wrap(va), i32.load(entry, TLB_STORE + 8))),
      );
    };
    if (!group) return single();
    const host = this.hosts.get(group)!;
    f.unlikely(i32.eqz(host), single, () => write(i32.add(host, this.imm32)));
  }

  atomic(bytes: 4 | 8, write: boolean): I32x {
    const { f } = this;
    const tlb = write ? TLB_STORE : TLB_LOAD;
    const va = this.x1;
    const entry = f.keep(tlbIndex(va));
    const host = f.temp(I32);
    f.unlikely(
      i64.ne(i64.and(va, n64(-4096 | (bytes - 1))), i64.load(entry, tlb)),
      () => {
        f.set(host, call(this.lib.atomicSlow, va, n32(bytes), n32(write ? ACCESS_WRITE : ACCESS_READ)));
        this.orFault(host);
      },
      () => f.set(host, i32.add(i32.wrap(va), i32.load(entry, tlb + 8))),
    );
    return host;
  }
}

function eachBit(set: number, body: (bit: number) => void): void {
  for (let s = set; s; s &= s - 1) body(31 - Math.clz32(s & -s));
}
