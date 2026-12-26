/**
 * Finds the code to compile together: everything that can be reached from a
 * hot address by direct jumps and branches, but not through calls. Then works
 * out which registers have to be loaded on the way in and stored on the way out.
 */
import type { CodeFrame, CodePages, Views } from './codepages.ts';
import { decode, type Insn } from './decode.ts';
import { PAGE_SIZE } from './layout.ts';
import { CSR_FCSR, CSR_FFLAGS, CSR_FRM, Op, OP_INFO, type OpName } from './ops.ts';
import { REGION_MAX_PAGES } from './private.ts';

const MAX_INSNS = 2000;
/** Largest table for jumps through a register, in bytes of code that it covers. */
const MAX_TABLE = 16384;

/** A set of registers: x0..x31 and f0..f31 as bits. */
export interface RegSet {
  x: number;
  f: number;
}

/**
 * A run of instructions, or the one place where all jumps through a register
 * look for their target in the region. That one has no instructions.
 */
export interface Block {
  /** Distance from the start of the region's first page. */
  readonly start: number;
  readonly insns: Insn[];
  /** Offset of each instruction. */
  readonly at: number[];
  /** Offset behind the last instruction. */
  end: number;
  /** Blocks that this one continues at. Behind a call nothing is left in locals, see `returns`. */
  successors: number[];
  /** Ends with a call, and its only successor is where that returns to. */
  returns: boolean;
  /** Registers that may differ from the saved state at the start and at the end. */
  dirtyIn: RegSet;
  dirtyOut: RegSet;
  /** Registers whose value matters at the start. */
  liveIn: RegSet;
}

export interface Region {
  readonly blocks: Block[];
  /** Block that starts at an offset. */
  readonly blockAt: Map<number, number>;
  /** The block that jumps through registers go to, if there is one. */
  readonly table: number | undefined;
  /** Blocks the dispatcher may enter. */
  readonly entries: number[];
  readonly pages: { delta: number; code: CodeFrame }[];
  /** Address of the first page. */
  readonly base: number;
  /** Contains instructions that differ between fast and precise floating point. */
  readonly usesFloat: boolean;
  /** Whether there is any way back. */
  readonly hasLoop: boolean;
  /** Addresses where the code goes on, but the region was large enough. */
  readonly cuts: number[];
}

/** A CSR access that may switch between fast and precise floating point. It ends a block. */
export function mayChangeMode(insn: Insn): boolean {
  const name = OP_INFO[insn.op]!.name;
  if (insn.imm !== CSR_FFLAGS && insn.imm !== CSR_FRM && insn.imm !== CSR_FCSR) return false;
  if (name === 'csrrs' && insn.rs1 === 0 && insn.imm === CSR_FRM) return false;
  // Only sets flags.
  return !(name.startsWith('csrrs') && insn.rd === 0 && insn.imm === CSR_FFLAGS);
}

/** Whether an instruction can end the region in the middle of a block. */
export function mayLeave(insn: Insn, precise: boolean): boolean {
  const { kind, rm } = OP_INFO[insn.op]!;
  return kind === 'load' || kind === 'store' || kind === 'atomic' || (precise && kind === 'farith' && !!rm && insn.rm === 7);
}

/** Whether a jump is a call, by the registers that the manual reserves for return addresses. */
export function isCall(insn: Insn): boolean {
  return OP_INFO[insn.op]!.kind === 'jump' && (insn.rd === 1 || insn.rd === 5);
}

/** A jump through a register that is neither a call nor a return: mostly a switch statement. */
export function isTableJump(insn: Insn): boolean {
  return OP_INFO[insn.op]!.name === 'jalr' && insn.rd === 0 && insn.rs1 !== 1 && insn.rs1 !== 5;
}

function endsBlock(insn: Insn): boolean {
  const { kind } = OP_INFO[insn.op]!;
  return kind === 'branch' || kind === 'jump' || kind === 'system' || (kind === 'csr' && mayChangeMode(insn));
}

export class RegionFinder {
  private readonly mem: Views;
  private readonly pages: CodePages;
  /** Physical page at an address if it can be executed, else 0. */
  private readonly walk: (va: number) => number;
  /** Compile code that has not run yet. */
  private readonly everything: boolean;

  constructor(mem: Views, pages: CodePages, walk: (va: number) => number, everything: boolean) {
    this.mem = mem;
    this.pages = pages;
    this.walk = walk;
    this.everything = everything;
  }

  /** Whether the program ran the code at an address before. */
  wasReached(va: number): boolean {
    const phys = this.walk(va);
    const code = phys ? this.pages.known.get(phys >>> 12) : undefined;
    return !!code?.slots && this.mem.u16[(code.slots + (va % PAGE_SIZE) * 4) >> 1] !== 0;
  }

  /**
   * Code that `pc` leads to. `others` are more hot addresses. Those that lead
   * back into the same code belong to it, like the cases of a switch
   * statement. `known` says which addresses are entries of compiled code, and
   * names the other entries of that code, which become part of this region.
   * `stopsAt` tells whether to stop at an existing entry or follow it into a switch.
   */
  find(pc: number, others: readonly number[], known: (phys: number, va: number) => readonly number[] | undefined, stopsAt: (phys: number, followTables: boolean) => boolean, precise: boolean): Region | undefined {
    const { u16 } = this.mem;
    const pages = new Map<number, CodeFrame | null>();
    const pageOf = (va: number): CodeFrame | undefined => {
      const number = Math.floor(va / PAGE_SIZE);
      let code = pages.get(number);
      if (code === undefined) {
        const phys = pages.size < REGION_MAX_PAGES ? this.walk(va) : 0;
        code = phys ? this.pages.remember(phys >>> 12) : null;
        // Pages that are not used do not count towards the limit.
        if (code) pages.set(number, code);
      }
      return code ?? undefined;
    };
    const fetch = (va: number): Insn | undefined => {
      const code = pageOf(va);
      if (!code) return undefined;
      const offset = va % PAGE_SIZE;
      if (!this.everything && code.slots && va !== pc && u16[(code.slots + offset * 4) >> 1] === 0) return undefined;
      const low = u16[(code.frame * PAGE_SIZE + offset) >>> 1]!;
      if ((low & 3) !== 3) return decode(low);
      if (offset < PAGE_SIZE - 2) return decode(low | (u16[(code.frame * PAGE_SIZE + offset + 2) >>> 1]! << 16));
      const next = pageOf(va + 2);
      return next && decode(low | (u16[(next.frame * PAGE_SIZE) >>> 1]! << 16));
    };

    let insns = new Map<number, Insn>();
    const leaders = new Set<number>();
    const landings = new Set<number>();
    const returns = new Set<number>();
    const cuts = new Set<number>();
    /**
     * Whether to end where other compiled code begins. Without it the same code is compiled
     * again for everything that leads there, which costs large programs most of their time.
     */
    let stops = true;
    const isFull = (at: number): boolean => {
      if (insns.size >= MAX_INSNS) return true;
      // Always so in the second half, so that long code falls into the same pieces from wherever it is entered.
      const code = (stops ? at !== pc : insns.size > MAX_INSNS / 2) && pageOf(at);
      // A late switch case may lead back to an already compiled indirect jump.
      return !!code && stopsAt(code.frame * PAGE_SIZE + (at % PAGE_SIZE), insns.size < MAX_INSNS / 2);
    };
    /** Follows the code from an address. Tells whether it met any of `old`. */
    const explore = (root: number, old?: ReadonlyMap<number, Insn>): boolean => {
      let met = false;
      const queue = [root];
      landings.add(root);
      const lead = (at: number): void => {
        // An explicit jump to an old leader joins the region just like falling through to it.
        met ||= !!old?.has(at);
        if (leaders.has(at)) return;
        leaders.add(at);
        queue.push(at);
      };
      leaders.add(root);
      for (let start = queue.pop(); start !== undefined; start = queue.pop()) {
        let at = start;
        for (;;) {
          if (insns.has(at)) {
            met ||= !!old?.has(at);
            break;
          }
          const insn = isFull(at) ? undefined : fetch(at);
          if (!insn) {
            if (insns.size >= MAX_INSNS || pages.size >= REGION_MAX_PAGES) cuts.add(at);
            break;
          }
          insns.set(at, insn);
          const { name, kind } = OP_INFO[insn.op]!;
          const next = at + insn.length;
          if (kind === 'branch') {
            lead(next);
            lead(at + insn.imm);
          } else if (name === 'jal' && insn.rd === 0) lead(at + insn.imm);
          else if (isCall(insn) || name === 'ecall') {
            // The program comes back here after the call.
            lead(next);
            landings.add(next);
            returns.add(next);
          } else if (kind === 'csr' && mayChangeMode(insn)) lead(next);
          if (endsBlock(insn)) break;
          at = next;
        }
      }
      return met;
    };
    explore(pc);
    if (!insns.has(pc)) return undefined;
    // Larger regions keep more registers around, which every call pays for.
    // So this is only done where a jump can profit from it.
    const isMerged = [...insns.values()].some(isTableJump);
    if (isMerged) {
      // The cases of a switch statement were entered one by one. They belong together.
      stops = false;
      for (const set of [insns, leaders, landings, returns, cuts]) set.clear();
      explore(pc);
    }
    for (const other of isMerged ? others : []) {
      if (insns.has(other) || insns.size > MAX_INSNS / 2) continue;
      // Tried on a copy, since it may lead somewhere else.
      const before = { insns, leaders: [...leaders], landings: [...landings], returns: [...returns], cuts: [...cuts] };
      insns = new Map(insns);
      if (explore(other, before.insns)) continue;
      insns = before.insns;
      for (const [set, old] of [[leaders, before.leaders], [landings, before.landings], [returns, before.returns], [cuts, before.cuts]] as const) {
        set.clear();
        for (const at of old) set.add(at);
      }
    }
    // Grows while it is walked, when compiled code is taken over.
    for (const at of insns.keys()) {
      const code = pageOf(at);
      const siblings = code && known(code.frame * PAGE_SIZE + (at % PAGE_SIZE), at);
      if (!siblings) continue;
      leaders.add(at);
      landings.add(at);
      if (isMerged && insns.size < MAX_INSNS / 2) for (const other of siblings) if (!insns.has(other)) explore(other);
    }

    // Pages in the order of their addresses. The first one is the base.
    const touched = new Set<number>();
    for (const [at, insn] of insns) touched.add(Math.floor(at / PAGE_SIZE)).add(Math.floor((at + insn.length - 1) / PAGE_SIZE));
    const used = [...pages].filter((p): p is [number, CodeFrame] => p[1] !== null && touched.has(p[0])).sort((a, b) => a[0] - b[0]);
    const first = used[0]![0];
    const base = first * PAGE_SIZE;
    const blocks: Block[] = [];
    const blockAt = new Map<number, number>();
    for (const start of [...leaders].filter((at) => insns.has(at)).sort((a, b) => a - b)) {
      const block: Block = { start: start - base, insns: [], at: [], end: 0, successors: [], returns: false, dirtyIn: { x: 0, f: 0 }, dirtyOut: { x: 0, f: 0 }, liveIn: { x: 0, f: 0 } };
      let at = start;
      for (;;) {
        const insn = insns.get(at)!;
        block.insns.push(insn);
        block.at.push(at - base);
        at += insn.length;
        if (endsBlock(insn) || leaders.has(at) || !insns.has(at)) break;
      }
      block.end = at - base;
      blockAt.set(block.start, blocks.length);
      blocks.push(block);
    }
    // Where jumps through registers may go: to any landing that is not just the return from a call.
    let table: number | undefined;
    const targets = [...landings].filter((at) => !returns.has(at) && insns.has(at)).map((at) => at - base).sort((a, b) => a - b);
    if (targets.length && blocks.some(({ insns: list }) => isTableJump(list[list.length - 1]!))) {
      table = blocks.length;
      const successors = targets.filter((at) => at - targets[0]! < MAX_TABLE).map((at) => blockAt.get(at)!);
      blocks.push({ start: -1, insns: [], at: [], end: -1, successors, returns: false, dirtyIn: { x: 0, f: 0 }, dirtyOut: { x: 0, f: 0 }, liveIn: { x: 0, f: 0 } });
    }
    let usesFloat = false;
    let hasLoop = false;
    blocks.forEach((block, i) => {
      if (i === table) {
        hasLoop = true;
        return;
      }
      for (const insn of block.insns) {
        const { kind } = OP_INFO[insn.op]!;
        if (kind === 'farith' || (kind === 'csr' && mayChangeMode(insn))) usesFloat = true;
      }
      const last = block.insns[block.insns.length - 1]!;
      block.returns = isCall(last) && blockAt.has(block.end);
      if (isTableJump(last) && table !== undefined) block.successors.push(table);
      for (const to of block.returns ? [block.end] : exitsOf(block)) {
        const target = blockAt.get(to);
        if (target === undefined || block.successors.includes(target)) continue;
        block.successors.push(target);
        if (target <= i) hasLoop = true;
      }
    });
    const entries = [...landings].map((at) => blockAt.get(at - base)).filter((b) => b !== undefined);
    const region: Region = { blocks, blockAt, table, entries, base, usesFloat, hasLoop, cuts: [...cuts].filter((at) => !insns.has(at)), pages: used.map(([page, code]) => ({ delta: page - first, code })) };
    analyse(region, precise);
    return region;
  }
}

/** Offsets that a block goes on to directly, in the order taken, not taken. */
export function exitsOf(block: Block): number[] {
  if (!block.insns.length) return [];
  const last = block.insns.length - 1;
  const insn = block.insns[last]!;
  const { name, kind } = OP_INFO[insn.op]!;
  if (kind === 'branch') return [block.at[last]! + insn.imm, block.end];
  if (kind === 'jump') return name === 'jal' && insn.rd === 0 ? [block.at[last]! + insn.imm] : [];
  return kind === 'system' ? [] : [block.end];
}

/** Registers read and written by one instruction. */
export function usesOf(insn: Insn, uses: RegSet, defs: RegSet): void {
  const { regs } = OP_INFO[insn.op]!;
  uses.x = uses.f = defs.x = defs.f = 0;
  if (regs[0] === 'x') defs.x = (1 << insn.rd) & ~1;
  else if (regs[0] === 'f') defs.f = 1 << insn.rd;
  const read = (file: string | undefined, n: number): void => {
    if (file === 'x') uses.x |= 1 << n;
    else if (file === 'f') uses.f |= 1 << n;
  };
  read(regs[1], insn.rs1);
  read(regs[2], insn.rs2);
  read(regs[3], insn.rs3);
  uses.x &= ~1;
}

/**
 * Two passes over the graph. Forward: which registers may have been written
 * since the region was entered. Those are stored at every way out. Backward:
 * which registers matter, where a way out needs all it is going to store.
 */
function analyse({ blocks, hasLoop }: Region, precise: boolean): void {
  const uses = { x: 0, f: 0 };
  const defs = { x: 0, f: 0 };
  const defined: RegSet[] = blocks.map((block) => {
    const all = { x: 0, f: 0 };
    for (const insn of block.insns) {
      usesOf(insn, uses, defs);
      all.x |= defs.x;
      all.f |= defs.f;
    }
    return all;
  });
  const queue = blocks.map((_, i) => i);
  const queued = new Set(queue);
  for (const i of queued) {
    queued.delete(i);
    const block = blocks[i]!;
    block.dirtyOut = { x: block.dirtyIn.x | defined[i]!.x, f: block.dirtyIn.f | defined[i]!.f };
    if (block.returns) continue;
    for (const s of block.successors) {
      const to = blocks[s]!.dirtyIn;
      const x = to.x | block.dirtyOut.x;
      const f = to.f | block.dirtyOut.f;
      if (x !== to.x || f !== to.f) {
        blocks[s]!.dirtyIn = { x, f };
        queued.add(s);
      }
    }
  }

  /** What a block needs itself, before it writes it. */
  const needed: RegSet[] = blocks.map((block, i) => {
    // A block may be a loop head, and time slices end there.
    const need = hasLoop ? { ...block.dirtyIn } : { x: 0, f: 0 };
    const written = { x: 0, f: 0 };
    for (const insn of block.insns) {
      usesOf(insn, uses, defs);
      need.x |= uses.x & ~written.x;
      need.f |= uses.f & ~written.f;
      if (mayLeave(insn, precise)) {
        need.x |= block.dirtyIn.x & ~written.x;
        need.f |= block.dirtyIn.f & ~written.f;
      }
      written.x |= defs.x;
      written.f |= defs.f;
    }
    const last = block.insns[block.insns.length - 1];
    const leaves = !last || exitsOf(block).length !== block.successors.length || block.successors.length === 0 || (OP_INFO[last.op]!.kind === 'csr' && mayChangeMode(last));
    if (leaves) {
      need.x |= block.dirtyIn.x & ~defined[i]!.x;
      need.f |= block.dirtyIn.f & ~defined[i]!.f;
    }
    return need;
  });
  const before: number[][] = blocks.map(() => []);
  blocks.forEach((block, i) => block.successors.forEach((s) => before[s]!.push(i)));
  const back = new Set(blocks.map((_, i) => blocks.length - 1 - i));
  for (const i of back) {
    back.delete(i);
    const block = blocks[i]!;
    const live = { ...needed[i]! };
    for (const s of block.returns ? [] : block.successors) {
      live.x |= blocks[s]!.liveIn.x & ~defined[i]!.x;
      live.f |= blocks[s]!.liveIn.f & ~defined[i]!.f;
    }
    if (live.x !== block.liveIn.x || live.f !== block.liveIn.f) {
      block.liveIn = live;
      for (const p of before[i]!) back.add(p);
    }
  }
}

export const isOp = (insn: Insn, name: OpName): boolean => insn.op === Op[name];
