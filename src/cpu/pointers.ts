/**
 * Finds memory accesses that can share one address translation.
 *
 * Compiled code often goes through the same register several times: saving
 * registers around a call, or reading the fields of a structure. Such accesses
 * form a group. The first one looks the page up and checks that the whole
 * group lies in it. Then the others only add their offset.
 */
import type { Insn } from './decode.ts';
import { OP_INFO } from './ops.ts';
import type { Block, Region } from './region.ts';

const SP = 2;
/** Groups that reach further would lie in two pages too often. */
const MAX_SPAN = 2048;

export interface Group {
  readonly base: number;
  /** Range of bytes relative to the register. */
  lo: number;
  hi: number;
  /** Contains stores, so the page has to be writable. */
  store: boolean;
  count: number;
}

export interface Pointers {
  /** Registers with the same group in the whole region. */
  readonly lasting: ReadonlyMap<number, Group>;
  /** The groups of a block, by instruction. */
  of(block: Block): (Group | undefined)[];
}

const isAccess = (insn: Insn): boolean => insn.rs1 !== 0 && (OP_INFO[insn.op]!.kind === 'load' || OP_INFO[insn.op]!.kind === 'store');

export function accessBytes(insn: Insn): number {
  const size = OP_INFO[insn.op]!.name.replace(/^f/, '')[1]!;
  return { b: 1, h: 2, w: 4, d: 8 }[size]!;
}

const start = (insn: Insn): Group => ({ base: insn.rs1, lo: insn.imm, hi: insn.imm + accessBytes(insn), store: OP_INFO[insn.op]!.kind === 'store', count: 1 });

/** Takes an access into the group, unless that makes it too wide. */
function join(group: Group, insn: Insn): boolean {
  const { lo, hi, store } = start(insn);
  if (Math.max(hi, group.hi) - Math.min(lo, group.lo) > MAX_SPAN) return false;
  group.lo = Math.min(lo, group.lo);
  group.hi = Math.max(hi, group.hi);
  group.store ||= store;
  group.count++;
  return true;
}

const writes = (insn: Insn, reg: number): boolean => OP_INFO[insn.op]!.regs[0] === 'x' && insn.rd === reg;

export function findPointers({ blocks }: Region): Pointers {
  /** Registers that keep their value, and the stack pointer, which mostly does. */
  const lasting = new Map<number, Group>();
  const unfit = new Set<number>();
  for (const { insns } of blocks) {
    for (const insn of insns) {
      if (isAccess(insn)) {
        const group = lasting.get(insn.rs1);
        if (!group) lasting.set(insn.rs1, start(insn));
        else if (!join(group, insn)) unfit.add(insn.rs1);
      }
      if (OP_INFO[insn.op]!.regs[0] === 'x' && insn.rd !== SP) unfit.add(insn.rd);
    }
  }
  for (const [reg, group] of lasting) if (unfit.has(reg) || group.count < 2) lasting.delete(reg);

  const of = ({ insns }: Block): (Group | undefined)[] => {
    const open = new Map<number, Group>();
    const result = insns.map((insn) => {
      let group: Group | undefined;
      if (isAccess(insn)) {
        group = lasting.get(insn.rs1) ?? open.get(insn.rs1);
        if (!group || (!lasting.has(insn.rs1) && !join(group, insn))) open.set(insn.rs1, (group = start(insn)));
      }
      for (const reg of open.keys()) if (writes(insn, reg)) open.delete(reg);
      return group;
    });
    return result.map((group) => (group && group.count > 1 ? group : undefined));
  };
  return { lasting, of };
}
