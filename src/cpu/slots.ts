/**
 * The decoded form of instructions that the interpreter runs from.
 *
 * A slot is 8 bytes: u16 handler, u8 a, u8 b, i32 c. Register fields are byte
 * offsets into the register file, so that no shift is needed at run time.
 *   rd in a, rs1 in b, rs2 in c       (register operations)
 *   rd in a, rs1 in b, immediate in c (immediates, loads, jumps)
 *   rs2 in a, rs1 in b, immediate in c (stores, branches)
 *   fused multiply-add: rs2, rs3 and the rounding mode are bytes 0, 1, 2 of c
 *
 * One instruction can have several handlers: for each length, for branches
 * that stay on the page or leave it, and for rounding modes.
 */
import type { Insn } from './decode.ts';
import { OP_INFO, type OpName, RM_DYNAMIC, RM_NEAREST } from './ops.ts';
import { FAST } from './emit.ts';

/**
 * near: forward on the same page. back: a jump within the page that counts for
 * finding hot code. odd: a rounding mode that only the careful interpreter does.
 */
export type Form = '' | 'near' | 'back' | 'far' | 'odd';
export interface Handler {
  readonly name: OpName;
  readonly length: 2 | 4;
  readonly form: Form;
  /** Rounding mode the handler is specialised for. */
  readonly rm: number;
}

/** Not decoded yet. */
export const SLOT_EMPTY = 0;
/** Four bytes long, but the page ends after two. */
export const SLOT_STRADDLE = 1;
export const SLOT_PAGE_END = 2;
export const FIRST_HANDLER = 3;

export const HANDLERS: Handler[] = [];
const numbers = new Map<string, number>();

const COMPRESSIBLE = new Set<OpName>(['addi', 'fld', 'ld', 'lw', 'fsd', 'sd', 'sw', 'addiw', 'lui', 'srli', 'srai', 'andi', 'sub', 'xor', 'or', 'and', 'subw', 'addw', 'jal', 'beq', 'bne', 'slli', 'jalr', 'add', 'ebreak', 'illegal']);

for (const { name, kind } of OP_INFO) {
  const rms = [0, 1, 2, 3, 4].filter((rm) => rm === RM_NEAREST || FAST[`${name}:${rm}`]);
  const forms: [Form, number][] = kind === 'branch' || name === 'jal' ? [['near', 0], ['back', 0], ['far', 0]] : kind === 'farith' ? [...rms.map((rm): [Form, number] => ['', rm]), ['odd', 0]] : [['', 0]];
  for (const length of COMPRESSIBLE.has(name) ? ([2, 4] as const) : ([4] as const)) {
    for (const [form, rm] of forms) {
      numbers.set(`${name}/${length}/${form}/${rm}`, FIRST_HANDLER + HANDLERS.length);
      HANDLERS.push({ name, length, form, rm });
    }
  }
}

const xDest = (r: number): number => ((r + 31) & 31) * 8;

/** Writes the slot for `insn`, which sits at `offset` in its page. `alone` is for slots outside a decoded page, where all jumps are far. */
export function writeSlot(view: DataView, at: number, insn: Insn, offset: number, alone = false): void {
  const info = OP_INFO[insn.op]!;
  const [d, , s2] = info.regs;
  let form: Form = '';
  let rm = 0;
  let a = d === 'x' ? xDest(insn.rd) : insn.rd * 8;
  const b = insn.rs1 * 8;
  let c = insn.imm;
  if (info.kind === 'branch' || info.name === 'jal') {
    const target = offset + insn.imm;
    if (alone || target < 0 || target > 4094) form = 'far';
    else {
      form = insn.imm > 0 && (info.kind === 'branch' || insn.rd === 0) ? 'near' : 'back';
      c = insn.imm * 4;
    }
    if (info.kind === 'branch') a = insn.rs2 * 8;
  } else if (info.kind === 'store') a = insn.rs2 * 8;
  else if (info.kind === 'farith') {
    rm = insn.rm === RM_DYNAMIC ? RM_NEAREST : insn.rm;
    if (rm !== RM_NEAREST && !FAST[`${info.name}:${rm}`]) {
      form = 'odd';
      rm = 0;
    }
    c = (insn.rs2 * 8) | ((insn.rs3 * 8) << 8) | (insn.rm << 16);
  } else if (s2 !== '-') c = insn.rs2 * 8;
  const handler = numbers.get(`${info.name}/${insn.length}/${form}/${rm}`);
  if (handler === undefined) throw new Error(`no handler for ${info.name} ${insn.length} ${form} ${rm}`);
  view.setUint16(at, handler, true);
  view.setUint8(at + 2, a);
  view.setUint8(at + 3, b);
  view.setInt32(at + 4, c, true);
}
