/**
 * Keeps track of the frames that code came from: their decoded copies, and the
 * bytes they had when they were decoded or compiled. All code of a frame stems
 * from the same bytes; a frame that changed is dropped as a whole.
 */
import { decode } from './decode.ts';
import { PAGE_SIZE, TLB_ENTRIES, TLB_ENTRY_BYTES, TLB_FETCH } from './layout.ts';
import { OP_INFO } from './ops.ts';
import { DECODED_FRAME, DECODED_MAP, DECODED_MAP_ENTRIES, DECODED_PAGES, DECODED_POOL, DECODED_STRIDE } from './private.ts';
import { SLOT_EMPTY, SLOT_PAGE_END, SLOT_STRADDLE, writeSlot } from './slots.ts';

const WORDS = PAGE_SIZE / 4;

export interface CodeFrame {
  readonly frame: number;
  readonly bytes: Int32Array;
  /** Address of the decoded copy, 0 if there is none. */
  slots: number;
}

/** Views of the one memory. It never grows, so they stay valid. */
export class Views {
  readonly u8: Uint8Array;
  readonly u16: Uint16Array;
  readonly i32: Int32Array;
  readonly f64: Float64Array;
  readonly data: DataView;
  constructor(memory: WebAssembly.Memory) {
    this.u8 = new Uint8Array(memory.buffer);
    this.u16 = new Uint16Array(memory.buffer);
    this.i32 = new Int32Array(memory.buffer);
    this.f64 = new Float64Array(memory.buffer);
    this.data = new DataView(memory.buffer);
  }
}

/** Empties a translation cache. An empty entry holds a page that belongs to another entry, so it never matches. */
export function clearTlb(mem: Views, tlb: number): void {
  mem.i32.fill(0, tlb >> 2, (tlb + TLB_ENTRIES * TLB_ENTRY_BYTES) >> 2);
  mem.i32[tlb >> 2] = PAGE_SIZE;
}

export class CodePages {
  readonly codeFrames = new Uint8Array(1 << 20);
  readonly known = new Map<number, CodeFrame>();
  decodedPages = 0;
  /** Called for a frame whose code goes away. */
  onDrop: (frame: CodeFrame) => void = () => {};
  private readonly mem: Views;
  private readonly freeSlots: number[] = [];
  /** Decoded pages in the order they were made, oldest first. */
  private readonly inUse: CodeFrame[] = [];

  constructor(mem: Views) {
    this.mem = mem;
    for (let i = DECODED_PAGES - 1; i >= 0; i--) this.freeSlots.push(DECODED_POOL + i * DECODED_STRIDE);
  }

  /** The record of a frame, with a copy of its bytes. */
  remember(frame: number): CodeFrame {
    let code = this.known.get(frame);
    if (code && !this.unchanged(code)) {
      this.drop(frame);
      code = undefined;
    }
    if (!code) {
      const start = frame * WORDS;
      code = { frame, bytes: this.mem.i32.slice(start, start + WORDS), slots: 0 };
      this.known.set(frame, code);
      this.codeFrames[frame] = 1;
    }
    return code;
  }

  private unchanged(code: CodeFrame): boolean {
    const { bytes } = code;
    const now = this.mem.i32;
    const start = code.frame * WORDS;
    for (let i = 0; i < WORDS; i++) if (bytes[i] !== now[start + i]) return false;
    return true;
  }

  drop(frame: number): void {
    const code = this.known.get(frame);
    if (!code) return;
    this.known.delete(frame);
    this.codeFrames[frame] = 0;
    if (code.slots) this.releaseSlots(code);
    this.onDrop(code);
  }

  /** Drops the frames whose bytes changed. */
  sync(): void {
    for (const code of [...this.known.values()]) if (!this.unchanged(code)) this.drop(code.frame);
  }

  private releaseSlots(code: CodeFrame): void {
    const { i32 } = this.mem;
    const map = (DECODED_MAP >> 2) + (code.frame & (DECODED_MAP_ENTRIES - 1));
    if (i32[map] === code.slots) i32[map] = 0;
    // The contents stay: the interpreter may be in the middle of an instruction from this page.
    i32[(code.slots + DECODED_FRAME) >> 2] = 0;
    this.inUse.splice(this.inUse.indexOf(code), 1);
    this.freeSlots.push(code.slots);
    code.slots = 0;
    clearTlb(this.mem, TLB_FETCH);
  }

  /** Address of the decoded copy of a physical page. */
  decodedPage(phys: number): number {
    const frame = phys >>> 12;
    const code = this.remember(frame);
    if (!code.slots) {
      if (!this.freeSlots.length) this.releaseSlots(this.inUse[0]!);
      code.slots = this.freeSlots.pop()!;
      this.inUse.push(code);
      const { i32, u16 } = this.mem;
      i32.fill(0, code.slots >> 2, (code.slots + DECODED_STRIDE) >> 2);
      u16[(code.slots + 2048 * 8) >> 1] = SLOT_PAGE_END;
      i32[(code.slots + DECODED_FRAME) >> 2] = frame;
      this.decodedPages++;
    }
    this.mem.i32[(DECODED_MAP >> 2) + (frame & (DECODED_MAP_ENTRIES - 1))] = code.slots;
    return code.slots;
  }

  /**
   * Decodes from `offset` up to the next jump. Everything up to there is going
   * to run, so a decoded slot also says that the code has been reached, which
   * the compiler makes use of.
   */
  decodeFrom(slots: number, offset: number): void {
    const { u16, data } = this.mem;
    const frame = this.mem.i32[(slots + DECODED_FRAME) >> 2]!;
    // Dropped in the meantime: the caller looks the page up again.
    if (!frame) return;
    if (this.remember(frame).slots !== slots) return;
    const start = frame * PAGE_SIZE;
    for (let at = offset; at < PAGE_SIZE; ) {
      const slot = slots + at * 4;
      if (u16[slot >> 1] !== SLOT_EMPTY) return;
      const low = u16[(start + at) >> 1]!;
      if ((low & 3) === 3 && at === PAGE_SIZE - 2) {
        u16[slot >> 1] = SLOT_STRADDLE;
        return;
      }
      const insn = decode((low & 3) === 3 ? low | (u16[(start + at + 2) >> 1]! << 16) : low);
      writeSlot(data, slot, insn, at);
      const { kind } = OP_INFO[insn.op]!;
      if (kind === 'branch' || kind === 'jump' || kind === 'system') return;
      at += insn.length;
    }
  }
}
