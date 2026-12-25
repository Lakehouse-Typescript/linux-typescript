/** A bare machine for tests: memory, page tables and a CPU, without a kernel. */
import { createCpu } from '../../../src/cpu/cpu.ts';
import {
  type Access, ACCESS_EXEC, ACCESS_READ, ACCESS_WRITE, EXIT_ECALL, FIRST_FRAME, PAGE_SIZE, PTE_EXEC, PTE_PRESENT, PTE_READ, PTE_WRITE, STATE, STATE_F, STATE_FFLAGS, STATE_FP_PRECISE, STATE_FRM, STATE_PC,
  STATE_RES_ADDR, STATE_SAVE_BYTES, STATE_X,
} from '../../../src/cpu/layout.ts';
import type { Cpu, CpuOptions } from '../../../src/cpu/types.ts';
import { asm } from './asm.ts';

export const R = PTE_READ;
export const W = PTE_WRITE;
export const X = PTE_EXEC;

export class Machine {
  readonly memory: WebAssembly.Memory;
  readonly u8: Uint8Array;
  readonly i32: Int32Array;
  readonly view: DataView;
  readonly cpu: Cpu;
  /** Every fault the CPU reported. */
  readonly faults: { va: number; access: Access }[] = [];
  /** Decides about faults. By default they are refused. */
  onFault: (va: number, access: Access) => boolean = () => false;
  time = 0n;
  root: number;
  private nextFrame: number;
  private copier: { root: number; from: number; code: number } | null = null;

  /** `first` is the first frame to use. */
  constructor(options: CpuOptions = {}, megabytes = 16, first = FIRST_FRAME) {
    this.nextFrame = first;
    this.memory = new WebAssembly.Memory({ initial: megabytes * 16, maximum: megabytes * 16 });
    this.u8 = new Uint8Array(this.memory.buffer);
    this.i32 = new Int32Array(this.memory.buffer);
    this.view = new DataView(this.memory.buffer);
    this.cpu = createCpu(
      this.memory,
      {
        pageFault: (va, access) => {
          this.faults.push({ va, access });
          return this.onFault(va, access);
        },
        readTime: () => this.time,
      },
      options,
    );
    this.root = this.newRoot();
    this.cpu.setPageTable(this.root);
    this.reset();
  }

  reset(): void {
    this.u8.fill(0, STATE, STATE + STATE_SAVE_BYTES);
    this.view.setBigInt64(STATE_RES_ADDR, -1n, true);
  }
  frame(): number {
    const f = this.nextFrame++;
    if ((f + 1) * PAGE_SIZE > this.u8.length) throw new Error('test machine is out of memory');
    return f;
  }
  newRoot(): number {
    return this.frame() * PAGE_SIZE;
  }
  /** Address of the page table entry for va. */
  pte(va: number, root = this.root): number {
    const page = Math.floor(va / PAGE_SIZE);
    let table = root;
    for (const index of [Math.floor(page / 2 ** 20) & 1023, (page >>> 10) & 1023]) {
      const at = table + index * 4;
      if (!(this.i32[at >>> 2]! & PTE_PRESENT)) this.i32[at >>> 2] = (this.frame() * PAGE_SIZE) | PTE_PRESENT;
      table = (this.i32[at >>> 2]! & -PAGE_SIZE) >>> 0;
    }
    return table + (page & 1023) * 4;
  }
  /** Maps one page and returns its frame. */
  map(va: number, flags = R | W | X, frame = this.frame(), root = this.root): number {
    this.i32[this.pte(va, root) >>> 2] = (frame * PAGE_SIZE) | flags | PTE_PRESENT;
    this.cpu.flushPage(va);
    return frame;
  }
  unmap(va: number): void {
    this.i32[this.pte(va) >>> 2] = 0;
    this.cpu.flushPage(va);
  }
  phys(va: number): number {
    const entry = this.i32[this.pte(va) >>> 2]!;
    if (!(entry & PTE_PRESENT)) throw new Error(`0x${va.toString(16)} is not mapped`);
    return ((entry & -PAGE_SIZE) >>> 0) + (va % PAGE_SIZE);
  }
  mapRange(start: number, end: number, flags = R | W | X): void {
    for (let va = Math.floor(start / PAGE_SIZE) * PAGE_SIZE; va < end; va += PAGE_SIZE) this.map(va, flags);
  }
  /** Writes from outside, like a kernel: code that was there is forgotten. */
  write(va: number, bytes: ArrayLike<number>): void {
    for (let i = 0; i < bytes.length; i++) {
      const phys = this.phys(va + i);
      if (i === 0 || phys % PAGE_SIZE === 0) this.cpu.dropCode(Math.floor(phys / PAGE_SIZE));
      this.u8[phys] = bytes[i]!;
    }
  }
  /** Fills a frame the way a program does it, with store instructions. */
  store(frame: number, bytes: Uint8Array): void {
    this.copier ??= { root: this.newRoot(), from: this.frame(), code: this.frame() };
    const { root, from, code } = this.copier;
    const [CODE, FROM, TO] = [0x10000, 0x20000, 0x30000];
    this.map(CODE, R | X, code, root);
    this.map(FROM, R, from, root);
    this.map(TO, R | W, frame, root);
    [asm.ld(12, 10, 0), asm.sd(12, 11, 0), asm.addi(10, 10, 8), asm.addi(11, 11, 8), asm.bne(10, 13, -16), asm.ecall()].forEach((word, i) => this.view.setUint32(code * PAGE_SIZE + i * 4, word, true));
    this.u8.fill(0, from * PAGE_SIZE, (from + 1) * PAGE_SIZE);
    this.u8.set(bytes, from * PAGE_SIZE);
    const state = this.u8.slice(STATE, STATE + STATE_SAVE_BYTES);
    this.reset();
    this.setX(10, FROM);
    this.setX(11, TO);
    this.setX(13, FROM + PAGE_SIZE);
    this.pc = CODE;
    this.cpu.setPageTable(root);
    if (this.cpu.run(1e6) !== EXIT_ECALL) throw new Error('the copy did not work');
    this.cpu.setPageTable(this.root);
    this.u8.set(state, STATE);
  }
  read(va: number, length: number): Uint8Array {
    return Uint8Array.from({ length }, (_, i) => this.u8[this.phys(va + i)]!);
  }
  /** Writes instructions. Those with low bits other than 3 take two bytes. */
  code(va: number, words: readonly number[]): number {
    for (const w of words) {
      const size = (w & 3) === 3 ? 4 : 2;
      this.write(va, [w & 255, (w >>> 8) & 255, (w >>> 16) & 255, w >>> 24].slice(0, size));
      va += size;
    }
    return va;
  }

  x(n: number): bigint {
    return this.view.getBigInt64(STATE_X + n * 8, true);
  }
  setX(n: number, value: bigint | number): void {
    if (n) this.view.setBigInt64(STATE_X + n * 8, BigInt.asIntN(64, BigInt(value)), true);
  }
  f(n: number): bigint {
    return this.view.getBigUint64(STATE_F + n * 8, true);
  }
  setF(n: number, bits: bigint): void {
    this.view.setBigUint64(STATE_F + n * 8, BigInt.asUintN(64, bits), true);
  }
  get pc(): number {
    return Number(this.view.getBigUint64(STATE_PC, true));
  }
  set pc(value: number) {
    this.view.setBigUint64(STATE_PC, BigInt(value), true);
  }
  get fflags(): number {
    return this.i32[STATE_FFLAGS >> 2]!;
  }
  set fflags(v: number) {
    this.i32[STATE_FFLAGS >> 2] = v;
  }
  get frm(): number {
    return this.i32[STATE_FRM >> 2]!;
  }
  get precise(): number {
    return this.i32[STATE_FP_PRECISE >> 2]!;
  }
  set precise(v: number) {
    this.i32[STATE_FP_PRECISE >> 2] = v;
  }
}

export { ACCESS_EXEC, ACCESS_READ, ACCESS_WRITE };
