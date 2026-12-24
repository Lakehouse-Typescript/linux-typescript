/**
 * The small shared library that every program finds in its memory, see vdso(7).
 * It is assembled here at boot. The handlers of signals return through it, and
 * the C libraries look up the clock functions in it.
 */
import { PAGE_SIZE } from '../cpu/layout.ts';
import { StructWriter } from '../lib/struct.ts';
import type { AddressSpace } from '../mm/address-space.ts';
import { NR } from './nr.ts';

const VERSION = 'LINUX_4.15';

const A7 = 17;
/** addi rd, x0, imm */
const li = (rd: number, imm: number): number => ((imm & 0xfff) << 20) | (rd << 7) | 0x13;
const ECALL = 0x73;
const RET = 0x8067;

/** Functions that just make the system call of the same name. */
const functions: { symbol: string; key: string; code: number[] }[] = [
  { symbol: '__vdso_rt_sigreturn', key: 'rt_sigreturn', code: [li(A7, NR.rt_sigreturn), ECALL] },
  { symbol: '__vdso_gettimeofday', key: 'gettimeofday', code: [li(A7, NR.gettimeofday), ECALL, RET] },
  { symbol: '__vdso_clock_gettime', key: 'clock_gettime', code: [li(A7, NR.clock_gettime), ECALL, RET] },
  { symbol: '__vdso_clock_getres', key: 'clock_getres', code: [li(A7, NR.clock_getres), ECALL, RET] },
  { symbol: '__vdso_getcpu', key: 'getcpu', code: [li(A7, NR.getcpu), ECALL, RET] },
  { symbol: '__vdso_flush_icache', key: 'flush_icache', code: [li(A7, NR.riscv_flush_icache), ECALL, RET] },
  { symbol: '__vdso_riscv_hwprobe', key: 'riscv_hwprobe', code: [li(A7, NR.riscv_hwprobe), ECALL, RET] },
];

/** The hash of the System V ABI, used by DT_HASH and for symbol versions. */
function elfHash(name: string): number {
  let h = 0;
  for (let i = 0; i < name.length; i++) {
    h = ((h << 4) >>> 0) + name.charCodeAt(i);
    const top = h & 0xf0000000;
    if (top) h ^= top >>> 24;
    h = (h & ~top) >>> 0;
  }
  return h;
}

export class Vdso {
  readonly image: Uint8Array;
  private readonly offsets = new Map<string, number>();
  readonly size = PAGE_SIZE;

  constructor() {
    this.image = this.build();
  }

  addressOf(space: AddressSpace, name: string): number {
    return space.vdso + this.offsets.get(name)!;
  }

  private build(): Uint8Array {
    const w = new StructWriter(PAGE_SIZE);
    let strings = '\0';
    const addString = (s: string): number => {
      const at = strings.length;
      strings += s + '\0';
      return at;
    };
    const soname = addString('linux-vdso.so.1');
    const version = addString(VERSION);
    const names = functions.map((f) => addString(f.symbol));

    // Layout: headers, hash, symbols, strings, versions, dynamic section, code.
    const count = functions.length + 1;
    const hashAt = 64 + 3 * 56;
    const symAt = Math.ceil((hashAt + (2 + 1 + count) * 4) / 8) * 8;
    const strAt = symAt + count * 24;
    const versymAt = Math.ceil((strAt + strings.length) / 8) * 8;
    const verdefAt = Math.ceil((versymAt + count * 2) / 8) * 8;
    const dynAt = Math.ceil((verdefAt + 2 * 28) / 16) * 16;
    const codeAt = Math.ceil((dynAt + 11 * 16) / 64) * 64;

    let at = codeAt;
    for (const f of functions) {
      this.offsets.set(f.key, at);
      w.at(at);
      for (const insn of f.code) w.u32(insn);
      // Signal frames are recognised by the code at the return address, so keep functions apart.
      at = Math.ceil((at + f.code.length * 4 + 4) / 16) * 16;
    }
    const end = at;

    w.at(0).raw(Uint8Array.of(0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0));
    w.at(16).u16(3).u16(243).u32(1).u64(codeAt).u64(64).u64(0).u32(5).u16(64).u16(56).u16(3).u16(64).u16(0).u16(0);
    const segment = (type: number, flags: number, offset: number, size: number, align: number): void => {
      w.u32(type).u32(flags).u64(offset).u64(offset).u64(offset).u64(size).u64(size).u64(align);
    };
    w.at(64);
    segment(1, 5, 0, end, PAGE_SIZE);
    segment(2, 4, dynAt, 11 * 16, 8);
    segment(0x6474e551, 6, 0, 0, 16);

    // One bucket is enough for a handful of symbols.
    w.at(hashAt).u32(1).u32(count).u32(1);
    for (let i = 0; i < count; i++) w.u32(i === 0 || i === count - 1 ? 0 : i + 1);

    w.at(symAt + 24);
    functions.forEach((f, i) => {
      w.u32(names[i]!).u8(0x12).u8(0).u16(1).u64(this.offsets.get(f.key)!).u64(f.code.length * 4);
    });
    w.at(strAt).str(strings, strings.length);

    // Version 1 is the file itself, version 2 the one all functions carry.
    w.at(versymAt).u16(0);
    for (let i = 1; i < count; i++) w.u16(2);
    w.at(verdefAt);
    w.u16(1).u16(1).u16(1).u16(1).u32(elfHash('linux-vdso.so.1')).u32(20).u32(28).u32(soname).u32(0);
    w.u16(1).u16(0).u16(2).u16(1).u32(elfHash(VERSION)).u32(20).u32(0).u32(version).u32(0);

    w.at(dynAt);
    const tags: [number, number][] = [
      [14, soname],
      [4, hashAt],
      [5, strAt],
      [6, symAt],
      [10, strings.length],
      [11, 24],
      [0x6ffffff0, versymAt],
      [0x6ffffffc, verdefAt],
      [0x6ffffffd, 2],
      [0, 0],
    ];
    for (const [tag, value] of tags) w.u64(tag).u64(value);
    return w.bytes;
  }
}
