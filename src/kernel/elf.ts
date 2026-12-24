/** Reading ELF programs, from the System V ABI and the RISC-V ELF psABI. */
import { ENOEXEC, fail } from './errno.ts';
import { StructReader } from '../lib/struct.ts';

export const ET_EXEC = 2;
export const ET_DYN = 3;
const EM_RISCV = 243;
export const PT_LOAD = 1;
export const PT_INTERP = 3;
export const PT_PHDR = 6;
export const PT_GNU_STACK = 0x6474e551;
export const PF_X = 1;
export const PF_W = 2;
export const PF_R = 4;

export interface Segment {
  type: number;
  flags: number;
  offset: number;
  vaddr: number;
  fileSize: number;
  memSize: number;
  align: number;
}

export interface ElfHeader {
  type: number;
  entry: number;
  phoff: number;
  phnum: number;
  segments: Segment[];
}

/** `read` returns bytes of the file, fewer at its end. */
export function parseElf(read: (offset: number, length: number) => Uint8Array): ElfHeader {
  const head = read(0, 64);
  if (head.length < 64) fail(ENOEXEC);
  const r = new StructReader(head);
  if (r.u32() !== 0x464c457f) fail(ENOEXEC);
  // 64 bit, little endian
  if (r.u8() !== 2 || r.u8() !== 1) fail(ENOEXEC);
  r.at(16);
  const type = r.u16();
  if ((type !== ET_EXEC && type !== ET_DYN) || r.u16() !== EM_RISCV) fail(ENOEXEC);
  r.skip(4);
  const entry = r.u64();
  const phoff = r.u64();
  r.at(54);
  const phentsize = r.u16();
  const phnum = r.u16();
  if (phentsize !== 56 || phnum < 1 || phnum > 1170) fail(ENOEXEC);
  const table = read(phoff, phnum * 56);
  if (table.length < phnum * 56) fail(ENOEXEC);
  const p = new StructReader(table);
  const segments: Segment[] = [];
  for (let i = 0; i < phnum; i++) {
    const s = { type: p.u32(), flags: p.u32(), offset: p.u64(), vaddr: p.u64(), paddr: p.u64(), fileSize: p.u64(), memSize: p.u64(), align: p.u64() };
    segments.push(s);
  }
  return { type, entry, phoff, phnum, segments };
}
