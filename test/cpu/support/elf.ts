/** Loads the segments of a static riscv64 ELF file into a test machine. */
import type { Machine } from './machine.ts';
import { R, W, X } from './machine.ts';

const PAGE = 4096;

export function loadElf(machine: Machine, file: Uint8Array): number {
  const v = new DataView(file.buffer, file.byteOffset, file.byteLength);
  const n = (at: number): number => Number(v.getBigUint64(at, true));
  if (v.getUint32(0, false) !== 0x7f454c46 || v.getUint16(18, true) !== 243) throw new Error('not a RISC-V ELF file');
  const table = n(32);
  const flagsOf = new Map<number, number>();
  const segments: { va: number; data: Uint8Array; memory: number }[] = [];
  for (let i = 0; i < v.getUint16(56, true); i++) {
    const at = table + i * v.getUint16(54, true);
    if (v.getUint32(at, true) !== 1) continue;
    const flags = v.getUint32(at + 4, true);
    const offset = n(at + 8);
    const va = n(at + 16);
    const memory = n(at + 40);
    segments.push({ va, data: file.subarray(offset, offset + n(at + 32)), memory });
    for (let page = Math.floor(va / PAGE); page * PAGE < va + memory; page++) flagsOf.set(page, (flagsOf.get(page) ?? 0) | (flags & 4 ? R : 0) | (flags & 2 ? W : 0) | (flags & 1 ? X : 0));
  }
  for (const [page, flags] of flagsOf) machine.map(page * PAGE, flags);
  for (const { va, data } of segments) for (let i = 0; i < data.length; i += PAGE) machine.write(va + i, data.subarray(i, i + PAGE));
  return n(24);
}
