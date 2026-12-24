/** Partition tables: MBR with logical partitions, and GPT. */
import type { BlockDevice } from './block.ts';

/** Offsets in bytes. Numbers start at 1, logical partitions of an MBR at 5. */
export interface PartitionEntry {
  number: number;
  start: number;
  length: number;
}

const MBR_SIGNATURE = 0xaa55;
const EXTENDED = new Set([0x05, 0x0f, 0x85]);
const GPT_PROTECTIVE = 0xee;
/** A damaged chain of logical partitions must not keep us busy forever. */
const MOST_LOGICAL = 252;

function sectorOf(disk: BlockDevice, offset: number, length = 512): DataView | null {
  if (offset < 0 || offset + length > disk.size) return null;
  const unit = disk.sectorSize;
  const from = offset - (offset % unit);
  const raw = new Uint8Array(Math.ceil((offset + length - from) / unit) * unit);
  if (from + raw.length > disk.size) return null;
  disk.read(from, raw);
  return new DataView(raw.buffer, offset - from, length);
}

interface Slot {
  type: number;
  first: number;
  count: number;
}
/** The four entries of a boot record. */
function slotsOf(sector: DataView): Slot[] {
  return [0, 1, 2, 3].map((i) => {
    const at = 446 + i * 16;
    return { type: sector.getUint8(at + 4), first: sector.getUint32(at + 8, true), count: sector.getUint32(at + 12, true) };
  });
}

function readMbr(disk: BlockDevice, sector: DataView): PartitionEntry[] {
  const unit = disk.sectorSize;
  const slots = slotsOf(sector);
  // Without these marks it is the boot sector of a filesystem.
  if ([0, 1, 2, 3].some((i) => (sector.getUint8(446 + i * 16) & 0x7f) !== 0)) return [];
  const out: PartitionEntry[] = [];
  let logical = 5;
  slots.forEach((s, i) => {
    if (s.type === 0 || s.count === 0) return;
    const start = s.first * unit;
    if (!EXTENDED.has(s.type)) {
      out.push({ number: i + 1, start, length: s.count * unit });
      return;
    }
    // Only the record itself: writing over the rest would destroy the partitions inside.
    out.push({ number: i + 1, start, length: Math.min(s.count * unit, Math.max(unit, 1024)) });
    for (let link = s.first; logical < 5 + MOST_LOGICAL; ) {
      const record = sectorOf(disk, link * unit);
      if (!record || record.getUint16(510, true) !== MBR_SIGNATURE) return;
      const inside = slotsOf(record);
      const data = inside.find((x) => x.type !== 0 && x.count !== 0 && !EXTENDED.has(x.type));
      if (data) out.push({ number: logical++, start: (link + data.first) * unit, length: data.count * unit });
      const next = inside.find((x) => EXTENDED.has(x.type) && x.count !== 0);
      // The chain counts from the start of the extended partition and only goes forward.
      if (!next || s.first + next.first <= link) return;
      link = s.first + next.first;
    }
  });
  return out.sort((a, b) => a.number - b.number);
}

const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, n) => {
  for (let i = 0; i < 8; i++) n = n & 1 ? (n >>> 1) ^ 0xedb88320 : n >>> 1;
  return n;
});
function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (const b of data) c = (c >>> 8) ^ CRC_TABLE[(c ^ b) & 255]!;
  return ~c >>> 0;
}
const bytesOf = (v: DataView): Uint8Array => new Uint8Array(v.buffer, v.byteOffset, v.byteLength);

function readGpt(disk: BlockDevice, lba: number): PartitionEntry[] | null {
  const unit = disk.sectorSize;
  const head = sectorOf(disk, lba * unit);
  if (!head || head.getBigUint64(0, true) !== 0x5452415020494645n) return null;
  const size = head.getUint32(12, true);
  if (size < 92 || size > 512 || Number(head.getBigUint64(24, true)) !== lba) return null;
  const copy = bytesOf(head).slice(0, size);
  copy.fill(0, 16, 20);
  if (crc32(copy) !== head.getUint32(16, true)) return null;
  const count = head.getUint32(80, true);
  const each = head.getUint32(84, true);
  if (each < 128 || each % 8 !== 0 || count === 0 || count * each > 1 << 20) return null;
  const table = sectorOf(disk, Number(head.getBigUint64(72, true)) * unit, count * each);
  if (!table || crc32(bytesOf(table)) !== head.getUint32(88, true)) return null;
  const out: PartitionEntry[] = [];
  for (let i = 0; i < count; i++) {
    const at = i * each;
    if (table.getBigUint64(at, true) === 0n && table.getBigUint64(at + 8, true) === 0n) continue;
    const first = Number(table.getBigUint64(at + 32, true));
    const last = Number(table.getBigUint64(at + 40, true));
    if (last >= first) out.push({ number: i + 1, start: first * unit, length: (last - first + 1) * unit });
  }
  return out;
}

/** What the table on a disk says. Empty when there is none. Parts beyond the end of the disk are left out or cut. */
export function readPartitions(disk: BlockDevice): PartitionEntry[] {
  const first = sectorOf(disk, 0);
  if (!first || first.getUint16(510, true) !== MBR_SIGNATURE) return [];
  const unit = disk.sectorSize;
  const found = slotsOf(first).some((s) => s.type === GPT_PROTECTIVE)
    ? (readGpt(disk, 1) ?? readGpt(disk, Math.floor(disk.size / unit) - 1) ?? [])
    : readMbr(disk, first);
  return found.filter((p) => p.start < disk.size).map((p) => ({ ...p, length: Math.min(p.length, disk.size - p.start) }));
}
