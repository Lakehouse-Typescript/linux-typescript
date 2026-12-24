/** Bitmaps as ext4 stores them: bit n is bit n % 8 of byte n / 8. */

const lowestBit = (v: number): number => 31 - Math.clz32(v & -v);

/** First 0 bit in [from, limit), or `limit`. */
export function nextZero(words: Uint32Array, from: number, limit: number): number {
  if (from >= limit) return limit;
  const last = (limit + 31) >>> 5;
  let w = from >>> 5;
  let v = ~words[w]! & (-1 << (from & 31));
  while (v === 0) {
    if (++w >= last) return limit;
    v = ~words[w]!;
  }
  return Math.min(limit, w * 32 + lowestBit(v));
}

/** First 1 bit in [from, limit), or `limit`. */
export function nextOne(words: Uint32Array, from: number, limit: number): number {
  if (from >= limit) return limit;
  const last = (limit + 31) >>> 5;
  let w = from >>> 5;
  let v = words[w]! & (-1 << (from & 31));
  while (v === 0) {
    if (++w >= last) return limit;
    v = words[w]!;
  }
  return Math.min(limit, w * 32 + lowestBit(v));
}

/** Set or clear `count` bits. Returns how many had another value before. */
export function putBits(bytes: Uint8Array, from: number, count: number, value: boolean): number {
  let changed = 0;
  const end = from + count;
  for (let at = from; at < end; ) {
    const byte = at >>> 3;
    const n = Math.min(8 - (at & 7), end - at);
    const mask = ((1 << n) - 1) << (at & 7);
    const old = bytes[byte]!;
    const now = value ? old | mask : old & ~mask;
    if (now !== old) {
      bytes[byte] = now;
      changed += ones(now ^ old);
    }
    at += n;
  }
  return changed;
}

function ones(v: number): number {
  v -= (v >>> 1) & 0x55555555;
  v = (v & 0x33333333) + ((v >>> 2) & 0x33333333);
  return (((v + (v >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

/** Number of 0 bits in [0, limit). `limit` is a multiple of 8, bits after it do not matter. */
export function countZeros(bytes: Uint8Array, limit: number): number {
  let n = 0;
  for (let i = 0; i < limit >>> 3; i++) n += bytes[i] === 255 ? 0 : 8 - ones(bytes[i]!);
  return n;
}
