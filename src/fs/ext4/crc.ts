/**
 * CRC-32C (RFC 3720, reflected polynomial 0x82f63b78) and CRC-16 (reflected
 * polynomial 0xa001). ext4 chains them over several pieces and never applies
 * the final inversion, so both take and return the bare register.
 */

/** Eight tables: table k handles a byte that has 7 - k more bytes behind it in the same step. */
const T = new Int32Array(8 * 256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let bit = 0; bit < 8; bit++) c = (c >>> 1) ^ (c & 1 ? 0x82f63b78 : 0);
  T[i] = c;
}
for (let i = 256; i < 2048; i++) {
  const c = T[i - 256]!;
  T[i] = (c >>> 8) ^ T[c & 255]!;
}

const T16 = new Uint16Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let bit = 0; bit < 8; bit++) c = (c >>> 1) ^ (c & 1 ? 0xa001 : 0);
  T16[i] = c;
}

/** Returns a signed 32-bit value. Compare after `>>> 0` or with `| 0` on both sides. */
export function crc32c(crc: number, b: Uint8Array, from = 0, to = b.length): number {
  let i = from;
  let c = crc | 0;
  for (const last = to - 7; i < last; i += 8) {
    const lo = c ^ (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24));
    c =
      T[1792 + (lo & 255)]! ^
      T[1536 + ((lo >>> 8) & 255)]! ^
      T[1280 + ((lo >>> 16) & 255)]! ^
      T[1024 + (lo >>> 24)]! ^
      T[768 + b[i + 4]!]! ^
      T[512 + b[i + 5]!]! ^
      T[256 + b[i + 6]!]! ^
      T[b[i + 7]!]!;
  }
  for (; i < to; i++) c = (c >>> 8) ^ T[(c ^ b[i]!) & 255]!;
  return c;
}

/** Continue with a 32-bit number in little-endian order. */
export function crc32cU32(crc: number, value: number): number {
  let c = crc ^ value;
  for (let i = 0; i < 4; i++) c = (c >>> 8) ^ T[c & 255]!;
  return c;
}

/** Continue with `n` zero bytes, for fields that count as zero. */
export function crc32cZeros(crc: number, n: number): number {
  let c = crc;
  for (let i = 0; i < n; i++) c = (c >>> 8) ^ T[c & 255]!;
  return c;
}

export function crc16(crc: number, b: Uint8Array, from = 0, to = b.length): number {
  let c = crc;
  for (let i = from; i < to; i++) c = (c >>> 8) ^ T16[(c ^ b[i]!) & 255]!;
  return c;
}
