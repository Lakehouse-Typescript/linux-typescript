/** The Internet checksum, RFC 1071. */

/**
 * Adds bytes to a running sum. The sum is only folded at the end: adding 16-bit
 * words to a double stays exact for far more than a packet.
 */
export function sum(b: Uint8Array, start: number, end: number, seed = 0): number {
  let s = seed;
  let i = start;
  for (; i + 7 < end; i += 8) {
    s += ((b[i]! << 8) | b[i + 1]!) + ((b[i + 2]! << 8) | b[i + 3]!) + ((b[i + 4]! << 8) | b[i + 5]!) + ((b[i + 6]! << 8) | b[i + 7]!);
  }
  for (; i + 1 < end; i += 2) s += (b[i]! << 8) | b[i + 1]!;
  if (i < end) s += b[i]! << 8;
  return s;
}

export function fold(s: number): number {
  while (s > 0xffff) s = (s % 65536) + Math.floor(s / 65536);
  return s;
}

/** The value for a checksum field, computed while the field is zero. */
export function checksum(b: Uint8Array, start: number, end: number, seed = 0): number {
  return ~fold(sum(b, start, end, seed)) & 0xffff;
}

export function put16(b: Uint8Array, at: number, v: number): void {
  b[at] = v >>> 8;
  b[at + 1] = v;
}
export function put32(b: Uint8Array, at: number, v: number): void {
  b[at] = v >>> 24;
  b[at + 1] = v >>> 16;
  b[at + 2] = v >>> 8;
  b[at + 3] = v;
}
export const get16 = (b: Uint8Array, at: number): number => (b[at]! << 8) | b[at + 1]!;
export const get32 = (b: Uint8Array, at: number): number =>
  ((b[at]! << 24) | (b[at + 1]! << 16) | (b[at + 2]! << 8) | b[at + 3]!) >>> 0;

/** Corrects a checksum field after some covered bytes changed, RFC 1624. `delta` is sum(new) - sum(old). */
export function adjust(b: Uint8Array, at: number, delta: number): void {
  let s = (~get16(b, at) & 0xffff) + delta;
  while (s < 0) s += 0xffff;
  put16(b, at, ~fold(s) & 0xffff);
}
