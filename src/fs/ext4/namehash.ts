/**
 * Hashes of file names, which order the entries of an indexed directory.
 *
 * Building blocks: the round functions, constants and shifts of MD4 (RFC 1320)
 * and the block cipher TEA (Wheeler and Needham, 1994). How ext4 feeds names
 * into them was found by experiment, see tools/ext4-hash-search.ts.
 */

export const HASH_LEGACY = 0;
export const HASH_HALF_MD4 = 1;
export const HASH_TEA = 2;
/** Added when characters above 127 count as unsigned. */
export const HASH_UNSIGNED = 3;

/** Largest hash of a name. The value after it means "no more entries". */
const LAST_HASH = 0xfffffffc;

export interface NameHash {
  /** Even, 32 bits. */
  major: number;
  minor: number;
}

const X = new Int32Array(8);

/** Characters go in as big numbers, four to a word. What is left over is filled with the length. */
function load(name: string, at: number, count: number, signed: boolean): void {
  const left = name.length - at;
  const filler = (left & 0xff) * 0x01010101;
  for (let w = 0; w < count; w++) {
    let v = filler | 0;
    const end = Math.min(left, w * 4 + 4);
    for (let i = w * 4; i < end; i++) {
      const c = name.charCodeAt(at + i);
      v = ((signed ? (c << 24) >> 24 : c) + (v << 8)) | 0;
    }
    X[w] = v;
  }
}

function rotate(x: number, n: number): number {
  return (x << n) | (x >>> (32 - n));
}

const ORDER_2 = [1, 3, 5, 7, 0, 2, 4, 6];
const ORDER_3 = [3, 7, 2, 6, 1, 5, 0, 4];
const SHIFT_1 = [3, 7, 11, 19];
const SHIFT_2 = [3, 5, 9, 13];
const SHIFT_3 = [3, 9, 11, 15];

function halfMd4(s: Int32Array): void {
  let a = s[0]!;
  let b = s[1]!;
  let c = s[2]!;
  let d = s[3]!;
  let t: number;
  for (let i = 0; i < 8; i++) {
    t = rotate((a + ((b & c) | (~b & d)) + X[i]!) | 0, SHIFT_1[i & 3]!);
    a = d; d = c; c = b; b = t;
  }
  for (let i = 0; i < 8; i++) {
    t = rotate((a + ((b & c) | (b & d) | (c & d)) + X[ORDER_2[i]!]! + 0x5a827999) | 0, SHIFT_2[i & 3]!);
    a = d; d = c; c = b; b = t;
  }
  for (let i = 0; i < 8; i++) {
    t = rotate((a + (b ^ c ^ d) + X[ORDER_3[i]!]! + 0x6ed9eba1) | 0, SHIFT_3[i & 3]!);
    a = d; d = c; c = b; b = t;
  }
  s[0]! += a;
  s[1]! += b;
  s[2]! += c;
  s[3]! += d;
}

function tea(s: Int32Array): void {
  let y = s[0]!;
  let z = s[1]!;
  let sum = 0;
  for (let i = 0; i < 16; i++) {
    sum = (sum + 0x9e3779b9) | 0;
    y = (y + (((z << 4) + X[0]!) ^ (z + sum) ^ ((z >>> 5) + X[1]!))) | 0;
    z = (z + (((y << 4) + X[2]!) ^ (y + sum) ^ ((y >>> 5) + X[3]!))) | 0;
  }
  s[0]! += y;
  s[1]! += z;
}

const STATE = new Int32Array(4);

/** True when `nameHash` can compute this version. The old "legacy" hash is not documented anywhere. */
export const hashSupported = (version: number): boolean =>
  version === HASH_HALF_MD4 || version === HASH_TEA || version === HASH_HALF_MD4 + HASH_UNSIGNED || version === HASH_TEA + HASH_UNSIGNED;

/** `seed` holds the four words of the superblock. All zeros stands for the start values of MD4. */
export function nameHash(name: string, version: number, seed: Int32Array): NameHash {
  if (seed[0] === 0 && seed[1] === 0 && seed[2] === 0 && seed[3] === 0) {
    STATE[0] = 0x67452301;
    STATE[1] = 0xefcdab89;
    STATE[2] = 0x98badcfe;
    STATE[3] = 0x10325476;
  } else {
    STATE.set(seed);
  }
  const signed = version < HASH_UNSIGNED;
  let major: number;
  let minor: number;
  if (version % HASH_UNSIGNED === HASH_HALF_MD4) {
    for (let at = 0; at < name.length; at += 32) {
      load(name, at, 8, signed);
      halfMd4(STATE);
    }
    major = STATE[1]!;
    minor = STATE[2]!;
  } else {
    for (let at = 0; at < name.length; at += 16) {
      load(name, at, 4, signed);
      tea(STATE);
    }
    major = STATE[0]!;
    minor = STATE[1]!;
  }
  return { major: Math.min((major & ~1) >>> 0, LAST_HASH), minor: minor >>> 0 };
}
