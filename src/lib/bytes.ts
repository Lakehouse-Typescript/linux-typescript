/**
 * File names and most text in the kernel are byte strings without an encoding.
 * They are kept as JavaScript strings with one character per byte, which makes
 * them lossless, comparable and usable as Map keys.
 */
export type ByteString = string;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function toBytes(s: ByteString): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function fromBytes(b: Uint8Array, start = 0, end = b.length): ByteString {
  if (end - start <= 64) {
    let s = '';
    for (let i = start; i < end; i++) s += String.fromCharCode(b[i]!);
    return s;
  }
  const parts: string[] = [];
  for (let i = start; i < end; i += 8192) {
    parts.push(String.fromCharCode.apply(null, b.subarray(i, Math.min(end, i + 8192)) as unknown as number[]));
  }
  return parts.join('');
}

/** Ordinary text to a byte string (UTF-8). */
export function encodeText(s: string): ByteString {
  // Plain ASCII is the same in both forms.
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) > 127) return fromBytes(encoder.encode(s));
  return s;
}

/** Byte string to ordinary text (UTF-8). */
export function decodeText(s: ByteString): string {
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) > 127) return decoder.decode(toBytes(s));
  return s;
}

/** Text up to the first NUL. */
export function cString(b: Uint8Array, start = 0, max = b.length - start): ByteString {
  let end = start;
  const limit = Math.min(b.length, start + max);
  while (end < limit && b[end] !== 0) end++;
  return fromBytes(b, start, end);
}

export function concat(parts: readonly Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  n = 0;
  for (const p of parts) {
    out.set(p, n);
    n += p.length;
  }
  return out;
}

export function view(b: Uint8Array): DataView {
  return new DataView(b.buffer, b.byteOffset, b.byteLength);
}
