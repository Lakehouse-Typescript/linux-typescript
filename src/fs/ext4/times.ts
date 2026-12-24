/**
 * Timestamps: 32 signed bits of seconds, and optionally a second word with 30
 * bits of nanoseconds and two more bits of seconds.
 */
const SECOND = 1_000_000_000n;

export function decodeTime(seconds: number, extra: number): bigint {
  return (BigInt(seconds | 0) + BigInt(extra & 3) * 0x100000000n) * SECOND + BigInt(extra >>> 2);
}

/** Nearest time that can be stored. */
export function clampTime(time: bigint, wide: boolean): bigint {
  const first = -0x80000000n * SECOND;
  const last = (wide ? 0x37fffffffn : 0x7fffffffn) * SECOND;
  return time < first ? first : time > last ? last : wide ? time : (time / SECOND) * SECOND - (time < 0n && time % SECOND !== 0n ? SECOND : 0n);
}

/** Returns the two words. */
export function encodeTime(time: bigint): [number, number] {
  let seconds = Number(time / SECOND);
  let nanos = Number(time % SECOND);
  if (nanos < 0) {
    nanos += 1e9;
    seconds--;
  }
  const low = seconds | 0;
  return [low, (((seconds - low) / 2 ** 32) & 3) | (nanos << 2)];
}
