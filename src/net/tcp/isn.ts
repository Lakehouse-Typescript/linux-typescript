/** Initial sequence numbers that outsiders cannot guess, RFC 6528. */
import type { KernelServices } from '../../kernel/services.ts';
import type { Ip } from '../addr.ts';

const rotl = (x: number, n: number): number => (x << n) | (x >>> (32 - n));

/** HalfSipHash-2-4 (Aumasson and Bernstein), a keyed hash that only needs 32-bit arithmetic. */
export function sipHash(k0: number, k1: number, words: readonly number[]): number {
  let v0 = k0;
  let v1 = k1;
  let v2 = 0x6c796765 ^ k0;
  let v3 = 0x74656462 ^ k1;
  const round = (): void => {
    v0 = (v0 + v1) | 0;
    v1 = rotl(v1, 5) ^ v0;
    v0 = rotl(v0, 16);
    v2 = (v2 + v3) | 0;
    v3 = rotl(v3, 8) ^ v2;
    v0 = (v0 + v3) | 0;
    v3 = rotl(v3, 7) ^ v0;
    v2 = (v2 + v1) | 0;
    v1 = rotl(v1, 13) ^ v2;
    v2 = rotl(v2, 16);
  };
  for (const w of [...words, words.length << 26]) {
    v3 ^= w;
    round();
    round();
    v0 ^= w;
  }
  v2 ^= 0xff;
  for (let i = 0; i < 4; i++) round();
  return (v1 ^ v3) >>> 0;
}

export class SequenceSource {
  private readonly kernel: KernelServices;
  private readonly key: Int32Array;

  constructor(kernel: KernelServices) {
    this.kernel = kernel;
    this.key = new Int32Array(kernel.random(16).slice().buffer);
  }
  private words(a: Ip, aPort: number, b: Ip, bPort: number): number[] {
    const out = [(aPort << 16) | bPort];
    for (const ip of [a, b]) {
      if (typeof ip === 'number') out.push(ip);
      else for (let i = 0; i < 16; i += 4) out.push((ip.charCodeAt(i) << 24) | (ip.charCodeAt(i + 1) << 16) | (ip.charCodeAt(i + 2) << 8) | ip.charCodeAt(i + 3));
    }
    return out;
  }
  /** The clock part moves by one every 4 microseconds, so a later connection starts above an earlier one. */
  first(a: Ip, aPort: number, b: Ip, bPort: number): number {
    return (sipHash(this.key[0]!, this.key[1]!, this.words(a, aPort, b, bPort)) + Math.floor(this.kernel.now() / 4000)) >>> 0;
  }
  /** Hides the uptime in timestamps, RFC 7323 5.4. */
  timeOffset(a: Ip, b: Ip): number {
    return sipHash(this.key[2]!, this.key[3]!, this.words(a, 0, b, 0));
  }
}
