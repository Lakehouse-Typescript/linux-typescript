/**
 * How the directory hashes of ext4 were found, without reading any source.
 *
 * The format documentation only gives the names "half MD4" and "TEA". The
 * building blocks are public (RFC 1320, and the TEA paper by Wheeler and
 * Needham). What is left open is how a name becomes words, in which order the
 * shortened MD4 takes the words, how many rounds TEA runs, and which parts of
 * the state come out. This program tries all the regular choices against
 * answers of `debugfs -R "dx_hash ..."` and prints those that fit.
 *
 *   node tools/ext4-hash-search.ts IMAGE        (any ext4 image, for debugfs)
 */
import { execFileSync } from 'node:child_process';

const image = process.argv[2]!;
const ZERO_SEED = '00000000-0000-0000-0000-000000000000';

function ask(algorithm: string, name: string): [number, number] {
  const text = execFileSync('debugfs', ['-R', `dx_hash -h ${algorithm} -s ${ZERO_SEED} ${name}`, image], { stdio: ['ignore', 'pipe', 'ignore'] }).toString();
  const m = /is (0x[0-9a-f]+) \(minor (0x[0-9a-f]+)\)/.exec(text)!;
  return [Number(m[1]), Number(m[2])];
}

type Pad = 'zero' | 'length' | 'one';
function words(name: string, count: number, pad: Pad, bigEndian: boolean): number[] {
  const n = name.length;
  const filler = pad === 'zero' ? 0 : pad === 'length' ? n & 0xff : 0x80;
  const out: number[] = [];
  for (let w = 0; w < count; w++) {
    const b = [0, 1, 2, 3].map((i) => (w * 4 + i < n ? name.charCodeAt(w * 4 + i) : filler));
    // A partly filled word can hold its characters at the low end as a number being shifted in.
    const have = Math.max(0, Math.min(4, n - w * 4));
    if (bigEndian && have < 4) out.push([...b.slice(have), ...b.slice(0, have)].reduce((v, x) => ((v << 8) | x) >>> 0, 0));
    else out.push((bigEndian ? b : [...b].reverse()).reduce((v, x) => ((v << 8) | x) >>> 0, 0));
  }
  return out;
}

const rol = (x: number, n: number): number => (x << n) | (x >>> (32 - n));
const RFC1320_START = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];

/** Orders i -> M*i ^ t over the bits of i. MD4's own orders are of this kind. */
function regularOrders(): number[][] {
  const out: number[][] = [];
  for (let a = 1; a < 8; a++)
    for (let b = 1; b < 8; b++)
      for (let c = 1; c < 8; c++)
        for (let t = 0; t < 8; t++) {
          const order = [0, 1, 2, 3, 4, 5, 6, 7].map((i) => t ^ (i & 1 ? a : 0) ^ (i & 2 ? b : 0) ^ (i & 4 ? c : 0));
          if (new Set(order).size === 8) out.push(order);
        }
  return out;
}

function halfMd4(state: number[], x: number[], second: number[], third: number[]): number[] {
  let [a, b, c, d] = state as [number, number, number, number];
  const step = (f: number, w: number, k: number, s: number): void => {
    const t = rol((a + f + w + k) | 0, s);
    a = d;
    d = c;
    c = b;
    b = t;
  };
  for (let i = 0; i < 8; i++) step((b & c) | (~b & d), x[i]!, 0, [3, 7, 11, 19][i & 3]!);
  for (let i = 0; i < 8; i++) step((b & c) | (b & d) | (c & d), x[second[i]!]!, 0x5a827999, [3, 5, 9, 13][i & 3]!);
  for (let i = 0; i < 8; i++) step(b ^ c ^ d, x[third[i]!]!, 0x6ed9eba1, [3, 9, 11, 15][i & 3]!);
  return [a, b, c, d].map((v, i) => (v + state[i]!) >>> 0);
}

function tea(state: number[], k: number[], rounds: number): number[] {
  let y = state[0]! | 0;
  let z = state[1]! | 0;
  let sum = 0;
  for (let i = 0; i < rounds; i++) {
    sum = (sum + 0x9e3779b9) | 0;
    y = (y + (((z << 4) + k[0]!) ^ (z + sum) ^ ((z >>> 5) + k[1]!))) | 0;
    z = (z + (((y << 4) + k[2]!) ^ (y + sum) ^ ((y >>> 5) + k[3]!))) | 0;
  }
  return [(state[0]! + y) >>> 0, (state[1]! + z) >>> 0, state[2]!, state[3]!];
}

function search(): void {
  const PADS: Pad[] = ['zero', 'length', 'one'];
  // The first name fills all eight words with different values, which makes the order visible.
  const md4Samples = ['abcdefghijklmnopqrstuvwxyz01234', 'a'].map((n) => [n, ask('half_md4', n)] as const);
  const orders = regularOrders();
  for (const pad of PADS)
    for (const big of [false, true]) {
      const x = md4Samples.map(([n]) => words(n, 8, pad, big));
      for (const second of orders)
        for (const third of orders) {
          const fits = md4Samples.every(([, [major, minor]], s) => {
            const r = halfMd4(RFC1320_START, x[s]!, second, third);
            return r.some((v) => (v & ~1) >>> 0 === major) && r.includes(minor);
          });
          if (!fits) continue;
          const r = halfMd4(RFC1320_START, x[0]!, second, third);
          const [major, minor] = md4Samples[0]![1];
          console.log(`half MD4: pad=${pad} bigEndian=${big} round2=${second} round3=${third}`,
            `major=state[${r.findIndex((v) => (v & ~1) >>> 0 === major)}] minor=state[${r.indexOf(minor)}]`);
        }
    }
  const teaSamples = ['abcdefghijklmno', 'a'].map((n) => [n, ask('tea', n)] as const);
  for (const pad of PADS)
    for (const big of [false, true])
      for (let rounds = 1; rounds <= 64; rounds++) {
        const fits = teaSamples.every(([n, [major, minor]]) => {
          const r = tea(RFC1320_START, words(n, 4, pad, big), rounds);
          return r.some((v) => (v & ~1) >>> 0 === major) && r.includes(minor);
        });
        if (fits) console.log(`TEA: pad=${pad} bigEndian=${big} rounds=${rounds}`);
      }
}
search();
