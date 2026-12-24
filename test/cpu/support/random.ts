/** Small seeded generator, so that a failure can be repeated. */
export class Random {
  private state: bigint;
  constructor(seed: number) {
    this.state = BigInt(seed) * 0x9e3779b97f4a7c15n + 1n;
  }
  /** 64 random bits (splitmix64). */
  u64(): bigint {
    this.state = BigInt.asUintN(64, this.state + 0x9e3779b97f4a7c15n);
    let z = this.state;
    z = BigInt.asUintN(64, (z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n);
    z = BigInt.asUintN(64, (z ^ (z >> 27n)) * 0x94d049bb133111ebn);
    return z ^ (z >> 31n);
  }
  int32(): number {
    return Number(BigInt.asIntN(32, this.u64()));
  }
  /** From low up to but not including high. */
  range(low: number, high: number): number {
    return low + (Number(this.u64() >> 32n) % (high - low));
  }
  chance(p: number): boolean {
    return Number(this.u64() >> 32n) / 2 ** 32 < p;
  }
  pick<T>(from: readonly T[]): T {
    return from[this.range(0, from.length)]!;
  }
}
