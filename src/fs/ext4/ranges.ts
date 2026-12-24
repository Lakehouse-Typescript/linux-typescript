/** A set of numbers, kept as sorted ranges [from, to). Made for few ranges that mostly grow at their end. */
export class Ranges {
  private list: [number, number][] = [];

  get empty(): boolean {
    return this.list.length === 0;
  }
  get ranges(): readonly (readonly [number, number])[] {
    return this.list;
  }

  /** Index of the first range that ends at or after `n`. */
  private find(n: number): number {
    const last = this.list[this.list.length - 1];
    if (!last || last[1] < n) return this.list.length;
    let lo = 0;
    let hi = this.list.length - 1;
    if (hi === 0 || this.list[hi - 1]![1] < n) return hi;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.list[mid]![1] >= n) hi = mid;
      else lo = mid + 1;
    }
    return lo;
  }

  add(from: number, to: number): void {
    if (from >= to) return;
    const i = this.find(from);
    let end = i;
    while (end < this.list.length && this.list[end]![0] <= to) {
      from = Math.min(from, this.list[end]![0]);
      to = Math.max(to, this.list[end]![1]);
      end++;
    }
    if (end === i + 1) {
      this.list[i]![0] = from;
      this.list[i]![1] = to;
    } else {
      this.list.splice(i, end - i, [from, to]);
    }
  }

  remove(from: number, to: number): void {
    if (from >= to) return;
    let i = this.find(from);
    if (i < this.list.length && this.list[i]![1] === from) i++;
    const keep: [number, number][] = [];
    let end = i;
    for (; end < this.list.length && this.list[end]![0] < to; end++) {
      const [s, e] = this.list[end]!;
      if (s < from) keep.push([s, from]);
      if (e > to) keep.push([to, e]);
    }
    if (end > i) this.list.splice(i, end - i, ...keep);
  }

  /** Is `n` in the set, and up to where does that stay the same? */
  at(n: number): { inside: boolean; until: number } {
    let i = this.find(n);
    if (i < this.list.length && this.list[i]![1] === n) i++;
    const r = this.list[i];
    if (!r) return { inside: false, until: Infinity };
    return r[0] <= n ? { inside: true, until: r[1] } : { inside: false, until: r[0] };
  }

  clear(): void {
    this.list = [];
  }
  copy(): Ranges {
    const r = new Ranges();
    r.list = this.list.map(([a, b]) => [a, b]);
    return r;
  }
}
