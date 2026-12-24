/** Sorted, merged ranges of blocks that hold the filesystem's own structures. No file may own any of them. */
export class Zones {
  private starts = new Float64Array(0);
  private ends = new Float64Array(0);
  private readonly raw: [number, number][] = [];

  add(start: number, count: number): void {
    if (count > 0) this.raw.push([start, start + count]);
  }

  /** Call after the last `add`. */
  build(): void {
    this.raw.sort((a, b) => a[0] - b[0]);
    const merged: [number, number][] = [];
    for (const [s, e] of this.raw) {
      const last = merged[merged.length - 1];
      if (last && s <= last[1]) last[1] = Math.max(last[1], e);
      else merged.push([s, e]);
    }
    this.raw.length = 0;
    this.starts = Float64Array.from(merged, (r) => r[0]);
    this.ends = Float64Array.from(merged, (r) => r[1]);
  }

  /** Index of the first range that ends after `block`. */
  private find(block: number): number {
    let lo = 0;
    let hi = this.ends.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.ends[mid]! > block) hi = mid;
      else lo = mid + 1;
    }
    return lo;
  }

  overlaps(start: number, count: number): boolean {
    const i = this.find(start);
    return i < this.starts.length && this.starts[i]! < start + count;
  }

  /** Calls `fn` for the parts of the ranges inside [start, start + count). */
  within(start: number, count: number, fn: (start: number, count: number) => void): void {
    for (let i = this.find(start); i < this.starts.length && this.starts[i]! < start + count; i++) {
      const s = Math.max(start, this.starts[i]!);
      fn(s, Math.min(start + count, this.ends[i]!) - s);
    }
  }
}
