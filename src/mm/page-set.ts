import { PAGE_SIZE } from '../cpu/layout.ts';

/** Some pages of a program, by address. */
export class PageSet {
  private readonly pages: Set<number>;
  constructor(pages: Iterable<number> = []) {
    this.pages = new Set(pages);
  }
  get empty(): boolean {
    return this.pages.size === 0;
  }
  has(va: number): boolean {
    return this.pages.has(Math.floor(va / PAGE_SIZE));
  }
  delete(va: number): boolean {
    return this.pages.delete(Math.floor(va / PAGE_SIZE));
  }
  add(start: number, end = start + PAGE_SIZE): void {
    for (let p = start / PAGE_SIZE; p < end / PAGE_SIZE; p++) this.pages.add(p);
  }
  /** Empty a range, and return the pages that were in it. */
  take(start: number, end: number): number[] {
    const out = this.inside(start, end);
    for (const p of out) this.pages.delete(p);
    return out;
  }
  some(start: number, end: number): boolean {
    return this.inside(start, end).length > 0;
  }
  move(from: number, to: number, length: number): void {
    for (const p of this.take(from, from + length)) this.pages.add(p + (to - from) / PAGE_SIZE);
  }
  addresses(start: number, end: number): number[] {
    return this.inside(start, end).map((p) => p * PAGE_SIZE);
  }
  copy(): PageSet {
    return new PageSet(this.pages);
  }
  private inside(start: number, end: number): number[] {
    const [first, last] = [start / PAGE_SIZE, end / PAGE_SIZE];
    if (last - first > this.pages.size) return [...this.pages].filter((p) => p >= first && p < last);
    const out: number[] = [];
    for (let p = first; p < last; p++) if (this.pages.has(p)) out.push(p);
    return out;
  }
}
