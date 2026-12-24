/** A binary heap whose items know their place, so they can be removed or moved cheaply. */
export interface HeapItem {
  heapIndex: number;
}

export class Heap<T extends HeapItem> {
  private readonly items: T[] = [];
  private readonly before: (a: T, b: T) => boolean;

  constructor(before: (a: T, b: T) => boolean) {
    this.before = before;
  }
  get size(): number {
    return this.items.length;
  }
  get top(): T | undefined {
    return this.items[0];
  }
  *[Symbol.iterator](): Generator<T> {
    yield* this.items;
  }
  push(item: T): void {
    item.heapIndex = this.items.length;
    this.items.push(item);
    this.up(item.heapIndex);
  }
  pop(): T | undefined {
    const top = this.items[0];
    if (top) this.remove(top);
    return top;
  }
  has(item: T): boolean {
    return this.items[item.heapIndex] === item;
  }
  remove(item: T): void {
    const i = item.heapIndex;
    if (this.items[i] !== item) return;
    const last = this.items.pop()!;
    item.heapIndex = -1;
    if (last === item) return;
    this.items[i] = last;
    last.heapIndex = i;
    this.update(last);
  }
  /** The item's key changed. */
  update(item: T): void {
    this.up(item.heapIndex);
    this.down(item.heapIndex);
  }
  private up(i: number): void {
    const { items } = this;
    const item = items[i]!;
    while (i > 0) {
      const p = (i - 1) >>> 1;
      if (!this.before(item, items[p]!)) break;
      items[i] = items[p]!;
      items[i]!.heapIndex = i;
      i = p;
    }
    items[i] = item;
    item.heapIndex = i;
  }
  private down(i: number): void {
    const { items } = this;
    const item = items[i]!;
    for (;;) {
      let c = 2 * i + 1;
      if (c >= items.length) break;
      if (c + 1 < items.length && this.before(items[c + 1]!, items[c]!)) c++;
      if (!this.before(items[c]!, item)) break;
      items[i] = items[c]!;
      items[i]!.heapIndex = i;
      i = c;
    }
    items[i] = item;
    item.heapIndex = i;
  }
}
