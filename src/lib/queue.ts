/** Release each item as it leaves. Move the remaining items only when at least half are gone. */
export class Queue<T> {
  private items: (T | undefined)[] = [];
  private head = 0;

  get length(): number {
    return this.items.length - this.head;
  }
  get first(): T | undefined {
    return this.items[this.head];
  }
  at(index: number): T | undefined {
    return this.items[index < 0 ? this.items.length + index : this.head + index];
  }
  *[Symbol.iterator](): Generator<T> {
    for (let i = this.head; i < this.items.length; i++) yield this.items[i]!;
  }
  push(item: T): void {
    this.items.push(item);
  }
  clear(): void {
    this.items.length = this.head = 0;
  }
  /** Removing anything other than the head is linear. */
  remove(item: T): void {
    if (this.first === item) {
      this.shift();
      return;
    }
    const i = this.items.indexOf(item, this.head);
    if (i >= 0) this.items.splice(i, 1);
  }
  shift(): T | undefined {
    // Keep the backing array for work that keeps scheduling itself.
    if (this.items.length <= 1) return this.items.pop();
    const item = this.items[this.head];
    this.items[this.head++] = undefined;
    if (this.head === this.items.length) {
      this.clear();
    } else if (this.head >= 1024 && this.head * 2 >= this.items.length) {
      this.items = this.items.slice(this.head);
      this.head = 0;
    }
    return item;
  }
}
