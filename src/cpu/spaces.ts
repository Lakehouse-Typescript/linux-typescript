/**
 * Lets jump cache entries survive while other address spaces run.
 *
 * Entries belong to a generation, and each address space has its own. For each
 * one we also keep a table of the code pages that its entries rely on. The
 * kernel may change page tables that are not in use without telling us, so
 * when an address space comes back, and after every flush that could matter,
 * the pages in its table are looked up again. If one of them moved, the
 * address space gets a new generation, and its old entries are dead.
 */
import type { Views } from './codepages.ts';
import { JUMP_CACHE, JUMP_CACHE_END, STATE_FP_PRECISE } from './layout.ts';
import { DEPENDS, DEPENDS_FULL, JUMP_GEN, SPACE_BYTES, SPACE_COUNT, SPACE_PROBES, SPACE_ROWS, SPACES } from './private.ts';

const GENERATIONS = 1 << 30;

interface Space {
  readonly table: number;
  generation: number;
  /** The table was too small, so nothing can be said about the entries. */
  full: number;
}

export class Spaces {
  private readonly mem: Views;
  private readonly unchanged: (table: number) => number;
  /** By root page table, the one that has not run for the longest time first. */
  private readonly spaces = new Map<number, Space>();
  private current!: Space;
  private count = 0;
  /** The current address space has to be checked before more code runs. */
  private suspect = false;

  constructor(mem: Views, unchanged: (table: number) => number) {
    this.mem = mem;
    this.unchanged = unchanged;
    this.switchTo(-1);
  }

  switchTo(root: number): void {
    const { i32 } = this.mem;
    if (this.current) this.current.full = i32[DEPENDS_FULL >> 2]!;
    let space = this.spaces.get(root);
    if (space) this.spaces.delete(root);
    else {
      let table = SPACES + this.spaces.size * SPACE_BYTES;
      if (this.spaces.size === SPACE_COUNT) {
        const [oldest, { table: free }] = this.spaces.entries().next().value!;
        this.spaces.delete(oldest);
        table = free;
      }
      space = { table, generation: this.next(), full: 0 };
      i32.fill(0, table >> 2, (table + SPACE_BYTES) >> 2);
    }
    this.spaces.set(root, space);
    this.current = space;
    i32[DEPENDS >> 2] = space.table;
    i32[DEPENDS_FULL >> 2] = space.full;
    this.suspect = true;
  }

  /** A mapping of the current address space changed, or is about to. */
  touch(page: number): void {
    if (this.suspect) return;
    const { i32 } = this.mem;
    if (i32[DEPENDS_FULL >> 2]) this.suspect = true;
    for (let i = 0; i < SPACE_PROBES; i++) {
      const found = i32[(this.current.table >> 2) + ((page + 1 + i) % SPACE_ROWS) * 2]!;
      if (found === page + 1) this.suspect = true;
      if (found === 0) return;
    }
  }
  touchAll(): void {
    this.suspect = true;
  }

  /** Has to be called before code runs, when the kernel is done with its changes. */
  check(): void {
    if (!this.suspect) return;
    this.suspect = false;
    const { i32 } = this.mem;
    const { current } = this;
    if (!i32[DEPENDS_FULL >> 2] && this.unchanged(current.table)) return;
    i32.fill(0, current.table >> 2, (current.table + SPACE_BYTES) >> 2);
    i32[DEPENDS_FULL >> 2] = 0;
    current.generation = this.next();
    this.select();
  }

  /** The kernel may have loaded a thread that uses the other kind of floating point. */
  select(): void {
    const { i32 } = this.mem;
    i32[JUMP_GEN >> 2] = (this.current.generation << 1) | (i32[STATE_FP_PRECISE >> 2] ? 1 : 0);
  }

  /** Compiled code went away: no entry of any address space can be trusted. */
  forgetAll(): void {
    for (const space of this.spaces.values()) space.generation = this.next();
    this.select();
  }

  /** A number that no entry has. They are spread out because they take part in the hash of the jump cache. */
  private next(): number {
    if (++this.count === GENERATIONS) {
      this.count = 1;
      this.mem.u8.fill(0, JUMP_CACHE, JUMP_CACHE_END);
      for (const space of this.spaces.values()) space.generation = this.next();
    }
    return Math.imul(this.count, 0x9e3779b1) & (GENERATIONS - 1);
  }
}
