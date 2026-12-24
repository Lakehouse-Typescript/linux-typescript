/** Which pages go when memory is short: those that nobody used since this came by the last time. */
import { TASK_SIZE } from '../cpu/layout.ts';
import type { AddressSpace, Eviction } from './address-space.ts';
import type { PhysMem } from './phys.ts';

export class Evictor {
  private readonly phys: PhysMem;
  /** Where to go on the next time. */
  private space: AddressSpace | null = null;
  private at = 0;
  /** Writing to swap can need memory. That has to come from elsewhere. */
  private busy = false;

  constructor(phys: PhysMem) {
    this.phys = phys;
  }

  /** Returns how many frames became free. */
  take(how: Eviction): number {
    return this.alone(() => this.round(how));
  }
  /** Take what a program names itself, see MADV_PAGEOUT. */
  takeFrom(space: AddressSpace, start: number, end: number): void {
    this.alone(() => space.evict(start, end, { most: Infinity, force: true }).freed);
  }
  private alone(fn: () => number): number {
    if (this.busy) return 0;
    this.busy = true;
    try {
      return fn();
    } finally {
      this.busy = false;
    }
  }

  private round(how: Eviction): number {
    const spaces = [...this.phys.spaces];
    let first = spaces.indexOf(this.space!);
    if (first < 0) first = this.at = 0;
    let freed = 0;
    const shared: Eviction['shared'] = new Map();
    const refused = new Set<number>();
    // In the first round pages that are in use only lose the mark that says so.
    for (let k = 0; k <= 2 * spaces.length && freed < how.most; k++) {
      // Nobody marks the pages of files in memory that are only read and written.
      if (k === spaces.length) freed += this.unmapped(how.most - freed, how);
      this.space = spaces[(first + k) % spaces.length]!;
      const r = this.space.evict(k === 0 ? this.at : 0, TASK_SIZE, { ...how, shared, refused, most: how.most - freed });
      freed += r.freed;
      this.at = r.at;
    }
    return freed;
  }

  private unmapped(most: number, how: Eviction): number {
    if (how.kind === 'dropped' || !this.phys.swap.open) return 0;
    let freed = 0;
    for (const cache of [...this.phys.caches]) if (freed < most) freed += cache.swapOut(most - freed, how.wanted);
    return freed;
  }
}
