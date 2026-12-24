import type { BlockMap, MapRun } from './extents.ts';
import type { Ext4Inode } from './inode.ts';
import { INO } from './layout.ts';

const DIRECT = 12;

/**
 * The block map of ext2 and ext3: twelve direct pointers, then trees of one,
 * two and three levels of pointer blocks. Pointers have 32 bits, 0 is a hole.
 */
export class IndirectMap implements BlockMap {
  private readonly inode: Ext4Inode;
  /** Pointers per block. */
  private readonly fan: number;

  constructor(inode: Ext4Inode) {
    this.inode = inode;
    this.fan = inode.fs.geo.blockSize / 4;
  }

  /** Blocks that can be addressed. */
  get limit(): number {
    return DIRECT + this.fan + this.fan ** 2 + this.fan ** 3;
  }

  /** Which root pointer leads to `logical`, how many levels are below it, and the position in that tree. */
  private locate(logical: number): { slot: number; levels: number; rest: number } {
    if (logical < DIRECT) return { slot: logical, levels: 0, rest: 0 };
    let rest = logical - DIRECT;
    for (let levels = 1; levels <= 3; levels++) {
      if (rest < this.fan ** levels) return { slot: DIRECT + levels - 1, levels, rest };
      rest -= this.fan ** levels;
    }
    return this.inode.fs.corrupt(`inode ${this.inode.ino}: block ${logical} is out of reach`, this.inode);
  }

  private rootAt(slot: number): number {
    return INO.map + 4 * slot;
  }

  /** Read a pointer and make sure that it can be one. */
  private pointer(view: DataView, at: number): number {
    const nr = view.getUint32(at, true);
    if (nr !== 0 && !this.inode.fs.canOwn(nr, 1)) this.inode.fs.corrupt(`inode ${this.inode.ino}: block map points to ${nr}`, this.inode);
    return nr;
  }

  lookup(logical: number): MapRun {
    if (logical >= this.limit) return { logical, physical: 0, count: Infinity, unwritten: false };
    const { slot, levels, rest } = this.locate(logical);
    if (levels === 0) return this.runIn(this.inode.view, this.rootAt(slot), DIRECT - slot, logical);
    let nr = this.pointer(this.inode.view, this.rootAt(slot));
    let within = rest;
    for (let below = levels; nr !== 0; below--) {
      const span = this.fan ** (below - 1);
      const index = Math.floor(within / span);
      within %= span;
      const { view } = this.inode.fs.store.read(nr);
      if (below === 1) return this.runIn(view, index * 4, this.fan - index, logical);
      nr = this.pointer(view, index * 4);
      if (nr === 0) return { logical, physical: 0, count: span - within, unwritten: false };
    }
    return { logical, physical: 0, count: this.fan ** levels - rest, unwritten: false };
  }

  /** The run that starts with the pointer at `at`, looking at `count` pointers. */
  private runIn(view: DataView, at: number, count: number, logical: number): MapRun {
    const physical = this.pointer(view, at);
    let n = 1;
    if (physical === 0) while (n < count && view.getUint32(at + 4 * n, true) === 0) n++;
    else while (n < count && view.getUint32(at + 4 * n, true) === physical + n) n++;
    if (physical !== 0 && !this.inode.fs.canOwn(physical, n)) n = 1;
    return { logical, physical, count: n, unwritten: false };
  }

  insert(logical: number, physical: number, count: number, _unwritten: boolean): void {
    const store = this.inode.fs.store;
    for (let done = 0; done < count; ) {
      const { slot, levels, rest } = this.locate(logical + done);
      if (levels === 0) {
        this.inode.touch();
        this.inode.view.setUint32(this.rootAt(slot), physical + done, true);
        done++;
        continue;
      }
      let nr = this.pointer(this.inode.view, this.rootAt(slot));
      if (nr === 0) {
        nr = this.inode.allocateMeta(this.inode.goalNear()).nr;
        this.inode.touch();
        this.inode.view.setUint32(this.rootAt(slot), nr, true);
      }
      let within = rest;
      for (let below = levels; below > 1; below--) {
        const span = this.fan ** (below - 1);
        const at = Math.floor(within / span) * 4;
        within %= span;
        const block = store.read(nr);
        nr = this.pointer(block.view, at);
        if (nr === 0) {
          nr = this.inode.allocateMeta(block.nr).nr;
          store.change(block);
          block.view.setUint32(at, nr, true);
        }
      }
      const leaf = store.read(nr);
      store.change(leaf);
      for (; within < this.fan && done < count; within++, done++) leaf.view.setUint32(within * 4, physical + done, true);
    }
  }

  remove(from: number, to: number, budget: number): boolean {
    to = Math.min(to, this.limit);
    const gone: MapRun[] = [];
    const drop = (nr: number): void => {
      const last = gone[gone.length - 1];
      if (last && last.physical + last.count === nr) last.count++;
      else gone.push({ logical: 0, physical: nr, count: 1, unwritten: false });
    };
    let base = 0;
    let done = true;
    for (let slot = 0; slot < DIRECT + 3 && done; slot++) {
      const levels = Math.max(0, slot - DIRECT + 1);
      const span = this.fan ** levels;
      const start = base;
      base += span;
      if (start >= to || start + span <= from) continue;
      const at = this.rootAt(slot);
      const nr = this.pointer(this.inode.view, at);
      if (nr === 0) continue;
      if (levels === 0) {
        drop(nr);
      } else {
        const left = this.prune(nr, levels, start, from, to, drop, budget);
        if (left === 'more') done = false;
        if (left !== 'empty') continue;
        this.inode.releaseMeta(nr);
      }
      this.inode.touch();
      this.inode.view.setUint32(at, 0, true);
    }
    this.inode.releaseData(gone);
    return done;
  }

  /** Remove [from, to) from the tree below pointer block `nr`, which starts at logical block `start`. */
  private prune(nr: number, levels: number, start: number, from: number, to: number, drop: (nr: number) => void, budget: number): 'empty' | 'used' | 'more' {
    const store = this.inode.fs.store;
    const block = store.read(nr);
    const span = this.fan ** (levels - 1);
    const first = Math.max(0, Math.floor((from - start) / span));
    const last = Math.min(this.fan, Math.ceil((to - start) / span));
    for (let i = first; i < last; i++) {
      const child = this.pointer(block.view, i * 4);
      if (child === 0) continue;
      if (levels > 1) {
        if (store.touched >= budget) return 'more';
        const left = this.prune(child, levels - 1, start + i * span, from, to, drop, budget);
        if (left === 'more') return 'more';
        if (left === 'used') continue;
        this.inode.releaseMeta(child);
      } else {
        drop(child);
      }
      store.change(block);
      block.view.setUint32(i * 4, 0, true);
    }
    for (let i = 0; i < this.fan; i++) if (block.view.getUint32(i * 4, true) !== 0) return 'used';
    return 'empty';
  }

  forEachNode(fn: (block: number) => void): void {
    const visit = (nr: number, levels: number): void => {
      if (nr === 0) return;
      fn(nr);
      if (levels === 1) return;
      const { view } = this.inode.fs.store.read(nr);
      for (let i = 0; i < this.fan; i++) visit(this.pointer(view, i * 4), levels - 1);
    };
    for (let levels = 1; levels <= 3; levels++) visit(this.pointer(this.inode.view, this.rootAt(DIRECT + levels - 1)), levels);
  }
}
