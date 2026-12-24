import { crc32c } from './crc.ts';
import type { Ext4Inode } from './inode.ts';
import { EXTENT_MAGIC, INO, MAX_EXTENT, MAX_UNWRITTEN } from './layout.ts';
import type { Block } from './store.ts';

/** Part of a file that is stored in one piece, or a hole (physical 0). */
export interface MapRun {
  logical: number;
  physical: number;
  count: number;
  /** Space is reserved, but the content counts as zeros. */
  unwritten: boolean;
}

/** How a file finds its blocks. Everything that changes runs inside of an operation. */
export interface BlockMap {
  /** What is at `logical`, and for how long that goes on. */
  lookup(logical: number): MapRun;
  /** Enter a run where a hole was. */
  insert(logical: number, physical: number, count: number, unwritten: boolean): void;
  /** Free everything in [from, to). Returns false when the operation got too long and has to be repeated. */
  remove(from: number, to: number, budget: number): boolean;
}

/** Blocks a file can have. */
export const LOGICAL_LIMIT = 2 ** 32;

const ENTRY = 12;
const ROOT = INO.map;
const ROOT_MAX = 4;
const DEPTH_LIMIT = 5;

/** One node of the tree: the root inside of the inode, or a block. */
interface Node {
  view: DataView;
  bytes: Uint8Array;
  base: number;
  max: number;
  block: Block | null;
}
interface Step {
  node: Node;
  /** Entry that was followed. In a leaf, -1 when all entries lie behind the wanted block. */
  at: number;
}

const entries = (n: Node): number => n.view.getUint16(n.base + 2, true);
const depthOf = (n: Node): number => n.view.getUint16(n.base + 6, true);
const entry = (n: Node, i: number): number => n.base + ENTRY * (i + 1);
const keyOf = (n: Node, i: number): number => n.view.getUint32(entry(n, i), true);
/** Where an index entry points to. */
const childOf = (n: Node, i: number): number => n.view.getUint32(entry(n, i) + 4, true) + n.view.getUint16(entry(n, i) + 8, true) * 2 ** 32;

function extentAt(view: DataView, at: number): MapRun {
  const length = view.getUint16(at + 4, true);
  const unwritten = length > MAX_EXTENT;
  return {
    logical: view.getUint32(at, true),
    physical: view.getUint32(at + 8, true) + view.getUint16(at + 6, true) * 2 ** 32,
    count: unwritten ? length - MAX_EXTENT : length,
    unwritten,
  };
}
const extentOf = (n: Node, i: number): MapRun => extentAt(n.view, entry(n, i));

function encodeExtents(list: readonly MapRun[]): Uint8Array {
  const out = new Uint8Array(list.length * ENTRY);
  const v = new DataView(out.buffer);
  list.forEach((e, i) => {
    const at = i * ENTRY;
    v.setUint32(at, e.logical, true);
    v.setUint16(at + 4, e.unwritten ? e.count + MAX_EXTENT : e.count, true);
    v.setUint16(at + 6, Math.floor(e.physical / 2 ** 32), true);
    v.setUint32(at + 8, e.physical, true);
  });
  return out;
}
function encodeIndex(logical: number, block: number): Uint8Array {
  const out = new Uint8Array(ENTRY);
  const v = new DataView(out.buffer);
  v.setUint32(0, logical, true);
  v.setUint32(4, block, true);
  v.setUint16(8, Math.floor(block / 2 ** 32), true);
  return out;
}

/** Add a run to a list that is sorted and may end right before it. Joins what belongs together. */
function append(list: MapRun[], run: MapRun): void {
  let { logical, physical, count } = run;
  const limit = run.unwritten ? MAX_UNWRITTEN : MAX_EXTENT;
  const last = list[list.length - 1];
  if (last && last.unwritten === run.unwritten && last.logical + last.count === logical && last.physical + last.count === physical) {
    const n = Math.min(count, limit - last.count);
    if (n > 0) {
      last.count += n;
      logical += n;
      physical += n;
      count -= n;
    }
  }
  while (count > 0) {
    const n = Math.min(count, limit);
    list.push({ logical, physical, count: n, unwritten: run.unwritten });
    logical += n;
    physical += n;
    count -= n;
  }
}

/** Write an empty tree into `i_block`. */
export function emptyTree(raw: DataView): void {
  for (let i = 0; i < 60; i += 4) raw.setUint32(ROOT + i, 0, true);
  raw.setUint16(ROOT, EXTENT_MAGIC, true);
  raw.setUint16(ROOT + 4, ROOT_MAX, true);
}

/**
 * The extent tree of a file. Leaves hold runs, inner nodes the first logical
 * block and the address of each child. Nodes are filled from left to right when
 * a file grows at its end, split in halves otherwise, and freed when empty.
 */
export class ExtentTree implements BlockMap {
  private readonly inode: Ext4Inode;
  private readonly root: Node;
  private readonly nodeMax: number;

  constructor(inode: Ext4Inode) {
    this.inode = inode;
    const size = inode.fs.geo.blockSize;
    this.nodeMax = Math.floor((size - ENTRY) / ENTRY);
    this.root = { view: inode.view, bytes: inode.raw, base: ROOT, max: ROOT_MAX, block: null };
    this.check(this.root, -1, 0, LOGICAL_LIMIT);
  }

  // ---- reading

  /** Make sure that a node makes sense, once. After this, walking it is safe. */
  private check(n: Node, depth: number, from: number, to: number): void {
    const fs = this.inode.fs;
    const v = n.view;
    const bad = (what: string): never => fs.corrupt(`inode ${this.inode.ino}: extent tree has ${what}`, this.inode);
    if (v.getUint16(n.base, true) !== EXTENT_MAGIC) bad('no magic number');
    const max = v.getUint16(n.base + 4, true);
    if (max === 0 || max > n.max) bad('an impossible node size');
    n.max = max;
    const count = entries(n);
    if (count > max) bad('too many entries');
    if (depth >= 0 ? depthOf(n) !== depth : depthOf(n) > DEPTH_LIMIT) bad('an impossible depth');
    if (n.block && fs.geo.checksums && v.getInt32(n.base + ENTRY * (max + 1), true) !== this.checksum(n)) bad('a wrong checksum');
    if (count === 0 && (n.block || depthOf(n) > 0)) bad('an empty node');
    let next = from;
    for (let i = 0; i < count; i++) {
      const key = keyOf(n, i);
      if (key < next) bad('entries out of order');
      if (depthOf(n) > 0) {
        next = key + 1;
        if (!fs.canOwn(childOf(n, i), 1)) bad('a node in an impossible place');
      } else {
        const e = extentOf(n, i);
        if (e.count === 0 || e.logical + e.count > to) bad('an impossible run');
        if (!fs.canOwn(e.physical, e.count)) bad('blocks in an impossible place');
        next = key + e.count;
      }
    }
    if (count > 0 && depthOf(n) > 0 && next > to) bad('entries out of order');
  }

  private checksum(n: Node): number {
    return crc32c(this.inode.seed, n.bytes, n.base, n.base + ENTRY * (n.max + 1));
  }

  private nodeOf(block: Block): Node {
    return { view: block.view, bytes: block.data, base: 0, max: this.nodeMax, block };
  }

  private seal(block: Block): void {
    const n = this.nodeOf(block);
    n.max = n.view.getUint16(4, true);
    if (this.inode.fs.geo.checksums) n.view.setInt32(ENTRY * (n.max + 1), this.checksum(n), true);
  }

  /** The child that entry `i` of an inner node points to. `end` is the first key behind the node. */
  private child(n: Node, i: number, end: number): Node {
    const block = this.inode.fs.store.read(childOf(n, i));
    const child = this.nodeOf(block);
    if (block.checked) {
      child.max = child.view.getUint16(4, true);
      // The block may be known as something else, when a damaged disk uses it twice.
      const fits = child.view.getUint16(0, true) === EXTENT_MAGIC && depthOf(child) === depthOf(n) - 1 && child.max <= this.nodeMax;
      if (!fits || entries(child) === 0 || entries(child) > child.max)
        this.inode.fs.corrupt(`inode ${this.inode.ino}: extent tree shares block ${block.nr}`, this.inode);
    } else {
      this.check(child, depthOf(n) - 1, keyOf(n, i), end);
      block.checked = true;
      block.seal = (b) => this.seal(b);
    }
    return child;
  }

  /** Last entry whose key is at most `logical`, or -1. */
  private search(n: Node, logical: number): number {
    let lo = 0;
    let hi = entries(n);
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (keyOf(n, mid) <= logical) lo = mid + 1;
      else hi = mid;
    }
    return lo - 1;
  }

  /** The way from the root to the leaf where `logical` belongs. */
  private descend(logical: number): Step[] {
    const path: Step[] = [];
    let n = this.root;
    let end = LOGICAL_LIMIT;
    for (;;) {
      const at = this.search(n, logical);
      if (depthOf(n) === 0) {
        path.push({ node: n, at });
        return path;
      }
      const i = Math.max(0, at);
      path.push({ node: n, at: i });
      if (i + 1 < entries(n)) end = keyOf(n, i + 1);
      n = this.child(n, i, end);
    }
  }

  /** First key behind the leaf of `path`. */
  private endOf(path: Step[]): number {
    for (let level = path.length - 2; level >= 0; level--) {
      const { node, at } = path[level]!;
      if (at + 1 < entries(node)) return keyOf(node, at + 1);
    }
    return LOGICAL_LIMIT;
  }

  lookup(logical: number): MapRun {
    const path = this.descend(logical);
    const { node, at } = path[path.length - 1]!;
    if (at >= 0) {
      const e = extentOf(node, at);
      const skip = logical - e.logical;
      if (skip < e.count) return { logical, physical: e.physical + skip, count: e.count - skip, unwritten: e.unwritten };
    }
    const end = at + 1 < entries(node) ? keyOf(node, at + 1) : this.endOf(path);
    return { logical, physical: 0, count: end - logical, unwritten: false };
  }

  /** The complete run around `logical`, which must not be in a hole. */
  whole(logical: number): MapRun {
    const { node, at } = this.descend(logical).pop()!;
    return at >= 0 ? extentOf(node, at) : this.inode.fs.corrupt(`inode ${this.inode.ino} has a hole at block ${logical}`, this.inode);
  }

  /** Blocks the tree itself uses. */
  forEachNode(fn: (block: number) => void): void {
    const visit = (n: Node, end: number): void => {
      if (depthOf(n) === 0) return;
      for (let i = 0; i < entries(n); i++) {
        const stop = i + 1 < entries(n) ? keyOf(n, i + 1) : end;
        fn(childOf(n, i));
        visit(this.child(n, i, stop), stop);
      }
    };
    visit(this.root, LOGICAL_LIMIT);
  }

  // ---- changing

  private touch(n: Node): void {
    if (n.block) this.inode.fs.store.change(n.block);
    else this.inode.touch();
  }

  private newNode(depth: number, near: number): Node {
    const block = this.inode.allocateMeta(near);
    block.seal = (b) => this.seal(b);
    const n = this.nodeOf(block);
    n.view.setUint16(0, EXTENT_MAGIC, true);
    n.view.setUint16(4, this.nodeMax, true);
    n.view.setUint16(6, depth, true);
    return n;
  }

  private fill(n: Node, content: Uint8Array): void {
    n.bytes.set(content, n.base + ENTRY);
    const old = entries(n);
    const now = content.length / ENTRY;
    if (now < old) n.bytes.fill(0, entry(n, now), entry(n, old));
    n.view.setUint16(n.base + 2, now, true);
  }

  /** The first key of the node at `level` changed: tell its parents. */
  private fixKeys(path: Step[], level: number): void {
    for (let l = level; l > 0; l--) {
      const parent = path[l - 1]!;
      const key = keyOf(path[l]!.node, 0);
      if (keyOf(parent.node, parent.at) === key) return;
      this.touch(parent.node);
      parent.node.view.setUint32(entry(parent.node, parent.at), key, true);
      if (parent.at > 0) return;
    }
  }

  /**
   * Replace `remove` entries of the node at `level` by those in `add`, and
   * bring the tree back into order: split what is too full, free what is empty.
   */
  private splice(path: Step[], level: number, at: number, remove: number, add: Uint8Array): void {
    const n = path[level]!.node;
    const old = entries(n);
    const now = old - remove + add.length / ENTRY;
    this.touch(n);
    if (now === 0) {
      if (level === 0) {
        this.fill(n, new Uint8Array(0));
        n.view.setUint16(n.base + 6, 0, true);
        return;
      }
      this.inode.releaseMeta(n.block!.nr);
      const parent = path[level - 1]!;
      this.splice(path, level - 1, parent.at, 1, new Uint8Array(0));
      return;
    }
    if (now <= n.max) {
      n.bytes.copyWithin(entry(n, at + add.length / ENTRY), entry(n, at + remove), entry(n, old));
      n.bytes.set(add, entry(n, at));
      if (now < old) n.bytes.fill(0, entry(n, now), entry(n, old));
      n.view.setUint16(n.base + 2, now, true);
      if (at === 0) this.fixKeys(path, level);
      return;
    }
    const all = new Uint8Array(now * ENTRY);
    all.set(n.bytes.subarray(entry(n, 0), entry(n, at)));
    all.set(add, at * ENTRY);
    all.set(n.bytes.subarray(entry(n, at + remove), entry(n, old)), at * ENTRY + add.length);

    if (level === 0) {
      // The root is full: its entries move into a new block below it.
      const depth = depthOf(n);
      const child = this.newNode(depth, this.inode.goalNear());
      const key = new DataView(all.buffer).getUint32(0, true);
      this.fill(child, all);
      this.fill(n, encodeIndex(key, child.block!.nr));
      n.view.setUint16(n.base + 6, depth + 1, true);
      return;
    }
    // Growing at the end leaves full nodes behind, anything else makes room on both sides.
    const atEnd = at + add.length / ENTRY === now && this.isLast(path, level);
    const left = atEnd ? n.max : Math.ceil(now / 2);
    const right = this.newNode(depthOf(n), n.block!.nr);
    this.fill(right, all.subarray(left * ENTRY));
    this.fill(n, all.subarray(0, left * ENTRY));
    if (at === 0) this.fixKeys(path, level);
    const parent = path[level - 1]!;
    this.splice(path, level - 1, parent.at + 1, 0, encodeIndex(keyOf(right, 0), right.block!.nr));
  }

  private isLast(path: Step[], level: number): boolean {
    for (let l = level - 1; l >= 0; l--) if (path[l]!.at !== entries(path[l]!.node) - 1) return false;
    return true;
  }

  /** Replace entries [first, last] of a leaf by `middle`, joined with the neighbours where possible. */
  private replace(path: Step[], first: number, last: number, middle: readonly MapRun[]): void {
    const leaf = path[path.length - 1]!.node;
    const list: MapRun[] = [];
    let from = first;
    let to = last + 1;
    if (from > 0) list.push(extentOf(leaf, --from));
    for (const run of middle) append(list, run);
    if (to < entries(leaf)) append(list, extentOf(leaf, to++));
    this.splice(path, path.length - 1, from, to - from, encodeExtents(list));
  }

  insert(logical: number, physical: number, count: number, unwritten: boolean): void {
    const path = this.descend(logical);
    const { node, at } = path[path.length - 1]!;
    if (at >= 0 && at === entries(node) - 1) {
      // The most common case: a file grows at its end.
      const e = extentOf(node, at);
      const fits = e.count + count <= (unwritten ? MAX_UNWRITTEN : MAX_EXTENT);
      if (fits && e.unwritten === unwritten && e.logical + e.count === logical && e.physical + e.count === physical) {
        this.touch(node);
        node.view.setUint16(entry(node, at) + 4, e.count + count + (unwritten ? MAX_EXTENT : 0), true);
        return;
      }
    }
    this.replace(path, at + 1, at, [{ logical, physical, count, unwritten }]);
  }

  /** Change the state of everything mapped in [from, to). */
  mark(from: number, to: number, unwritten: boolean): void {
    for (let pos = from; pos < to; ) {
      const path = this.descend(pos);
      const { node, at } = path[path.length - 1]!;
      const e = at >= 0 ? extentOf(node, at) : null;
      if (!e || e.logical + e.count <= pos) {
        pos = at + 1 < entries(node) ? keyOf(node, at + 1) : this.endOf(path);
        continue;
      }
      const end = Math.min(to, e.logical + e.count);
      if (e.unwritten !== unwritten) {
        const before = pos - e.logical;
        const after = e.logical + e.count - end;
        const parts: MapRun[] = [];
        if (before > 0) parts.push({ ...e, count: before });
        parts.push({ logical: pos, physical: e.physical + before, count: end - pos, unwritten });
        if (after > 0) parts.push({ logical: end, physical: e.physical + end - e.logical, count: after, unwritten: e.unwritten });
        this.replace(path, at, at, parts);
      }
      pos = end;
    }
  }

  remove(from: number, to: number, budget: number): boolean {
    const store = this.inode.fs.store;
    for (let pos = from; pos < to; ) {
      if (store.touched >= budget) return false;
      const path = this.descend(pos);
      const { node, at } = path[path.length - 1]!;
      let first = at;
      if (at < 0 || extentOf(node, at).logical + extentOf(node, at).count <= pos) first = at + 1;
      if (first === entries(node)) {
        pos = this.endOf(path);
        continue;
      }
      const gone: MapRun[] = [];
      const keep: MapRun[] = [];
      let last = first;
      for (; last < entries(node); last++) {
        const e = extentOf(node, last);
        if (e.logical >= to) break;
        const s = Math.max(pos, e.logical);
        const end = Math.min(to, e.logical + e.count);
        if (s > e.logical) keep.push({ ...e, count: s - e.logical });
        gone.push({ logical: s, physical: e.physical + s - e.logical, count: end - s, unwritten: e.unwritten });
        if (end < e.logical + e.count)
          keep.push({ logical: end, physical: e.physical + end - e.logical, count: e.logical + e.count - end, unwritten: e.unwritten });
      }
      if (gone.length === 0) break;
      pos = gone[gone.length - 1]!.logical + gone[gone.length - 1]!.count;
      if (keep.length > 0) this.replace(path, first, last - 1, keep);
      else this.splice(path, path.length - 1, first, last - first, new Uint8Array(0));
      this.inode.releaseData(gone);
    }
    this.flatten();
    return true;
  }

  /** Pull the only child of the root up when it fits. */
  private flatten(): void {
    while (depthOf(this.root) > 0 && entries(this.root) === 1) {
      const child = this.child(this.root, 0, LOGICAL_LIMIT);
      if (entries(child) > ROOT_MAX) return;
      const content = child.bytes.slice(entry(child, 0), entry(child, entries(child)));
      this.inode.touch();
      this.fill(this.root, content);
      this.root.view.setUint16(ROOT + 6, depthOf(child), true);
      this.inode.releaseMeta(child.block!.nr);
    }
  }

  /**
   * Move all runs from `start` on by `delta` blocks. They must fit there. Works
   * leaf by leaf in the direction that keeps the tree in order at all times.
   * `from` is where the last call stopped, null at first. Returns where to go
   * on in another operation, or null when done.
   */
  shift(start: number, delta: number, from: number | null, budget: number): number | null {
    const store = this.inode.fs.store;
    let pos = from ?? (delta < 0 ? start : LOGICAL_LIMIT - 1);
    if (from === null && delta > 0) this.splitAt(start);
    for (;;) {
      if (store.touched >= budget) return pos;
      const path = this.descend(pos);
      const { node, at } = path[path.length - 1]!;
      let first: number;
      let last: number;
      if (delta < 0) {
        first = at >= 0 && keyOf(node, at) >= pos ? at : at + 1;
        last = entries(node) - 1;
        if (first > last) {
          pos = this.endOf(path);
          if (pos >= LOGICAL_LIMIT) return null;
          continue;
        }
        pos = keyOf(node, last) + 1;
      } else {
        first = 0;
        last = at;
        while (first <= last && keyOf(node, first) < start) first++;
        if (first > last) return null;
        pos = keyOf(node, first) - 1;
      }
      this.touch(node);
      for (let i = first; i <= last; i++) node.view.setUint32(entry(node, i), keyOf(node, i) + delta, true);
      if (first === 0) this.fixKeys(path, path.length - 1);
      if (delta > 0 && (pos < start || pos < 0)) return null;
    }
  }

  /** Make sure that no run crosses `logical`. */
  private splitAt(logical: number): void {
    const path = this.descend(logical);
    const { node, at } = path[path.length - 1]!;
    if (at < 0) return;
    const e = extentOf(node, at);
    const before = logical - e.logical;
    if (before <= 0 || before >= e.count) return;
    const parts = [{ ...e, count: before }, { ...e, logical, physical: e.physical + before, count: e.count - before }];
    this.splice(path, path.length - 1, at, 1, encodeExtents(parts));
  }

  /** Join the runs on both sides of `logical` if they belong together. */
  joinAt(logical: number): void {
    const path = this.descend(logical);
    const { node, at } = path[path.length - 1]!;
    if (at >= 0 && keyOf(node, at) === logical) this.replace(path, at, at, [extentOf(node, at)]);
  }
}
