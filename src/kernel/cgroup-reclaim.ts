/** Which cached pages go when a control group is over its limit: memory.min and memory.low, see "Memory Interface Files" in the documentation of cgroup v2. */
import type { Cgroup, CgroupTree } from './cgroup.ts';

type Kind = 'min' | 'low';
type Shares = Map<Cgroup, number>;

/** How much of each group below `top` is protected. What a parent has is all that its children can share. */
function protection(top: Cgroup, kind: Kind, recursive: boolean): Shares {
  const out: Shares = new Map();
  const share = (parent: Cgroup, has: number): void => {
    let claimed = 0;
    for (const c of parent.children.values()) claimed += Math.min(c.pages, c.limits[kind]);
    const rest = has === Infinity || !recursive ? 0 : Math.max(0, has - claimed);
    const open = parent.pages - claimed;
    for (const c of parent.children.values()) {
      const own = Math.min(c.pages, c.limits[kind]);
      const safe = claimed > has ? (own * has) / claimed : own + (open > 0 ? (rest * (c.pages - own)) / open : 0);
      out.set(c, safe);
      if (c.children.size > 0) share(c, safe);
    }
  };
  share(top, Infinity);
  return out;
}

const isProtected = (top: Cgroup): boolean => [...top.below()].some((g) => g !== top && (g.limits.min > 0 || g.limits.low > 0));

/** Pages that belong to the group itself and not to one below it. */
function ownPages(g: Cgroup): number {
  let n = g.pages;
  for (const c of g.children.values()) n -= c.pages;
  return n;
}

/** Take up to `pages` cached pages that `wanted` agrees to. */
function take(tree: CgroupTree, pages: number, wanted: (payer: number) => boolean): number {
  const { phys } = tree.kernel;
  const mine = (frame: number): boolean => wanted(phys.payers[frame]!);
  let freed = 0;
  for (const cache of [...phys.caches]) {
    if (freed >= pages) break;
    if (cache.permanent) continue;
    if (cache.dirtyCount > 0) cache.writeOut();
    freed += cache.shrink(pages - freed, 0, Infinity, mine);
  }
  for (const v of [...phys.droppable]) {
    if (freed >= pages) break;
    freed += v.space.dropPages(v, pages - freed, mine);
  }
  return freed;
}

/** Give back cached file pages and what may be dropped, of `top` and all below it. Returns the number of frames. */
export function reclaim(top: Cgroup, pages: number): number {
  const { tree } = top;
  if (!isProtected(top)) return take(tree, pages, (payer) => payer !== 0 && tree.payerOf(payer).isBelow(top));

  const recursive = tree.options.has('memory_recursiveprot');
  const empty = new Set<Cgroup>();
  let freed = 0;
  // memory.low holds as long as there is something else.
  for (const kinds of [['min', 'low'], ['min']] as Kind[][]) {
    empty.clear();
    while (freed < pages) {
      const safe = kinds.map((k) => protection(top, k, recursive));
      // The further above its protection, the more a group gives.
      const over = new Map<Cgroup, number>();
      let all = 0;
      for (const g of top.below()) {
        const own = ownPages(g);
        if (own <= 0 || empty.has(g)) continue;
        const kept = g === top ? 0 : Math.max(...safe.map((s) => s.get(g)!));
        const part = Math.floor((own * (g.pages - kept)) / g.pages);
        if (part > 0) over.set(g, part);
        all += part;
      }
      if (over.size === 0) break;
      const need = pages - freed;
      const quota = new Map([...over].map(([g, part]) => [g, Math.min(part, Math.ceil((need * part) / all))]));
      const low = kinds.includes('low') ? null : protection(top, 'low', recursive);
      const pressed = new Set([...quota.keys()].filter((g) => g !== top && low && low.get(g)! > 0 && g.pages <= low.get(g)! + quota.get(g)!));
      freed += take(tree, need, (payer) => {
        if (payer === 0) return false;
        const g = tree.payerOf(payer);
        const left = quota.get(g);
        if (!left) return false;
        quota.set(g, left - 1);
        return true;
      });
      for (const [g, left] of quota) if (left > 0) empty.add(g);
      for (const g of pressed) g.memoryEvent('low');
    }
  }
  return freed;
}

/** Frames ran out for everybody. `free` gives back pages for which it is asked and returns how many. */
export function reclaimAny(tree: CgroupTree, free: (wanted?: (frame: number) => boolean) => number): number {
  if (!isProtected(tree.root)) return free();
  const recursive = tree.options.has('memory_recursiveprot');
  const { payers } = tree.kernel.phys;
  for (const kinds of [['min', 'low'], ['min']] as Kind[][]) {
    const safe = kinds.map((k) => protection(tree.root, k, recursive));
    const left = new Map<Cgroup, number>();
    const freed = free((frame) => {
      const payer = payers[frame]!;
      if (payer === 0) return true;
      const g = tree.payerOf(payer);
      const n = left.get(g) ?? Math.floor(g.pages - Math.max(...safe.map((s) => s.get(g) ?? 0)));
      left.set(g, n - 1);
      return n > 0;
    });
    if (freed > 0) return freed;
  }
  return 0;
}
