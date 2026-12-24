/** The kernel's side of the translation caches: taking entries out. Generated code fills them. */
import type { Views } from './codepages.ts';
import { PAGE_SIZE, TLB_END, TLB_ENTRIES, TLB_ENTRY_BYTES, TLB_FETCH, TLB_LOAD, TLB_STORE } from './layout.ts';
import { TLB_FILLED, TLB_LOG, TLB_LOG_ENTRIES } from './private.ts';

/** An empty entry holds a page that belongs to another entry, so it never matches. */
function empty(i32: Int32Array, tlb: number): void {
  i32.fill(0, tlb >> 2, (tlb + TLB_ENTRIES * TLB_ENTRY_BYTES) >> 2);
  i32[tlb >> 2] = PAGE_SIZE;
}

export function resetTlbs({ i32 }: Views): void {
  for (const tlb of [TLB_LOAD, TLB_STORE, TLB_FETCH]) empty(i32, tlb);
  i32[TLB_FILLED >> 2] = 0;
}

/** Empties all three. Between two switches only few entries are filled, so it pays to know which. */
export function clearTlbs(mem: Views): void {
  const { i32 } = mem;
  const filled = i32[TLB_FILLED >> 2]!;
  if (filled > TLB_LOG_ENTRIES) return resetTlbs(mem);
  for (let i = 0; i < filled; i++) {
    const at = i32[(TLB_LOG >> 2) + i]! >> 2;
    i32[at] = 0;
    i32[at + 1] = 0;
  }
  for (const tlb of [TLB_LOAD, TLB_STORE, TLB_FETCH]) i32[tlb >> 2] = PAGE_SIZE;
  i32[TLB_FILLED >> 2] = 0;
}

/** Entries stay in the log. Emptying them once more does no harm. */
export function clearFetchTlb({ i32 }: Views): void {
  empty(i32, TLB_FETCH);
}

export function clearStoreTlb({ i32 }: Views): void {
  empty(i32, TLB_STORE);
}

export function clearTlbPage({ i32 }: Views, page: number): void {
  const index = page % TLB_ENTRIES;
  const low = (page * PAGE_SIZE) | 0;
  const high = Math.floor(page / 2 ** 20) | 0;
  for (let tlb = TLB_LOAD; tlb < TLB_END; tlb += TLB_FETCH - TLB_STORE) {
    const at = (tlb >> 2) + index * 4;
    if (i32[at] === low && i32[at + 1] === high) {
      i32[at] = index === 0 ? PAGE_SIZE : 0;
      i32[at + 1] = 0;
    }
  }
}
