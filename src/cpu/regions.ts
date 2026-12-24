/**
 * Keeps compiled regions. They are known by the physical address of their
 * entries, so one copy serves every process that maps the same frames, at any
 * address. The generated dispatcher finds them through tables in memory; the
 * maps here are the full truth, the tables only a cache of it.
 */
import type { CodeFrame, CodePages, Views } from './codepages.ts';
import { compileRegion, importCore } from './compile.ts';
import { ACCESS_EXEC, JUMP_CACHE, JUMP_CACHE_ENTRIES, PAGE_SIZE, STATE_FP_PRECISE, STATE_PT_ROOT } from './layout.ts';
import { ENTRY_BITS, HOT_LIMIT, MAX_REGIONS, REGION_MAP, REGION_MAP_ENTRIES, REGION_MAP_PROBES, REGION_PAGES, REGION_PAGES_BYTES } from './private.ts';
import { type Region, RegionFinder } from './region.ts';
import type { CpuOptions, CpuStats } from './types.ts';
import { ModuleBuilder } from './wasm.ts';

/** How many hot addresses to gather before compiling them in one module. */
const BATCH = 8;
/** Compiled code that is kept, in bytes of WebAssembly. The oldest goes first. */
const MAX_BYTES = 48 << 20;
/** Count for a jump target that cannot be compiled. */
const NEVER = -0x7fffffff;
/** Marks a removed row of the region map. Larger than no address of code, since those lie above CPU_RESERVED. */
const REMOVED = 1;

interface Compiled {
  /** Index in the function table. */
  readonly index: number;
  readonly pages: { delta: number; frame: number }[];
  readonly descriptor: number;
  readonly bytes: number;
  /** Rows of the entry map that belong to this region. */
  readonly keys: Set<number>;
}
interface Entry {
  readonly region: Compiled;
  readonly number: number;
  /** Page of the entry within the region. */
  readonly page: number;
}

export class Regions {
  private readonly mem: Views;
  private readonly table: WebAssembly.Table;
  private readonly imports: WebAssembly.Imports;
  private readonly walk: (va: number) => number;
  private readonly finder: RegionFinder;
  private readonly fusedMadd: boolean;
  private readonly stats: CpuStats;
  private readonly hotLimit: number;
  private readonly options: CpuOptions;
  /** By physical address, + 1 for precise floating point. */
  private readonly entries = new Map<number, Entry>();
  /** In the order they were compiled. */
  private readonly compiled = new Set<Compiled>();
  private readonly byFrame = new Map<number, Set<Compiled>>();
  private readonly freeIndexes: number[] = [];
  private readonly freeDescriptors: number[] = [];
  private nextIndex = 1;
  private liveBytes = 0;
  private removedRows = 0;
  /** Hot addresses that wait for company, in the address space of `pendingRoot`. */
  private pending = new Set<number>();
  private pendingRoot = 0;
  /** Called when jump cache entries may point to a region that is gone. */
  onRemove: () => void = () => {};

  constructor(mem: Views, pages: CodePages, table: WebAssembly.Table, imports: WebAssembly.Imports, walk: (va: bigint, access: number) => number, fusedMadd: boolean, stats: CpuStats, options: CpuOptions) {
    this.mem = mem;
    this.table = table;
    this.imports = imports;
    this.walk = (va) => walk(BigInt(va), ACCESS_EXEC) >>> 0;
    this.fusedMadd = fusedMadd;
    this.stats = stats;
    this.options = options;
    this.finder = new RegionFinder(mem, pages, this.walk, !!options.compileEagerly);
    this.hotLimit = options.compileEagerly ? 0 : 1000;
    mem.i32[HOT_LIMIT >> 2] = options.interpretOnly ? -NEVER : this.hotLimit;
    for (let i = MAX_REGIONS - 1; i >= 0; i--) this.freeDescriptors.push(REGION_PAGES + i * REGION_PAGES_BYTES);
  }

  /** The dispatcher found that `pc` runs often. Afterwards its jump cache entry is either gone or counts anew. */
  hot(pc: number): void {
    const { i32 } = this.mem;
    const row = this.jumpRow(pc);
    if (this.options.interpretOnly) {
      i32[row + 2] = NEVER;
      return;
    }
    const mode = i32[STATE_FP_PRECISE >> 2] ? 1 : 0;
    const known = this.find(pc, mode);
    if (known) {
      this.publish(known, this.keyOf(pc, mode));
      i32[row + 3] = 0;
      return;
    }
    const root = i32[STATE_PT_ROOT >> 2]!;
    if (root !== this.pendingRoot) this.pending.clear();
    this.pendingRoot = root;
    if (!this.options.compileEagerly && !this.pending.has(pc) && this.pending.size < BATCH - 1) {
      // Others may follow soon. If this one stays hot alone it comes back here.
      this.pending.add(pc);
      i32[row + 2] = -(this.hotLimit >> 1);
      return;
    }
    this.pending.add(pc);
    const batch = [...this.pending];
    this.pending.clear();
    const start = performance.now();
    this.compile(batch, mode);
    this.stats.compileMs += performance.now() - start;
    i32[row + 2] = NEVER;
    for (const at of batch) if (this.entries.has(this.keyOf(at, mode))) this.forgetJump(at);
  }

  private jumpRow(pc: number): number {
    // The same function as jumpIndex in interp.ts.
    const v = pc | 0;
    return (JUMP_CACHE + (((v << 3) ^ (v >>> 11)) & ((JUMP_CACHE_ENTRIES - 1) << 4))) >> 2;
  }
  private forgetJump(pc: number): void {
    const { i32 } = this.mem;
    const row = this.jumpRow(pc);
    if (i32[row] === (pc | 0)) i32[row + 3] = 0;
  }
  private keyOf(pc: number, mode: number): number {
    const phys = this.walk(pc);
    return phys ? phys + (pc % PAGE_SIZE) + mode : -1;
  }

  /** A compiled entry for pc whose pages are mapped here as they were when it was compiled. */
  private find(pc: number, mode: number): Entry | undefined {
    const entry = this.entries.get(this.keyOf(pc, mode));
    if (!entry) return undefined;
    const base = Math.floor(pc / PAGE_SIZE) - entry.page;
    return entry.region.pages.every(({ delta, frame }) => this.walk((base + delta) * PAGE_SIZE) === frame * PAGE_SIZE) ? entry : undefined;
  }

  private compile(batch: readonly number[], mode: number): void {
    const precise = mode === 1;
    const m = new ModuleBuilder();
    const lib = importCore(m);
    const wanted = new Set(batch.map((pc) => this.keyOf(pc, mode)));
    const done = new Set<number>();
    const isEntry = (phys: number): boolean => wanted.has(phys + mode) || this.entries.has(phys + mode);
    const made: { region: Region; index: number; before: number }[] = [];
    const funcs = [];
    for (const pc of batch) {
      const key = this.keyOf(pc, mode);
      if (key < 0 || done.has(key)) continue;
      const region = this.finder.find(pc, isEntry, precise);
      if (!region) continue;
      if (this.freeDescriptors.length <= made.length) this.evict(MAX_REGIONS >> 3);
      const func = compileRegion(m, lib, region, { precise, fusedMadd: this.fusedMadd });
      made.push({ region, index: this.takeIndex(), before: 0 });
      funcs.push(func);
      for (const entry of region.entries) done.add(this.physOf(region, region.blocks[entry]!.start) + mode);
    }
    if (!made.length) return;
    funcs.forEach((func, i) => m.element(made[i]!.index, [func]));
    const bytes = m.build();
    // The element segments put the functions into the table.
    new WebAssembly.Instance(new WebAssembly.Module(bytes), this.imports);
    const share = Math.ceil(bytes.length / made.length);
    for (const { region, index } of made) this.add(region, index, share, mode);
    this.stats.compiledRegions += made.length;
    this.stats.compiledBytes = this.liveBytes;
    while (this.liveBytes > MAX_BYTES) this.evict(Math.ceil(this.compiled.size / 8));
  }

  private physOf(region: Region, offset: number): number {
    const page = Math.floor(offset / PAGE_SIZE);
    return region.pages.find((p) => p.delta === page)!.code.frame * PAGE_SIZE + (offset % PAGE_SIZE);
  }

  private takeIndex(): number {
    const index = this.freeIndexes.pop() ?? this.nextIndex++;
    if (index >= this.table.length) this.table.grow(this.table.length);
    return index;
  }

  private add(region: Region, index: number, bytes: number, mode: number): void {
    const { i32 } = this.mem;
    const descriptor = this.freeDescriptors.pop()!;
    const pages = region.pages.map(({ delta, code }) => ({ delta, frame: code.frame }));
    i32[descriptor >> 2] = pages.length;
    pages.forEach(({ delta, frame }, i) => {
      i32[(descriptor >> 2) + 1 + i * 2] = delta;
      i32[(descriptor >> 2) + 2 + i * 2] = frame * PAGE_SIZE;
    });
    const compiled: Compiled = { index, pages, descriptor, bytes, keys: new Set() };
    this.compiled.add(compiled);
    this.liveBytes += bytes;
    for (const { frame } of pages) {
      const list = this.byFrame.get(frame);
      if (list) list.add(compiled);
      else this.byFrame.set(frame, new Set([compiled]));
    }
    region.entries.forEach((block, number) => {
      const { start } = region.blocks[block]!;
      const phys = this.physOf(region, start);
      const entry = { region: compiled, number, page: Math.floor(start / PAGE_SIZE) };
      for (const m of region.usesFloat ? [mode] : [0, 1]) this.setEntry(phys + m, entry);
      this.forgetJump(region.base + start);
    });
  }

  private setEntry(key: number, entry: Entry): void {
    const old = this.entries.get(key);
    this.entries.set(key, entry);
    entry.region.keys.add(key);
    this.publish(entry, key);
    if (!old) return;
    // What the new region covers, the old one is no longer needed for.
    old.region.keys.delete(key);
    if (old.region.keys.size === 0) this.remove(old.region);
  }

  // -- the table that generated code searches ----------------------------------

  private publish(entry: Entry, key: number): void {
    const { i32 } = this.mem;
    const mask = REGION_MAP_ENTRIES - 1;
    // The same function as in fillJump in core.ts.
    let slot = (((key << 3) ^ (key >>> 9)) >>> 4) & mask;
    let at = -1;
    for (let i = 0; i < REGION_MAP_PROBES; i++, slot = (slot + 1) & mask) {
      const row = (REGION_MAP >> 2) + slot * 4;
      const found = i32[row]! >>> 0;
      if (found === key) {
        at = row;
        break;
      }
      if (at < 0 && found <= REMOVED) at = row;
      if (found === 0) break;
    }
    // A full neighbourhood loses its first row. That entry comes back when it is hot again.
    if (at < 0) at = (REGION_MAP >> 2) + ((((key << 3) ^ (key >>> 9)) >>> 4) & mask) * 4;
    i32[at] = key;
    i32[at + 1] = entry.region.descriptor;
    i32[at + 2] = (entry.region.index << ENTRY_BITS) | entry.number;
    i32[at + 3] = entry.page;
  }

  private unpublish(key: number): void {
    const { i32 } = this.mem;
    const mask = REGION_MAP_ENTRIES - 1;
    let slot = (((key << 3) ^ (key >>> 9)) >>> 4) & mask;
    for (let i = 0; i < REGION_MAP_PROBES; i++, slot = (slot + 1) & mask) {
      const row = (REGION_MAP >> 2) + slot * 4;
      if (i32[row]! >>> 0 !== key) continue;
      i32[row] = REMOVED;
      this.removedRows++;
    }
    if (this.removedRows > REGION_MAP_ENTRIES >> 2) {
      this.removedRows = 0;
      i32.fill(0, REGION_MAP >> 2, (REGION_MAP >> 2) + REGION_MAP_ENTRIES * 4);
      for (const [other, entry] of this.entries) if (other !== key) this.publish(entry, other);
    }
  }

  // -- removal --------------------------------------------------------------------

  private remove(region: Compiled): void {
    if (!this.compiled.delete(region)) return;
    for (const key of region.keys) {
      this.entries.delete(key);
      this.unpublish(key);
    }
    for (const { frame } of region.pages) {
      const list = this.byFrame.get(frame)!;
      list.delete(region);
      if (!list.size) this.byFrame.delete(frame);
    }
    this.liveBytes -= region.bytes;
    this.stats.compiledBytes = this.liveBytes;
    // The function may still be running. It stays alive until it returns.
    this.table.set(region.index, null);
    this.freeIndexes.push(region.index);
    this.freeDescriptors.push(region.descriptor);
    this.onRemove();
  }

  /** Removes the regions that were compiled first. */
  private evict(count: number): void {
    for (const region of this.compiled) {
      if (count-- <= 0) break;
      this.remove(region);
    }
  }

  dropFrame({ frame }: CodeFrame): void {
    for (const region of [...(this.byFrame.get(frame) ?? [])]) this.remove(region);
  }
}
