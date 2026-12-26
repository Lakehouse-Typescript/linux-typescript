/**
 * Keeps compiled regions. They are known by the physical address of their
 * entries, so one copy serves every process that maps the same frames, at any
 * address. The generated dispatcher finds them through tables in memory; the
 * maps here are the full truth, the tables only a cache of it.
 */
import type { CodeFrame, CodePages, Views } from './codepages.ts';
import { compileRegion, importCore } from './compile.ts';
import { ACCESS_EXEC, JUMP_CACHE, JUMP_CACHE_ENTRIES, PAGE_SIZE, STATE_FP_PRECISE } from './layout.ts';
import { ENTRY_BITS, HEAT, HEAT_ENTRIES, HOT_LIMIT, JUMP_GEN, MAX_REGIONS, REGION_MAP, REGION_MAP_ENTRIES, REGION_MAP_PROBES, REGION_PAGES, REGION_PAGES_BYTES } from './private.ts';
import { type Region, RegionFinder } from './region.ts';
import type { CpuOptions, CpuStats } from './types.ts';
import { ModuleBuilder } from './wasm.ts';

/** How many hot addresses to gather before compiling them in one module. */
const BATCH = 8;
/** Compiled code that is kept, in bytes of WebAssembly. The oldest goes first. */
const MAX_BYTES = 64 << 20;
/** After this many times, a region is left as it is when more code turns up that leads into it. */
const MAX_GROWTH = 5;
/**
 * How often code is jumped to before it is compiled. Compiling takes as long
 * as interpreting it about this many times. Shell scripts start many programs
 * that are over before that.
 */
const HOT = 8000;
/** How many regions may be added to a batch because code is too long for one. */
const MAX_MORE = 8;
/** Hot addresses that may wait. */
const MAX_PENDING = 64;
/** No counter gets this far. */
const NEVER = 0x7fffffff;
/** Count for a jump target that could not be compiled. It gets another chance later. */
const MUCH_LATER = -(1 << 20);
/** Marks a removed row of the region map. Larger than no address of code, since those lie above CPU_RESERVED. */
const REMOVED = 1;

interface Compiled {
  /** Index in the function table. */
  readonly index: number;
  readonly pages: { delta: number; frame: number }[];
  readonly descriptor: number;
  readonly hasTable: boolean;
  readonly bytes: number;
  /** Rows of the entry map that belong to this region. */
  readonly keys: Set<number>;
  /** Offsets of its entries from its first page. */
  readonly offsets: number[];
  /** How often it was made anew because more code was found that belongs to it. */
  readonly growth: number;
}
interface Entry {
  readonly region: Compiled;
  readonly number: number;
  /** Page of the entry within the region. */
  readonly page: number;
}

// Only immutable modules are shared. Memory, imports, addresses and invalidation
// records belong to the individual machine. Length only narrows the comparison.
const shared = new Map<number, { bytes: Uint8Array; module: WebAssembly.Module }>();
const SHARED_BYTES = 4 << 20;
let sharedBytes = 0;

function moduleFor(bytes: Uint8Array<ArrayBuffer>, reuse: boolean, stats: CpuStats): WebAssembly.Module {
  const size = bytes.length;
  if (reuse) {
    const old = shared.get(size);
    if (old) {
      shared.delete(size);
      if (bytes.every((b, i) => old.bytes[i] === b)) {
        shared.set(size, old);
        stats.reusedModules++;
        return old.module;
      }
      sharedBytes -= size;
    }
  }
  const module = new WebAssembly.Module(bytes);
  stats.builtModules++;
  if (reuse && size <= SHARED_BYTES) {
    shared.set(size, { bytes, module });
    sharedBytes += size;
    while (sharedBytes > SHARED_BYTES || shared.size > 128) {
      const oldest = shared.keys().next().value!;
      shared.delete(oldest);
      sharedBytes -= oldest;
    }
  }
  return module;
}

export class Regions {
  private readonly mem: Views;
  private readonly table: WebAssembly.Table;
  private readonly imports: WebAssembly.Imports;
  private readonly walk: (va: number) => number;
  /** Like walk, but asks the kernel for pages that are not there yet. */
  private readonly translate: (va: number) => number;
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
  private nextIndex = 1;
  private readonly maxBytes: number;
  private removedRows = 0;
  /** Hot addresses that wait for company: physical address and where it was last mapped. */
  private readonly pending = new Map<number, number>();
  /** Called when jump cache entries may point to a region that is gone. */
  onRemove: () => void = () => {};

  constructor(mem: Views, pages: CodePages, table: WebAssembly.Table, imports: WebAssembly.Imports, walk: (va: bigint, access: number) => number, translate: (va: bigint, access: number) => number, fusedMadd: boolean, stats: CpuStats, options: CpuOptions) {
    this.mem = mem;
    this.table = table;
    this.imports = imports;
    this.walk = (va) => walk(BigInt(va), ACCESS_EXEC) >>> 0;
    this.translate = (va) => translate(BigInt(va), ACCESS_EXEC) >>> 0;
    this.fusedMadd = fusedMadd;
    this.stats = stats;
    this.options = options;
    this.maxBytes = options.maxCodeBytes ?? MAX_BYTES;
    this.finder = new RegionFinder(mem, pages, this.walk, !!options.compileEagerly);
    this.hotLimit = options.compileEagerly ? 0 : HOT;
    mem.i32[HOT_LIMIT >> 2] = options.interpretOnly || this.maxBytes === 0 ? NEVER : this.hotLimit;
  }

  /** The dispatcher found that `pc` runs often. Afterwards it is either compiled or counts anew. */
  hot(pc: number): void {
    const mode = this.mem.i32[STATE_FP_PRECISE >> 2] ? 1 : 0;
    const known = this.find(pc, mode);
    if (known) {
      this.publish(known, this.keyOf(pc, mode));
      this.forgetJump(pc);
      return;
    }
    const phys = this.keyOf(pc, 0);
    if (phys < 0) {
      // The page went away since the jump was remembered. The interpreter asks for it again.
      this.forgetJump(pc);
      return;
    }
    const second = this.pending.has(phys);
    this.pending.set(phys, pc);
    // Other processes may have added addresses that mean something else here.
    const ready = [...this.pending].filter(([at, va]) => this.keyOf(va, 0) === at);
    if (!this.options.compileEagerly && !second && ready.length < BATCH) {
      // Others may follow soon. If this one stays hot alone it comes back here.
      this.mem.i32[this.heatAt(phys)] = this.hotLimit >> 1;
      if (this.pending.size > MAX_PENDING) this.pending.delete(this.pending.keys().next().value!);
      return;
    }
    for (const [at] of ready) this.pending.delete(at);
    const start = performance.now();
    this.compile(ready.map(([, va]) => va), mode);
    this.stats.compileMs += performance.now() - start;
    for (const [at, va] of ready) {
      if (this.entries.has(at + mode)) this.forgetJump(va);
      else this.mem.i32[this.heatAt(at)] = MUCH_LATER;
    }
  }

  private forgetJump(pc: number): void {
    const { i32 } = this.mem;
    const gen = i32[JUMP_GEN >> 2]!;
    // The same function as jumpIndex in interp.ts.
    const row = (JUMP_CACHE + (((pc << 3) ^ ((pc | 0) >>> 11) ^ gen) & ((JUMP_CACHE_ENTRIES - 1) << 4))) >> 2;
    if (i32[row] === (pc | 0)) i32[row + 3] = 0;
  }
  private keyOf(pc: number, mode: number): number {
    const phys = this.walk(pc);
    return phys ? phys + (pc % PAGE_SIZE) + mode : -1;
  }

  /** The same counter that fillJump in core.ts chooses. */
  private heatAt(phys: number): number {
    return (HEAT >> 2) + ((phys >>> 1) & (HEAT_ENTRIES - 1));
  }

  /** A compiled entry for pc whose pages are mapped here as they were when it was compiled. */
  private find(pc: number, mode: number): Entry | undefined {
    const entry = this.entries.get(this.keyOf(pc, mode));
    if (!entry) return undefined;
    return this.isMapped(entry.region, (Math.floor(pc / PAGE_SIZE) - entry.page) * PAGE_SIZE) ? entry : undefined;
  }

  private isMapped(region: Compiled, base: number): boolean {
    // Another process may have compiled code that this one is about to touch for the first time.
    const mapped = ({ delta, frame }: { delta: number; frame: number }): boolean => {
      const va = base + delta * PAGE_SIZE;
      return (this.walk(va) || this.translate(va)) === frame * PAGE_SIZE;
    };
    return region.pages.every(mapped);
  }

  private compile(batch: readonly number[], mode: number): void {
    const precise = mode === 1;
    const m = new ModuleBuilder();
    const lib = importCore(m);
    const list = [...batch];
    const wanted = new Set(batch.map((pc) => this.keyOf(pc, mode)));
    const done = new Set<number>();
    // The rest of the batch does not count: what one region covers needs no region of its own.
    const stopsAt = (phys: number, followTables = false): boolean => {
      if (done.has(phys + mode)) return true;
      const region = this.entries.get(phys + mode)?.region;
      return !!region && !(followTables && region.hasTable && region.growth < MAX_GROWTH);
    };
    const made: { region: Region; index: number; growth: number }[] = [];
    const funcs = [];
    // Grows while it is walked.
    for (const pc of list) {
      const key = this.keyOf(pc, mode);
      if (key < 0 || done.has(key)) continue;
      let growth = 0;
      const met = new Set<Compiled>();
      const known = (phys: number, va: number): number[] | undefined => {
        const entry = this.entries.get(phys + mode);
        if (!entry) return wanted.has(phys + mode) ? [] : undefined;
        const { region } = entry;
        if (met.has(region) || region.growth >= MAX_GROWTH) return [];
        met.add(region);
        const base = (Math.floor(va / PAGE_SIZE) - entry.page) * PAGE_SIZE;
        if (!this.isMapped(region, base)) return [];
        growth = Math.max(growth, region.growth + 1);
        return region.offsets.map((offset) => base + offset);
      };
      const others = batch.filter((other) => other !== pc && !done.has(this.keyOf(other, mode)));
      const region = this.finder.find(pc, others, known, stopsAt, precise);
      if (!region) continue;
      // Long code gets hot as a whole. Its other parts would only find out one after the other.
      for (const cut of region.cuts) {
        const at = this.keyOf(cut, mode);
        if (list.length >= batch.length + MAX_MORE) break;
        if (at < 0 || wanted.has(at) || stopsAt(at - mode) || !this.finder.wasReached(cut)) continue;
        wanted.add(at);
        list.push(cut);
      }
      if (this.compiled.size + made.length >= MAX_REGIONS) this.evict(MAX_REGIONS >> 3);
      const func = compileRegion(m, lib, region, { precise, fusedMadd: this.fusedMadd });
      made.push({ region, index: this.takeIndex(), growth });
      funcs.push(func);
      for (const entry of region.entries) done.add(this.physOf(region, region.blocks[entry]!.start) + mode);
    }
    if (!made.length) return;
    funcs.forEach((func, i) => m.export(`r${i}`, func));
    const bytes = m.build();
    const { exports } = new WebAssembly.Instance(moduleFor(bytes, !!this.options.reuseModules, this.stats), this.imports);
    made.forEach(({ index }, i) => this.table.set(index, exports[`r${i}`]));
    // Divide the module charge among its regions, counting each byte once.
    const share = Math.floor(bytes.length / made.length);
    let extra = bytes.length % made.length;
    for (const { region, index, growth } of made) this.add(region, index, share + (extra-- > 0 ? 1 : 0), mode, growth);
    this.stats.compiledRegions += made.length;
    this.stats.compiledBytesTotal += bytes.length;
    this.stats.activeRegions = this.compiled.size;
    while (this.stats.activeWasmBytes > this.maxBytes) this.evict(Math.ceil(this.compiled.size / 8));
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

  private add(region: Region, index: number, bytes: number, mode: number, growth: number): void {
    const { i32 } = this.mem;
    // Function indexes start at one. Their descriptors live and die with them.
    const descriptor = REGION_PAGES + (index - 1) * REGION_PAGES_BYTES;
    const pages = region.pages.map(({ delta, code }) => ({ delta, frame: code.frame }));
    i32[descriptor >> 2] = pages.length;
    pages.forEach(({ delta, frame }, i) => {
      i32[(descriptor >> 2) + 1 + i * 2] = delta;
      i32[(descriptor >> 2) + 2 + i * 2] = frame * PAGE_SIZE;
    });
    const compiled: Compiled = { index, pages, descriptor, hasTable: region.table !== undefined, bytes, keys: new Set(), offsets: region.entries.map((block) => region.blocks[block]!.start), growth };
    this.compiled.add(compiled);
    this.stats.activeWasmBytes += bytes;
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
    this.stats.activeWasmBytes -= region.bytes;
    this.stats.activeRegions = this.compiled.size;
    // The function may still be running. It stays alive until it returns.
    this.table.set(region.index, null);
    this.freeIndexes.push(region.index);
    this.onRemove();
  }

  /** Removes the regions that were compiled first. */
  private evict(count: number): void {
    for (const region of this.compiled) {
      if (count-- <= 0) break;
      for (const key of region.keys) this.mem.i32[this.heatAt(key)] = 0;
      this.stats.evictedRegions++;
      this.remove(region);
    }
  }

  dropFrame({ frame }: CodeFrame): void {
    const heat = this.heatAt(frame * PAGE_SIZE);
    this.mem.i32.fill(0, heat, heat + PAGE_SIZE / 2);
    for (const region of [...(this.byFrame.get(frame) ?? [])]) this.remove(region);
  }
}
