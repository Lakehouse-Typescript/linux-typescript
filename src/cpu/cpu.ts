/** Puts the processor together: core module, decoded pages and compiled regions behind the `Cpu` interface. */
import { clearTlb, CodePages, Views } from './codepages.ts';
import { buildCore, type CoreExports, type CoreImports } from './core.ts';
import { decode } from './decode.ts';
import {
  ACCESS_EXEC, EXIT_STEP, type ExitReason, JUMP_CACHE, JUMP_CACHE_END, JUMP_CACHE_ENTRIES, PAGE_SIZE, STATE, STATE_FP_PRECISE, STATE_FUEL, STATE_INSTRET, STATE_PC, STATE_PT_ROOT, STATE_SAVE_BYTES,
  TASK_SIZE, TLB_ENTRIES, TLB_FETCH, TLB_LOAD, TLB_STORE, type Access,
} from './layout.ts';
import { EXEC_SEEN, EXEC_SEEN_ENTRIES, EXIT_HOT, EXIT_SYNC, HOT_LIMIT, JUMP_GEN, RUN_FUEL, STRADDLE_SLOT } from './private.ts';
import { writeSlot } from './slots.ts';
import type { Cpu, CpuHost, CpuOptions, CpuStats } from './types.ts';
import { F32, F64, ModuleBuilder, relaxedMadd32, relaxedMadd64 } from './wasm.ts';

/** Above this many pages it is cheaper to empty the translation caches. */
const FLUSH_ALL_PAGES = 256;
/** Count for a jump target that cannot be compiled. */
const NEVER = -0x7fffffff;

/**
 * Whether the host multiplies and adds with one rounding. Relaxed SIMD leaves
 * it open, but any one host always does the same.
 */
function hasFusedMadd(): boolean {
  const m = new ModuleBuilder();
  m.export('d', m.func([F64, F64, F64], F64, (f) => f.push(relaxedMadd64(f.param(0, F64), f.param(1, F64), f.param(2, F64)))));
  m.export('s', m.func([F32, F32, F32], F32, (f) => f.push(relaxedMadd32(f.param(0, F32), f.param(1, F32), f.param(2, F32)))));
  const bytes = m.build();
  if (!WebAssembly.validate(bytes)) return false;
  const { d, s } = new WebAssembly.Instance(new WebAssembly.Module(bytes)).exports as Record<string, (a: number, b: number, c: number) => number>;
  const x = 1 + 2 ** -30;
  const y = 1 + 2 ** -13;
  return d!(x, x, -1 - 2 ** -29) === 2 ** -60 && s!(y, y, -1 - 2 ** -12) === 2 ** -26;
}

class Processor implements Cpu {
  readonly codeFrames: Uint8Array;
  readonly stats: CpuStats = { compiledRegions: 0, compiledBytes: 0, compileMs: 0, decodedPages: 0 };
  private readonly mem: Views;
  private readonly host: CpuHost;
  private readonly pages: CodePages;
  private readonly core: CoreExports;
  private generation = 1;

  constructor(memory: WebAssembly.Memory, host: CpuHost, options: CpuOptions) {
    this.host = host;
    this.mem = new Views(memory);
    this.pages = new CodePages(this.mem);
    this.codeFrames = this.pages.codeFrames;
    const table = new WebAssembly.Table({ element: 'anyfunc', initial: 1024 });
    const imports: CoreImports = {
      fault: (va: number, access: number, tries: number) => this.fault(va, access as Access, tries),
      decode: (slots: number, offset: number) => this.pages.decodeFrom(slots, offset),
      decodedPage: (phys: number) => this.pages.decodedPage(phys),
      straddle: (pc: bigint) => this.straddle(pc),
      time: () => host.readTime(),
    };
    const fused = hasFusedMadd();
    const module = new WebAssembly.Module(buildCore(fused));
    this.core = new WebAssembly.Instance(module, { env: { memory, table }, host: imports as WebAssembly.ModuleImports }).exports as CoreExports;
    this.mem.i32[HOT_LIMIT >> 2] = options.interpretOnly ? 0x7fffffff : options.compileEagerly ? 0 : 1000;
    this.flushAll();
  }

  run(fuel: number): ExitReason {
    const { i32, f64 } = this.mem;
    i32[STATE_FUEL >> 2] = fuel;
    i32[RUN_FUEL >> 2] = fuel;
    this.selectMode();
    let reason: number;
    for (;;) {
      reason = this.core.run();
      if (reason === EXIT_SYNC) this.syncInstructionCache();
      else if (reason === EXIT_HOT) this.compile();
      else break;
    }
    f64[STATE_INSTRET >> 3]! += fuel - i32[STATE_FUEL >> 2]!;
    return reason as ExitReason;
  }

  step(): ExitReason {
    const { i32, f64 } = this.mem;
    i32[STATE_FUEL >> 2] = 1;
    i32[RUN_FUEL >> 2] = 1;
    this.selectMode();
    let reason = this.core.step();
    if (reason === EXIT_SYNC) {
      this.syncInstructionCache();
      reason = EXIT_STEP;
    }
    f64[STATE_INSTRET >> 3]! += 1;
    return reason as ExitReason;
  }

  /** The kernel may have loaded a thread that uses the other kind of floating point. */
  private selectMode(): void {
    const { i32 } = this.mem;
    i32[JUMP_GEN >> 2] = (this.generation << 1) | (i32[STATE_FP_PRECISE >> 2] ? 1 : 0);
  }

  /** Compiles the code at STATE_PC, which the dispatcher found to be hot. */
  private compile(): void {
    const { i32 } = this.mem;
    const pc = i32[STATE_PC >> 2]!;
    i32[(JUMP_CACHE + (((pc << 3) ^ (pc >>> 11)) & ((JUMP_CACHE_ENTRIES - 1) << 4)) + 8) >> 2] = NEVER;
  }

  // -- called from generated code ---------------------------------------------

  private fault(va: number, access: Access, tries: number): number {
    if (va >= TASK_SIZE) return 0;
    if (tries > 100) throw new Error(`the page fault at 0x${va.toString(16)} (access ${access}) was resolved, but the page is still not accessible`);
    return this.host.pageFault(va, access) ? 1 : 0;
  }

  private straddle(pc: bigint): number {
    const { u16, data } = this.mem;
    for (;;) {
      const second = this.core.translate(pc + 2n, ACCESS_EXEC) >>> 0;
      if (!second) return 0;
      // Mapping the second page may have cost us the first.
      const first = this.core.walk(pc, ACCESS_EXEC) >>> 0;
      if (!first) continue;
      const word = u16[(first + PAGE_SIZE - 2) >> 1]! | (u16[second >> 1]! << 16);
      writeSlot(data, STRADDLE_SLOT, decode(word), 0, true);
      return STRADDLE_SLOT;
    }
  }

  // -- address space ------------------------------------------------------------

  setPageTable(rootPhys: number): void {
    this.mem.i32[STATE_PT_ROOT >> 2] = rootPhys;
    this.flushAll();
  }

  flushPage(va: number): void {
    const { i32, u8 } = this.mem;
    const page = Math.floor(va / PAGE_SIZE);
    const index = page % TLB_ENTRIES;
    const low = (page * PAGE_SIZE) | 0;
    const high = Math.floor(page / 2 ** 20) | 0;
    for (const tlb of [TLB_LOAD, TLB_STORE, TLB_FETCH]) {
      const at = (tlb >> 2) + index * 4;
      if (i32[at] === low && i32[at + 1] === high) {
        i32[at] = index === 0 ? PAGE_SIZE : 0;
        i32[at + 1] = 0;
      }
    }
    if (u8[EXEC_SEEN + (page % EXEC_SEEN_ENTRIES)]) this.forgetJumps();
  }

  flushRange(start: number, end: number): void {
    const first = Math.floor(start / PAGE_SIZE);
    const last = Math.ceil(end / PAGE_SIZE);
    if (last - first > FLUSH_ALL_PAGES) return this.flushAll();
    for (let page = first; page < last; page++) this.flushPage(page * PAGE_SIZE);
  }

  flushAll(): void {
    for (const tlb of [TLB_LOAD, TLB_STORE, TLB_FETCH]) clearTlb(this.mem, tlb);
    this.forgetJumps();
  }

  /** Makes all jump cache entries invalid. They are found again through the region map. */
  private forgetJumps(): void {
    const { u8, i32 } = this.mem;
    if (++this.generation === 1 << 30) {
      this.generation = 1;
      u8.fill(0, JUMP_CACHE, JUMP_CACHE_END);
    }
    u8.fill(0, EXEC_SEEN, EXEC_SEEN + EXEC_SEEN_ENTRIES);
    i32[JUMP_GEN >> 2] = (this.generation << 1) | (i32[JUMP_GEN >> 2]! & 1);
  }

  dropCode(frame: number): void {
    this.pages.drop(frame);
  }

  syncInstructionCache(): void {
    this.pages.sync();
  }

  // -- threads --------------------------------------------------------------------

  saveState(to: Uint8Array): void {
    to.set(this.mem.u8.subarray(STATE, STATE + STATE_SAVE_BYTES));
  }
  loadState(from: Uint8Array): void {
    this.mem.u8.set(from.length > STATE_SAVE_BYTES ? from.subarray(0, STATE_SAVE_BYTES) : from, STATE);
  }
}

export function createCpu(memory: WebAssembly.Memory, host: CpuHost, options: CpuOptions = {}): Cpu {
  return new Processor(memory, host, options);
}
