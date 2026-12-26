/** Puts the processor together: core module, decoded pages and compiled regions behind the `Cpu` interface. */
import { CodePages, Views } from './codepages.ts';
import { buildCore, type CoreExports, type CoreImports } from './core.ts';
import { decode } from './decode.ts';
import {
  ACCESS_EXEC, CPU_RESERVED, EXIT_STEP, type ExitReason, PAGE_SIZE, STATE, STATE_FUEL, STATE_INSTRET, STATE_PC, STATE_PT_ROOT, STATE_SAVE_BYTES,
  TASK_SIZE, type Access,
} from './layout.ts';
import { EXIT_HOT, EXIT_SYNC, RUN_FUEL, STRADDLE_SLOT } from './private.ts';
import { Regions } from './regions.ts';
import { writeSlot } from './slots.ts';
import { Spaces } from './spaces.ts';
import { clearTlbPage, clearTlbs, resetTlbs } from './tlb.ts';
import type { Cpu, CpuHost, CpuOptions, CpuStats } from './types.ts';
import { F32, F64, ModuleBuilder, relaxedMadd32, relaxedMadd64 } from './wasm.ts';

/** Above this many pages it is cheaper to empty the translation caches. */
const FLUSH_ALL_PAGES = 256;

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

// Only the generated code is shared. Each machine binds its own memory, table and host.
let hostFused: boolean | undefined;
const cores = new Map<boolean, WebAssembly.Module>();

class Processor implements Cpu {
  readonly codeFrames: Uint8Array;
  readonly stats: CpuStats = { compiledRegions: 0, compiledBytesTotal: 0, reusedModules: 0, builtModules: 0, activeRegions: 0, activeWasmBytes: 0, evictedRegions: 0, compileMs: 0, decodedPages: 0 };
  private readonly mem: Views;
  private readonly host: CpuHost;
  private readonly pages: CodePages;
  private readonly core: CoreExports;
  private readonly regions: Regions;
  private readonly spaces: Spaces;

  constructor(memory: WebAssembly.Memory, host: CpuHost, options: CpuOptions) {
    this.host = host;
    this.mem = new Views(memory);
    this.pages = new CodePages(this.mem, this.stats, options.reserved ?? CPU_RESERVED);
    this.codeFrames = this.pages.codeFrames;
    const table = new WebAssembly.Table({ element: 'anyfunc', initial: 1024 });
    const imports: CoreImports = {
      fault: (va: number, access: number, tries: number) => this.fault(va, access as Access, tries),
      decode: (slots: number, offset: number) => this.pages.decodeFrom(slots, offset),
      decodedPage: (phys: number) => this.pages.decodedPage(phys),
      straddle: (pc: bigint) => this.straddle(pc),
      time: () => host.readTime(),
    };
    const fused = !options.softwareFma && (hostFused ??= hasFusedMadd());
    let module = cores.get(fused);
    if (!module) {
      module = new WebAssembly.Module(buildCore(fused));
      cores.set(fused, module);
    }
    const env = { memory, table };
    this.core = new WebAssembly.Instance(module, { env, host: imports as WebAssembly.ModuleImports }).exports as CoreExports;
    this.spaces = new Spaces(this.mem, this.core.unchanged);
    this.regions = new Regions(this.mem, this.pages, table, { env, core: this.core }, this.core.walk, this.core.translate, fused, this.stats, options);
    this.regions.onRemove = () => this.spaces.forgetAll();
    this.pages.onDrop = (frame) => this.regions.dropFrame(frame);
    resetTlbs(this.mem);
  }

  run(fuel: number): ExitReason {
    const { i32, f64 } = this.mem;
    i32[STATE_FUEL >> 2] = fuel;
    i32[RUN_FUEL >> 2] = fuel;
    this.spaces.check();
    this.spaces.select();
    let reason: number;
    for (;;) {
      reason = this.core.run();
      if (reason === EXIT_SYNC) this.syncInstructionCache();
      else if (reason === EXIT_HOT) this.regions.hot((i32[STATE_PC >> 2]! >>> 0) + i32[(STATE_PC >> 2) + 1]! * 2 ** 32);
      else break;
    }
    f64[STATE_INSTRET >> 3]! += fuel - i32[STATE_FUEL >> 2]!;
    return reason as ExitReason;
  }

  step(): ExitReason {
    const { i32, f64 } = this.mem;
    i32[STATE_FUEL >> 2] = 1;
    i32[RUN_FUEL >> 2] = 1;
    this.spaces.check();
    this.spaces.select();
    let reason = this.core.step();
    if (reason === EXIT_SYNC) {
      this.syncInstructionCache();
      reason = EXIT_STEP;
    }
    f64[STATE_INSTRET >> 3]! += 1;
    return reason as ExitReason;
  }

  // -- called from generated code ---------------------------------------------

  private fault(va: number, access: Access, tries: number): number {
    if (va >= TASK_SIZE) return 0;
    if (tries > 100) throw new Error(`the page fault at 0x${va.toString(16)} (access ${access}) was resolved, but the page is still not accessible`);
    if (!this.host.pageFault(va, access)) return 0;
    this.spaces.check();
    return 1;
  }

  private straddle(pc: bigint): number {
    const { u16, data } = this.mem;
    for (;;) {
      const second = this.core.translate(pc + 2n, ACCESS_EXEC) >>> 0;
      if (!second) return 0;
      // Mapping the second page may have cost us the first.
      const first = this.core.walk(pc, ACCESS_EXEC) >>> 0;
      if (!first) continue;
      const word = u16[(first + PAGE_SIZE - 2) >>> 1]! | (u16[second >>> 1]! << 16);
      writeSlot(data, STRADDLE_SLOT, decode(word), 0, true);
      return STRADDLE_SLOT;
    }
  }

  // -- address space ------------------------------------------------------------

  setPageTable(rootPhys: number): void {
    this.mem.i32[STATE_PT_ROOT >> 2] = rootPhys;
    clearTlbs(this.mem);
    this.spaces.switchTo(rootPhys);
  }

  flushPage(va: number): void {
    const page = Math.floor(va / PAGE_SIZE);
    clearTlbPage(this.mem, page);
    this.spaces.touch(page);
  }

  flushRange(start: number, end: number): void {
    const first = Math.floor(start / PAGE_SIZE);
    const last = Math.ceil(end / PAGE_SIZE);
    if (last - first > FLUSH_ALL_PAGES) return this.flushAll();
    for (let page = first; page < last; page++) this.flushPage(page * PAGE_SIZE);
  }

  flushAll(): void {
    clearTlbs(this.mem);
    this.spaces.touchAll();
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
