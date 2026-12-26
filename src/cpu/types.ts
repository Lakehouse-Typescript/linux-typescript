import type { Access, ExitReason } from './layout.ts';

/** What the CPU needs from the kernel. */
export interface CpuHost {
  /**
   * The page at `va` is not mapped in a way that allows `access`.
   * Return true after fixing the page table, and the CPU tries again.
   * Return false to stop with EXIT_FAULT. Never blocks and never throws.
   * `va` is exact below 2**53; anything at or above TASK_SIZE is refused by the CPU itself.
   */
  pageFault(va: number, access: Access): boolean;
  /** Value of the `time` counter. It ticks at TIMEBASE_HZ. */
  readTime(): bigint;
}

/** Ticks per second of the `time` counter. */
export const TIMEBASE_HZ = 10_000_000;

export interface CpuOptions {
  /** Bytes at the start of memory that the kernel leaves to the CPU, at least CPU_RESERVED. More of them make large programs faster. */
  reserved?: number;
  maxCodeBytes?: number;
  reuseModules?: boolean;
  /** Never compile, only interpret. */
  interpretOnly?: boolean;
  /** Compile everything on first use. Meant for tests. */
  compileEagerly?: boolean;
  /** Do not use the host's fused multiply-add. Meant for tests, since not every host has one. */
  softwareFma?: boolean;
}

export interface CpuStats {
  compiledRegions: number;
  compiledBytesTotal: number;
  reusedModules: number;
  builtModules: number;
  activeRegions: number;
  activeWasmBytes: number;
  evictedRegions: number;
  compileMs: number;
  decodedPages: number;
}

/** A riscv64 (RV64GC) processor in user mode. */
export interface Cpu {
  /** Run the thread whose state is loaded until something needs the kernel. */
  run(fuel: number): ExitReason;
  /** Execute exactly one instruction. Returns EXIT_STEP if nothing else came up. */
  step(): ExitReason;

  /**
   * Switch to another address space. Drops all cached translations, so page
   * tables that are not in use may be changed without a flush.
   */
  setPageTable(rootPhys: number): void;
  /** A mapping changed or went away. */
  flushPage(va: number): void;
  flushRange(start: number, end: number): void;
  flushAll(): void;

  /**
   * One byte per frame, non-zero while the CPU holds decoded or compiled code
   * from it. The kernel checks this before it writes to a frame or frees it.
   */
  readonly codeFrames: Uint8Array;
  /** Forget all code that came from this frame. */
  dropCode(frame: number): void;
  /**
   * Guest code was changed by the guest itself (fence.i or riscv_flush_icache).
   * Compares the code frames that it wrote to with what was decoded, and drops
   * those that differ. For writes from outside there is `dropCode`.
   */
  syncInstructionCache(): void;

  /** Copy STATE_SAVE_BYTES of thread state out of and into the CPU. */
  saveState(to: Uint8Array): void;
  loadState(from: Uint8Array): void;

  readonly stats: CpuStats;
}
