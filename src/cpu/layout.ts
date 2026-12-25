/**
 * Fixed layout of the one WebAssembly memory that everything shares.
 *
 * The memory is the machine's physical memory. Its first pages are private to
 * the CPU (registers, address caches, scratch space). Everything from
 * FIRST_FRAME on is handed out by the kernel in 4 KiB frames.
 *
 * Addresses named `phys` are byte offsets into this memory. Addresses named
 * `va` are addresses as the guest program sees them.
 */

export const PAGE_SHIFT = 12;
export const PAGE_SIZE = 4096;
export const PAGE_MASK = 4095;

/** Guest addresses are 38 bits wide, the lower half of Sv39. */
export const VA_BITS = 38;
export const TASK_SIZE = 2 ** VA_BITS;

// ---------------------------------------------------------------------------
// CPU state. Registers of the thread that is on the CPU right now live here at
// constant addresses, so compiled code can reach them without a base register.
// The kernel copies STATE_SAVE_BYTES bytes in and out when it switches threads.
// ---------------------------------------------------------------------------

export const STATE = 0x1000;
/** x0..x31, 8 bytes each. x0 is always zero. */
export const STATE_X = STATE;
/** Writes to x0 are pointed here by the decoder. */
export const STATE_SINK = STATE + 0x100;
/** f0..f31, 8 bytes each, singles are NaN-boxed. */
export const STATE_F = STATE + 0x108;
export const STATE_PC = STATE + 0x208;
/** Accrued exception flags (u32, bits 0..4). */
export const STATE_FFLAGS = STATE + 0x210;
/** Dynamic rounding mode (u32). */
export const STATE_FRM = STATE + 0x214;
/** 0: fast floating point. Otherwise every operation tracks flags and rounding mode, because the program uses flags (1) or another mode (2). */
export const STATE_FP_PRECISE = STATE + 0x218;
/** Address of the live LR reservation, or -1 (i64). */
export const STATE_RES_ADDR = STATE + 0x220;
/** Value that LR loaded (i64). SC only succeeds when memory still holds it. */
export const STATE_RES_VALUE = STATE + 0x228;
/** Bytes from STATE that belong to a thread. */
export const STATE_SAVE_BYTES = 0x230;

/** Not part of a thread: why `run` returned, and details of a fault. */
export const STATE_EXIT = STATE + 0x240;
export const STATE_FAULT_ADDR = STATE + 0x248;
export const STATE_FAULT_ACCESS = STATE + 0x250;
/** Remaining time slice, counted in instructions (i32). */
export const STATE_FUEL = STATE + 0x254;
/** Physical address of the root page table (i32). */
export const STATE_PT_ROOT = STATE + 0x258;
/** Instructions retired, coarse (f64). */
export const STATE_INSTRET = STATE + 0x260;
/**
 * 1 when EXIT_FAULT came from an atomic instruction whose address is not
 * aligned (SIGBUS), 0 for every other fault (u32).
 */
export const STATE_FAULT_MISALIGNED = STATE + 0x268;
/** Free for the CPU's own use up to the next region. */
export const STATE_PRIVATE = STATE + 0x280;

/** One page of scratch, for example for loads that straddle two pages. */
export const SCRATCH = 0x2000;

/** Three direct-mapped translation caches: load, store, fetch. */
export const TLB_ENTRIES = 1024;
export const TLB_ENTRY_BYTES = 16;
export const TLB_LOAD = 0x4000;
export const TLB_STORE = TLB_LOAD + TLB_ENTRIES * TLB_ENTRY_BYTES;
export const TLB_FETCH = TLB_STORE + TLB_ENTRIES * TLB_ENTRY_BYTES;
export const TLB_END = TLB_FETCH + TLB_ENTRIES * TLB_ENTRY_BYTES;

/** Maps a guest pc to a compiled function. */
export const JUMP_CACHE_ENTRIES = 16384;
export const JUMP_CACHE = 0x20000;
export const JUMP_CACHE_END = JUMP_CACHE + JUMP_CACHE_ENTRIES * 16;

/**
 * The CPU may use anything below this address, or below `CpuOptions.reserved`
 * when that is higher. Most of it holds decoded copies of code pages. It is
 * only touched as code runs, so small programs do not pay.
 */
export const CPU_RESERVED = 0x400000;
export const FIRST_FRAME = CPU_RESERVED >>> PAGE_SHIFT;

// ---------------------------------------------------------------------------
// Page tables: three levels of 32-bit entries, each table one frame.
//   level 0: va bits 32..37 (64 entries used)
//   level 1: va bits 22..31 (1024 entries)
//   level 2: va bits 12..21 (1024 entries)
// An entry is (frame << 12) | flags. In levels 0 and 1 only PTE_PRESENT counts.
// The CPU's walker sets PTE_ACCESSED and PTE_DIRTY itself.
// A page with PTE_WRITE must also have PTE_READ, as the RISC-V manual demands.
// ---------------------------------------------------------------------------

export const PTE_PRESENT = 1 << 0;
export const PTE_READ = 1 << 1;
export const PTE_WRITE = 1 << 2;
export const PTE_EXEC = 1 << 3;
export const PTE_ACCESSED = 1 << 4;
export const PTE_DIRTY = 1 << 5;
/** Bits 6..11 are ignored by the CPU and belong to the kernel. */
export const PTE_SOFT0 = 1 << 6;
export const PTE_SOFT1 = 1 << 7;
export const PTE_SOFT2 = 1 << 8;
export const PTE_SOFT3 = 1 << 9;
export const PTE_SOFT4 = 1 << 10;

export const ACCESS_READ = 1;
export const ACCESS_WRITE = 2;
export const ACCESS_EXEC = 4;
export type Access = 1 | 2 | 4;

// ---------------------------------------------------------------------------
// Why `run` came back.
// ---------------------------------------------------------------------------

/** The time slice is used up. pc is the next instruction. */
export const EXIT_FUEL = 1;
/** An ecall. pc is the ecall itself, the kernel advances it by 4. */
export const EXIT_ECALL = 2;
/** An ebreak. pc is the ebreak itself. */
export const EXIT_BREAK = 3;
/** An instruction that does not exist. pc is that instruction. */
export const EXIT_ILLEGAL = 4;
/** The kernel refused to resolve a page fault. pc is the faulting instruction, and no part of it took effect. */
export const EXIT_FAULT = 5;
/** Stopped after one instruction, because `step` was used. */
export const EXIT_STEP = 6;
export type ExitReason = 1 | 2 | 3 | 4 | 5 | 6;
