/** The CPU's own part of memory, below CPU_RESERVED. Nothing here is part of the contract with the kernel. */
import { PAGE_SIZE, SCRATCH, STATE_PRIVATE } from './layout.ts';

/**
 * Generation of the jump cache * 2 + 1 if floating point is precise (i32). Entries of other generations are dead.
 * Every address space has a generation of its own, so its entries are still there when it runs again.
 */
export const JUMP_GEN = STATE_PRIVATE;
/** Fuel that `run` started with (i32). The difference to STATE_FUEL is what ran since. */
export const RUN_FUEL = STATE_PRIVATE + 4;
/** How often a jump target runs before it is compiled (i32). */
export const HOT_LIMIT = STATE_PRIVATE + 8;
/** The interpreter has the processor to itself. */
export const NEVER_COMPILE = 0x7fffffff;

/** Table of the code pages that jump cache entries of the current address space depend on (i32 address). */
export const DEPENDS = STATE_PRIVATE + 12;
/** Byte offset of the newest row + 1, zero for an empty table, -1 after a probe overflow. */
export const DEPENDS_HEAD = STATE_PRIVATE + 16;

/** Counter for jumps to pages that are not mapped. They have to reach the interpreter, which reports the fault. */
export const NO_HEAT = STATE_PRIVATE + 20;

/** How many translation cache entries were filled since they were last emptied (i32). Their addresses are in TLB_LOG. */
export const TLB_FILLED = STATE_PRIVATE + 24;

/** How many frames are in STORED_LOG, or would be if they all fitted (i32). */
export const STORED_COUNT = STATE_PRIVATE + 28;

/** Bytes gathered from two pages for a load that straddles them. */
export const STRADDLE_DATA = SCRATCH;
/** Decoded form of an instruction that straddles two pages. */
export const STRADDLE_SLOT = SCRATCH + 0x40;

/**
 * Jump cache entry: i64 pc, i32 word, i32 generation.
 * word > 0: compiled, function << 12 | entry number.
 * word < 0: not compiled, -word is the address of its counter in HEAT.
 */
export const ENTRY_BITS = 12;
/** How many guest calls may be WebAssembly calls inside each other. Deeper ones go through the dispatcher. */
export const MAX_DEPTH = 128;

/** Frame -> decoded page, direct-mapped by the low bits of the frame number (i32 each). */
export const DECODED_MAP = 0x60000;
export const DECODED_MAP_ENTRIES = 16384;
/** Addresses of filled translation cache entries (i32 each), as long as they fit. */
export const TLB_LOG = 0x14000;
export const TLB_LOG_ENTRIES = 1024;
/** Frames that got their bit in STORED lately (i32 each), as long as they fit. */
export const STORED_LOG = 0x15000;
export const STORED_LOG_ENTRIES = 1024;
/** One bit per frame: the program may have written to it. Above 2 GiB two frames share a bit. */
export const STORED = 0x70000;
export const STORED_FRAMES = 0x80000;

/**
 * Compiled entry points by physical address, open addressing.
 * i32 key (physical address | 1 for precise code), i32 descriptor,
 * i32 word as in the jump cache, i32 page of the entry within the region.
 */
export const REGION_MAP = 0x160000;
export const REGION_MAP_ENTRIES = 65536;
export const REGION_MAP_PROBES = 8;

/** What a region was compiled from: i32 count, then count times (i32 page number relative to the region, i32 physical page). */
export const REGION_PAGES = 0x80000;
export const REGION_PAGES_BYTES = 64;
export const REGION_MAX_PAGES = 7;
export const MAX_REGIONS = 8192;

/**
 * How often jump targets were interpreted (i32 each), by the low bits of their
 * physical address. All processes that run the same code add to the same
 * counters. When two targets share one, they only get hot a little sooner.
 */
export const HEAT = 0x100000;
export const HEAT_ENTRIES = 0x10000;

/**
 * One DEPENDS table per address space: i32 page number + 1, i32 physical page.
 * The page offset bits hold the previous DEPENDS_HEAD, so a switch only visits
 * occupied rows. Even the last row's offset + 1 fits in those bits.
 */
export const SPACES = 0x140000;
export const SPACE_COUNT = 32;
export const SPACE_BYTES = PAGE_SIZE;
export const SPACE_ROWS = SPACE_BYTES / 8;
export const SPACE_PROBES = 8;

/**
 * Decoded pages. Each has 2048 slots of 8 bytes, one end marker, and the frame
 * number it was made from at DECODED_FRAME. The pool goes up to the end of
 * what is reserved for the CPU.
 */
export const DECODED_POOL = 0x260000;
export const DECODED_FRAME = 2049 * 8;
export const DECODED_STRIDE = 2048 * 8 + 64;

/** Reasons to come back to TypeScript that the kernel never sees. */
export const EXIT_HOT = 16;
export const EXIT_SYNC = 17;
/** The fast interpreter wants the careful one to do the next instruction. */
export const EXIT_CAREFUL = 18;
