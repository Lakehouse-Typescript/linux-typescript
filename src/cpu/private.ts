/** The CPU's own part of memory, below CPU_RESERVED. Nothing here is part of the contract with the kernel. */
import { CPU_RESERVED, SCRATCH, STATE_PRIVATE } from './layout.ts';

/** Generation of the jump cache * 2 + 1 if floating point is precise (i32). Entries of other generations are dead. */
export const JUMP_GEN = STATE_PRIVATE;
/** Fuel that `run` started with (i32). The difference to STATE_FUEL is what ran since. */
export const RUN_FUEL = STATE_PRIVATE + 4;
/** How often a jump target runs before it is compiled (i32). */
export const HOT_LIMIT = STATE_PRIVATE + 8;

/** Bytes gathered from two pages for a load that straddles them. */
export const STRADDLE_DATA = SCRATCH;
/** Decoded form of an instruction that straddles two pages. */
export const STRADDLE_SLOT = SCRATCH + 0x40;

/**
 * Jump cache entry: i64 pc, i32 word, i32 generation.
 * word > 0: compiled, function << 12 | entry number.
 * word < 0: not compiled, counts up. word = 0: hot, time to compile.
 */
export const ENTRY_BITS = 12;

/** Frame -> decoded page, direct-mapped by the low bits of the frame number (i32 each). */
export const DECODED_MAP = 0x10000;
export const DECODED_MAP_ENTRIES = 4096;
/** One byte per hashed page address, set when a jump cache entry depends on the mapping of that page. */
export const EXEC_SEEN = 0x14000;
export const EXEC_SEEN_ENTRIES = 4096;

/**
 * Compiled entry points by physical address, open addressing.
 * i32 key (physical address | 1 for precise code), i32 descriptor,
 * i32 word as in the jump cache, i32 page of the entry within the region.
 */
export const REGION_MAP = 0x80000;
export const REGION_MAP_ENTRIES = 16384;
export const REGION_MAP_PROBES = 8;

/** What a region was compiled from: i32 count, then count times (i32 page number relative to the region, i32 physical page). */
export const REGION_PAGES = 0xc0000;
export const REGION_PAGES_BYTES = 64;
export const REGION_MAX_PAGES = 7;
export const MAX_REGIONS = 4096;

/**
 * Decoded pages. Each has 2048 slots of 8 bytes, one end marker, and the frame
 * number it was made from at DECODED_FRAME.
 */
export const DECODED_POOL = 0x100000;
export const DECODED_FRAME = 2049 * 8;
export const DECODED_STRIDE = 2048 * 8 + 64;
export const DECODED_PAGES = Math.floor((CPU_RESERVED - DECODED_POOL) / DECODED_STRIDE);

/** Reasons to come back to TypeScript that the kernel never sees. */
export const EXIT_HOT = 16;
export const EXIT_SYNC = 17;
/** The fast interpreter wants the careful one to do the next instruction. */
export const EXIT_CAREFUL = 18;
