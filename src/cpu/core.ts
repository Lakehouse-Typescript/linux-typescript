/**
 * The core module: everything generated code shares. Page table walks, slow
 * memory accesses, the jump cache, both interpreters and the dispatcher that
 * goes from one compiled region to the next without passing through JavaScript.
 */
import {
  ACCESS_EXEC, ACCESS_READ, ACCESS_WRITE, EXIT_FUEL, EXIT_STEP, JUMP_CACHE, PAGE_SIZE, PTE_ACCESSED, PTE_DIRTY, PTE_PRESENT, STATE_EXIT, STATE_FAULT_ACCESS, STATE_FAULT_ADDR,
  STATE_FAULT_MISALIGNED, STATE_FFLAGS, STATE_FP_PRECISE, STATE_FRM, STATE_FUEL, STATE_INSTRET, STATE_PC, STATE_PT_ROOT, TLB_FETCH, TLB_LOAD, TLB_STORE, VA_BITS,
} from './layout.ts';
import type { Library } from './emit.ts';
import { buildCarefulInterpreter, buildFastInterpreter, jumpIndex, tlbIndex } from './interp.ts';
import { CSR_CYCLE, CSR_TIME } from './ops.ts';
import {
  DECODED_FRAME, DECODED_MAP, DECODED_MAP_ENTRIES, DEPENDS, DEPENDS_HEAD, ENTRY_BITS, EXIT_CAREFUL, EXIT_HOT, HEAT, HEAT_ENTRIES, HOT_LIMIT, JUMP_GEN, MAX_DEPTH, NO_HEAT, REGION_MAP, REGION_MAP_ENTRIES,
  REGION_MAP_PROBES, RUN_FUEL, SPACE_BYTES, SPACE_PROBES, STORED, STORED_COUNT, STORED_FRAMES, STORED_LOG, STORED_LOG_ENTRIES, STRADDLE_DATA, TLB_FILLED, TLB_LOG, TLB_LOG_ENTRIES,
} from './private.ts';
import { buildSoftFloat } from './softfloat.ts';
import { call, callIndirect, F64, f64, type Fn, type Func, I32, i32, type I32x, I64, i64, type I64x, ifElse, type Local, ModuleBuilder, select, tee } from './wasm.ts';

/** What the core module imports, under the module name `host`. */
export interface CoreImports {
  [name: string]: (...args: never[]) => unknown;
  /** The kernel gets a chance to map the page. 1: try again. `tries` counts from 1 for one access. */
  fault(va: number, access: number, tries: number): number;
  /** Decodes the slot at this page offset and those that follow it. */
  decode(slots: number, offset: number): void;
  /** A decoded page for the physical page. */
  decodedPage(phys: number): number;
  /** Decodes an instruction that lies on two pages. Returns its slot, or 0 after a fault. */
  straddle(pc: bigint): number;
  time(): bigint;
}

export interface CoreExports {
  [name: string]: WebAssembly.ExportValue;
  /** Runs from STATE_PC and returns an exit reason. */
  run(): number;
  /** One instruction. */
  step(): number;
  /** (va, access) -> physical page or 0. May call `fault`. */
  translate(va: bigint, access: number): number;
  /** (va, access) -> physical page or 0. Never calls `fault`. */
  walk(va: bigint, access: number): number;
  /** Whether all pages in a nonempty DEPENDS chain are still mapped as they were. */
  unchanged(table: number, head: number): number;
}

const n32 = i32.const;
const n64 = i64.const;
const zero = n32(0);

/** Names of the functions that compiled regions import from the core module. */
export const LIBRARY = ['mulAdd', 'add', 'mul', 'div', 'sqrt', 'convert', 'toInt', 'fromInt', 'compare', 'minMax', 'fma64', 'fma32', 'classify', 'csr', 'loadSlow', 'storeSlow', 'atomicSlow', 'enterRegion', 'proceed'] as const;

/** Compiled regions: (pc, entry number, how much deeper calls may go) -> next pc. */
export const REGION_PARAMS = [I64, I32, I32] as const;

export function buildCore(fusedMadd: boolean): Uint8Array<ArrayBuffer> {
  const m = new ModuleBuilder();
  m.importMemory('env', 'memory');
  m.importTable('env', 'table');
  const hostFault = m.importFunc('host', 'fault', [F64, I32, I32], I32);
  const hostDecode = m.importFunc('host', 'decode', [I32, I32], 0);
  const hostDecodedPage = m.importFunc('host', 'decodedPage', [I32], I32);
  const hostStraddle = m.importFunc('host', 'straddle', [I64], I32);
  const hostTime = m.importFunc('host', 'time', [], I64);

  // -- translation ------------------------------------------------------------

  const pageOf = (va: I64x): I64x => i64.and(va, n64(-PAGE_SIZE));
  const offsetOf = (va: I64x): I32x => i32.and(i32.wrap(va), n32(PAGE_SIZE - 1));

  const walk = m.func([I64, I32], I32, (f) => {
    const va = f.param(0, I64);
    const access = f.param(1, I32);
    f.if(i64.ne(i64.shrU(va, n64(VA_BITS)), n64(0)), () => f.ret(zero));
    const page = f.keep(i32.wrap(i64.shrU(va, n64(12))));
    const table = f.keep(i32.load(zero, STATE_PT_ROOT));
    const pte = f.temp(I32);
    for (const shift of [20, 10]) {
      f.set(pte, i32.load(i32.add(table, i32.shl(i32.and(i32.shrU(page, n32(shift)), n32(1023)), n32(2)))));
      f.if(i32.eqz(i32.and(pte, n32(PTE_PRESENT))), () => f.ret(zero));
      f.set(table, i32.and(pte, n32(-PAGE_SIZE)));
    }
    const at = f.keep(i32.add(table, i32.shl(i32.and(page, n32(1023)), n32(2))));
    f.set(pte, i32.load(at));
    // The access bits sit one to the left in an entry.
    const need = f.keep(i32.or(i32.shl(access, n32(1)), n32(PTE_PRESENT)));
    f.if(i32.ne(i32.and(pte, need), need), () => f.ret(zero));
    const mark = f.keep(select(i32.eq(access, n32(ACCESS_WRITE)), n32(PTE_ACCESSED | PTE_DIRTY), n32(PTE_ACCESSED)));
    f.if(i32.ne(i32.and(pte, mark), mark), () => f.storeI32(at, i32.or(pte, mark)));
    f.push(i32.and(pte, n32(-PAGE_SIZE)));
  });

  const recordFault = (f: Fn, va: I64x, access: I32x, misaligned: number): void => {
    f.storeI64(zero, va, STATE_FAULT_ADDR);
    f.storeI32(zero, access, STATE_FAULT_ACCESS);
    f.storeI32(zero, n32(misaligned), STATE_FAULT_MISALIGNED);
  };

  const translate = m.func([I64, I32], I32, (f) => {
    const va = f.param(0, I64);
    const access = f.param(1, I32);
    const phys = f.temp(I32);
    const tries = f.temp(I32);
    f.set(tries, zero);
    f.loop((again) => {
      f.set(phys, call(walk, va, access));
      f.if(phys, () => f.ret(phys));
      f.brIf(again, call(hostFault, f64.convertI64U(va), access, tee(tries, i32.add(tries, n32(1)))));
    });
    recordFault(f, va, access, 0);
    f.push(zero);
  });

  /** (entry): remembers that a translation cache entry is in use. */
  const logTlb = m.func([I32], 0, (f) => {
    const count = f.keep(i32.load(zero, TLB_FILLED));
    f.if(i32.ltU(count, n32(TLB_LOG_ENTRIES)), () => f.storeI32(i32.shl(count, n32(2)), f.param(0, I32), TLB_LOG));
    f.storeI32(zero, i32.add(count, n32(1)), TLB_FILLED);
  });

  /** (phys): the page can be written to from now on, without anybody noticing. If it holds code, that has to be checked later. */
  const logStore = m.func([I32], 0, (f) => {
    const frame = f.keep(i32.shrU(f.param(0, I32), n32(12)));
    const word = f.keep(i32.shl(i32.shrU(i32.and(frame, n32(STORED_FRAMES - 1)), n32(5)), n32(2)));
    const bit = f.keep(i32.shl(n32(1), i32.and(frame, n32(31))));
    const bits = f.keep(i32.load(word, STORED));
    f.if(i32.and(bits, bit), () => f.ret());
    f.storeI32(word, i32.or(bits, bit), STORED);
    const count = f.keep(i32.load(zero, STORED_COUNT));
    f.if(i32.ltU(count, n32(STORED_LOG_ENTRIES)), () => f.storeI32(i32.shl(count, n32(2)), frame, STORED_LOG));
    f.storeI32(zero, i32.add(count, n32(1)), STORED_COUNT);
  });

  /** (va, access, tlb) -> physical page or 0, through the translation cache. */
  const cached = m.func([I64, I32, I32], I32, (f) => {
    const page = f.keep(pageOf(f.param(0, I64)));
    const entry = f.keep(i32.add(f.param(2, I32), tlbIndex(page)));
    f.if(i64.eq(i64.load(entry), page), () => f.ret(i32.add(i32.load(entry, 8), i32.wrap(page))));
    const phys = f.keep(call(translate, f.param(0, I64), f.param(1, I32)));
    f.if(phys, () => {
      f.storeI64(entry, page);
      f.storeI32(entry, i32.sub(phys, i32.wrap(page)), 8);
      f.call(logTlb, entry);
      f.if(i32.eq(f.param(1, I32), n32(ACCESS_WRITE)), () => f.call(logStore, phys));
    });
    f.push(phys);
  });

  /** Looks up both pages of a straddling access. The second fault may take the first page away again, hence the loop. */
  const bothPages = (f: Fn, va: Local<typeof I64>, second: Local<typeof I64>, access: number, tlb: number): [Local<typeof I32>, Local<typeof I32>] => {
    const p1 = f.temp(I32);
    const p2 = f.temp(I32);
    f.loop((again) => {
      f.if(i32.eqz(call(cached, va, n32(access), n32(tlb))), () => f.ret(zero));
      f.set(p2, call(cached, second, n32(access), n32(tlb)));
      f.if(i32.eqz(p2), () => f.ret(zero));
      f.set(p1, call(walk, va, n32(access)));
      f.brIf(again, i32.eqz(p1));
    });
    return [p1, p2];
  };

  const loadSlow = m.func([I64, I32], I32, (f) => {
    const va = f.param(0, I64);
    const bytes = f.param(1, I32);
    f.if(i32.leU(offsetOf(va), i32.sub(n32(PAGE_SIZE), bytes)), () => {
      const phys = f.keep(call(cached, va, n32(ACCESS_READ), n32(TLB_LOAD)));
      f.if(i32.eqz(phys), () => f.ret(zero));
      f.ret(i32.or(phys, offsetOf(va)));
    });
    const second = f.keep(pageOf(i64.add(va, i64.extendU(bytes))));
    const [p1, p2] = bothPages(f, va, second, ACCESS_READ, TLB_LOAD);
    const i = f.keep(zero);
    f.loop((again) => {
      const at = f.keep(i32.add(offsetOf(va), i));
      const from = ifElse(i32.ltU(at, n32(PAGE_SIZE)), i32.add(p1, at), i32.add(p2, i32.sub(at, n32(PAGE_SIZE))));
      f.storeLow(i, i64.load8U(from), 1, STRADDLE_DATA);
      f.set(i, i32.add(i, n32(1)));
      f.brIf(again, i32.ltU(i, bytes));
    });
    f.push(n32(STRADDLE_DATA));
  });

  const storeSlow = m.func([I64, I64, I32], I32, (f) => {
    const va = f.param(0, I64);
    const value = f.param(1, I64);
    const bytes = f.param(2, I32);
    f.if(i32.leU(offsetOf(va), i32.sub(n32(PAGE_SIZE), bytes)), () => {
      const at = f.keep(call(cached, va, n32(ACCESS_WRITE), n32(TLB_STORE)));
      f.if(i32.eqz(at), () => f.ret(zero));
      f.set(at, i32.or(at, offsetOf(va)));
      for (const n of [1, 2, 4, 8]) {
        f.if(i32.eq(bytes, n32(n)), () => {
          f.storeLow(at, value, n);
          f.ret(n32(1));
        });
      }
    });
    const second = f.keep(pageOf(i64.add(va, i64.extendU(bytes))));
    const [p1, p2] = bothPages(f, va, second, ACCESS_WRITE, TLB_STORE);
    const i = f.keep(zero);
    f.loop((again) => {
      const at = f.keep(i32.add(offsetOf(va), i));
      const to = ifElse(i32.ltU(at, n32(PAGE_SIZE)), i32.add(p1, at), i32.add(p2, i32.sub(at, n32(PAGE_SIZE))));
      f.storeLow(to, i64.shrU(value, i64.extendU(i32.shl(i, n32(3)))), 1);
      f.set(i, i32.add(i, n32(1)));
      f.brIf(again, i32.ltU(i, bytes));
    });
    f.push(n32(1));
  });

  const atomicSlow = m.func([I64, I32, I32], I32, (f) => {
    const va = f.param(0, I64);
    const access = f.param(2, I32);
    f.if(i32.and(i32.wrap(va), i32.sub(f.param(1, I32), n32(1))), () => {
      recordFault(f, va, access, 1);
      f.ret(zero);
    });
    const phys = f.keep(call(cached, va, access, select(i32.eq(access, n32(ACCESS_WRITE)), n32(TLB_STORE), n32(TLB_LOAD))));
    f.if(i32.eqz(phys), () => f.ret(zero));
    f.push(i32.or(phys, offsetOf(va)));
  });

  // -- instruction fetch --------------------------------------------------------

  /** (pc) -> fetch cache entry with a decoded page, or 0 after a fault. */
  const fetch = m.func([I64], I32, (f) => {
    const pc = f.param(0, I64);
    const entry = f.keep(i32.add(n32(TLB_FETCH), tlbIndex(pc)));
    f.if(i64.ne(i64.load(entry), pageOf(pc)), () => {
      const phys = f.keep(call(translate, pc, n32(ACCESS_EXEC)));
      f.if(i32.eqz(phys), () => f.ret(zero));
      const known = i32.and(i32.shrU(phys, n32(10)), n32((DECODED_MAP_ENTRIES - 1) << 2));
      const slots = f.keep(i32.load(known, DECODED_MAP));
      f.if(i32.or(i32.eqz(slots), i32.ne(i32.load(slots, DECODED_FRAME), i32.shrU(phys, n32(12)))), () => f.set(slots, call(hostDecodedPage, phys)));
      f.storeI64(entry, pageOf(pc));
      f.storeI32(entry, slots, 8);
      f.storeI32(entry, phys, 12);
      f.call(logTlb, entry);
    });
    f.push(entry);
  });

  // -- jump cache -----------------------------------------------------------------

  /** (va, phys): notes that jump cache entries rely on this page being mapped there. */
  const depend = m.func([I64, I32], 0, (f) => {
    const head = f.keep(i32.load(zero, DEPENDS_HEAD));
    f.if(i32.ltS(head, zero), () => f.ret());
    const page = f.keep(i32.add(i32.wrap(i64.shrU(f.param(0, I64), n64(12))), n32(1)));
    const table = f.keep(i32.load(zero, DEPENDS));
    const slot = f.keep(i32.shl(page, n32(3)));
    const row = f.temp(I32);
    const found = f.temp(I32);
    const left = f.keep(n32(SPACE_PROBES));
    f.loop((again) => {
      f.set(row, i32.add(table, i32.and(slot, n32(SPACE_BYTES - 8))));
      f.set(found, i32.load(row));
      f.if(i32.eq(found, page), () => f.ret());
      f.if(i32.eqz(found), () => {
        f.storeI32(row, page);
        f.storeI32(row, i32.or(f.param(1, I32), head), 4);
        f.storeI32(zero, i32.add(i32.sub(row, table), n32(1)), DEPENDS_HEAD);
        f.ret();
      });
      f.set(slot, i32.add(slot, n32(8)));
      f.set(left, i32.sub(left, n32(1)));
      f.brIf(again, left);
    });
    f.storeI32(zero, n32(-1), DEPENDS_HEAD);
  });

  const unchanged = m.func([I32, I32], I32, (f) => {
    const table = f.param(0, I32);
    const head = f.param(1, I32);
    f.loop((next) => {
      const row = f.keep(i32.add(table, i32.sub(head, n32(1))));
      const va = i64.shl(i64.extendU(i32.sub(i32.load(row), n32(1))), n64(12));
      const phys = f.keep(i32.load(row, 4));
      f.if(i32.ne(call(walk, va, n32(ACCESS_EXEC)), i32.and(phys, n32(-PAGE_SIZE))), () => f.ret(zero));
      f.set(head, i32.and(phys, n32(PAGE_SIZE - 1)));
      f.brIf(next, head);
    });
    f.push(n32(1));
  });

  /** Fills the jump cache entry for pc: with compiled code if there is any for this mapping, else with a counter. */
  const fillJump = m.func([I64], 0, (f) => {
    const pc = f.param(0, I64);
    const word = f.keep(n32(-NO_HEAT));
    const gen = f.keep(i32.load(zero, JUMP_GEN));
    const phys = f.keep(call(walk, pc, n32(ACCESS_EXEC)));
    f.block((done) => {
      f.if(i32.eqz(phys), () => {
        f.storeI32(zero, n32(-0x80000000), NO_HEAT);
        // The entry is used once and then looked up again.
        f.set(gen, zero);
        f.br(done);
      });
      f.set(word, i32.sub(n32(-HEAT), i32.and(i32.shl(i32.or(phys, offsetOf(pc)), n32(1)), n32((HEAT_ENTRIES - 1) << 2))));
      const key = f.keep(i32.or(i32.or(phys, offsetOf(pc)), i32.and(gen, n32(1))));
      const mask = (REGION_MAP_ENTRIES - 1) << 4;
      const slot = f.keep(i32.and(i32.xor(i32.shl(key, n32(3)), i32.shrU(key, n32(9))), n32(mask)));
      const left = f.keep(n32(REGION_MAP_PROBES));
      const found = f.temp(I32);
      f.loop((again) => {
        f.set(found, i32.load(slot, REGION_MAP));
        f.brIf(done, i32.eqz(found));
        f.if(i32.ne(found, key), () => {
          f.set(slot, i32.and(i32.add(slot, n32(16)), n32(mask)));
          f.set(left, i32.sub(left, n32(1)));
          f.brIf(again, left);
          f.br(done);
        });
      });
      // The code is only valid where all its pages are mapped as they were.
      const pages = f.keep(i32.load(slot, REGION_MAP + 4));
      const base = f.keep(i64.sub(pageOf(pc), i64.shl(i64.extendU(i32.load(slot, REGION_MAP + 12)), n64(12))));
      const count = f.keep(i32.load(pages));
      const va = f.temp(I64);
      f.loop((again) => {
        f.set(va, i64.add(base, i64.shl(i64.extendU(i32.load(pages, 4)), n64(12))));
        f.brIf(done, i32.ne(call(walk, va, n32(ACCESS_EXEC)), i32.load(pages, 8)));
        f.call(depend, va, i32.load(pages, 8));
        f.set(pages, i32.add(pages, n32(8)));
        f.set(count, i32.sub(count, n32(1)));
        f.brIf(again, count);
      });
      f.set(word, i32.load(slot, REGION_MAP + 8));
    });
    const entry = f.keep(jumpIndex(f, pc, i32.load(zero, JUMP_GEN)));
    f.storeI64(entry, pc, JUMP_CACHE);
    f.storeI32(entry, word, JUMP_CACHE + 8);
    f.storeI32(entry, gen, JUMP_CACHE + 12);
  });

  // -- control and status registers -------------------------------------------------

  /**
   * (action, value) -> old value. action: register number | function << 12 | 1 << 14 if the old value is used.
   *
   * Decides about precise floating point. Reading the flags, or clearing them,
   * means that somebody wants to know what later operations raise. Only setting
   * flags, as soft-float libraries do, means nothing. Precise is a set of
   * reasons: 1 for flags, 2 for a rounding mode, which goes away with the mode.
   */
  const csr = m.func([I32, I64], I64, (f) => {
    const action = f.param(0, I32);
    const value = f.param(1, I64);
    const register = f.keep(i32.and(action, n32(0xfff)));
    const fn = f.keep(i32.and(i32.shrU(action, n32(12)), n32(3)));
    const old = f.temp(I32);
    f.if(i32.eq(register, n32(CSR_TIME)), () => f.ret(call(hostTime)));
    f.if(i32.geU(register, n32(CSR_CYCLE)), () => {
      const ran = f64.convertI32S(i32.sub(i32.load(zero, RUN_FUEL), i32.load(zero, STATE_FUEL)));
      f.ret(i64.truncSatF64U(f64.add(f64.load(zero, STATE_INSTRET), ran)));
    });
    const flags = f.keep(i32.load(zero, STATE_FFLAGS));
    const frm = f.keep(i32.load(zero, STATE_FRM));
    f.set(old, ifElse(i32.eq(register, n32(1)), flags, ifElse(i32.eq(register, n32(2)), frm, i32.or(flags, i32.shl(frm, n32(5))))));
    const operand = f.keep(i32.wrap(value));
    const next = f.keep(ifElse(i32.eq(fn, n32(1)), operand, ifElse(i32.eq(fn, n32(2)), i32.or(old, operand), i32.and(old, i32.xor(operand, n32(-1))))));
    const precise = f.keep(i32.and(i32.load(zero, STATE_FP_PRECISE), n32(1)));
    f.if(i32.and(register, n32(1)), () => {
      f.storeI32(zero, i32.and(next, n32(31)), STATE_FFLAGS);
      const clears = i32.or(i32.eq(fn, n32(1)), i32.and(i32.eq(fn, n32(3)), i32.ne(i32.and(operand, n32(31)), zero)));
      f.if(i32.or(clears, i32.and(action, n32(1 << 14))), () => f.set(precise, n32(1)));
    });
    f.if(i32.and(register, n32(2)), () => {
      f.set(frm, i32.and(ifElse(i32.eq(register, n32(2)), next, i32.shrU(next, n32(5))), n32(7)));
      f.storeI32(zero, frm, STATE_FRM);
    });
    f.if(frm, () => f.set(precise, i32.or(precise, n32(2))));
    f.storeI32(zero, precise, STATE_FP_PRECISE);
    f.storeI32(zero, i32.or(i32.and(i32.load(zero, JUMP_GEN), n32(-2)), i32.ne(precise, zero)), JUMP_GEN);
    f.push(i64.extendU(old));
  });

  const classify = m.func([I64, I32], I64, (f) => {
    const single = f.param(1, I32);
    const bits = f.param(0, I64);
    const fraction = f.temp(I64);
    const exponent = f.temp(I32);
    const top = f.temp(I32);
    const sign = f.temp(I32);
    f.if(
      single,
      () => {
        f.set(fraction, i64.shl(bits, n64(41)));
        f.set(exponent, i32.and(i32.wrap(i64.shrU(bits, n64(23))), n32(0xff)));
        f.set(top, n32(0xff));
        f.set(sign, i32.wrap(i64.shrU(bits, n64(31))));
      },
      () => {
        f.set(fraction, i64.shl(bits, n64(12)));
        f.set(exponent, i32.and(i32.wrap(i64.shrU(bits, n64(52))), n32(0x7ff)));
        f.set(top, n32(0x7ff));
        f.set(sign, i32.wrap(i64.shrU(bits, n64(63))));
      },
    );
    const bySign = (negative: number, positive: number): I64x => select(i32.and(sign, n32(1)), n64(1 << negative), n64(1 << positive));
    f.if(i32.eq(exponent, top), () => {
      f.if(i64.eqz(fraction), () => f.ret(bySign(0, 7)));
      // The first bit of the fraction is set in quiet NaNs.
      f.ret(select(i64.ltS(fraction, n64(0)), n64(1 << 9), n64(1 << 8)));
    });
    f.if(exponent, () => f.ret(bySign(1, 6)));
    f.push(select(i64.eqz(fraction), bySign(3, 4), bySign(2, 5)));
  });

  // -- running -----------------------------------------------------------------------

  const lib: Library = { ...buildSoftFloat(m), classify, csr };
  const fast = buildFastInterpreter(m, lib, fusedMadd);
  const careful = buildCarefulInterpreter(m, lib, { load: loadSlow, store: storeSlow, atomic: atomicSlow, fetch, decode: hostDecode, straddle: hostStraddle }, fusedMadd);
  const regionType = m.type(REGION_PARAMS, I64);

  /**
   * (pc, entry number, depth, table index) -> next pc. Regions call each other
   * through this, because V8 before version 13 gives every instance that
   * imports a table a copy of it, which takes longer than compiling a region.
   */
  const enterRegion = m.func([...REGION_PARAMS, I32], I64, (f) => f.ret(callIndirect(regionType, I64, f.param(3, I32), f.param(0, I64), f.param(1, I32), f.param(2, I32))));

  /**
   * (pc, stop, depth) -> pc. Runs until the program gets to `stop`, or to
   * anything that needs TypeScript, which makes the result odd.
   */
  const proceed = m.func([I64, I64, I32], I64, (f) => {
    const pc = f.param(0, I64);
    const stop = f.param(1, I64);
    const entry = f.temp(I32);
    const word = f.temp(I32);
    const heat = f.temp(I32);
    const gen = f.temp(I32);
    const odd = i32.and(i32.wrap(pc), n32(1));
    const stopFor = (reason: number): void => {
      f.storeI64(zero, pc, STATE_PC);
      f.storeI32(zero, n32(reason), STATE_EXIT);
      f.ret(i64.or(pc, n64(1)));
    };
    f.loop((next) => {
      f.if(i32.or(odd, i64.eq(pc, stop)), () => f.ret(pc));
      f.if(i32.leS(i32.load(zero, STATE_FUEL), zero), () => stopFor(EXIT_FUEL));
      f.set(gen, i32.load(zero, JUMP_GEN));
      f.set(entry, jumpIndex(f, pc, gen));
      f.if(i32.or(i64.ne(i64.load(entry, JUMP_CACHE), pc), i32.ne(i32.load(entry, JUMP_CACHE + 12), gen)), () => f.call(fillJump, pc));
      f.set(word, i32.load(entry, JUMP_CACHE + 8));
      f.if(i32.gtS(word, zero), () => {
        f.set(pc, callIndirect(regionType, I64, i32.shrU(word, n32(ENTRY_BITS)), pc, i32.and(word, n32((1 << ENTRY_BITS) - 1)), f.param(2, I32)));
        f.br(next);
      });
      f.set(word, i32.sub(zero, word));
      f.set(heat, i32.load(word));
      f.if(i32.geS(heat, i32.load(zero, HOT_LIMIT)), () => stopFor(EXIT_HOT));
      f.storeI32(word, i32.add(heat, n32(1)));
      f.loop((interpret) => {
        f.set(pc, call(fast, pc));
        f.brIf(next, i32.eqz(odd));
        f.brIf(next, i32.ne(i32.load(zero, STATE_EXIT), n32(EXIT_CAREFUL)));
        f.set(pc, call(careful, i64.and(pc, n64(-2))));
        f.brIf(interpret, i32.and(i32.eqz(odd), i32.gtS(i32.load(zero, STATE_FUEL), zero)));
      });
      f.br(next);
    });
    f.unreachable();
  });

  const run = m.func([], I32, (f) => {
    f.drop(call(proceed, i64.load(zero, STATE_PC), n64(1), n32(MAX_DEPTH)));
    f.push(i32.load(zero, STATE_EXIT));
  });

  const step = m.func([], I32, (f) => {
    const pc = f.keep(call(careful, i64.load(zero, STATE_PC)));
    f.if(i32.and(i32.wrap(pc), n32(1)), () => f.ret(i32.load(zero, STATE_EXIT)));
    f.storeI64(zero, pc, STATE_PC);
    f.push(n32(EXIT_STEP));
  });

  m.export('run', run);
  m.export('step', step);
  m.export('walk', walk);
  m.export('translate', translate);
  m.export('unchanged', unchanged);
  const library: Record<(typeof LIBRARY)[number], Func> = { ...lib, loadSlow, storeSlow, atomicSlow, enterRegion, proceed };
  for (const name of LIBRARY) m.export(name, library[name]);
  return m.build();
}
