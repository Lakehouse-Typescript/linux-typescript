/**
 * Generates the two interpreters.
 *
 * The fast one runs until something unusual comes up: a page that is not in
 * the address cache, an instruction it does not know, a jump to compiled code.
 * It calls nothing, so its few locals stay in machine registers. For anything
 * unusual it returns, and the careful one executes that single instruction
 * with all the slow paths. Both come from the same emitters.
 */
import {
  ACCESS_READ, ACCESS_WRITE, EXIT_BREAK, EXIT_ECALL, EXIT_FAULT, EXIT_ILLEGAL, JUMP_CACHE, JUMP_CACHE_ENTRIES, STATE_EXIT, STATE_F, STATE_FP_PRECISE, STATE_FUEL, STATE_PC, STATE_X,
  TLB_ENTRIES, TLB_FETCH, TLB_LOAD, TLB_STORE,
} from './layout.ts';
import { box, BRANCH, canonical32, canonical64, type Context, dynamicRm, exactForm, FAST, fastKey, type HostAddress, jalrTarget, type Library, PLAIN, unbox } from './emit.ts';
import { Op, OP_INFO, type OpName, RM_DYNAMIC } from './ops.ts';
import { EXIT_CAREFUL, EXIT_SYNC, HOT_LIMIT, JUMP_GEN, NEVER_COMPILE } from './private.ts';
import { FIRST_HANDLER, type Handler, HANDLERS, PAIRS, SLOT_STRADDLE } from './slots.ts';
import { call, F64, f64, type F32x, type F64x, type Fn, type Func, I32, i32, type I32x, I64, i64, type I64x, type Label, type Local, type ModuleBuilder } from './wasm.ts';

const n32 = i32.const;
const n64 = i64.const;
const zero = n32(0);

/**
 * Address of the cache entry for a jump target, relative to JUMP_CACHE. The
 * generation takes part, so that processes with the same code at the same
 * address do not throw each other's entries out.
 */
export const jumpIndex = (f: Fn, pc: I64x, gen: I32x): I32x => {
  const v = f.keep(i32.wrap(pc));
  return i32.and(i32.xor(i32.xor(i32.shl(v, n32(3)), i32.shrU(v, n32(11))), gen), n32((JUMP_CACHE_ENTRIES - 1) << 4));
};
/** Address of the translation cache entry for an address, relative to the start of the cache. */
export const tlbIndex = (va: I64x): I32x => i32.and(i32.wrap(i64.shrU(va, n64(8))), n32((TLB_ENTRIES - 1) << 4));

/** Leaves generated code. The odd program counter tells the caller to look at STATE_EXIT. */
export function leave(f: Fn, pc: Local<typeof I64>, reason: number): void {
  f.storeI64(zero, pc, STATE_PC);
  f.storeI32(zero, n32(reason), STATE_EXIT);
  f.ret(i64.or(pc, n64(1)));
}

/** Helpers of the core module that only the careful interpreter calls. */
export interface SlowMemory {
  /** (va, bytes) -> host address or 0 */
  load: Func<typeof I32>;
  /** (va, value, bytes) -> done */
  store: Func<typeof I32>;
  /** (va, bytes, access) -> host address or 0 */
  atomic: Func<typeof I32>;
  /** (pc) -> address of the fetch cache entry or 0 */
  fetch: Func<typeof I32>;
  /** (slots, offset): decodes from there on */
  decode: Func<0>;
  /** (pc) -> address of a slot or 0 */
  straddle: Func<typeof I32>;
}

/** Operands that come from the fields of a slot. */
abstract class SlotContext implements Context {
  readonly f: Fn;
  readonly lib: Library;
  readonly fusedMadd: boolean;
  readonly ip: Local<typeof I32>;

  constructor(f: Fn, lib: Library, fusedMadd: boolean, ip: Local<typeof I32>) {
    this.f = f;
    this.lib = lib;
    this.fusedMadd = fusedMadd;
    this.ip = ip;
  }
  abstract get pc(): I64x;
  abstract load(bytes: 1 | 2 | 4 | 8): HostAddress;
  abstract store(bytes: 1 | 2 | 4 | 8, value: I64x | F64x): void;
  abstract atomic(bytes: 4 | 8, write: boolean): I32x;

  /** Where rs2 is depends on the kind of instruction. */
  rs2At = 4;
  get fieldA(): I32x {
    return i32.load8U(this.ip, 2);
  }
  get x1(): I64x {
    return i64.load(i32.load8U(this.ip, 3), STATE_X);
  }
  get x2(): I64x {
    return i64.load(i32.load8U(this.ip, this.rs2At), STATE_X);
  }
  get imm(): I64x {
    return i64.load32S(this.ip, 4);
  }
  get imm32(): I32x {
    return i32.load(this.ip, 4);
  }
  setX(value: I64x): void {
    this.f.storeI64(this.fieldA, value, STATE_X + 8);
  }
  private register(n: 1 | 2 | 3): I32x {
    return i32.load8U(this.ip, n === 1 ? 3 : n === 2 ? this.rs2At : 5);
  }
  bits(n: 1 | 2 | 3): I64x {
    return i64.load(this.register(n), STATE_F);
  }
  double(n: 1 | 2 | 3): F64x {
    return f64.load(this.register(n), STATE_F);
  }
  single(n: 1 | 2 | 3): F32x {
    return unbox(this.f.keep(this.bits(n)));
  }
  setBits(value: I64x): void {
    this.f.storeI64(this.fieldA, value, STATE_F);
  }
  setDouble(value: F64x, mayBeNaN: boolean): void {
    const v = mayBeNaN ? canonical64(this.f, value) : value;
    this.f.storeF64(this.fieldA, v, STATE_F);
  }
  setSingle(value: F32x, mayBeNaN: boolean): void {
    this.setBits(box(mayBeNaN ? canonical32(this.f, value) : value));
  }
}

// -- fast ---------------------------------------------------------------------

class FastContext extends SlotContext {
  readonly careful: Label;
  readonly slots: Local<typeof I32>;
  readonly page: Local<typeof I64>;

  constructor(f: Fn, lib: Library, fusedMadd: boolean, ip: Local<typeof I32>, slots: Local<typeof I32>, page: Local<typeof I64>, careful: Label) {
    super(f, lib, fusedMadd, ip);
    this.careful = careful;
    this.slots = slots;
    this.page = page;
  }
  get pc(): I64x {
    return i64.or(this.page, i64.extendU(i32.shrU(i32.sub(this.ip, this.slots), n32(2))));
  }
  load(bytes: 1 | 2 | 4 | 8): HostAddress {
    return { base: this.translate(TLB_LOAD, bytes), offset: 0 };
  }
  store(bytes: 1 | 2 | 4 | 8, value: I64x | F64x): void {
    const at = this.translate(TLB_STORE, bytes);
    if (value.type === F64) this.f.storeF64(at, value as F64x);
    else this.f.storeLow(at, value as I64x, bytes);
  }
  private translate(tlb: number, bytes: number): I32x {
    const { f } = this;
    const va = f.keep(i64.add(this.x1, this.imm));
    const entry = f.keep(tlbIndex(va));
    // One comparison checks the page and that the access does not run past its end.
    f.brIf(this.careful, i64.gtU(i64.xor(va, i64.load(entry, tlb)), n64(4096 - bytes)));
    return f.keep(i32.add(i32.wrap(va), i32.load(entry, tlb + 8)));
  }
  atomic(bytes: 4 | 8, write: boolean): I32x {
    const { f } = this;
    const tlb = write ? TLB_STORE : TLB_LOAD;
    const va = f.keep(this.x1);
    const entry = f.keep(tlbIndex(va));
    f.brIf(this.careful, i64.ne(i64.and(va, n64(-4096 | (bytes - 1))), i64.load(entry, tlb)));
    return i32.add(i32.wrap(va), i32.load(entry, tlb + 8));
  }
}

/** Instructions the fast interpreter leaves to the careful one. */
function isCareful(h: Handler, fusedMadd: boolean): boolean {
  const { kind } = OP_INFO[Op[h.name]]!;
  if (kind === 'system' || kind === 'csr' || h.form === 'odd') return true;
  // These would need a call.
  return h.name.startsWith('fclass') || (!fusedMadd && /^fn?m(add|sub)/.test(h.name));
}

/** (pc) -> next pc. Even: a jump target the dispatcher has to look at. Odd: see STATE_EXIT. */
export function buildFastInterpreter(m: ModuleBuilder, lib: Library, fusedMadd: boolean): Func<typeof I64> {
  return m.func([I64], I64, (f) => {
    const target = f.param(0, I64);
    const ip = f.local(I32);
    const fuel = f.local(I32);
    const slots = f.local(I32);
    const page = f.local(I64);
    const gen = f.local(I32);
    const precise = f.local(I32);
    const entry = f.local(I32);
    const word = f.local(I32);
    const heat = f.local(I32);
    const limit = f.local(I32);
    f.set(fuel, i32.load(zero, STATE_FUEL));
    f.set(limit, i32.load(zero, HOT_LIMIT));
    f.set(gen, i32.load(zero, JUMP_GEN));
    f.set(precise, i32.load(zero, STATE_FP_PRECISE));

    /** Lets go of the target if it is compiled, may be, or if the time slice is over. */
    const countJump = (stay: Label): void => {
      // With compilation disabled only the time slice can end a run here.
      f.brIf(stay, i32.and(i32.eq(limit, n32(NEVER_COMPILE)), i32.gtS(fuel, zero)));
      f.set(entry, jumpIndex(f, target, gen));
      f.if(i32.and(i64.eq(i64.load(entry, JUMP_CACHE), target), i32.eq(i32.load(entry, JUMP_CACHE + 12), gen)), () => {
        f.set(word, i32.load(entry, JUMP_CACHE + 8));
        f.if(i32.and(i32.ltS(word, zero), i32.gtS(fuel, zero)), () => {
          f.set(word, i32.sub(zero, word));
          f.set(heat, i32.load(word));
          f.if(i32.ltS(heat, limit), () => {
            f.storeI32(word, i32.add(heat, n32(1)));
            f.br(stay);
          });
        });
      });
      f.storeI32(zero, fuel, STATE_FUEL);
      f.ret(target);
    };
    const enterPage = (careful: () => void): void => {
      f.set(entry, tlbIndex(target));
      f.if(i64.ne(i64.and(target, n64(-4096)), i64.load(entry, TLB_FETCH)), careful);
      f.set(page, i64.and(target, n64(-4096)));
      f.set(slots, i32.load(entry, TLB_FETCH + 8));
      f.set(ip, i32.add(slots, i32.shl(i32.and(i32.wrap(target), n32(4095)), n32(2))));
    };
    /** Hands the instruction at `target` to the careful interpreter. */
    const giveUp = (): void => {
      f.storeI32(zero, fuel, STATE_FUEL);
      leave(f, target, EXIT_CAREFUL);
    };

    enterPage(giveUp);
    f.loop((next) => {
      f.block((enter) => {
          f.block((jump) => {
            f.block((back) => {
              f.block((pageEnd) => {
                f.block((careful) => {
                  // One block per handler: a branch out of block i lands in front of handler i.
                  const labels = HANDLERS.map(() => f.openBlock()).reverse();
                  const pairs = PAIRS.map(() => f.openBlock()).reverse();
                  f.set(fuel, i32.sub(fuel, n32(1)));
                  const table = HANDLERS.map((h, i) => (isCareful(h, fusedMadd) ? careful : labels[i]!));
                  f.brTable([careful, careful, pageEnd, ...table, ...pairs], careful, i32.load16U(ip));
                  for (const { first, second } of PAIRS) {
                    f.close();
                    f.scoped(() => {
                      const h = HANDLERS[first]!;
                      const c = new FastContext(f, lib, fusedMadd, ip, slots, page, careful);
                      if (OP_INFO[Op[h.name]]!.kind === 'store') c.rs2At = 2;
                      PLAIN[h.name]!(c);
                      // A fault on the second instruction must restart there.
                      f.set(ip, i32.add(ip, n32(h.length * 4)));
                      f.set(fuel, i32.sub(fuel, n32(1)));
                      f.br(table[second]!);
                    });
                  }
                  for (const h of HANDLERS) {
                    f.close();
                    if (isCareful(h, fusedMadd)) {
                      f.br(careful);
                      continue;
                    }
                    f.scoped(() => {
                      const c = new FastContext(f, lib, fusedMadd, ip, slots, page, careful);
                      const advance = i32.add(ip, n32(h.length * 4));
                      const { kind } = OP_INFO[Op[h.name]]!;
                      if (kind === 'store' || kind === 'branch') c.rs2At = 2;
                      if (h.name === 'jalr') {
                        const to = f.keep(jalrTarget(c));
                        c.setX(i64.add(c.pc, n64(h.length)));
                        f.set(target, to);
                        f.br(jump);
                      } else if (h.name === 'jal' || kind === 'branch') {
                        const taken = (): void => {
                          if (h.name === 'jal') c.setX(i64.add(c.pc, n64(h.length)));
                          if (h.form === 'far') {
                            f.set(target, i64.add(c.pc, c.imm));
                            f.br(jump);
                          } else {
                            f.set(ip, i32.add(ip, c.imm32));
                            f.br(h.form === 'back' ? back : next);
                          }
                        };
                        if (h.name === 'jal') taken();
                        else {
                          f.if(BRANCH[h.name]!(c.x1, c.x2), taken);
                          f.set(ip, advance);
                          f.br(next);
                        }
                      } else {
                        if (kind === 'farith') {
                          f.brIf(careful, precise);
                          FAST[fastKey(h.name, h.rm)]!(c);
                        } else PLAIN[h.name]!(c);
                        f.set(ip, advance);
                        f.br(next);
                      }
                    });
                  }
                });
                // careful: nothing of the instruction has happened yet.
                f.set(fuel, i32.add(fuel, n32(1)));
                f.set(target, new FastContext(f, lib, fusedMadd, ip, slots, page, next).pc);
                giveUp();
              });
              // pageEnd: goes on with the next page. The marker is not an instruction.
              f.set(fuel, i32.add(fuel, n32(1)));
              f.set(target, i64.add(page, n64(4096)));
              f.br(enter);
            });
            // back: a jump within the page, ip is already at its target.
            f.set(target, new FastContext(f, lib, fusedMadd, ip, slots, page, next).pc);
            countJump(next);
          });
          // jump: to any address.
          countJump(enter);
      });
      // enter: at a target that stays in the interpreter.
      f.scoped(() => enterPage(giveUp));
      f.br(next);
    });
    f.unreachable();
  });
}

// -- careful ------------------------------------------------------------------

class CarefulContext extends SlotContext {
  readonly pc: Local<typeof I64>;
  readonly slow: SlowMemory;

  constructor(f: Fn, lib: Library, fusedMadd: boolean, ip: Local<typeof I32>, pc: Local<typeof I64>, slow: SlowMemory) {
    super(f, lib, fusedMadd, ip);
    this.pc = pc;
    this.slow = slow;
  }
  load(bytes: 1 | 2 | 4 | 8): HostAddress {
    return { base: this.orFault(call(this.slow.load, i64.add(this.x1, this.imm), n32(bytes))), offset: 0 };
  }
  store(bytes: 1 | 2 | 4 | 8, value: I64x | F64x): void {
    const raw = value.type === F64 ? i64.reinterpret(value as F64x) : (value as I64x);
    this.orFault(call(this.slow.store, i64.add(this.x1, this.imm), raw, n32(bytes)));
  }
  atomic(bytes: 4 | 8, write: boolean): I32x {
    return this.orFault(call(this.slow.atomic, this.x1, n32(bytes), n32(write ? ACCESS_WRITE : ACCESS_READ)));
  }
  private orFault(value: I32x): I32x {
    const v = this.f.keep(value);
    this.f.if(i32.eqz(v), () => leave(this.f, this.pc, EXIT_FAULT));
    return v;
  }
}

/** (pc) -> next pc after exactly one instruction. Odd: see STATE_EXIT. */
export function buildCarefulInterpreter(m: ModuleBuilder, lib: Library, slow: SlowMemory, fusedMadd: boolean): Func<typeof I64> {
  return m.func([I64], I64, (f) => {
    const pc = f.param(0, I64);
    const ip = f.local(I32);
    const entry = f.local(I32);
    f.loop((again) => {
      f.set(entry, call(slow.fetch, pc));
      f.if(i32.eqz(entry), () => leave(f, pc, EXIT_FAULT));
      f.set(ip, i32.add(i32.load(entry, 8), i32.shl(i32.and(i32.wrap(pc), n32(4095)), n32(2))));
      f.if(i32.eqz(i32.load16U(ip)), () => {
        f.call(slow.decode, i32.load(entry, 8), i32.and(i32.wrap(pc), n32(4095)));
        // Decoding can find that the page changed and start it afresh.
        f.br(again);
      });
    });
    f.if(i32.eq(i32.load16U(ip), n32(SLOT_STRADDLE)), () => {
      f.set(ip, call(slow.straddle, pc));
      f.if(i32.eqz(ip), () => leave(f, pc, EXIT_FAULT));
    });
    f.storeI32(zero, i32.sub(i32.load(zero, STATE_FUEL), n32(1)), STATE_FUEL);
    const labels = HANDLERS.map(() => f.openBlock()).reverse();
    f.block((bad) => {
      f.brTable([...labels, ...PAIRS.map(({ first }) => labels[first]!)], bad, i32.sub(i32.load16U(ip), n32(FIRST_HANDLER)));
    });
    f.unreachable();
    for (const h of HANDLERS) {
      f.close();
      f.scoped(() => careful(f, h, new CarefulContext(f, lib, fusedMadd, ip, pc, slow)));
    }
    f.unreachable();
  });
}

function careful(f: Fn, h: Handler, c: CarefulContext): void {
  const { kind } = OP_INFO[Op[h.name]]!;
  const next = i64.add(c.pc, n64(h.length));
  if (kind === 'store' || kind === 'branch') c.rs2At = 2;
  const jump = h.form === 'far' ? i64.add(c.pc, c.imm) : i64.add(c.pc, i64.shrS(c.imm, n64(2)));
  switch (kind) {
    case 'system': {
      if (h.name === 'fence_i') {
        f.set(c.pc, next);
        leave(f, c.pc, EXIT_SYNC);
      } else leave(f, c.pc, h.name === 'ecall' ? EXIT_ECALL : h.name === 'ebreak' ? EXIT_BREAK : EXIT_ILLEGAL);
      return;
    }
    case 'jump': {
      if (h.name === 'jal') {
        c.setX(next);
        f.ret(jump);
      } else {
        const to = f.keep(jalrTarget(c));
        c.setX(next);
        f.ret(to);
      }
      return;
    }
    case 'branch':
      f.if(BRANCH[h.name]!(c.x1, c.x2), () => f.ret(jump));
      break;
    case 'csr': {
      const value = h.name.endsWith('i') ? i64.extendU(i32.shrU(i32.load8U(c.ip, 3), n32(3))) : c.x1;
      const wantsRead = i32.ne(c.fieldA, n32(31 * 8));
      const action = i32.or(i32.or(c.imm32, n32(csrFunction(h.name) << 12)), i32.shl(wantsRead, n32(14)));
      c.setX(call(c.lib.csr, action, value));
      break;
    }
    case 'farith': {
      const rm = f.keep(i32.load8U(c.ip, 6));
      f.if(i32.eq(rm, n32(RM_DYNAMIC)), () => {
        f.set(rm, dynamicRm());
        f.if(i32.gtU(rm, n32(4)), () => leave(f, c.pc, EXIT_ILLEGAL));
      });
      exactForm(h.name)(c, rm);
      break;
    }
    default:
      PLAIN[h.name]!(c);
  }
  f.ret(next);
}

/** 1 write, 2 set bits, 3 clear bits. */
export const csrFunction = (name: OpName): number => (name.startsWith('csrrw') ? 1 : name.startsWith('csrrs') ? 2 : 3);
