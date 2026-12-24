/** futex(2), futex_waitv(2) and robust lists, see get_robust_list(2). */
import type { AddressSpace } from '../mm/address-space.ts';
import {
  EAGAIN, EDEADLK, EINVAL, ENOSYS, EPERM, Errno, ESRCH, ETIMEDOUT, fail, RESTART_IF_ALLOWED, RESTART_WITH_BLOCK,
} from './errno.ts';
import { Scheduler } from './scheduler.ts';
import type { Task } from './task.ts';
import { WaitQueue } from './wait.ts';
import type { Blocking, Maybe } from './wait.ts';

export const FUTEX_WAITERS = 0x80000000;
export const FUTEX_OWNER_DIED = 0x40000000;
export const FUTEX_TID_MASK = 0x3fffffff;
export const FUTEX_BITSET_MATCH_ANY = 0xffffffff;
const ROBUST_LIMIT = 2048;

interface FutexWaiter {
  task: Task;
  bitset: number;
  /** The word it waits on. Requeueing changes it. */
  word: Word | null;
  woken: boolean;
  own: WaitQueue;
  /** Waits for a priority-inheriting lock. */
  pi: boolean;
  /** Index in futex_waitv. */
  index: number;
}

/** Everyone who waits on one futex word. */
class Word {
  waiters: FutexWaiter[] = [];
  readonly map: Map<number | string, Word>;
  readonly key: number | string;
  constructor(map: Map<number | string, Word>, key: number | string) {
    this.map = map;
    this.key = key;
  }
  add(w: FutexWaiter): void {
    w.word = this;
    this.waiters.push(w);
    if (this.waiters.length === 1) this.map.set(this.key, this);
  }
  remove(w: FutexWaiter): void {
    const i = this.waiters.indexOf(w);
    if (i >= 0) this.waiters.splice(i, 1);
    if (this.waiters.length === 0) this.map.delete(this.key);
    w.word = null;
  }
  /** Highest priority first, then first come. */
  first(match: (w: FutexWaiter) => boolean): FutexWaiter | undefined {
    let best: FutexWaiter | undefined;
    for (const w of this.waiters) {
      if (!match(w)) continue;
      if (!best || priority(w.task) > priority(best.task)) best = w;
    }
    return best;
  }
}
const priority = (t: Task): number => (Scheduler.isRealtime(t) ? t.rtPriority : 0);

export class Futexes {
  private readonly perSpace = new WeakMap<AddressSpace, Map<number | string, Word>>();
  private readonly shared = new Map<number | string, Word>();

  private word(t: Task, addr: number, isShared: boolean): Word {
    if (addr % 4 !== 0) fail(EINVAL);
    const space = t.space!;
    let map: Map<number | string, Word> | undefined;
    let key: number | string = addr;
    if (isShared) {
      const name = space.shareKey(addr);
      if (name !== '') {
        map = this.shared;
        key = name;
      }
    }
    if (!map) {
      map = this.perSpace.get(space);
      if (!map) this.perSpace.set(space, (map = new Map()));
    }
    return map.get(key) ?? new Word(map, key);
  }

  private static waiter(t: Task, bitset: number, pi = false, index = 0): FutexWaiter {
    return { task: t, bitset, word: null, woken: false, own: new WaitQueue(), pi, index };
  }
  private wakeOne(w: FutexWaiter): void {
    w.word?.remove(w);
    w.woken = true;
    w.own.wakeAll();
  }

  wake(t: Task, addr: number, count: number, bitset: number, isShared: boolean): number {
    if (bitset === 0) fail(EINVAL);
    const word = this.word(t, addr, isShared);
    if (isShared) t.mem.readU32(addr);
    return this.wakeWord(word, count, bitset);
  }
  private wakeWord(word: Word, count: number, bitset: number): number {
    let n = 0;
    while (word.waiters.length > 0) {
      const w = word.first((x) => (x.bitset & bitset) !== 0 && !x.pi);
      if (!w) {
        if (n === 0 && word.waiters.some((x) => x.pi)) fail(EINVAL);
        break;
      }
      this.wakeOne(w);
      if (++n >= count) break;
    }
    return n;
  }

  *wait(t: Task, addr: number, expected: number, deadline: number, bitset: number, isShared: boolean): Blocking<number> {
    if (bitset === 0) fail(EINVAL);
    const word = this.word(t, addr, isShared);
    if (t.mem.readU32(addr) !== expected >>> 0) return -EAGAIN;
    const w = Futexes.waiter(t, bitset);
    word.add(w);
    try {
      for (;;) {
        const why = yield* t.sleep(w.own, { deadline });
        if (w.woken) return 0;
        if (why === 'timeout') return -ETIMEDOUT;
        if (why === 'signal') {
          if (deadline === Infinity) return -RESTART_IF_ALLOWED;
          t.resumeCall = () => this.wait(t, addr, expected, deadline, bitset, isShared);
          return -RESTART_WITH_BLOCK;
        }
      }
    } finally {
      w.word?.remove(w);
    }
  }

  /** Wait for any of several words. Returns the index of one that was woken. */
  *waitMany(t: Task, list: { addr: number; expected: number; shared: boolean }[], deadline: number): Blocking<number> {
    const own = new WaitQueue();
    const waiters: FutexWaiter[] = [];
    try {
      for (const [index, f] of list.entries()) {
        const word = this.word(t, f.addr, f.shared);
        if (t.mem.readU32(f.addr) !== f.expected >>> 0) return -EAGAIN;
        const w = Futexes.waiter(t, FUTEX_BITSET_MATCH_ANY, false, index);
        w.own = own;
        word.add(w);
        waiters.push(w);
      }
      for (;;) {
        const why = yield* t.sleep(own, { deadline });
        const hit = waiters.find((w) => w.woken);
        if (hit) return hit.index;
        if (why === 'timeout') return -ETIMEDOUT;
        if (why === 'signal') return -RESTART_IF_ALLOWED;
      }
    } finally {
      for (const w of waiters) w.word?.remove(w);
    }
  }

  requeue(
    t: Task, from: number, to: number, wakeCount: number, moveCount: number, expected: number | null, sharedFrom: boolean, sharedTo: boolean,
  ): number {
    if (wakeCount < 0 || moveCount < 0) fail(EINVAL);
    const a = this.word(t, from, sharedFrom);
    const b = this.word(t, to, sharedTo);
    const value = t.mem.readU32(from);
    t.mem.readU32(to);
    if (expected !== null && value !== expected >>> 0) fail(EAGAIN);
    const woken = wakeCount > 0 ? this.wakeWord(a, wakeCount, FUTEX_BITSET_MATCH_ANY) : 0;
    let moved = 0;
    while (moved < moveCount && a !== b) {
      const w = a.first(() => true);
      if (!w) break;
      a.remove(w);
      b.add(w);
      moved++;
    }
    // Plain FUTEX_REQUEUE only counts whom it woke.
    return expected === null ? woken : woken + moved;
  }

  wakeOp(t: Task, a: number, b: number, countA: number, countB: number, code: number, isShared: boolean): number {
    const first = this.word(t, a, isShared);
    const second = this.word(t, b, isShared);
    let op = code >>> 28;
    const cmp = (code >>> 24) & 15;
    let arg = (code << 8) >> 20;
    const cmpArg = (code << 20) >> 20;
    if (op & 8) {
      arg = 1 << (arg & 31);
      op &= 7;
    }
    const old = t.mem.readI32(b);
    let next: number;
    switch (op) {
      case 0: next = arg; break;
      case 1: next = old + arg; break;
      case 2: next = old | arg; break;
      case 3: next = old & ~arg; break;
      case 4: next = old ^ arg; break;
      default: return fail(ENOSYS);
    }
    let hit: boolean;
    switch (cmp) {
      case 0: hit = old === cmpArg; break;
      case 1: hit = old !== cmpArg; break;
      case 2: hit = old < cmpArg; break;
      case 3: hit = old <= cmpArg; break;
      case 4: hit = old > cmpArg; break;
      case 5: hit = old >= cmpArg; break;
      default: return fail(ENOSYS);
    }
    t.mem.writeU32(b, next >>> 0);
    let n = this.wakeWord(first, countA, FUTEX_BITSET_MATCH_ANY);
    if (hit) n += this.wakeWord(second, countB, FUTEX_BITSET_MATCH_ANY);
    return n;
  }

  // ---- priority inheriting locks: the word holds the thread id of the owner

  private tid(t: Task): number {
    return t.pidRef.own;
  }
  /** Take the lock if it is free. Returns false when somebody else has it. */
  private tryLock(t: Task, addr: number): boolean {
    const value = t.mem.readU32(addr);
    const owner = value & FUTEX_TID_MASK;
    const me = this.tid(t);
    if (owner === me) fail(EDEADLK);
    if (owner === 0) {
      t.mem.writeU32(addr, (me | (value & (FUTEX_WAITERS | FUTEX_OWNER_DIED))) >>> 0);
      return true;
    }
    if (!t.pidRef.ns.numbers.get(owner)?.task) fail(ESRCH);
    return false;
  }
  lockPi(t: Task, addr: number, deadline: number, isShared: boolean, onlyTry: boolean): Maybe<number> {
    const word = this.word(t, addr, isShared);
    if (this.tryLock(t, addr)) return 0;
    if (onlyTry) return fail(EAGAIN);
    if (word.waiters.some((w) => !w.pi)) fail(EINVAL);
    return this.waitPi(t, addr, word, deadline);
  }
  private *waitPi(t: Task, addr: number, word: Word, deadline: number): Blocking<number> {
    const w = Futexes.waiter(t, FUTEX_BITSET_MATCH_ANY, true);
    word.add(w);
    t.mem.writeU32(addr, (t.mem.readU32(addr) | FUTEX_WAITERS) >>> 0);
    try {
      for (;;) {
        const why = yield* t.sleep(w.own, { deadline });
        if (w.woken) return 0;
        if (why === 'timeout') return -ETIMEDOUT;
        if (why === 'signal') return -RESTART_IF_ALLOWED;
      }
    } finally {
      w.word?.remove(w);
    }
  }
  unlockPi(t: Task, addr: number, isShared: boolean): number {
    const word = this.word(t, addr, isShared);
    const value = t.mem.readU32(addr);
    if ((value & FUTEX_TID_MASK) !== this.tid(t)) fail(EPERM);
    this.handOver(word, (v) => t.mem.writeU32(addr, v));
    return 0;
  }
  /** The next waiter becomes the owner. */
  private handOver(word: Word, store: (value: number) => void, died = 0): void {
    const w = word.first((x) => x.pi);
    if (!w) return store(died);
    const more = word.waiters.length > 1 ? FUTEX_WAITERS : 0;
    store((this.tid(w.task) | more | died) >>> 0);
    this.wakeOne(w);
  }
  /** Like wait, but the wake-up comes together with the lock at `lock`. */
  *waitRequeuePi(t: Task, addr: number, expected: number, deadline: number, bitset: number, lock: number, isShared: boolean): Blocking<number> {
    if (addr === lock || bitset === 0) fail(EINVAL);
    const word = this.word(t, addr, isShared);
    this.word(t, lock, isShared);
    if (t.mem.readU32(addr) !== expected >>> 0) return -EAGAIN;
    const w = Futexes.waiter(t, bitset, true);
    word.add(w);
    try {
      for (;;) {
        const why = yield* t.sleep(w.own, { deadline });
        if (w.woken) return 0;
        if (why === 'timeout') return -ETIMEDOUT;
        if (why === 'signal') return w.word === word ? -RESTART_IF_ALLOWED : -EAGAIN;
      }
    } finally {
      w.word?.remove(w);
    }
  }
  requeuePi(t: Task, from: number, to: number, wakeCount: number, moveCount: number, expected: number, isShared: boolean): number {
    if (from === to || wakeCount !== 1) fail(EINVAL);
    const a = this.word(t, from, isShared);
    const b = this.word(t, to, isShared);
    if (t.mem.readU32(from) !== expected >>> 0) fail(EAGAIN);
    let n = 0;
    while (a.waiters.length > 0 && n < 1 + moveCount) {
      const w = a.first((x) => x.pi) ?? fail(EINVAL);
      const value = t.mem.readU32(to);
      if (n === 0 && (value & FUTEX_TID_MASK) === 0) {
        t.mem.writeU32(to, (this.tid(w.task) | (value & FUTEX_WAITERS)) >>> 0);
        this.wakeOne(w);
      } else {
        a.remove(w);
        b.add(w);
        t.mem.writeU32(to, (t.mem.readU32(to) | FUTEX_WAITERS) >>> 0);
      }
      n++;
    }
    return n;
  }

  // ---- threads that end

  /** Free the locks that a thread held when it died, and tell who waits for its end. */
  threadExit(t: Task): void {
    if (t.space) {
      try {
        this.walkRobustList(t);
      } catch (e) {
        if (!(e instanceof Errno)) throw e;
      }
    }
    this.releaseMemory(t);
  }
  /** set_tid_address(2): only matters when someone else is left in this memory. */
  releaseMemory(t: Task): void {
    const addr = t.clearChildTid;
    t.clearChildTid = 0;
    const { space } = t;
    if (addr === 0 || !space || space.users < 2) return;
    try {
      space.writeU32(addr, 0);
      this.wake(t, addr, 1, FUTEX_BITSET_MATCH_ANY, true);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
    }
  }

  private walkRobustList(t: Task): void {
    const head = t.robustList;
    if (head === 0) return;
    t.robustList = 0;
    const { mem } = t;
    const offset = mem.readI64(head + 8);
    const pending = mem.readI64(head + 16);
    let at = mem.readI64(head);
    for (let n = 0; n < ROBUST_LIMIT; n++) {
      const pi = at % 2 === 1;
      const entry = at - (at % 2);
      if (entry === head) break;
      // Get the link first: the lock may be reused as soon as it is free.
      const next = mem.readI64(entry);
      if (entry !== pending - (pending % 2)) this.ownerDied(t, entry + offset, pi, false);
      at = next;
    }
    if (pending !== 0) this.ownerDied(t, pending - (pending % 2) + offset, pending % 2 === 1, true);
  }
  private ownerDied(t: Task, addr: number, pi: boolean, pending: boolean): void {
    if (addr % 4 !== 0) return;
    const value = t.mem.readU32(addr);
    const owner = value & FUTEX_TID_MASK;
    if (pending && owner === 0 && !pi) {
      // Unlocked already, but perhaps the wake-up is missing.
      this.wake(t, addr, 1, FUTEX_BITSET_MATCH_ANY, true);
      return;
    }
    if (owner !== this.tid(t)) return;
    if (pi) {
      this.handOver(this.word(t, addr, true), (v) => t.mem.writeU32(addr, v), FUTEX_OWNER_DIED);
      return;
    }
    t.mem.writeU32(addr, ((value & FUTEX_WAITERS) | FUTEX_OWNER_DIED) >>> 0);
    if (value & FUTEX_WAITERS) this.wake(t, addr, 1, FUTEX_BITSET_MATCH_ANY, true);
  }
}

