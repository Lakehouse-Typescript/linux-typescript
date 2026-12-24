import assert from 'node:assert/strict';
import { test } from 'node:test';
import { structure } from '../../src/cpu/structure.ts';
import { Fn, I32, i32, ModuleBuilder } from '../../src/cpu/wasm.ts';
import { Random } from './support/random.ts';

const ROUNDS = Number(process.env['CPU_FUZZ'] ?? 1) * 300;
const STEPS = 200;
const TRACE = 1024;

/** A graph in which every node has up to `degree` ways out. */
function randomGraph(random: Random): number[][] {
  const size = random.range(1, random.chance(0.2) ? 40 : 12);
  const near = random.chance(0.5);
  return Array.from({ length: size }, (_, n) =>
    Array.from({ length: random.pick([0, 1, 1, 2, 2, 2]) }, () => (near ? Math.min(size - 1, Math.max(0, n + random.range(-3, 5))) : random.range(0, size))),
  );
}

test('random control flow graphs keep their paths', () => {
  const random = new Random(1);
  for (let round = 0; round < ROUNDS; round++) {
    const graph = randomGraph(random);
    const wanted = Array.from({ length: random.range(1, 5) }, () => random.range(0, graph.length));
    const entries = [...new Set(wanted)];
    // Only what can be reached is laid out, as for real code.
    const reached = new Set(entries);
    for (const n of reached) for (const s of graph[n]!) reached.add(s);
    const order = [...reached].sort((a, b) => a - b);
    const id = new Map(order.map((n, i) => [n, i]));
    const next = order.map((n) => graph[n]!.map((s) => id.get(s)!));

    const memory = new WebAssembly.Memory({ initial: 1 });
    const words = new Int32Array(memory.buffer);
    const m = new ModuleBuilder();
    m.importMemory('env', 'memory');
    // (entry, seed): writes the nodes it passes to memory, until a node without ways out or STEPS nodes.
    const heads = new Set<number>();
    const run = m.func([I32, I32], I32, (f: Fn) => {
      const at = f.local(I32);
      const seed = f.param(1, I32);
      structure(f, { size: next.length, successors: (n) => next[n]! }, entries.map((n) => id.get(n)!), {
        enter: (jumps) => {
          entries.forEach((n, i) => jumps.toIf(i32.eq(f.param(0, I32), i32.const(i)), id.get(n)!));
          f.unreachable();
        },
        node: (n, isHead, jumps) => {
          if (isHead) heads.add(n);
          f.storeI32(at, i32.const(n), TRACE);
          f.set(at, i32.add(at, i32.const(4)));
          f.if(i32.eq(at, i32.const(STEPS * 4)), () => f.ret(at));
          f.set(seed, i32.add(i32.mul(seed, i32.const(1664525)), i32.const(1013904223)));
          const [a, b] = next[n]!;
          if (a === undefined) return f.ret(at);
          if (b !== undefined) jumps.toIf(i32.and(i32.shrU(seed, i32.const(16)), i32.const(1)), b);
          jumps.to(a);
        },
      });
    });
    m.export('run', run);
    const { run: go } = new WebAssembly.Instance(new WebAssembly.Module(m.build()), { env: { memory } }).exports as { run(entry: number, seed: number): number };
    entries.forEach((entry, i) => {
      let seed = random.int32();
      const length = go(i, seed) / 4;
      const expected: number[] = [];
      for (let n: number | undefined = id.get(entry)!; n !== undefined && expected.length < STEPS; ) {
        expected.push(n);
        if (expected.length === STEPS) break;
        seed = (Math.imul(seed, 1664525) + 1013904223) | 0;
        const [a, b]: number[] = next[n]!;
        n = b !== undefined && (seed >>> 16) & 1 ? b : a;
      }
      assert.deepEqual([...words.subarray(TRACE / 4, TRACE / 4 + length)], expected, `round ${round}, graph ${JSON.stringify(next)}, entry ${entry}`);
    });
    // Every cycle has to pass a loop head, because that is where time slices end.
    const state = new Map<number, number>();
    const visit = (n: number): void => {
      state.set(n, 1);
      for (const s of next[n]!) {
        if (heads.has(s)) continue;
        assert.notEqual(state.get(s), 1, `round ${round}: cycle without a head`);
        if (!state.has(s)) visit(s);
      }
      state.set(n, 2);
    };
    next.forEach((_, n) => state.has(n) || visit(n));
  }
});

test('a loop in a loop with a side entry does not pass a dispatch', () => {
  // 0 -> 1 -> 2 (inner loop on itself) -> 3 -> 1, entered at 0 and at 3.
  const next = [[1], [2], [2, 3], [1]];
  const f = new Fn([I32]);
  const inner: number[] = [];
  let depth = 0;
  structure(f, { size: 4, successors: (n) => next[n]! }, [0, 3], {
    enter: (jumps) => {
      jumps.toIf(f.param(0, I32), 3);
      jumps.to(0);
    },
    node: (n, _, jumps) => {
      const before = f.out.length;
      if (n === 2) jumps.toIf(f.param(0, I32), 2);
      if (n === 2) inner.push(f.out.length - before);
      jumps.to(next[n]![next[n]!.length - 1]!);
      depth++;
    },
  });
  assert.equal(depth, 4);
  // local.get and br_if, two bytes each: no selector is set.
  assert.deepEqual(inner, [4]);
});
