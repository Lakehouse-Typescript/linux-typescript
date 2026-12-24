/**
 * Turns a control flow graph into structured WebAssembly.
 *
 * The strongly connected components of the graph are laid out in topological
 * order, so every jump between them goes forward: it leaves a block that ends
 * where the target begins. A component with a cycle becomes a `loop` around
 * its own nodes, which are laid out the same way once the edges back to the
 * loop head are taken out.
 *
 * Loops may have several entries, because guest code is also entered in the
 * middle, for example where a call returns. Then one entry is made the head,
 * and jumps from outside to the others set a selector and go through a
 * dispatch at the head. Jumps inside the loop never do, and inner loops that
 * have no such entry of their own are not affected at all.
 */
import { type Fn, I32, i32, type I32x, type Label, type Local } from './wasm.ts';

export interface Graph {
  readonly size: number;
  /** Nodes that a node may continue at. */
  successors(node: number): readonly number[];
}

export interface Jumps {
  /** Continue at a node. Nothing after it is reached. */
  to(node: number): void;
  toIf(cond: I32x, node: number): void;
}

export interface NodeEmitter {
  /** Runs first and jumps to one of the entries. */
  enter(jumps: Jumps): void;
  /** The code of a node. It has to end with a jump or a return. */
  node(node: number, isLoopHead: boolean, jumps: Jumps): void;
}

/** How to get to a node from where we are. */
interface Route {
  readonly label: Label;
  /** Value of the selector, if the way leads through a dispatch. */
  readonly select: number;
}

export function structure(f: Fn, graph: Graph, entries: readonly number[], emit: NodeEmitter): void {
  const routes = new Map<number, Route>();
  /** Heads of the loops we are in. Edges to them are back edges and do not count any more. */
  const heads = new Set<number>();
  let selector: Local<typeof I32> | undefined;
  /** Nodes that are reached with the selector set. */
  const resets = new Set<number>();

  const jumps: Jumps = {
    to: (node) => {
      const route = routes.get(node)!;
      if (route.select) f.set(selector!, i32.const(route.select));
      f.br(route.label);
    },
    toIf: (cond, node) => {
      const route = routes.get(node)!;
      if (route.select) f.if(cond, () => jumps.to(node));
      else f.brIf(route.label, cond);
    },
  };

  /** Lays out `nodes`. `targets` are those that `start`, which runs first, jumps to. */
  const place = (nodes: readonly number[], targets: ReadonlySet<number>, start: () => void): void => {
    const inside = new Set(nodes);
    const next = (n: number): number[] => graph.successors(n).filter((s) => inside.has(s) && !heads.has(s));
    const components = sortedComponents(nodes, next);
    const componentOf = new Map<number, number>();
    components.forEach((c, i) => c.forEach((n) => componentOf.set(n, i)));
    /** Nodes of each component that are jumped to from outside of it. */
    const doors = components.map((c) => c.filter((n) => targets.has(n)));
    for (const n of nodes) {
      for (const s of next(n)) {
        const at = componentOf.get(s)!;
        if (at !== componentOf.get(n) && !doors[at]!.includes(s)) doors[at]!.push(s);
      }
    }
    const loops = components.map((c) => c.length > 1 || next(c[0]!).includes(c[0]!));
    const headOf = components.map((c, i) => (loops[i] ? chooseHead(c, doors[i]!, graph) : c[0]!));

    const labels = components.map(() => f.openBlock()).reverse();
    components.forEach((_, i) => {
      for (const door of doors[i]!) routes.set(door, { label: labels[i]!, select: door === headOf[i] ? 0 : door + 1 });
    });
    start();
    components.forEach((component, i) => {
      f.close();
      const head = headOf[i]!;
      if (!loops[i]) {
        if (resets.has(head)) f.set(selector!, i32.const(0));
        return emit.node(head, heads.has(head), jumps);
      }
      const others = doors[i]!.filter((n) => n !== head);
      const again = f.openLoop();
      heads.add(head);
      place(component, new Set([head, ...others]), () => {
        if (others.length) dispatch(head, others);
        // From here on a jump to the head starts the next round.
        routes.set(head, { label: again, select: 0 });
      });
      heads.delete(head);
      f.close();
    });
  };

  /** Goes to where the selector says. The target sets it back to zero. */
  const dispatch = (head: number, others: readonly number[]): void => {
    for (const node of others) if (!routes.get(node)!.select) resets.add(node);
    const start = routes.get(head)!.label;
    if (others.length <= 3) {
      for (const node of others) f.brIf(routes.get(node)!.label, i32.eq(selector!, i32.const(node + 1)));
      f.br(start);
      return;
    }
    const first = Math.min(...others);
    const table = Array.from({ length: Math.max(...others) - first + 1 }, () => start);
    for (const node of others) table[node - first] = routes.get(node)!.label;
    f.brTable(table, start, i32.sub(selector!, i32.const(first + 1)));
  };

  selector = f.local(I32);
  place(
    Array.from({ length: graph.size }, (_, i) => i),
    new Set(entries),
    () => emit.enter(jumps),
  );
  // Every node ends with a jump, but a validator does not know that.
  f.unreachable();
}

/** The node of a loop that its other nodes jump back to, going by the order of the code. */
function chooseHead(component: readonly number[], doors: readonly number[], graph: Graph): number {
  let best = doors[0]!;
  let bestCount = -1;
  if (doors.length > 1) {
    for (const door of [...doors].sort((a, b) => a - b)) {
      let count = 0;
      for (const n of component) if (n >= door && graph.successors(n).includes(door)) count++;
      if (count > 0 && bestCount <= 0) [best, bestCount] = [door, count];
    }
  }
  return best;
}

/** Strongly connected components, each before those it leads to (Tarjan's algorithm without recursion). */
function sortedComponents(nodes: readonly number[], next: (n: number) => number[]): number[][] {
  const index = new Map<number, number>();
  const low = new Map<number, number>();
  const onStack = new Set<number>();
  const stack: number[] = [];
  const result: number[][] = [];
  for (const root of nodes) {
    if (index.has(root)) continue;
    const work: { node: number; edges: number[]; at: number }[] = [];
    const open = (node: number): void => {
      index.set(node, index.size);
      low.set(node, index.get(node)!);
      stack.push(node);
      onStack.add(node);
      work.push({ node, edges: next(node), at: 0 });
    };
    open(root);
    while (work.length) {
      const top = work[work.length - 1]!;
      if (top.at < top.edges.length) {
        const s = top.edges[top.at++]!;
        if (!index.has(s)) open(s);
        else if (onStack.has(s)) low.set(top.node, Math.min(low.get(top.node)!, index.get(s)!));
        continue;
      }
      work.pop();
      const parent = work[work.length - 1];
      if (parent) low.set(parent.node, Math.min(low.get(parent.node)!, low.get(top.node)!));
      if (low.get(top.node) === index.get(top.node)) {
        const component: number[] = [];
        let n: number;
        do {
          n = stack.pop()!;
          onStack.delete(n);
          component.push(n);
        } while (n !== top.node);
        result.push(component.sort((a, b) => a - b));
      }
    }
  }
  return result.reverse();
}
