/** The few assertions that also have to work in a browser. */
const show = (v: unknown): string => (v instanceof Uint8Array ? `${v.length} bytes` : JSON.stringify(v) ?? String(v));

function same(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
  if (a instanceof Uint8Array && b instanceof Uint8Array) return a.length === b.length && a.every((x, i) => x === b[i]);
  const [ka, kb] = [Object.keys(a), Object.keys(b)];
  return ka.length === kb.length && ka.every((k) => k in b && same(a[k as keyof typeof a], b[k as keyof typeof b]));
}
function fail(text: string): never {
  throw new Error(text);
}

export const assert = {
  ok: (v: unknown): void => void (v || fail(`${show(v)} is not true`)),
  equal: (a: unknown, b: unknown): void => void (Object.is(a, b) || fail(`${show(a)} is not ${show(b)}`)),
  deepEqual: (a: unknown, b: unknown): void => void (same(a, b) || fail(`${show(a)} is not ${show(b)}`)),
  match: (a: string, b: RegExp): void => void (b.test(a) || fail(`${show(a)} does not match ${b}`)),
  async rejects(p: Promise<unknown>, like: Record<string, unknown>): Promise<void> {
    const e = (await p.then(() => fail('nothing went wrong'), (x: unknown) => x)) as Record<string, unknown>;
    for (const [k, v] of Object.entries(like)) if (!same(e[k], v)) fail(`${k} is ${show(e[k])} and not ${show(v)}: ${String(e)}`);
  },
};
