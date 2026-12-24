/** What the kernel needs, from Node. */
import { randomFillSync } from 'node:crypto';
import type { Host } from '../kernel/kernel.ts';

export function nodeHost(log: (line: string) => void = () => {}): Host {
  return {
    soon: (fn) => void setImmediate(fn),
    later: (ms, fn) => {
      const t = setTimeout(fn, ms);
      return () => clearTimeout(t);
    },
    random: (length) => randomFillSync(new Uint8Array(length)),
    log,
    steady: () => performance.now(),
    epoch: () => performance.timeOrigin + performance.now(),
  };
}
