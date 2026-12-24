/** What the kernel needs, from Node. */
import { randomFillSync } from 'node:crypto';
import type { Host } from '../kernel/kernel.ts';

/** Node ends when it only waits for timers of the machine, unless `stay` is set. */
export function nodeHost(log: (line: string) => void = () => {}, stay = false): Host {
  return {
    soon: (fn) => void setImmediate(fn),
    later: (ms, fn) => {
      const t = setTimeout(fn, ms);
      if (!stay) t.unref();
      return () => clearTimeout(t);
    },
    random: (length) => randomFillSync(new Uint8Array(length)),
    log,
    steady: () => performance.now(),
    epoch: () => performance.timeOrigin + performance.now(),
  };
}
