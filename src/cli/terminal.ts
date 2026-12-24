/** The terminal that the command runs in. */
import type { Progress, TerminalSize } from '../api.ts';

export const isTerminal = (): boolean => process.stdin.isTTY === true && process.stdout.isTTY === true;
export const windowSize = (): TerminalSize => ({ columns: process.stdout.columns || 80, rows: process.stdout.rows || 24 });

/** Resolves when there is room for more. */
export function write(to: NodeJS.WritableStream, bytes: Uint8Array): Promise<void> {
  if (to.write(bytes)) return Promise.resolve();
  return new Promise((done) => {
    const go = (): void => {
      to.off('drain', go);
      to.off('close', go);
      done();
    };
    to.on('drain', go);
    to.on('close', go);
  });
}
/** Resolves when everything that was written has left. */
export function flushed(to: NodeJS.WriteStream): Promise<void> {
  return new Promise((done) => {
    if (to.destroyed) done();
    else to.write('', () => done());
  });
}

const ESCAPE = 0x1d;
/**
 * Keys go to the machine one by one, with nothing done to them here. Three
 * times Ctrl-] within a second leads out of it. Returns how to go back.
 */
export function rawKeys(onKeys: (bytes: Uint8Array) => void, onEscape: () => void): () => void {
  const { stdin } = process;
  let presses: number[] = [];
  const listen = (b: Buffer): void => {
    for (const c of b) presses = c === ESCAPE ? [...presses, Date.now()] : [];
    presses = presses.filter((t) => t > Date.now() - 1000);
    if (presses.length >= 3) onEscape();
    else onKeys(new Uint8Array(b));
  };
  stdin.setRawMode?.(true);
  stdin.on('data', listen);
  stdin.resume();
  return () => {
    stdin.off('data', listen);
    stdin.setRawMode?.(false);
    stdin.pause();
  };
}

const megabytes = (n: number): string => (n / 2 ** 20).toFixed(1);

/** Shows how far a download is. In a terminal this is one line that changes. */
export function progressLine(name: string, quiet: boolean): { update(p: Progress): void; end(): void } {
  const { stderr } = process;
  let shown = '';
  let last = 0;
  const show = (text: string): void => {
    if (quiet || text === shown) return;
    if (stderr.isTTY) stderr.write(`\r\x1b[K${text}`);
    else if (shown === '') stderr.write(`${name}: downloading\n`);
    shown = text;
  };
  return {
    update: (p) => {
      if (p.phase === 'unpack') return;
      const now = Date.now();
      if (now - last < 80 && p.done < p.total) return;
      last = now;
      const { done, total } = p;
      const width = 24;
      const bar = '='.repeat(Math.round((width * done) / total)).padEnd(width);
      show(done < total ? `${name}  [${bar}] ${megabytes(done)} of ${megabytes(total)} MB` : `${name}  unpacking`);
    },
    end: () => {
      if (shown !== '' && !quiet && stderr.isTTY) stderr.write('\r\x1b[K');
    },
  };
}
