/** Runs a machine in a worker of a browser. */
import { browserHost } from './host/browser.ts';
import { BrowserNetwork } from './host/net-browser.ts';
import { openRoot } from './host/open-browser.ts';
import type { DiskOptions } from './host/open-browser.ts';
import type { ImageConfig } from './image/config.ts';
import type { Progress } from './image/registry.ts';
import { Machine } from './machine/machine.ts';
import { plainError, serveMachine } from './machine/remote.ts';

/** The first and only message to the worker itself. The machine is at the other end of the port. */
export interface BootMessage extends DiskOptions {
  port: MessagePort;
  memoryMB: number;
  maxCodeBytes?: number;
  reuseModules?: boolean;
  hostname: string;
  relay: string | null;
  loopback: boolean;
  init: string[] | 'auto' | null;
  env: Record<string, string>;
}
export type WorkerMessage =
  | { type: 'progress'; progress: Progress }
  | { type: 'log'; line: string }
  | { type: 'booted'; config: ImageConfig; init: string[] | null }
  | { type: 'failed'; error: { code: string | null; message: string } };

const say = (m: WorkerMessage): void => postMessage(m);

async function start(o: BootMessage): Promise<void> {
  const host = browserHost((line) => say({ type: 'log', line }));
  const disk = await openRoot(browserHost(), o, (progress) => say({ type: 'progress', progress }));
  const network = o.relay === null ? null : new BrowserNetwork(o.relay);
  const machine = await Machine.boot({ host, disk, keep: o.disk !== null, memoryMB: o.memoryMB, maxCodeBytes: o.maxCodeBytes, reuseModules: o.reuseModules, hostname: o.hostname, network, loopback: o.loopback, shares: [], init: o.init, env: o.env });
  serveMachine(o.port, machine);
  say({ type: 'booted', config: machine.config, init: machine.init });
}

addEventListener('message', ({ data }: MessageEvent<BootMessage>) => {
  start(data).catch((e: unknown) => say({ type: 'failed', error: plainError(e) }));
}, { once: true });
