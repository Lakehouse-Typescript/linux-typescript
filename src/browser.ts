/** Linux in a browser. The machine runs in a worker, so the page stays responsive. */
import type { BootOptions, Linux } from './api.ts';
import { LinuxError } from './error.ts';
import { diskDirectory, fileNameOf } from './host/disk-browser.ts';
import type { DiskOptions } from './host/open-browser.ts';
import { LinuxMachine } from './linux.ts';
import { checkMachine } from './machine/limits.ts';
import { errorFrom, RemoteMachine } from './machine/remote.ts';
import type { BootMessage, WorkerMessage } from './worker.ts';

export * from './api.ts';
export { LinuxError } from './error.ts';

export interface BrowserBootOptions extends BootOptions {
  /**
   * Address of a `linux-ts web`, like "http://localhost:8080/SECRET/". It has
   * images by name and gives the machine a network.
   */
  server?: string | URL;
  /** A worker that runs `linux-typescript/worker`, for bundlers that need to make it themselves. */
  worker?: Worker;
}

function makeWorker(): Worker {
  // Some bundlers put the address of a file here.
  const elsewhere = /^https?:/.test(import.meta.url) && new URL(import.meta.url).origin !== location.origin;
  // And they look for exactly this expression.
  if (!elsewhere) return new Worker(new URL('./worker.js', import.meta.url), { type: 'module', name: 'linux' });
  // A worker has to come from the same site, but may import from another one.
  const code = new Blob([`import ${JSON.stringify(import.meta.url.replace(/[^/]*$/, 'worker.js'))};`], { type: 'text/javascript' });
  const url = URL.createObjectURL(code);
  const worker = new Worker(url, { type: 'module', name: 'linux' });
  worker.addEventListener('message', () => URL.revokeObjectURL(url), { once: true });
  return worker;
}

const isAddress = (image: string): boolean => /^([a-z]+:\/\/|blob:|data:|\.{0,2}\/)/i.test(image) || /\.(disk|img|ext4|tar|tgz|tar\.\w+)$/.test(image);
function imageOf(image: string | URL | Uint8Array | Blob): DiskOptions['image'] {
  if (image instanceof Blob) return image;
  if (image instanceof Uint8Array) return new Blob([image as Uint8Array<ArrayBuffer>]);
  if (image instanceof URL || isAddress(image)) return { url: new URL(image, document.baseURI).href };
  return { name: image };
}

/** Start a machine. */
export async function boot(options: BrowserBootOptions = {}): Promise<Linux> {
  const { hostname = 'linux-ts', network = true, onProgress, onLog } = options;
  if (options.mounts?.length) throw new LinuxError('ENOTSUP', 'a page has no directories that it could share');
  const memoryMB = options.memory ?? 512;
  checkMachine(hostname, memoryMB, options.jit?.maxCodeBytes);
  let server: string | null = null;
  if (options.server !== undefined) {
    const url = new URL(options.server, document.baseURI);
    server = url.href.endsWith('/') ? url.href : `${url.href}/`;
  }
  const { relay = server === null ? null : new URL('net', server).href, loopback = false } = typeof network === 'object' ? network : {};
  // Otherwise the browser may throw it away when it needs room.
  if (options.disk !== undefined) navigator.storage?.persist?.().catch(() => {});

  const worker = options.worker ?? makeWorker();
  const { port1, port2 } = new MessageChannel();
  const message: BootMessage = {
    image: imageOf(options.image ?? 'alpine'), server, disk: options.disk ?? null, diskSize: options.diskSize ?? null,
    port: port2, memoryMB, maxCodeBytes: options.jit?.maxCodeBytes, reuseModules: options.jit?.reuseModules, hostname, relay: network === false ? null : (relay?.replace(/^http/, 'ws') ?? null), loopback,
    init: options.init ?? null, env: options.env ?? {},
  };
  let machine: RemoteMachine | null = null;
  try {
    machine = await new Promise<RemoteMachine>((resolve, reject) => {
      worker.onmessage = ({ data }: MessageEvent<WorkerMessage>) => {
        switch (data.type) {
          case 'progress': return onProgress?.(data.progress);
          case 'log': return onLog?.(data.line);
          case 'failed': return reject(errorFrom(data.error));
          case 'booted': return resolve(new RemoteMachine(port1, data.config, data.init, () => worker.terminate()));
        }
      };
      worker.onerror = (e) => {
        const text = e.message || 'the worker cannot be loaded';
        if (machine) machine.over({ reason: 'panic', exitCode: 255, message: text });
        else reject(new LinuxError('PANIC', text));
      };
      worker.postMessage(message, [port2]);
    });
  } catch (e) {
    worker.terminate();
    throw e;
  }
  const linux = new LinuxMachine(machine, { env: options.env, hostname }, (bytes) => {
    const image = new Blob([bytes as Uint8Array<ArrayBuffer>]);
    return { size: image.size, clone: (options) => boot({ ...options, image }) };
  });
  if (options.disk !== undefined) {
    // There may be no other chance before the page is gone.
    const store = (): void => {
      if (document.visibilityState === 'hidden') machine.store();
    };
    document.addEventListener('visibilitychange', store);
    void linux.ended.then(() => document.removeEventListener('visibilitychange', store));
  }
  return linux;
}

export interface SavedDisk {
  name: string;
  /** Bytes that it takes. */
  size: number;
  modified: Date;
}
/** The disks that this site keeps, see the option `disk`. */
export const disks = {
  async list(): Promise<SavedDisk[]> {
    const directory = await diskDirectory();
    const out: SavedDisk[] = [];
    for await (const [file, handle] of directory as unknown as AsyncIterable<[string, FileSystemFileHandle]>) {
      if (!file.endsWith('.disk')) continue;
      const { size, lastModified } = await handle.getFile();
      out.push({ name: decodeURIComponent(file.slice(0, -5)), size, modified: new Date(lastModified) });
    }
    return out;
  },
  /** The disk as a file, for a download. `linux-ts run` and the option `image` understand it. */
  async read(name: string): Promise<Blob> {
    return (await (await diskDirectory()).getFileHandle(fileNameOf(name)).catch(missing(name))).getFile();
  },
  async remove(name: string): Promise<void> {
    await (await diskDirectory()).removeEntry(fileNameOf(name)).catch(missing(name));
  },
};
const missing = (name: string) => (e: DOMException): never => {
  if (e.name === 'NotFoundError') throw new LinuxError('ENOENT', `there is no disk "${name}"`);
  if (e.name === 'NoModificationAllowedError') throw new LinuxError('EBUSY', `the disk "${name}" is in use`);
  throw e;
};
