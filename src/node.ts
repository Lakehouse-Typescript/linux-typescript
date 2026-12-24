/** Linux in Node. */
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { BootOptions, ImageConfig, Linux } from './api.ts';
import { LinuxError } from './error.ts';
import { SparseDisk } from './fs/sparse-disk.ts';
import { NodeFile } from './host/disk-node.ts';
import { claimDisk, createDisk, diskExists, imageSource, ImageStore, openDisk, temporaryDisk } from './host/images-node.ts';
import type { Disk } from './host/images-node.ts';
import { hostUser, NodeFolder } from './host/folder-node.ts';
import { NodeNetwork } from './host/net-node.ts';
import { nodeHost } from './host/node.ts';
import { LinuxMachine } from './linux.ts';
import { Machine } from './machine/machine.ts';

export * from './api.ts';
export { LinuxError } from './error.ts';
export { defaultCacheDirectory, ImageStore } from './host/images-node.ts';
export type { StoredImage } from './host/images-node.ts';

export interface NodeBootOptions extends Omit<BootOptions, 'init'> {
  /** As a function, it can look at what the image says first. */
  init?: BootOptions['init'] | ((config: ImageConfig) => string[] | 'auto' | null);
  /** Where images are kept. Default: the cache of `linux-ts`. */
  images?: ImageStore;
}

/** Changes go to a file without a name, which is gone when this process ends. */
const throwaway = (base: Disk): Disk => SparseDisk.create('vda', NodeFile.temporary(), base.size, { base, volatile: true, chunk: 16384 });

async function openImage(options: NodeBootOptions): Promise<Disk> {
  const store = options.images ?? new ImageStore();
  const { onProgress } = options;
  let { image = 'alpine' } = options;
  if (typeof image === 'string' && /^(https?|file):\/\//.test(image)) image = new URL(image);
  if (image instanceof URL && image.protocol === 'file:') image = fileURLToPath(image);
  if (typeof image === 'string') {
    const source = imageSource(image);
    if (source.kind === 'disk') return openDisk(source.path, true);
    return store.open(source.kind === 'archive' ? await store.fromArchive(source.path, onProgress) : await store.get(source.name, onProgress));
  }
  const saved = await NodeFile.save(image);
  try {
    return imageSource(saved.path).kind === 'disk' ? openDisk(saved.path, true) : await temporaryDisk(saved.path, onProgress);
  } finally {
    saved.remove();
  }
}

/** Start a machine. */
export async function boot(options: NodeBootOptions = {}): Promise<Linux> {
  const hostname = options.hostname ?? 'linux-ts';
  if (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/.test(hostname)) throw new LinuxError('EINVAL', `"${hostname}" is no name for a machine`);
  let disk: Disk;
  if (options.disk !== undefined) {
    const path = resolve(options.disk);
    const release = claimDisk(path);
    try {
      if (!diskExists(path)) {
        const image = await openImage(options);
        try {
          await createDisk(path, image, options.diskSize);
        } finally {
          image.close();
        }
      }
      disk = openDisk(path, false, release);
    } catch (e) {
      release();
      throw e;
    }
  } else {
    disk = throwaway(await openImage(options));
  }
  const network = options.network ?? true;
  let timer: ReturnType<typeof setInterval> | undefined;
  const machine = new Machine({
    host: nodeHost(options.onLog),
    disk,
    keep: options.disk !== undefined,
    memoryMB: options.memory ?? 512,
    hostname,
    network: network === false ? null : new NodeNetwork(),
    loopback: typeof network === 'object' && network.loopback === true,
    shares: (options.mounts ?? []).map((m) => ({ guest: m.guest, readOnly: m.readOnly ?? false, folder: new NodeFolder(m.host), owner: hostUser() })),
    init: options.init ?? null,
    env: options.env ?? {},
    // Node goes on as long as there is a timer.
    busy: (busy) => {
      if (busy) timer = setInterval(() => {}, 2 ** 30);
      else clearInterval(timer);
    },
  });
  await machine.boot();
  const linux = new LinuxMachine(machine, options);
  if (options.disk !== undefined) {
    const settle = (): void => machine.settle();
    process.once('exit', settle);
    void linux.ended.then(() => process.removeListener('exit', settle));
  }
  return linux;
}
