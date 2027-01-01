/** Linux in Node. */
import { fileURLToPath } from 'node:url';
import type { BootOptions, ImageConfig, Linux, MachineSnapshot } from './api.ts';
import { MemoryFile, SparseDisk } from './fs/sparse-disk.ts';
import type { Disk } from './fs/sparse-disk.ts';
import { NodeFile } from './host/disk-node.ts';
import { claimDisk, createDisk, diskExists, imageSource, ImageStore, openDisk, temporaryDisk } from './host/images-node.ts';
import { hostUser, NodeFolder } from './host/folder-node.ts';
import { NodeNetwork } from './host/net-node.ts';
import { nodeHost } from './host/node.ts';
import { isDiskImage } from './image/kind.ts';
import { diskIn } from './image/convert.ts';
import { LinuxMachine } from './linux.ts';
import { checkMachine } from './machine/limits.ts';
import { Machine } from './machine/machine.ts';

export type { SparseDisk } from './fs/sparse-disk.ts';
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
  if (image instanceof Uint8Array && isDiskImage(image)) {
    const disk = diskIn(new MemoryFile(new Uint8Array(image)), true);
    if (disk) return disk;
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
  return start(options);
}

function diskTemplate(bytes: Uint8Array): Pick<MachineSnapshot, 'size' | 'clone'> {
  return { size: bytes.length, clone: (options = {}) => start(options, bytes) };
}

async function start(options: NodeBootOptions, snapshot?: Uint8Array): Promise<Linux> {
  const hostname = options.hostname ?? 'linux-ts';
  const memoryMB = options.memory ?? 512;
  checkMachine(hostname, memoryMB, options.jit?.maxCodeBytes);
  // Resolve host paths before claiming a disk or downloading an image.
  const shares = (options.mounts ?? []).map((m) => ({ guest: m.guest, folder: new NodeFolder(m.host, m.readOnly ?? false), owner: hostUser() }));
  let disk: Disk;
  if (snapshot) disk = throwaway(SparseDisk.open('base', new MemoryFile(snapshot), { readOnly: true }));
  else if (options.disk !== undefined) {
    const { path, release } = claimDisk(options.disk);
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
  const machine = await Machine.boot({
    host: nodeHost(options.onLog),
    disk,
    keep: options.disk !== undefined,
    memoryMB, maxCodeBytes: options.jit?.maxCodeBytes, reuseModules: options.jit?.reuseModules,
    hostname,
    network: network === false ? null : new NodeNetwork(),
    loopback: typeof network === 'object' && network.loopback === true,
    shares,
    init: options.init ?? null,
    env: options.env ?? {},
    // Node goes on as long as there is a timer.
    busy: (busy) => {
      if (busy) timer = setInterval(() => {}, 2 ** 30);
      else clearInterval(timer);
    },
  });
  const linux = new LinuxMachine(machine, options, diskTemplate);
  if (options.disk !== undefined) {
    const settle = (): void => machine.settle();
    // Flush the disk while the process still holds its claim.
    process.prependOnceListener('exit', settle);
    void linux.ended.then(() => process.removeListener('exit', settle));
  }
  return linux;
}
