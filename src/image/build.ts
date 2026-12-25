/** Turns container images and archives into disks that the machine can start from. */
import type { BlockDevice } from '../fs/block.ts';
import { formatExt4 } from '../fs/ext4/index.ts';
import { readPages, writePages } from '../fs/regular.ts';
import { S_IFDIR, S_IFREG } from '../fs/vfs.ts';
import type { Inode, SuperBlock } from '../fs/vfs.ts';
import { createKernel } from '../kernel/boot.ts';
import { Errno } from '../kernel/errno.ts';
import { KernelBuf } from '../kernel/iobuf.ts';
import type { Host, Kernel } from '../kernel/kernel.ts';
import type { Task } from '../kernel/task.ts';
import { encodeText, fromBytes, decodeText, toBytes } from '../lib/bytes.ts';
import { CONFIG_ATTRIBUTE } from './config.ts';
import type { ImageConfig } from './config.ts';
import { packTree } from './pack.ts';
import { TarReader, TarUnpacker } from './tar.ts';

/** Attributes that are larger do not fit into one block of the filesystem. */
const MAX_ATTRIBUTE = 3500;
/** Where a larger config is, in a directory that only root looks into. */
const [CONFIG_DIRECTORY, CONFIG_FILE] = ['lost+found', 'linux-ts.config'];

/** Size of a new disk. It only takes as much room as its content. */
export const DISK_SIZE = 16 * 2 ** 30;

/** The filesystem of a disk, with just enough of a kernel around it. */
function openFileSystem(host: Host, disk: BlockDevice, readOnly: boolean): [Kernel, SuperBlock] {
  const kernel = createKernel({ host, memoryMB: 96, interpretOnly: true });
  const type = kernel.filesystems.types.get('ext4')!;
  const sb = type.mount({ task: null as unknown as Task, typeName: 'ext4', source: disk.name, readOnly, options: '', settings: null, blockDevice: () => disk });
  kernel.filesystems.adopt(sb);
  return [kernel, sb];
}

/**
 * Fills an empty disk with an ext4 filesystem and the layers of an image. This
 * uses the filesystem code of the kernel, without any program.
 */
export class DiskBuilder {
  private readonly kernel: Kernel;
  private readonly sb: SuperBlock;
  private readonly disk: BlockDevice;

  constructor(host: Host, disk: BlockDevice, label = '') {
    this.disk = disk;
    formatExt4(disk, { label: label.slice(0, 16), reservedPercent: 0 });
    [this.kernel, this.sb] = openFileSystem(host, disk, false);
  }
  get root(): Inode {
    return this.sb.root;
  }

  /** Put an uncompressed tar archive on top of what is there. */
  async addLayer(chunks: AsyncIterable<Uint8Array>, options: { whiteouts: boolean }): Promise<number> {
    const unpacker = new TarUnpacker(this.root, options);
    const reader = new TarReader(unpacker);
    try {
      for await (const chunk of chunks) reader.write(chunk);
      reader.end();
      unpacker.finish();
    } catch (e) {
      throw e instanceof Errno ? new Error(`cannot write ${this.disk.name}: ${e.name}`) : e;
    }
    return unpacker.count;
  }

  finish(config: ImageConfig | null): void {
    const { kernel, sb } = this;
    if (config) {
      const text = toBytes(encodeText(JSON.stringify(config)));
      if (text.length <= MAX_ATTRIBUTE) sb.root.setXattr(CONFIG_ATTRIBUTE, text, 0);
      else {
        const own = { uid: 0, gid: 0 };
        const dir = sb.root.lookup(CONFIG_DIRECTORY) ?? sb.root.create(CONFIG_DIRECTORY, S_IFDIR | 0o700, own, 0);
        const file = dir.create(CONFIG_FILE, S_IFREG | 0o600, own, 0);
        const buf = new KernelBuf(text);
        for (let at = 0; buf.left > 0; ) at += writePages(file, buf, at);
        file.setXattr(CONFIG_ATTRIBUTE, new Uint8Array(0), 0);
      }
    }
    kernel.filesystems.writeOut(sb);
    sb.shutdown();
    kernel.halt();
    this.disk.flush();
  }
  /** Give up. The disk is of no use. */
  abandon(): void {
    this.kernel.halt();
  }
}

export function readConfig(root: Inode): ImageConfig | null {
  try {
    return JSON.parse(decodeText(fromBytes(root.listXattr().includes(CONFIG_ATTRIBUTE) ? root.getXattr(CONFIG_ATTRIBUTE) : configFile(root)))) as ImageConfig;
  } catch {
    return null;
  }
}
function configFile(root: Inode): Uint8Array {
  const file = root.lookup(CONFIG_DIRECTORY)!.lookup(CONFIG_FILE)!;
  const text = new Uint8Array(file.size);
  const buf = new KernelBuf(text);
  for (let at = 0; at < text.length; ) {
    const n = readPages(file, buf, at);
    if (n <= 0) break;
    at += n;
  }
  return text;
}

/** What is on a disk, as a tar archive. The pieces are only valid until the next one. */
export function* packDisk(host: Host, disk: BlockDevice): Generator<Uint8Array, void> {
  const [kernel, sb] = openFileSystem(host, disk, true);
  try {
    yield* packTree(sb.root);
  } finally {
    sb.shutdown();
    kernel.halt();
  }
}
/** The config that is stored on a disk. */
export function configOf(host: Host, disk: BlockDevice): ImageConfig | null {
  const [kernel, sb] = openFileSystem(host, disk, true);
  try {
    return readConfig(sb.root);
  } finally {
    sb.shutdown();
    kernel.halt();
  }
}
