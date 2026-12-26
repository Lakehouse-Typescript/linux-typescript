/** Makes disks from images, archives and other disks, wherever they are stored. */
import type { BlockDevice } from '../fs/block.ts';
import { isSparseDisk, RawDisk, SparseDisk } from '../fs/sparse-disk.ts';
import type { Disk, DiskFile } from '../fs/sparse-disk.ts';
import type { Host } from '../kernel/kernel.ts';
import { readArchive } from './archive.ts';
import { configOf, DISK_SIZE, DiskBuilder, packDisk } from './build.ts';
import { emptyConfig } from './config.ts';
import type { ImageConfig } from './config.ts';
import { isDiskImage } from './kind.ts';
import type { ImagePlatform, Progress } from './registry.ts';

export interface ImageContent {
  config: ImageConfig;
  /** Tar archives, from the lowest to the highest. */
  layers: AsyncIterable<AsyncIterable<Uint8Array>>;
  /** Names like ".wh.x" delete something from the layers below. */
  whiteouts: boolean;
}

export async function openArchive(platform: ImagePlatform, open: () => AsyncIterable<Uint8Array>, onProgress?: (p: Progress) => void): Promise<ImageContent> {
  const { config, layers, whiteouts } = await readArchive(platform, open, onProgress);
  return { config: config ?? emptyConfig(), layers, whiteouts };
}

/** Make a disk with these files in an empty file, which is closed if that fails. */
export async function fillDisk(host: Host, file: DiskFile, { config, layers, whiteouts }: ImageContent): Promise<SparseDisk> {
  let builder: DiskBuilder | undefined;
  try {
    const disk = SparseDisk.create('the image', file, DISK_SIZE);
    builder = new DiskBuilder(host, disk);
    for await (const layer of layers) await builder.addLayer(layer, { whiteouts });
    builder.finish(config);
    return disk;
  } catch (e) {
    builder?.abandon();
    file.close();
    throw e;
  }
}

/** Put the content of one disk on another one, which is empty and may have another size. */
export async function copyDisk(host: Host, from: BlockDevice, to: BlockDevice): Promise<void> {
  if (from.size === to.size) {
    for (const { offset, bytes } of contentOf(from)) to.write(offset, bytes);
    to.flush();
    return;
  }
  const builder = new DiskBuilder(host, to);
  try {
    await builder.addLayer(pieces(packDisk(host, from)), { whiteouts: false });
    builder.finish(configOf(host, from));
  } catch (e) {
    builder.abandon();
    throw e;
  }
}
async function* pieces(chunks: Iterable<Uint8Array>): AsyncGenerator<Uint8Array> {
  yield* chunks;
}
function* contentOf(disk: BlockDevice): Generator<{ offset: number; bytes: Uint8Array }> {
  if (disk instanceof SparseDisk) {
    // Replay the overlay last, including explicit zeroes that hide base chunks.
    if (disk.base) {
      for (const { offset, bytes } of contentOf(disk.base)) {
        if (offset < disk.size) yield { offset, bytes: bytes.subarray(0, disk.size - offset) };
      }
    }
    return yield* disk.stored(!!disk.base);
  }
  const room = new Uint8Array(1 << 18);
  const words = new Uint32Array(room.buffer);
  for (let offset = 0; offset < disk.size; offset += room.length) {
    const bytes = room.subarray(0, Math.min(room.length, disk.size - offset));
    room.fill(0, bytes.length);
    disk.read(offset, bytes);
    for (let i = 0; i < words.length; i++) {
      if (words[i] === 0) continue;
      yield { offset, bytes };
      break;
    }
  }
}

/** The disk in a file, in either form. Null when there is something else in it. */
export function diskIn(file: DiskFile, readOnly: boolean): Disk | null {
  const head = new Uint8Array(4096);
  file.read(0, head);
  if (!isDiskImage(head)) return null;
  return isSparseDisk(head) ? SparseDisk.open('vda', file, { readOnly }) : new RawDisk('vda', file, readOnly);
}
