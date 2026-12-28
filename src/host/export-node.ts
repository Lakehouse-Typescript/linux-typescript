/** Publish a disk or tar archive only once all its bytes have been written. */
import { accessSync, chmodSync, constants, copyFileSync, createWriteStream, mkdtempSync, renameSync, rmSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { kernelError, LinuxError } from '../error.ts';
import { SparseDisk } from '../fs/sparse-disk.ts';
import type { Disk } from '../fs/sparse-disk.ts';
import { packDisk } from '../image/build.ts';
import { copyDisk } from '../image/convert.ts';
import { Errno } from '../kernel/errno.ts';
import { NodeFile } from './disk-node.ts';
import { claimDisk, diskPath, openDisk } from './images-node.ts';
import { nodeHost } from './node.ts';

export function checkExportTarget(input: string, target: string): void {
  const output = statSync(target, { bigint: true, throwIfNoEntry: false });
  if (!output) return;
  const source = statSync(input, { bigint: true });
  if (source.dev === output.dev && source.ino === output.ino) {
    throw new LinuxError('EINVAL', `${input} and ${target} are the same file`);
  }
}

async function publish(target: string, write: (path: string) => Promise<void>): Promise<void> {
  const current = statSync(target, { throwIfNoEntry: false });
  // Pipes and devices must receive the bytes directly, including through /dev/stdout.
  if (current && !current.isFile()) return write(target);
  const path = diskPath(target);
  if (current) accessSync(path, constants.W_OK);
  const dir = mkdtempSync(join(dirname(path), '.linux-export-'));
  const draft = join(dir, 'output');
  try {
    await write(draft);
    if (current) chmodSync(draft, current.mode & 0o777);
    // A boot can start while the export is in progress. Hold the claim across the rename.
    const { release } = claimDisk(path, { recover: false });
    try {
      renameSync(draft, path);
    } finally {
      release();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function compact(disk: Disk, input: string, path: string): Promise<void> {
  if (disk instanceof SparseDisk) return copyFileSync(input, path);
  const file = new NodeFile(path, 'w+');
  try {
    const copy = SparseDisk.create('the disk', file, disk.size);
    await copyDisk(nodeHost(), disk, copy);
  } finally {
    file.close();
  }
}

function* archive(disk: Disk): Generator<Uint8Array> {
  // packDisk reuses its buffers while the output stream can still be writing.
  for (const piece of packDisk(nodeHost(), disk)) yield piece.slice();
}

export async function exportImage(input: string, target: string | undefined, format: 'disk' | 'tar'): Promise<void> {
  if (target !== undefined) checkExportTarget(input, target);
  const disk = openDisk(input, true);
  try {
    if (target === undefined) await pipeline(archive(disk), process.stdout, { end: false });
    else await publish(target, (path) => format === 'disk' ? compact(disk, input, path) : pipeline(archive(disk), createWriteStream(path)));
  } catch (e) {
    const what = `cannot export to ${target ?? 'standard output'}`;
    if (e instanceof LinuxError) throw e;
    if (e instanceof Errno) throw kernelError(e.errno, what);
    throw new LinuxError('EIO', `${what}: ${(e as Error).message}`, e);
  } finally {
    disk.close();
  }
}
