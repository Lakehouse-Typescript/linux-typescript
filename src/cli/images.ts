import { cliName } from '../cli-name.ts';
import { copyFileSync, createWriteStream } from 'node:fs';
import { SparseDisk } from '../fs/sparse-disk.ts';
import { NodeFile } from '../host/disk-node.ts';
import { imageSource, ImageStore, openDisk } from '../host/images-node.ts';
import { nodeHost } from '../host/node.ts';
import { packDisk } from '../image/build.ts';
import { copyDisk } from '../image/convert.ts';
import { imageNameText, parseImageName } from '../image/registry.ts';
import { LinuxError } from '../error.ts';
import { Options, UsageError } from './options.ts';
import type { OptionSpec } from './options.ts';
import { progressLine, write } from './terminal.ts';

export const PULL_OPTIONS: OptionSpec[] = [{ name: 'quiet', short: 'q', help: 'no progress' }];
export const EXPORT_OPTIONS: OptionSpec[] = [{ name: 'output', short: 'o', value: 'FILE', help: 'where the archive goes (default: standard output). With a name like x.disk it is a disk image, for pages and for "run"' }];

export async function pull(args: string[]): Promise<number> {
  const o = new Options(PULL_OPTIONS, args);
  if (o.rest.length === 0) throw new UsageError(`which image? Try: ${cliName} pull alpine`);
  const store = new ImageStore();
  for (const name of o.rest) {
    const before = store.find(imageNameText(parseImageName(name)))?.digest;
    const line = progressLine(name, o.has('quiet'));
    const image = await store.pull(name, line.update).finally(line.end);
    process.stdout.write(`${image.name}  ${image.digest}${image.digest === before ? '  (up to date)' : ''}\n`);
  }
  return 0;
}

const age = (since: number): string => {
  const minutes = Math.floor((Date.now() - since) / 60000);
  for (const [n, unit] of [[1440, 'day'], [60, 'hour'], [1, 'minute']] as const) {
    const count = Math.floor(minutes / n);
    if (count > 0) return `${count} ${unit}${count > 1 ? 's' : ''} ago`;
  }
  return 'just now';
};

export async function images(args: string[]): Promise<number> {
  new Options([], args);
  const store = new ImageStore();
  const rows = store.list().map((i) => [i.name, i.digest.replace(/^sha256:/, '').slice(0, 12), `${(i.size / 2 ** 20).toFixed(1)} MB`, age(i.created)]);
  if (rows.length === 0) {
    process.stderr.write(`No images yet. Get one with: ${cliName} pull alpine\n`);
    return 0;
  }
  rows.unshift(['IMAGE', 'DIGEST', 'SIZE', 'FETCHED']);
  const widths = rows[0]!.map((_, i) => Math.max(...rows.map((r) => r[i]!.length)));
  for (const r of rows) process.stdout.write(`${r.map((c, i) => c.padEnd(widths[i]!)).join('  ').trimEnd()}\n`);
  return 0;
}

export async function remove(args: string[]): Promise<number> {
  const o = new Options([], args);
  if (o.rest.length === 0) throw new UsageError('which image?');
  const store = new ImageStore();
  let code = 0;
  for (const name of o.rest) {
    // Archives are known by their path.
    const known = store.find(name) ? name : store.list().find((i) => i.digest === name || (name.length >= 6 && i.digest.startsWith(`sha256:${name}`)))?.name;
    if (store.remove(known ?? imageNameText(parseImageName(name)))) process.stdout.write(`${known ?? imageNameText(parseImageName(name))} removed\n`);
    else {
      process.stderr.write(`${cliName}: ${name} is not here\n`);
      code = 1;
    }
  }
  return code;
}

/** Write a disk in the form that only takes as much room as its content. */
export async function exportDisk(from: { digest: string } | { path: string }, store: ImageStore, target: string): Promise<void> {
  const path = 'path' in from ? from.path : store.pathOf(from.digest);
  const disk = openDisk(path, true);
  try {
    if (disk instanceof SparseDisk) return copyFileSync(path, target);
    const copy = SparseDisk.create('the disk', new NodeFile(target, 'w+'), disk.size);
    try {
      await copyDisk(nodeHost(), disk, copy);
    } finally {
      copy.close();
    }
  } finally {
    disk.close();
  }
}

/** All files of an image or a disk, as a tar archive, or the disk itself. */
export async function exportFiles(args: string[]): Promise<number> {
  const o = new Options(EXPORT_OPTIONS, args);
  const [name] = o.rest;
  if (name === undefined || o.rest.length > 1) throw new UsageError(`which image? Try: ${cliName} export alpine -o alpine.tar`);
  const target = o.get('output');
  if (target === undefined && process.stdout.isTTY) throw new UsageError('an archive is not for the terminal, use -o FILE');
  const store = new ImageStore();
  const source = imageSource(name);
  if (target !== undefined && /\.disk$/.test(target)) {
    await exportDisk(source.kind === 'disk' ? source : source.kind === 'archive' ? await store.fromArchive(source.path) : await store.get(source.name), store, target);
    return 0;
  }
  const disk = source.kind === 'disk' ? openDisk(source.path, true) : store.open(source.kind === 'archive' ? await store.fromArchive(source.path) : await store.get(source.name));
  const out = target === undefined ? process.stdout : createWriteStream(target);
  let failure: Error | null = null;
  out.on('error', (e) => (failure = e));
  try {
    for (const piece of packDisk(nodeHost(), disk)) {
      if (failure) break;
      await write(out, piece.slice());
    }
    await new Promise<void>((done) => (failure || target === undefined ? out.write('', () => done()) : out.end(() => done())));
  } finally {
    disk.close();
  }
  if (failure) throw new LinuxError('EIO', `cannot write ${target ?? 'the archive'}: ${(failure as Error).message}`);
  return 0;
}
