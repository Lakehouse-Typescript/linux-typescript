/** Finds the disk to start from, in a worker of a browser. */
import { LinuxError } from '../error.ts';
import { MemoryFile, SparseDisk } from '../fs/sparse-disk.ts';
import type { DiskFile } from '../fs/sparse-disk.ts';
import { DISK_SIZE } from '../image/build.ts';
import { copyDisk, diskIn, fillDisk, openArchive } from '../image/convert.ts';
import type { Disk } from '../image/convert.ts';
import { parseImageName, Registry } from '../image/registry.ts';
import type { Progress } from '../image/registry.ts';
import type { Host } from '../kernel/kernel.ts';
import { errorFrom } from '../machine/remote.ts';
import { browserPlatform, chunksOf } from './browser.ts';
import { BlobFile, diskDirectory, fileNameOf, openUrl, SiteFile } from './disk-browser.ts';

export interface DiskOptions {
  image: { name: string } | { url: string } | Blob;
  /** Address of a server that has images, or null. Ends with a slash. */
  server: string | null;
  disk: string | null;
  diskSize: number | null;
}

/** What a server says while it gets an image, one JSON document per line. */
export type ServerAnswer = { progress: Progress } | { disk: string } | { error: { code: string | null; message: string } };

async function fromServer(server: string, name: string, onProgress: (p: Progress) => void): Promise<string> {
  const url = new URL(`images/${encodeURIComponent(name)}`, server);
  const r = await fetch(url).catch((e: Error) => {
    throw new LinuxError('NETWORK', `cannot reach ${server}: ${e.message}`, e);
  });
  if (!r.ok || !r.body) throw new LinuxError('NETWORK', `cannot get images from ${server}: the server answers with ${r.status}`);
  const decoder = new TextDecoder();
  let text = '';
  for await (const chunk of chunksOf(r.body)) {
    const lines = (text + decoder.decode(chunk, { stream: true })).split('\n');
    text = lines.pop()!;
    for (const line of lines) {
      const m = JSON.parse(line) as ServerAnswer;
      if ('progress' in m) onProgress(m.progress);
      else if ('error' in m) throw errorFrom(m.error);
      else return new URL(m.disk, server).href;
    }
  }
  throw new LinuxError('NETWORK', `${server} went away while it was getting ${name}`);
}

async function* piecesOf(file: DiskFile): AsyncGenerator<Uint8Array> {
  for (let at = 0; at < file.size; at += 1 << 18) {
    const piece = new Uint8Array(Math.min(1 << 18, file.size - at));
    file.read(at, piece);
    yield piece;
  }
}

async function openImage(host: Host, { image, server }: DiskOptions, onProgress: (p: Progress) => void): Promise<Disk> {
  let file: DiskFile;
  if (image instanceof Blob) file = new BlobFile(image);
  else if ('url' in image) file = await openUrl(image.url, onProgress);
  else if (server !== null) file = await openUrl(await fromServer(server, image.name, onProgress), onProgress);
  else {
    const wanted = parseImageName(image.name);
    if (wanted.registry === 'docker.io') {
      throw new LinuxError('NETWORK', `Docker Hub does not talk to web pages. Give the address of "linux-ts web" as "server", or put the output of "linux-ts export -o ${wanted.repository.replace(/.*\//, '')}.disk ${image.name}" on your site and use its address as "image"`);
    }
    const registry = new Registry(browserPlatform);
    const found = await registry.find(wanted);
    return fillDisk(host, new MemoryFile(), { config: found.config, layers: registry.layers(found, onProgress), whiteouts: true });
  }
  return diskIn(file, true) ?? fillDisk(host, new MemoryFile(), await openArchive(browserPlatform, () => piecesOf(file), onProgress));
}

/** Everything that a machine writes goes to the disk that this returns. */
export async function openRoot(host: Host, options: DiskOptions, onProgress: (p: Progress) => void): Promise<Disk> {
  const { disk: name, diskSize } = options;
  if (name === null) {
    const base = await openImage(host, options, onProgress);
    return SparseDisk.create('vda', new MemoryFile(), base.size, { base, volatile: true, chunk: 16384 });
  }
  const directory = await diskDirectory();
  // Says that a disk is not complete yet.
  const draft = `${fileNameOf(name)}.new`;
  const exists = (path: string): Promise<boolean> => directory.getFileHandle(path).then(() => true, () => false);
  const isDraft = await exists(draft);
  const isNew = isDraft || !(await exists(fileNameOf(name)));
  const file = await SiteFile.open(directory, name);
  try {
    if (!isNew) {
      const disk = diskIn(file, false);
      if (disk) return disk;
      throw new LinuxError('IMAGE_DAMAGED', `"${name}" is no disk`);
    }
    if (!isDraft) await directory.getFileHandle(draft, { create: true });
    const image = await openImage(host, options, onProgress);
    try {
      const size = diskSize === null ? image.size : Math.floor(diskSize / 4096) * 4096;
      const disk = SparseDisk.create('vda', file, size || DISK_SIZE);
      await copyDisk(host, image, disk);
      await directory.removeEntry(draft);
      return disk;
    } finally {
      image.close();
    }
  } catch (e) {
    file.close();
    if (isNew) {
      await directory.removeEntry(fileNameOf(name)).catch(() => {});
      await directory.removeEntry(draft).catch(() => {});
    }
    throw e;
  }
}
