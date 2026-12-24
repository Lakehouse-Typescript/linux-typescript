/** Images on the disk of this machine: where they are kept, and how they get there. */
import { createHash, randomBytes } from 'node:crypto';
import { createReadStream, mkdirSync, openSync, readdirSync, readFileSync, readSync, closeSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import { createGunzip, createZstdDecompress } from 'node:zlib';
import { LinuxError } from '../error.ts';
import { isSparseDisk, RawDisk, SparseDisk } from '../fs/sparse-disk.ts';
import type { BlockDevice } from '../fs/block.ts';
import { readArchive } from '../image/archive.ts';
import { configOf, DISK_SIZE, DiskBuilder, packDisk } from '../image/build.ts';
import { emptyConfig } from '../image/config.ts';
import type { ImageConfig } from '../image/config.ts';
import { isDiskImage } from '../image/kind.ts';
import { imageNameText, parseImageName, Registry } from '../image/registry.ts';
import type { ImagePlatform, Progress, Scratch } from '../image/registry.ts';
import { Errno } from '../kernel/errno.ts';
import { NodeFile } from './disk-node.ts';
import { nodeHost } from './node.ts';

const PIECE = 1 << 18;

/** A disk that somebody has to close. */
export type Disk = BlockDevice & { close(): void };

class FileScratch implements Scratch {
  private file: NodeFile | null = null;
  write(chunk: Uint8Array): void {
    this.file ??= NodeFile.temporary();
    this.file.write(this.file.size, chunk);
  }
  async *read(): AsyncIterable<Uint8Array> {
    const { file } = this;
    if (!file) return;
    for (let at = 0; at < file.size; at += PIECE) {
      const piece = new Uint8Array(Math.min(PIECE, file.size - at));
      file.read(at, piece);
      yield piece;
    }
  }
  clear(): void {
    this.file?.close();
    this.file = null;
  }
}

/** Names and passwords that `docker login` or a similar tool stored in the clear. */
function savedLogin(registry: string): { user: string; password: string } | null {
  try {
    const path = join(process.env['DOCKER_CONFIG'] ?? join(homedir(), '.docker'), 'config.json');
    const auths = (JSON.parse(readFileSync(path, 'utf8')) as { auths?: Record<string, { auth?: string }> }).auths ?? {};
    const entry = auths[registry] ?? (registry === 'docker.io' ? auths['https://index.docker.io/v1/'] : auths[`https://${registry}`]);
    if (!entry?.auth) return null;
    const text = Buffer.from(entry.auth, 'base64').toString();
    const colon = text.indexOf(':');
    return colon > 0 ? { user: text.slice(0, colon), password: text.slice(colon + 1) } : null;
  } catch {
    return null;
  }
}

export const nodePlatform: ImagePlatform = {
  fetch: (...args) => fetch(...args),
  hash() {
    const h = createHash('sha256');
    return { update: (b) => void h.update(b), digest: async () => h.digest('hex') };
  },
  decompress(kind, chunks) {
    const through = kind === 'gzip' ? createGunzip({ chunkSize: PIECE }) : createZstdDecompress({ chunkSize: PIECE });
    const source = Readable.from(chunks);
    source.on('error', (e) => through.destroy(e));
    return source.pipe(through);
  },
  scratch: () => new FileScratch(),
  login: savedLogin,
};

/** An image that is ready to be used. */
export interface StoredImage {
  /** What it was asked for as: a name like "alpine:latest", or the path of an archive. */
  name: string;
  digest: string;
  config: ImageConfig;
  /** Milliseconds since 1970. */
  created: number;
  /** Bytes that it takes here. */
  size: number;
}

export function defaultCacheDirectory(): string {
  const { env, platform } = process;
  if (env['LINUX_TS_CACHE']) return resolve(env['LINUX_TS_CACHE']);
  if (env['XDG_CACHE_HOME'] && isAbsolute(env['XDG_CACHE_HOME'])) return join(env['XDG_CACHE_HOME'], 'linux-ts');
  if (platform === 'darwin') return join(homedir(), 'Library', 'Caches', 'linux-ts');
  if (platform === 'win32' && env['LOCALAPPDATA']) return join(env['LOCALAPPDATA'], 'linux-ts');
  return join(homedir(), '.cache', 'linux-ts');
}

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');

export class ImageStore {
  readonly directory: string;

  constructor(directory = defaultCacheDirectory()) {
    this.directory = directory;
  }

  private diskPath(digest: string): string {
    return join(this.directory, 'disks', `${digest.replace(/^sha256:/, '')}.disk`);
  }
  private notePath(name: string): string {
    return join(this.directory, 'names', `${sha256(name)}.json`);
  }
  private read(path: string): StoredImage | null {
    try {
      const image = JSON.parse(readFileSync(path, 'utf8')) as StoredImage;
      return { ...image, size: statSync(this.diskPath(image.digest)).size };
    } catch {
      return null;
    }
  }
  /** Files appear with their whole content, whatever other processes do here. */
  private publish(path: string, content: string): void {
    const draft = `${path}.${randomBytes(6).toString('hex')}`;
    writeFileSync(draft, content);
    renameSync(draft, path);
  }

  list(): StoredImage[] {
    let files: string[];
    try {
      files = readdirSync(join(this.directory, 'names'));
    } catch {
      return [];
    }
    return files.filter((f) => f.endsWith('.json')).map((f) => this.read(join(this.directory, 'names', f))).filter((i) => i !== null).sort((a, b) => a.name.localeCompare(b.name));
  }
  /** The stored image with this name. */
  find(name: string): StoredImage | null {
    return this.read(this.notePath(name));
  }
  remove(name: string): boolean {
    const image = this.find(name);
    if (!image) return false;
    rmSync(this.notePath(name), { force: true });
    if (!this.list().some((i) => i.digest === image.digest)) rmSync(this.diskPath(image.digest), { force: true });
    return true;
  }
  /** The disk of a stored image. It is never written to. */
  open(image: StoredImage): SparseDisk {
    return SparseDisk.open('image', new NodeFile(this.diskPath(image.digest), 'r'), { readOnly: true });
  }

  private async build(name: string, digest: string, config: ImageConfig, layers: Layers, whiteouts: boolean): Promise<StoredImage> {
    const path = this.diskPath(digest);
    for (const d of ['names', 'disks']) mkdirSync(join(this.directory, d), { recursive: true });
    const draft = `${path}.${randomBytes(6).toString('hex')}`;
    try {
      const disk = await fill(new NodeFile(draft, 'w+'), config, layers, whiteouts);
      disk.close();
      renameSync(draft, path);
    } catch (e) {
      rmSync(draft, { force: true });
      throw e;
    }
    return this.note(name, digest, config);
  }
  private note(name: string, digest: string, config: ImageConfig): StoredImage {
    const old = this.find(name);
    if (old && old.digest !== digest) this.remove(name);
    this.publish(this.notePath(name), JSON.stringify({ name, digest, config, created: Date.now() }));
    return this.find(name)!;
  }

  /** Get the image from its registry, also when there is an older one here. */
  async pull(text: string, onProgress?: (p: Progress) => void): Promise<StoredImage> {
    const wanted = parseImageName(text);
    const name = imageNameText(wanted);
    const registry = new Registry(nodePlatform);
    const found = await registry.find(wanted);
    const same = this.list().find((i) => i.digest === found.digest);
    if (same) return this.note(name, found.digest, found.config);
    return this.build(name, found.digest, found.config, registry.layers(found, onProgress), true);
  }
  /** From here if possible, otherwise from the registry. */
  async get(text: string, onProgress?: (p: Progress) => void): Promise<StoredImage> {
    return this.find(imageNameText(parseImageName(text))) ?? this.pull(text, onProgress);
  }

  /** A tar archive: a plain root filesystem, or what `docker save` writes. It is unpacked again only when the file changes. */
  async fromArchive(path: string, onProgress?: (p: Progress) => void): Promise<StoredImage> {
    const real = realpathSync(path);
    const { size, mtimeMs } = statSync(real);
    const digest = `sha256:${sha256(JSON.stringify([real, size, mtimeMs]))}`;
    const have = this.find(real);
    if (have?.digest === digest) return have;
    const { config, layers, whiteouts } = await openArchive(real, onProgress);
    return this.build(real, digest, config, layers, whiteouts);
  }
}

type Layers = AsyncIterable<AsyncIterable<Uint8Array>>;

/** Make a disk with these files. */
async function fill(file: NodeFile, config: ImageConfig, layers: Layers, whiteouts: boolean): Promise<SparseDisk> {
  const disk = SparseDisk.create('the image', file, DISK_SIZE);
  const builder = new DiskBuilder(nodeHost(), disk);
  try {
    for await (const layer of layers) await builder.addLayer(layer, { whiteouts });
    builder.finish(config);
    return disk;
  } catch (e) {
    builder.abandon();
    file.close();
    throw e;
  }
}
async function openArchive(path: string, onProgress?: (p: Progress) => void): Promise<{ config: ImageConfig; layers: Layers; whiteouts: boolean }> {
  const { config, layers, whiteouts } = await readArchive(nodePlatform, () => createReadStream(path, { highWaterMark: PIECE }), onProgress);
  return { config: config ?? emptyConfig(), layers, whiteouts };
}
/** The disk for an archive that will not be needed again. */
export async function temporaryDisk(path: string, onProgress?: (p: Progress) => void): Promise<SparseDisk> {
  const { config, layers, whiteouts } = await openArchive(path, onProgress);
  return fill(NodeFile.temporary(), config, layers, whiteouts);
}

/** What an `image` option can mean. */
export type ImageSource = { kind: 'name'; name: string } | { kind: 'archive'; path: string } | { kind: 'disk'; path: string };

export function imageSource(text: string): ImageSource {
  const isPath = /^(\.{0,2}[/\\]|~|[A-Za-z]:[/\\])/.test(text) || text === '.' || text === '..';
  let info;
  try {
    info = statSync(text);
  } catch {
    if (isPath || /\.(tar|tgz|img|disk|ext4|tar\.\w+)$/.test(text)) throw new LinuxError('ENOENT', `${text}: no such file`);
    return { kind: 'name', name: text };
  }
  // A folder that happens to be called like an image does not matter.
  if (!info.isFile()) {
    if (isPath) throw new LinuxError('EISDIR', `${text} is no image but a directory`);
    return { kind: 'name', name: text };
  }
  const head = new Uint8Array(4096);
  const fd = openSync(text, 'r');
  readSync(fd, head, 0, head.length, 0);
  closeSync(fd);
  return { kind: isDiskImage(head) ? 'disk' : 'archive', path: text };
}

/** Open a disk image of either form. `onClose` is called when it is closed. */
export function openDisk(path: string, readOnly: boolean, onClose: (() => void) | null = null): Disk {
  const file = new NodeFile(path, readOnly ? 'r' : 'r+', onClose);
  const head = new Uint8Array(4096);
  file.read(0, head);
  return isSparseDisk(head) ? SparseDisk.open('vda', file, { readOnly }) : new RawDisk('vda', file, readOnly);
}

/** Is there something in this file? */
export function diskExists(path: string): boolean {
  try {
    return statSync(path).size > 0;
  } catch {
    return false;
  }
}

/** Make a disk image with the content of another disk. It appears under its name once it is complete. */
export async function createDisk(path: string, from: Disk, size?: number): Promise<void> {
  const draft = `${path}.${randomBytes(6).toString('hex')}`;
  let file: NodeFile;
  try {
    file = new NodeFile(draft, 'w+');
  } catch (e) {
    throw new LinuxError((e as NodeJS.ErrnoException).code ?? 'EIO', `cannot create ${path}: ${(e as Error).message}`, e);
  }
  try {
    if (size === undefined || size === from.size) {
      file.resize(from.size);
      for (const { offset, bytes } of contentOf(from)) file.write(offset, bytes);
      file.flush();
      file.close();
    } else {
      file.resize(Math.floor(size / 4096) * 4096);
      const disk = new RawDisk('the disk', file);
      const config = configOf(nodeHost(), from);
      const builder = new DiskBuilder(nodeHost(), disk);
      try {
        await builder.addLayer(async(packDisk(nodeHost(), from)), { whiteouts: false });
        builder.finish(config);
      } catch (e) {
        builder.abandon();
        throw e;
      }
      disk.close();
    }
    renameSync(draft, path);
  } catch (e) {
    file.close();
    rmSync(draft, { force: true });
    throw e instanceof Errno ? new LinuxError(e.name, `cannot write ${path}: ${e.name === 'ENOSPC' ? 'the disk is full' : e.name}`) : e;
  }
}
async function* async(chunks: Iterable<Uint8Array>): AsyncGenerator<Uint8Array> {
  yield* chunks;
}
function* contentOf(disk: Disk): Generator<{ offset: number; bytes: Uint8Array }> {
  if (disk instanceof SparseDisk) return yield* disk.stored();
  const room = Buffer.alloc(PIECE);
  const zeros = Buffer.alloc(PIECE);
  for (let offset = 0; offset < disk.size; offset += PIECE) {
    const bytes = room.subarray(0, Math.min(PIECE, disk.size - offset));
    disk.read(offset, bytes);
    if (!bytes.equals(zeros.subarray(0, bytes.length))) yield { offset, bytes };
  }
}

const claimed = new Set<string>();
/**
 * Two machines on one disk would destroy it, so there is a file next to it that
 * says who uses it. Returns how to give it back.
 */
export function claimDisk(path: string): () => void {
  const lock = `${path}.lock`;
  const refuse = (who: string): never => {
    throw new LinuxError('EBUSY', `${path} is used by ${who}`);
  };
  if (claimed.has(lock)) refuse('another machine in this process');
  for (let i = 0; ; i++) {
    try {
      writeFileSync(lock, `${process.pid}\n`, { flag: 'wx' });
      break;
    } catch (e) {
      const { code } = e as NodeJS.ErrnoException;
      if (code !== 'EEXIST' || i > 2) throw new LinuxError(code ?? 'EIO', `cannot use ${path}: ${(e as Error).message}`, e);
    }
    const pid = Number(readFileSync(lock, 'utf8'));
    if (pid !== process.pid && isAlive(pid)) refuse(`process ${pid} (see ${lock})`);
    // Left over from a process that ended without cleaning up.
    rmSync(lock, { force: true });
  }
  const release = (): void => {
    if (!claimed.delete(lock)) return;
    process.removeListener('exit', release);
    rmSync(lock, { force: true });
  };
  claimed.add(lock);
  process.once('exit', release);
  return release;
}
function isAlive(pid: number): boolean {
  if (!(pid > 0)) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
}
