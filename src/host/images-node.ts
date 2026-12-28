/** Images on the disk of this machine: where they are kept, and how they get there. */
import { createHash, randomBytes } from 'node:crypto';
import { createReadStream, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, readlinkSync, readSync, closeSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve, sep } from 'node:path';
import { Readable } from 'node:stream';
import { createGunzip, createZstdDecompress } from 'node:zlib';
import { LinuxError } from '../error.ts';
import { RawDisk, SparseDisk } from '../fs/sparse-disk.ts';
import type { Disk } from '../fs/sparse-disk.ts';
import type { ImageConfig } from '../image/config.ts';
import { copyDisk, diskIn, fillDisk, openArchive } from '../image/convert.ts';
import type { ImageContent } from '../image/convert.ts';
import { isDiskImage } from '../image/kind.ts';
import { imageNameText, parseImageName, Registry } from '../image/registry.ts';
import type { ImagePlatform, Progress, Scratch } from '../image/registry.ts';
import { Errno } from '../kernel/errno.ts';
import { NodeFile } from './disk-node.ts';
import { nodeHost } from './node.ts';

const PIECE = 1 << 18;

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

  /** The file with the disk of an image. */
  pathOf(digest: string): string {
    return join(this.directory, 'disks', `${digest.replace(/^sha256:/, '')}.disk`);
  }
  private notePath(name: string): string {
    return join(this.directory, 'names', `${sha256(name)}.json`);
  }
  private read(path: string): StoredImage | null {
    try {
      const image = JSON.parse(readFileSync(path, 'utf8')) as StoredImage;
      return { ...image, size: statSync(this.pathOf(image.digest)).size };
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
    if (!this.list().some((i) => i.digest === image.digest)) rmSync(this.pathOf(image.digest), { force: true });
    return true;
  }
  /** The disk of a stored image. It is never written to. */
  open(image: StoredImage): SparseDisk {
    const file = new NodeFile(this.pathOf(image.digest), 'r');
    try {
      return SparseDisk.open('image', file, { readOnly: true });
    } catch (e) {
      file.close();
      throw e;
    }
  }

  private async build(name: string, digest: string, content: ImageContent): Promise<StoredImage> {
    const path = this.pathOf(digest);
    for (const d of ['names', 'disks']) mkdirSync(join(this.directory, d), { recursive: true });
    const draft = `${path}.${randomBytes(6).toString('hex')}`;
    try {
      (await fillDisk(nodeHost(), new NodeFile(draft, 'w+'), content)).close();
      renameSync(draft, path);
    } catch (e) {
      rmSync(draft, { force: true });
      throw e;
    }
    return this.note(name, digest, content.config);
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
    return this.build(name, found.digest, { config: found.config, layers: registry.layers(found, onProgress), whiteouts: true });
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
    return this.build(real, digest, await openTar(real, onProgress));
  }
}

const openTar = (path: string, onProgress?: (p: Progress) => void): Promise<ImageContent> =>
  openArchive(nodePlatform, () => createReadStream(path, { highWaterMark: PIECE }), onProgress);

/** The disk for an archive that will not be needed again. */
export async function temporaryDisk(path: string, onProgress?: (p: Progress) => void): Promise<Disk> {
  const content = await openTar(path, onProgress);
  return fillDisk(nodeHost(), NodeFile.temporary(), content);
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
  try {
    readSync(fd, head, 0, head.length, 0);
  } finally {
    closeSync(fd);
  }
  return { kind: isDiskImage(head) ? 'disk' : 'archive', path: text };
}

/** Open a disk image of either form. `onClose` is called when it is closed. */
export function openDisk(path: string, readOnly: boolean, onClose: (() => void) | null = null): Disk {
  const file = new NodeFile(path, readOnly ? 'r' : 'r+', onClose);
  try {
    const disk = diskIn(file, readOnly);
    if (disk) return disk;
    throw new LinuxError('IMAGE_DAMAGED', `${path} is no disk image`);
  } catch (e) {
    file.close();
    throw e;
  }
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
    file.resize(size === undefined ? from.size : Math.floor(size / 4096) * 4096);
    const disk = new RawDisk('the disk', file);
    await copyDisk(nodeHost(), from, disk);
    disk.close();
    renameSync(draft, path);
  } catch (e) {
    file.close();
    rmSync(draft, { force: true });
    throw e instanceof Errno ? new LinuxError(e.name, `cannot write ${path}: ${e.name === 'ENOSPC' ? 'the disk is full' : e.name}`) : e;
  }
}

/** Resolve the final link even when the disk it names still needs to be created. */
export function diskPath(input: string): string {
  let path = input;
  for (let i = 0; i <= 40; i++) {
    const dir = realpathSync.native(dirname(path));
    const file = join(dir, basename(path));
    if (!lstatSync(file, { throwIfNoEntry: false })?.isSymbolicLink()) return file;
    const target = readlinkSync(file);
    // Let the filesystem resolve any directory links before applying "..".
    path = isAbsolute(target) ? target : dir + sep + target;
  }
  throw new LinuxError('ELOOP', `too many symbolic links in ${input}`);
}

function lockOwner(lock: string): number | undefined {
  try {
    const pid = Number(readFileSync(lock, 'utf8'));
    // Another writer may still be putting its PID in the file. Allow a minute for that.
    if (!pid && Date.now() - statSync(lock).mtimeMs < 60_000) return NaN;
    return pid;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    return undefined;
  }
}

function createLock(lock: string): void {
  const fd = openSync(lock, 'wx');
  try {
    writeFileSync(fd, `${process.pid}\n`);
  } catch (e) {
    rmSync(lock, { force: true });
    throw e;
  } finally {
    closeSync(fd);
  }
}

function acquire(lock: string, path: string, recover = true): void {
  for (let i = 0; i < 4; i++) {
    try {
      createLock(lock);
      return;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
    }
    // An export can share a directory with unrelated lock files.
    if (!recover) break;
    const pid = lockOwner(lock);
    if (pid === undefined) continue;
    // A worker has our PID even though its in-memory claims are separate.
    if (!Number.isSafeInteger(pid) || pid < 0) break;
    if (isAlive(pid)) throw new LinuxError('EBUSY', `${path} is used by process ${pid} (see ${lock})`);

    // Two contenders can see the same stale PID. Only one may remove the lock.
    const guard = `${lock}.recover`;
    acquire(guard, path);
    try {
      if (lockOwner(lock) === pid) rmSync(lock, { force: true });
    } finally {
      rmSync(guard, { force: true });
    }
  }
  throw new LinuxError('EBUSY', `${path} is used by another machine (see ${lock})`);
}

const claimed = new Map<string, () => void>();
/**
 * Two machines on one disk would destroy it, so there is a file next to it that
 * says who uses it. Open the resolved path while holding the claim.
 */
export function claimDisk(input: string, { recover = true } = {}): { path: string; release(): void } {
  let path: string;
  try {
    path = diskPath(input);
    if (claimed.has(path)) throw new LinuxError('EBUSY', `${path} is used by another machine in this process`);
    const info = statSync(path, { bigint: true, throwIfNoEntry: false });
    // A hard link can be added after the first machine creates its disk.
    if (info && info.nlink > 1n) {
      for (const other of claimed.keys()) {
        const active = statSync(other, { bigint: true, throwIfNoEntry: false });
        if (active?.dev === info.dev && active.ino === info.ino) throw new LinuxError('EBUSY', `${path} is in use as ${other}`);
      }
    }
    acquire(`${path}.lock`, path, recover);
  } catch (e) {
    if (e instanceof LinuxError) throw e;
    throw new LinuxError((e as NodeJS.ErrnoException).code ?? 'EIO', `cannot use ${input}: ${(e as Error).message}`, e);
  }
  const release = (): void => {
    if (claimed.get(path) !== release) return;
    claimed.delete(path);
    process.removeListener('exit', release);
    rmSync(`${path}.lock`, { force: true });
  };
  claimed.set(path, release);
  process.once('exit', release);
  return { path, release };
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
