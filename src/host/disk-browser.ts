/** Storage in a browser: files on a server, files that the user picked, and the private files of the site. For use in a worker. */
import { LinuxError } from '../error.ts';
import { MemoryFile } from '../fs/sparse-disk.ts';
import type { DiskFile } from '../fs/sparse-disk.ts';
import type { Progress } from '../image/registry.ts';
import { EIO, ENOSPC, EROFS, Errno, fail } from '../kernel/errno.ts';
import { chunksOf } from './browser.ts';

// What only workers have.
interface FileSystemSyncAccessHandle {
  read(to: AllowSharedBufferSource, options: { at: number }): number;
  write(from: AllowSharedBufferSource, options: { at: number }): number;
  flush(): void;
  close(): void;
  getSize(): number;
}
interface WorkerFileHandle extends FileSystemFileHandle {
  createSyncAccessHandle(): Promise<FileSystemSyncAccessHandle>;
}
declare class FileReaderSync {
  readAsArrayBuffer(blob: Blob): ArrayBuffer;
}

const CHUNK = 1 << 19;
/** Chunks that are kept in memory. The kernel has a cache of its own above this one. */
const KEEP = 64;
/** Files up to this size are fetched as a whole, which is faster than asking for many parts. */
const SMALL = 24 * 2 ** 20;

/** Reads parts of something, and remembers the last ones. */
abstract class ChunkedFile implements DiskFile {
  readonly size: number;
  private readonly chunks = new Map<number, Uint8Array>();
  constructor(size: number) {
    this.size = size;
  }
  protected abstract fetch(from: number, to: number): Uint8Array;
  read(at: number, dst: Uint8Array): void {
    for (let done = 0; done < dst.length; ) {
      const nr = Math.floor((at + done) / CHUNK);
      const within = at + done - nr * CHUNK;
      const part = this.chunk(nr).subarray(within, within + dst.length - done);
      dst.set(part, done);
      const n = Math.min(CHUNK - within, dst.length - done);
      dst.fill(0, done + part.length, done + n);
      done += n;
    }
  }
  private chunk(nr: number): Uint8Array {
    const have = this.chunks.get(nr);
    // The map is in the order of use.
    if (have) this.chunks.delete(nr);
    const from = nr * CHUNK;
    const chunk = have ?? (from >= this.size ? new Uint8Array(0) : this.fetch(from, Math.min(from + CHUNK, this.size)));
    this.chunks.set(nr, chunk);
    if (this.chunks.size > KEEP) this.chunks.delete(this.chunks.keys().next().value!);
    return chunk;
  }
  write(): void {
    fail(EROFS);
  }
  flush(): void {}
  close(): void {
    this.chunks.clear();
  }
}

/** Fetches parts of a file from a server when they are needed. */
class RemoteFile extends ChunkedFile {
  private readonly url: string;
  private readonly tag: string | null;
  constructor(url: string, size: number, tag: string | null) {
    super(size);
    this.url = url;
    this.tag = tag;
  }
  protected fetch(from: number, to: number): Uint8Array {
    for (let i = 0; i < 4; i++) {
      // The kernel wants its answer at once, and only this kind of request gives one.
      const r = new XMLHttpRequest();
      r.open('GET', this.url, false);
      r.responseType = 'arraybuffer';
      r.setRequestHeader('Range', `bytes=${from}-${to - 1}`);
      try {
        r.send();
      } catch {
        continue;
      }
      if (r.status >= 500) continue;
      // Parts of two different versions do not fit together.
      if (r.status !== 206 || (this.tag !== null && r.getResponseHeader('etag') !== this.tag)) break;
      const bytes = new Uint8Array(r.response as ArrayBuffer);
      if (bytes.length === to - from) return bytes;
    }
    throw new Errno(EIO);
  }
}

/** Open a file on a server. Large ones are read bit by bit if the server can do that. */
export async function openUrl(url: string, onProgress: (p: Progress) => void = () => {}): Promise<DiskFile> {
  const problem = (why: string, cause?: unknown): LinuxError => new LinuxError('NETWORK', `cannot fetch ${url}: ${why}`, cause);
  const get = async (init?: RequestInit): Promise<Response> => {
    const r = await fetch(url, init).catch((e: Error) => {
      throw problem(e.message, e);
    });
    if (!r.ok) throw problem(`the server answers with ${r.status}`);
    return r;
  };
  let r = await get({ headers: { Range: 'bytes=0-4095' } });
  if (r.status === 206) {
    // Another site may hide the first header from us.
    const size = Number(/\/(\d+)$/.exec(r.headers.get('content-range') ?? '')?.[1] ?? (await get({ method: 'HEAD' })).headers.get('content-length') ?? 0);
    await r.body?.cancel();
    if (size > SMALL) return new RemoteFile(url, size, r.headers.get('etag'));
    r = await get();
  }
  const total = Number(r.headers.get('content-length') ?? 0);
  const file = new MemoryFile();
  if (r.body) {
    for await (const chunk of chunksOf(r.body)) {
      file.write(file.size, chunk);
      // A compressed answer is longer than announced.
      onProgress({ phase: 'download', done: file.size, total: Math.max(total, file.size) });
    }
  }
  return file;
}

/** A file that the user picked, or anything else that is a Blob. */
export class BlobFile extends ChunkedFile {
  private readonly blob: Blob;
  private readonly reader = new FileReaderSync();
  constructor(blob: Blob) {
    super(blob.size);
    this.blob = blob;
  }
  protected fetch(from: number, to: number): Uint8Array {
    try {
      return new Uint8Array(this.reader.readAsArrayBuffer(this.blob.slice(from, to)));
    } catch {
      throw new Errno(EIO);
    }
  }
}

/** Where disks are kept in the private files of the site. */
export async function diskDirectory(): Promise<FileSystemDirectoryHandle> {
  const { storage } = navigator;
  // Not there on pages that came over plain HTTP from another computer.
  if (!storage?.getDirectory) throw new LinuxError('ENOTSUP', 'this page has no storage for disks, it needs HTTPS or localhost');
  return (await storage.getDirectory()).getDirectoryHandle('linux-ts', { create: true });
}
export const fileNameOf = (disk: string): string => `${encodeURIComponent(disk)}.disk`;

/** A private file of the site. Only one tab at a time can have it open. */
export class SiteFile implements DiskFile {
  size: number;
  private readonly handle: FileSystemSyncAccessHandle;
  private constructor(handle: FileSystemSyncAccessHandle) {
    this.handle = handle;
    this.size = handle.getSize();
  }
  static async open(directory: FileSystemDirectoryHandle, name: string): Promise<SiteFile> {
    const file = (await directory.getFileHandle(fileNameOf(name), { create: true })) as WorkerFileHandle;
    for (let i = 0; ; i++) {
      try {
        return new SiteFile(await file.createSyncAccessHandle());
      } catch (e) {
        if ((e as DOMException).name !== 'NoModificationAllowedError') throw e;
        // After a reload the machine of the old page needs a moment to go away.
        if (i === 20) throw new LinuxError('EBUSY', `the disk "${name}" is used by another machine`, e);
        await new Promise((done) => setTimeout(done, 100));
      }
    }
  }
  read(at: number, dst: Uint8Array): void {
    const n = this.attempt(() => this.handle.read(dst, { at }));
    if (n < dst.length) dst.fill(0, n);
  }
  write(at: number, src: Uint8Array): void {
    const n = this.attempt(() => this.handle.write(src, { at }));
    if (n < src.length) throw new Errno(ENOSPC);
    this.size = Math.max(this.size, at + src.length);
  }
  flush(): void {
    this.attempt(() => this.handle.flush());
  }
  close(): void {
    this.handle.close();
  }
  private attempt<T>(fn: () => T): T {
    try {
      return fn();
    } catch (e) {
      throw new Errno((e as DOMException).name === 'QuotaExceededError' ? ENOSPC : EIO);
    }
  }
}
