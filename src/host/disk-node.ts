/** Files on the disk of the machine that runs this, as storage. */
import { closeSync, fdatasyncSync, fstatSync, ftruncateSync, mkdtempSync, openSync, readSync, rmSync, unlinkSync, writeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LinuxError } from '../error.ts';
import type { DiskFile } from '../fs/sparse-disk.ts';
import { EIO, ENOSPC, Errno } from '../kernel/errno.ts';

export class NodeFile implements DiskFile {
  readonly path: string;
  size: number;
  private readonly fd: number;
  private readonly onClose: (() => void) | null;
  private open = true;

  /** 'r' reads, 'r+' changes an existing file, 'w+' starts an empty one. */
  constructor(path: string, mode: 'r' | 'r+' | 'w+', onClose: (() => void) | null = null) {
    this.path = path;
    this.fd = openSync(path, mode);
    this.size = fstatSync(this.fd).size;
    this.onClose = onClose;
  }
  /** A file without a name that is gone when the process ends. */
  static temporary(): NodeFile {
    const dir = mkdtempSync(join(tmpdir(), 'linux-ts-'));
    const path = join(dir, 'disk');
    const remove = (): void => rmSync(dir, { recursive: true, force: true });
    const file = new NodeFile(path, 'w+', remove);
    try {
      unlinkSync(path);
      remove();
    } catch {
      // Windows keeps files that are open.
      process.once('exit', () => {
        file.close();
        remove();
      });
    }
    return file;
  }
  /** A file with this content and a name. Whoever asks for it has to remove it. */
  static async save(content: Uint8Array | Blob | URL): Promise<{ path: string; remove(): void }> {
    let chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
    if (content instanceof URL) {
      const r = await fetch(content).catch((e: Error) => {
        throw new LinuxError('NETWORK', `cannot fetch ${content.href}: ${(e.cause as Error | undefined)?.message ?? e.message}`, e);
      });
      if (!r.ok || !r.body) throw new LinuxError('NETWORK', `cannot fetch ${content.href}: the server answers with ${r.status}`);
      chunks = r.body as unknown as AsyncIterable<Uint8Array>;
    } else chunks = content instanceof Uint8Array ? [content] : (content.stream() as unknown as AsyncIterable<Uint8Array>);
    const dir = mkdtempSync(join(tmpdir(), 'linux-ts-'));
    const remove = (): void => rmSync(dir, { recursive: true, force: true });
    try {
      const path = join(dir, 'content');
      const file = new NodeFile(path, 'w+');
      try {
        for await (const chunk of chunks) file.write(file.size, chunk);
      } finally {
        file.close();
      }
      return { path, remove };
    } catch (e) {
      remove();
      throw e;
    }
  }

  read(at: number, dst: Uint8Array): void {
    let done = 0;
    while (done < dst.length) {
      const n = this.attempt(() => readSync(this.fd, dst, done, dst.length - done, at + done));
      if (n === 0) {
        dst.fill(0, done);
        return;
      }
      done += n;
    }
  }
  write(at: number, src: Uint8Array): void {
    let done = 0;
    while (done < src.length) done += this.attempt(() => writeSync(this.fd, src, done, src.length - done, at + done));
    this.size = Math.max(this.size, at + src.length);
  }
  flush(): void {
    this.attempt(() => fdatasyncSync(this.fd));
  }
  resize(size: number): void {
    ftruncateSync(this.fd, size);
    this.size = size;
  }
  close(): void {
    if (!this.open) return;
    this.open = false;
    try {
      closeSync(this.fd);
    } finally {
      this.onClose?.();
    }
  }
  /** The kernel understands its own errors only. */
  private attempt<T>(fn: () => T): T {
    try {
      return fn();
    } catch (e) {
      throw new Errno((e as NodeJS.ErrnoException).code === 'ENOSPC' ? ENOSPC : EIO);
    }
  }
}
