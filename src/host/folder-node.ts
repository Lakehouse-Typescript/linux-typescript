/** A directory of the machine that runs Node, for src/fs/hostfs.ts. */
import {
  chmodSync, closeSync, constants, fdatasyncSync, fstatSync, ftruncateSync, lchownSync, linkSync, lstatSync, lutimesSync, mkdirSync, openSync, readdirSync, readlinkSync, readSync, realpathSync, renameSync, rmdirSync,
  statfsSync, symlinkSync, unlinkSync, writeSync,
} from 'node:fs';
import type { BigIntStats } from 'node:fs';
import { join, sep } from 'node:path';
import { LinuxError } from '../error.ts';
import type { HostFolder, HostHandle, HostStat } from '../fs/hostfs.ts';
import { EINVAL, EIO, ENOENT, ENOTDIR, EROFS, Errno, errnoNumber, fail } from '../kernel/errno.ts';

const WINDOWS = process.platform === 'win32';
/** Not everywhere, but where it exists it is a second lock on the door. */
const NO_FOLLOW = constants.O_NOFOLLOW ?? 0;
/** A pipe of the host must not make everything wait. */
const NO_WAIT = constants.O_NONBLOCK ?? 0;

/** The kernel understands its own errors only. */
function attempt<T>(fn: () => T): T {
  try {
    return fn();
  } catch (e) {
    const { code } = e as NodeJS.ErrnoException;
    if (code === undefined) throw e;
    throw new Errno(errnoNumber(code) || EIO);
  }
}

function convert(s: BigIntStats): HostStat {
  return {
    key: `${s.dev}:${s.ino}`, ino: Number(BigInt.asUintN(52, s.ino)), mode: Number(s.mode), uid: Number(s.uid), gid: Number(s.gid), nlink: Number(s.nlink), size: Number(s.size),
    // Windows does not say.
    blocks: Number(s.blocks ?? 0n) || Math.ceil(Number(s.size) / 512), atime: s.atimeNs, mtime: s.mtimeNs, ctime: s.ctimeNs, btime: s.birthtimeNs,
  };
}

class Handle implements HostHandle {
  readonly writable: boolean;
  private readonly fd: number;
  constructor(fd: number, writable: boolean) {
    this.fd = fd;
    this.writable = writable;
  }
  read(at: number, dst: Uint8Array): void {
    let done = 0;
    while (done < dst.length) {
      const n = attempt(() => readSync(this.fd, dst, done, dst.length - done, at + done));
      if (n === 0) {
        dst.fill(0, done);
        return;
      }
      done += n;
    }
  }
  write(at: number, src: Uint8Array): void {
    if (!this.writable) fail(EROFS);
    let done = 0;
    while (done < src.length) done += attempt(() => writeSync(this.fd, src, done, src.length - done, at + done));
  }
  resize(size: number): void {
    if (!this.writable) fail(EROFS);
    attempt(() => ftruncateSync(this.fd, size));
  }
  stat(): HostStat {
    return attempt(() => convert(fstatSync(this.fd, { bigint: true })));
  }
  flush(): void {
    attempt(() => fdatasyncSync(this.fd));
  }
  close(): void {
    closeSync(this.fd);
  }
}

export const hostUser = (): { uid: number; gid: number } => ({ uid: process.getuid?.() ?? 0, gid: process.getgid?.() ?? 0 });

export class NodeFolder implements HostFolder {
  readonly readOnly: boolean;
  private readonly top: string;
  readonly privileged = !WINDOWS && process.getuid?.() === 0;

  constructor(path: string, readOnly: boolean) {
    this.readOnly = readOnly;
    try {
      this.top = realpathSync(path);
    } catch (e) {
      throw new LinuxError((e as NodeJS.ErrnoException).code ?? 'EIO', `cannot share ${path}: ${(e as NodeJS.ErrnoException).code === 'ENOENT' ? 'no such file or directory' : (e as Error).message}`, e);
    }
  }
  private at(path: string[]): string {
    for (const name of path) {
      if (name === '' || name === '.' || name === '..' || name.includes('/') || name.includes(sep) || name.includes('\0')) fail(EINVAL);
      if (WINDOWS && /[<>:"|?*\\]|[. ]$/.test(name)) fail(EINVAL);
    }
    return path.length === 0 ? this.top : join(this.top, ...path);
  }

  private checkWritable(): void {
    if (this.readOnly) fail(EROFS);
  }

  lstat(path: string[]): HostStat | null {
    try {
      return convert(lstatSync(this.at(path), { bigint: true }));
    } catch (e) {
      const code = e instanceof Errno ? e.errno : errnoNumber((e as NodeJS.ErrnoException).code ?? '');
      if (code === ENOENT || code === ENOTDIR || code === EINVAL) return null;
      throw e instanceof Errno ? e : new Errno(code || EIO);
    }
  }
  list(path: string[]): string[] {
    return attempt(() => readdirSync(this.at(path)));
  }
  readlink(path: string[]): string {
    const target = attempt(() => readlinkSync(this.at(path)));
    return WINDOWS ? target.replaceAll('\\', '/') : target;
  }
  open(path: string[], writable: boolean): HostHandle {
    if (writable) this.checkWritable();
    return new Handle(attempt(() => openSync(this.at(path), (writable ? constants.O_RDWR : constants.O_RDONLY) | NO_FOLLOW | NO_WAIT)), writable);
  }
  create(path: string[], mode: number): HostHandle {
    this.checkWritable();
    const at = this.at(path);
    const fd = attempt(() => openSync(at, constants.O_RDWR | constants.O_CREAT | constants.O_EXCL | NO_FOLLOW, mode));
    // The umask of this process has nothing to do with it.
    if (!WINDOWS) attempt(() => chmodSync(at, mode));
    return new Handle(fd, true);
  }
  mkdir(path: string[], mode: number): void {
    this.checkWritable();
    const at = this.at(path);
    attempt(() => mkdirSync(at, { mode }));
    if (!WINDOWS) attempt(() => chmodSync(at, mode));
  }
  symlink(path: string[], target: string): void {
    this.checkWritable();
    attempt(() => symlinkSync(target, this.at(path)));
  }
  link(from: string[], to: string[]): void {
    this.checkWritable();
    attempt(() => linkSync(this.at(from), this.at(to)));
  }
  unlink(path: string[]): void {
    this.checkWritable();
    attempt(() => unlinkSync(this.at(path)));
  }
  rmdir(path: string[]): void {
    this.checkWritable();
    attempt(() => rmdirSync(this.at(path)));
  }
  rename(from: string[], to: string[]): void {
    this.checkWritable();
    attempt(() => renameSync(this.at(from), this.at(to)));
  }
  chmod(path: string[], mode: number): void {
    this.checkWritable();
    if (!WINDOWS) attempt(() => chmodSync(this.at(path), mode));
  }
  chown(path: string[], uid: number, gid: number): void {
    this.checkWritable();
    attempt(() => lchownSync(this.at(path), uid, gid));
  }
  utimes(path: string[], atime: bigint, mtime: bigint): void {
    this.checkWritable();
    attempt(() => lutimesSync(this.at(path), Number(atime) / 1e9, Number(mtime) / 1e9));
  }
  statfs(): { blockSize: number; blocks: number; free: number; available: number; files: number; filesFree: number } {
    const s = attempt(() => statfsSync(this.top));
    return { blockSize: s.bsize, blocks: s.blocks, free: s.bfree, available: s.bavail, files: s.files, filesFree: s.ffree };
  }
}
