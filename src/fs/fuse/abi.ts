/** Numbers and structures of the FUSE protocol, see fuse(4). Version 7.45. */
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { toBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { makeDev } from '../vfs.ts';

export const MAJOR = 7;
export const MINOR = 45;

export const OP = {
  LOOKUP: 1, FORGET: 2, GETATTR: 3, SETATTR: 4, READLINK: 5, SYMLINK: 6, MKNOD: 8, MKDIR: 9, UNLINK: 10, RMDIR: 11,
  RENAME: 12, LINK: 13, OPEN: 14, READ: 15, WRITE: 16, STATFS: 17, RELEASE: 18, FSYNC: 20, SETXATTR: 21, GETXATTR: 22,
  LISTXATTR: 23, REMOVEXATTR: 24, FLUSH: 25, INIT: 26, OPENDIR: 27, READDIR: 28, RELEASEDIR: 29, FSYNCDIR: 30,
  GETLK: 31, SETLK: 32, SETLKW: 33, ACCESS: 34, CREATE: 35, INTERRUPT: 36, DESTROY: 38, IOCTL: 39, POLL: 40,
  NOTIFY_REPLY: 41, BATCH_FORGET: 42, FALLOCATE: 43, READDIRPLUS: 44, RENAME2: 45, LSEEK: 46, COPY_FILE_RANGE: 47,
  TMPFILE: 51, STATX: 52, COPY_FILE_RANGE_64: 53,
} as const;

/** What both sides can agree on in INIT, as bit numbers. */
export const CAN = {
  ASYNC_READ: 0, POSIX_LOCKS: 1, ATOMIC_O_TRUNC: 3, EXPORT_SUPPORT: 4, BIG_WRITES: 5, DONT_MASK: 6, FLOCK_LOCKS: 10,
  AUTO_INVAL_DATA: 12, DO_READDIRPLUS: 13, READDIRPLUS_AUTO: 14, WRITEBACK_CACHE: 16, NO_OPEN_SUPPORT: 17,
  HANDLE_KILLPRIV: 19, POSIX_ACL: 20, ABORT_ERROR: 21, MAX_PAGES: 22, CACHE_SYMLINKS: 23, NO_OPENDIR_SUPPORT: 24,
  EXPLICIT_INVAL_DATA: 25, HANDLE_KILLPRIV_V2: 28, SETXATTR_EXT: 29, INIT_EXT: 30, CREATE_SUPP_GROUP: 34,
  DIRECT_IO_ALLOW_MMAP: 36, PASSTHROUGH: 37, ALLOW_IDMAP: 40, REQUEST_TIMEOUT: 42,
} as const;
/** Everything that is offered, in the two words of the request. */
export const OFFERED = 0x73fffffb;
/** Without groups of the caller, files behind files, and ID-mapped mounts. */
export const OFFERED_2 = 0x5fd & ~(0x4 | 0x20 | 0x100);

/** Flags in the answer to OPEN. */
export const FOPEN = {
  DIRECT_IO: 1, KEEP_CACHE: 2, NONSEEKABLE: 4, CACHE_DIR: 8, STREAM: 16, NOFLUSH: 32, PARALLEL_DIRECT_WRITES: 64, PASSTHROUGH: 128,
} as const;

/** Which fields of a SETATTR count. */
export const FATTR = {
  MODE: 1, UID: 2, GID: 4, SIZE: 8, ATIME: 0x10, MTIME: 0x20, FH: 0x40, ATIME_NOW: 0x80, MTIME_NOW: 0x100, LOCKOWNER: 0x200, CTIME: 0x400,
  KILL_SUIDGID: 0x800,
} as const;

export const GETATTR_FH = 1;
export const WRITE_CACHE = 1;
export const WRITE_LOCKOWNER = 2;
export const WRITE_KILL_SUIDGID = 4;
export const READ_LOCKOWNER = 2;
export const RELEASE_FLOCK_UNLOCK = 2;
export const FSYNC_DATA_ONLY = 1;
export const LK_FLOCK = 1;
export const IOCTL_DIR = 0x10;
export const IOCTL_RETRY = 4;
export const POLL_SCHEDULE_NOTIFY = 1;
export const EXPIRE_ONLY = 1;

export const NOTIFY = {
  POLL: 1, INVAL_INODE: 2, INVAL_ENTRY: 3, STORE: 4, RETRIEVE: 5, DELETE: 6, RESEND: 7, INC_EPOCH: 8, PRUNE: 9,
} as const;

export const IN_HEADER = 40;
export const OUT_HEADER = 16;
/** A read of the device has to have room for this, whatever the next request is. */
export const LEAST_READ = 8192;
export const ENTRY_SIZE = 128;
export const ATTR_SIZE = 104;
export const OPEN_SIZE = 16;

export const ROOT = 1n;

const SECOND = 1000000000n;

export interface Attributes {
  ino: number;
  size: number;
  blocks: number;
  atime: bigint;
  mtime: bigint;
  ctime: bigint;
  mode: number;
  nlink: number;
  uid: number;
  gid: number;
  rdev: number;
  blockSize: number;
}

/** What is known about a name. */
export interface Entry {
  node: bigint;
  generation: number;
  /** How long the name and the attributes stay good, in nanoseconds. */
  nameFor: number;
  attributesFor: number;
  attributes: Attributes;
}

const span = (seconds: bigint, ns: number): number => Math.min(Number(seconds) * 1e9 + Math.min(ns, 999999999), 2 ** 62);

function readAttributes(r: StructReader): Attributes {
  const ino = r.u64();
  const size = r.u64();
  const blocks = r.u64();
  const seconds = [r.big(), r.big(), r.big()].map((s) => BigInt.asIntN(64, s) * SECOND);
  const [atime, mtime, ctime] = seconds.map((s) => s + BigInt(r.u32())) as [bigint, bigint, bigint];
  const a = { ino, size, blocks, atime, mtime, ctime, mode: r.u32(), nlink: r.u32(), uid: r.u32(), gid: r.u32(), rdev: r.u32(), blockSize: r.u32() };
  r.skip(4);
  return a;
}

/** struct fuse_attr_out */
export function readAttrOut(r: StructReader): { attributesFor: number; attributes: Attributes } {
  const seconds = r.big();
  const ns = r.u32();
  r.skip(4);
  return { attributesFor: span(seconds, ns), attributes: readAttributes(r) };
}

/** struct fuse_statx_out */
export function readStatx(r: StructReader): { attributesFor: number; attributes: Attributes; born: bigint } {
  const seconds = r.big();
  const attributesFor = span(seconds, r.u32());
  r.skip(20 + 4);
  const blockSize = r.u32();
  r.skip(8);
  const [nlink, uid, gid] = [r.u32(), r.u32(), r.u32()];
  const mode = r.u16();
  r.skip(2);
  const [ino, size, blocks] = [r.u64(), r.u64(), r.u64()];
  r.skip(8);
  const time = (): bigint => {
    const t = r.big();
    const ns = r.u32();
    r.skip(4);
    return BigInt.asIntN(64, t) * SECOND + BigInt(ns);
  };
  const [atime, born, ctime, mtime] = [time(), time(), time(), time()];
  const rdev = makeDev(r.u32(), r.u32());
  return { attributesFor, attributes: { ino, size, blocks, atime, mtime, ctime, mode, nlink, uid, gid, rdev, blockSize }, born };
}
export const STATX_SIZE = 32 + 256;

/** struct fuse_entry_out */
export function readEntry(r: StructReader): Entry {
  const node = r.big();
  const generation = Number(r.big() & 0xffffffffn);
  const names = r.big();
  const attributes = r.big();
  const nameFor = span(names, r.u32());
  const attributesFor = span(attributes, r.u32());
  return { node, generation, nameFor, attributesFor, attributes: readAttributes(r) };
}

/** Fixed fields of `size` bytes, followed by strings that end with a zero each. */
export function withNames(size: number, fill: (w: StructWriter) => void, ...names: ByteString[]): Uint8Array {
  const w = new StructWriter(size + names.reduce((n, s) => n + s.length + 1, 0));
  fill(w);
  w.at(size);
  for (const s of names) w.raw(toBytes(s)).skip(1);
  return w.bytes;
}
export const NOTHING = new Uint8Array(0);
export const noFields = (): void => {};
