/** The directories that an overlay is made of, and what it notes down on their files. */
import type { ByteString } from '../../lib/bytes.ts';
import type { DentryNode } from '../dentry.ts';
import type { MountNode } from '../mount.ts';
import type { FileHandle, Inode } from '../vfs.ts';
import { S_IFCHR, S_IFMT } from '../vfs.ts';

export interface Layer {
  /** 0 is the upper layer, higher numbers lie further down. */
  readonly index: number;
  /** A mount of its own that nobody sees, so that the layer stays when others unmount it. */
  readonly mount: MountNode;
  readonly root: DentryNode;
  /** Number of its filesystem among those of the overlay, 0 for that of the upper layer. */
  readonly fs: number;
  /** st_dev of its files, where those of the overlay itself cannot be used. */
  readonly dev: number;
}

/** A file in a layer. */
export interface Part {
  readonly layer: Layer;
  readonly dentry: DentryNode;
}

// Names of the notes. They are extended attributes "trusted.overlay.NAME", or "user.overlay.NAME".
/** 'y': the directory hides those below it. 'x': it can have whiteouts that are regular files. */
export const OPAQUE = 'opaque';
export const WHITEOUT = 'whiteout';
/** Where the directory or the content was before it was moved. */
export const REDIRECT = 'redirect';
/** The lower file that this is a copy of. */
export const ORIGIN = 'origin';
/** The directory has files with an origin. */
export const IMPURE = 'impure';
/** The content is still in a lower layer. */
export const METACOPY = 'metacopy';
/** Hard links of an indexed file, relative to those in the upper layer. */
export const NLINK = 'nlink';
/** Immutable and append-only files: the upper layer has to be able to change them. */
export const PROTATTR = 'protattr';
export const UUID = 'uuid';

/** The usual form of a whiteout: a character device with the number 0:0. */
export const isWhiteoutDevice = (inode: Inode): boolean => (inode.mode & S_IFMT) === S_IFCHR && inode.rdev === 0;

const MAGIC = 0xfb;
const FROM_UPPER = 4;

/** The name of a file in the notes: a mark, its length, whether it is in the upper layer, its filesystem and its handle there. */
export function encodeId(inode: Inode, upper: boolean): Uint8Array | null {
  const { uuid } = inode.sb;
  const handle = inode.handle();
  if (!uuid || !handle) return null;
  const out = new Uint8Array(21 + handle.bytes.length);
  out.set([0, MAGIC, out.length, upper ? FROM_UPPER : 0, handle.type]);
  out.set(uuid, 5);
  out.set(handle.bytes, 21);
  return out;
}

export function decodeId(note: Uint8Array): { uuid: Uint8Array; handle: FileHandle; upper: boolean } | null {
  if (note.length < 22 || note[0] !== 0 || note[1] !== MAGIC || note[2] !== note.length) return null;
  // Flag 1 would mean that the numbers in it have the other byte order.
  if (note[3]! & ~FROM_UPPER) return null;
  return { uuid: note.subarray(5, 21), handle: { type: note[4]!, bytes: note.slice(21) }, upper: (note[3]! & FROM_UPPER) !== 0 };
}

export const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/** Path of a file in its layer, for messages. */
export function pathIn(root: DentryNode, d: DentryNode): ByteString {
  let path = '';
  for (let at: DentryNode | null = d; at && at !== root; at = at.parent) path = `/${at.name}${path}`;
  return path === '' ? '/' : path;
}
