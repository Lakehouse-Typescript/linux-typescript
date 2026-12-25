/** Path resolution, see path_resolution(7) and openat2(2). */
import { CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER } from '../kernel/cred.ts';
import {
  EACCES,
  EAGAIN,
  EINVAL,
  ELOOP,
  ENAMETOOLONG,
  ENOENT,
  ENOTDIR,
  EPERM,
  EROFS,
  EXDEV,
  fail,
} from '../kernel/errno.ts';
import type { Cred } from '../kernel/cred.ts';
import type { Task } from '../kernel/task.ts';
import type { ByteString } from '../lib/bytes.ts';
import { checkAcl } from './acl.ts';
import type { DentryNode } from './dentry.ts';
import { MS_NOEXEC, MS_NOSYMFOLLOW } from './mount.ts';
import type { MountNode } from './mount.ts';
import { isUnmapped } from './owner.ts';
import { FS_IMMUTABLE_FL, isDir, isLink, isReg, S_ISVTX } from './vfs.ts';
import type { Inode, Owner } from './vfs.ts';

export const MAY_EXEC = 1;
export const MAY_WRITE = 2;
export const MAY_READ = 4;

export const PATH_MAX = 4096;
/** Symbolic links followed in one lookup before it is called a loop. */
const MAX_LINKS = 40;

export const RESOLVE_NO_XDEV = 0x01;
export const RESOLVE_NO_MAGICLINKS = 0x02;
export const RESOLVE_NO_SYMLINKS = 0x04;
export const RESOLVE_BENEATH = 0x08;
export const RESOLVE_IN_ROOT = 0x10;
export const RESOLVE_CACHED = 0x20;

/** A place in the tree. Unlike PathRef it holds nothing, so it is only good until the next sleep. */
export interface Place {
  mount: MountNode;
  dentry: DentryNode;
}

export const samePlace = (a: Place, b: Place): boolean => a.dentry === b.dentry && a.mount === b.mount;

/** Do the file's mode bits, ACL or the caller's capabilities allow `mask`? `owner` is who owns it as seen by the caller. */
export function permitted(task: Task, inode: Inode, mask: number, owner: Owner = inode): boolean {
  return inode.permission(task, mask) ?? permittedFor(task.cred, inode, mask, owner);
}
export const permittedAt = (task: Task, { mount, dentry }: Place, mask: number): boolean => permitted(task, dentry.inode, mask, mount.ownerOf(dentry.inode));
/** The same for credentials that may differ from those of the running thread. */
export function permittedFor(cred: Cred, inode: Inode, mask: number, owner: Owner = inode): boolean {
  const { mode } = inode;
  if (mask & MAY_WRITE && isUnmapped(owner)) return false;
  let bits: number;
  if (cred.fsuid === owner.uid) {
    bits = (mode >>> 6) & 7;
  } else {
    const acl = mode & 0o070 ? checkAcl(cred, inode, mask, owner) : null;
    if (acl !== null) bits = acl ? 7 : 0;
    else bits = cred.inGroup(owner.gid) ? (mode >>> 3) & 7 : mode & 7;
  }
  if ((bits & mask) === mask) return true;
  if (isDir(mode)) {
    if (!(mask & MAY_WRITE) && cred.capableOver(CAP_DAC_READ_SEARCH, owner)) return true;
    return cred.capableOver(CAP_DAC_OVERRIDE, owner);
  }
  if (mask === MAY_READ && cred.capableOver(CAP_DAC_READ_SEARCH, owner)) return true;
  // Root still needs one execute bit to run a file.
  if (!(mask & MAY_EXEC) || (mode & 0o111) !== 0) return cred.capableOver(CAP_DAC_OVERRIDE, owner);
  return false;
}

/** Fail unless `mask` is allowed. */
export function demand(task: Task, place: Place, mask: number, may = permittedAt): void {
  const { inode } = place.dentry;
  // Pipes, sockets and devices store nothing in the filesystem.
  const stored = (mask & MAY_WRITE) !== 0 && (isReg(inode.mode) || isDir(inode.mode) || isLink(inode.mode));
  if (stored && place.mount.sb.readOnly) fail(EROFS);
  if (mask & MAY_WRITE && inode.attributes & FS_IMMUTABLE_FL) fail(EPERM);
  if (mask & MAY_EXEC && !isDir(inode.mode) && (place.mount.flags & MS_NOEXEC) !== 0) fail(EACCES);
  if (!may(task, place, mask)) fail(EACCES);
  if (stored && place.mount.readOnly) fail(EROFS);
}
/** The same for access(2) and chdir(2). Where somebody else decides, they get asked. */
export const demandAccess = (task: Task, place: Place, mask: number): void =>
  demand(task, place, mask, (t, p, m) => p.dentry.inode.mayAccess(t, m) ?? (m === 0 || permittedAt(t, p, m)));

/** The top mount on a directory. */
export function descend(place: Place): Place {
  let { mount, dentry } = place;
  while (dentry.covered > 0) {
    const next = mount.children.get(dentry);
    if (!next) break;
    mount = next;
    dentry = next.root;
  }
  return mount === place.mount && dentry === place.dentry ? place : { mount, dentry };
}

/** Out of a mount to the directory it covers. */
export function ascend(place: Place, top: Place): Place {
  let { mount, dentry } = place;
  while (dentry === mount.root && mount.parent && !(mount === top.mount && dentry === top.dentry)) {
    dentry = mount.mountpoint!;
    mount = mount.parent;
  }
  return { mount, dentry };
}

export interface WalkOptions {
  /** Follow a symbolic link in the last component. Default true. */
  follow?: boolean;
  /** Where relative paths start. Default is the working directory. */
  base?: Place;
  /** RESOLVE_* */
  resolve?: number;
  /** Do not go down into a mount on the last component (umount looks at what is there). */
  stayBelowMount?: boolean;
  /** Does not count as a use of the mounts on the way, see umount2(2) on MNT_EXPIRE. */
  unnoticed?: boolean;
  /** The last component is about to be made, so what is known about it may be too old. */
  creating?: boolean;
  /** Do not look up the last component yet: `findIn` does that. */
  later?: boolean;
}

/** Where a new or existing name lives: its directory, and what is there now. */
export interface Slot {
  dir: Place;
  /** Last component. '.', '..' and '/' are possible, see `special`. */
  name: ByteString;
  special: boolean;
  /** The path ended with a slash, so it has to be a directory. */
  mustBeDir: boolean;
  /** What is called that, before following links or mounts. */
  found: DentryNode | null;
}

/** Look up the name of a slot. */
export function findIn(slot: Slot, creating = false): DentryNode | null {
  if (slot.special) return slot.found;
  const { dentry } = slot.dir;
  if (slot.name.length > dentry.inode.sb.nameMax) fail(ENAMETOOLONG);
  return (slot.found = dentry.child(slot.name, creating));
}

class Walker {
  private readonly task: Task;
  private readonly options: WalkOptions;
  /** For open(O_CREAT). */
  opening = false;
  private readonly flags: number;
  private readonly unnoticed: boolean;
  private readonly top: Place;
  /** Began at `top`. */
  private readonly fromTop: boolean;
  private links = 0;
  at: Place;
  private readonly start: Place;

  constructor(task: Task, path: ByteString, options: WalkOptions) {
    this.task = task;
    this.options = options;
    this.flags = options.resolve ?? 0;
    this.unnoticed = options.unnoticed ?? false;
    const base = options.base ?? task.fs.cwd;
    const scoped = (this.flags & (RESOLVE_BENEATH | RESOLVE_IN_ROOT)) !== 0;
    this.top = scoped ? base : task.fs.root;
    this.start = base;
    this.fromTop = scoped || path.startsWith('/');
    if (path.startsWith('/')) {
      if (this.flags & RESOLVE_BENEATH) fail(EXDEV);
      this.at = this.top;
      if (this.flags & RESOLVE_NO_XDEV && this.at.mount !== base.mount) fail(EXDEV);
    } else {
      this.at = base;
    }
  }

  private up(): void {
    if (samePlace(this.at, this.top) && this.flags & RESOLVE_BENEATH) fail(EXDEV);
    let { mount, dentry } = this.at;
    while (dentry === mount.root && !samePlace({ mount, dentry }, this.top) && mount.parent) {
      if (this.flags & RESOLVE_NO_XDEV) fail(EXDEV);
      dentry = mount.mountpoint!;
      mount = mount.parent;
    }
    // At the top it stays there, but comes out on what is mounted over it.
    const stay = dentry === mount.root || samePlace({ mount, dentry }, this.top);
    this.enter({ mount, dentry: stay ? dentry : (dentry.parent ?? dentry) });
  }

  private enter(place: Place): void {
    const inside = descend(place);
    if (inside.mount !== place.mount && this.flags & RESOLVE_NO_XDEV) fail(EXDEV);
    if (inside.mount !== place.mount && !this.unnoticed) inside.mount.expiring = false;
    this.at = inside;
  }

  /** Names can only be found in directories that let us in. */
  private checkDir(): void {
    if (!isDir(this.at.dentry.inode.mode)) fail(ENOTDIR);
    if (!permittedAt(this.task, this.at, MAY_EXEC)) fail(EACCES);
  }

  /** Continue at the target of a link. Returns the slot of its last component when `last`. */
  private follow(link: DentryNode, last: boolean, wantSlot: boolean): Slot | null {
    const { inode } = link;
    if (++this.links > MAX_LINKS) fail(ELOOP);
    if (this.flags & RESOLVE_NO_SYMLINKS) fail(ELOOP);
    if (this.at.mount.flags & MS_NOSYMFOLLOW) fail(ELOOP);
    this.checkSticky(inode, last);
    const jump = inode.followLink(this.task) as Place | null;
    if (jump) {
      if (this.flags & (RESOLVE_NO_MAGICLINKS | RESOLVE_BENEATH | RESOLVE_IN_ROOT)) {
        fail(this.flags & RESOLVE_NO_MAGICLINKS ? ELOOP : EXDEV);
      }
      if (this.flags & RESOLVE_NO_XDEV && jump.mount !== this.at.mount) fail(EXDEV);
      this.at = jump;
      return null;
    }
    const target = inode.readlink();
    if (target === '') fail(ENOENT);
    this.task.touchAtime({ mount: this.at.mount, dentry: link });
    if (target.startsWith('/')) {
      if (this.flags & RESOLVE_BENEATH) fail(EXDEV);
      // A walk that did not begin at the root does not get there without leaving, even in the same mount.
      if (this.flags & RESOLVE_NO_XDEV && (!this.fromTop || this.top.mount !== this.at.mount)) fail(EXDEV);
      this.at = this.top;
    }
    return this.run(target, last && wantSlot);
  }

  /** /proc/sys/fs/protected_symlinks: links in sticky world-writable directories only work for their owner. */
  private checkSticky(link: Inode, last: boolean): void {
    if (!last || !this.task.kernel.settings.protectedSymlinks) return;
    const dir = this.at.dentry.inode;
    if ((dir.mode & (S_ISVTX | 0o002)) !== (S_ISVTX | 0o002)) return;
    if (link.uid === dir.uid || this.at.mount.ownerOf(link).uid === this.task.cred.fsuid) return;
    fail(EACCES);
  }

  /**
   * Walk a path string from the current place. With `wantSlot`, stop before the
   * last component and return its slot.
   */
  run(path: ByteString, wantSlot: boolean, followLast = true, stay = false): Slot | null {
    const parts = path.split('/').filter((p) => p !== '');
    const slash = path.endsWith('/');
    const last = parts.length - 1;
    if (parts.length === 0) {
      return wantSlot ? { dir: this.at, name: '/', special: true, mustBeDir: true, found: this.at.dentry } : null;
    }
    for (let i = 0; i <= last; i++) {
      const name = parts[i]!;
      const final = i === last;
      if (name === '.' || name === '..') {
        if (final && wantSlot) return { dir: this.at, name, special: true, mustBeDir: true, found: this.at.dentry };
        this.checkDir();
        if (name === '..') this.up();
        continue;
      }
      this.checkDir();
      const slot: Slot = { dir: this.at, name, special: false, mustBeDir: slash, found: null };
      if (final && wantSlot) {
        // No file can be made there, so nobody has to be asked.
        const pointless = this.opening && slash && this.at.dentry.inode.sb.remote;
        if (!this.options.later && !pointless) findIn(slot, this.options.creating);
        return slot;
      }
      const found = findIn(slot);
      if (!found) return fail(ENOENT);
      if (isLink(found.inode.mode)) {
        if (!final || followLast || slash) {
          this.follow(found, final, false);
          if ((!final || slash) && !isDir(this.at.dentry.inode.mode)) fail(ENOTDIR);
          continue;
        }
        this.at = { mount: this.at.mount, dentry: found };
        continue;
      }
      if ((!final || slash) && !isDir(found.inode.mode)) fail(ENOTDIR);
      if (final && stay) this.at = { mount: this.at.mount, dentry: found };
      else this.enter({ mount: this.at.mount, dentry: found });
    }
    return null;
  }

  /** Resolve the link that a slot names, for open(O_CREAT) through a dangling link. */
  followSlot(slot: Slot): Slot | null {
    this.at = slot.dir;
    return this.follow(slot.found!, true, true);
  }

  /** With RESOLVE_BENEATH or RESOLVE_IN_ROOT, make sure nobody moved us out. */
  verify(): void {
    if (!(this.flags & (RESOLVE_BENEATH | RESOLVE_IN_ROOT))) return;
    for (let p: Place = this.at; ; ) {
      if (samePlace(p, this.start)) return;
      const up = ascend(p, this.start);
      if (samePlace(up, this.start)) return;
      if (!up.dentry.parent) fail(EXDEV);
      p = { mount: up.mount, dentry: up.dentry.parent };
    }
  }
}

function checkPath(path: ByteString): void {
  if (path.length >= PATH_MAX) fail(ENAMETOOLONG);
  if (path === '') fail(ENOENT);
}

/** Find an existing file. */
export function walk(task: Task, path: ByteString, options: WalkOptions = {}): Place {
  checkPath(path);
  if ((options.resolve ?? 0) & RESOLVE_CACHED) fail(EAGAIN);
  const w = new Walker(task, path, options);
  w.run(path, false, options.follow ?? true, options.stayBelowMount);
  w.verify();
  return w.at;
}

/** Find the place of a name that may or may not exist. */
export function walkSlot(task: Task, path: ByteString, options: WalkOptions = {}): Slot {
  checkPath(path);
  const w = new Walker(task, path, options);
  return w.run(path, true)!;
}

/**
 * Like walkSlot, but goes on through symbolic links in the last component until
 * there is a name that is no link, or does not exist. Used by open(O_CREAT).
 */
export function walkCreate(task: Task, path: ByteString, options: WalkOptions = {}): Slot | Place {
  checkPath(path);
  const w = new Walker(task, path, options);
  w.opening = true;
  let slot = w.run(path, true)!;
  while (slot.found && !slot.special && isLink(slot.found.inode.mode) && options.follow !== false) {
    const next = w.followSlot(slot);
    if (!next) return w.at;
    slot = next;
  }
  return slot;
}

/** The directory part checks for adding or removing names. */
export function demandDirWrite(task: Task, dir: Place): void {
  if (dir.dentry.lost) fail(ENOENT);
  demand(task, dir, MAY_WRITE | MAY_EXEC);
}

/** Sticky directories: only the owner of the file or the directory may remove a name. */
export function mayRemove(task: Task, dir: Inode, victim: Inode, mount: MountNode | null = null): boolean {
  if (!(dir.mode & S_ISVTX) || !dir.sb.checksOwners) return true;
  const owner = mount ? mount.ownerOf(victim) : victim;
  const { fsuid } = task.cred;
  return owner.uid === fsuid || (mount ? mount.ownerOf(dir) : dir).uid === fsuid || task.capableOver(CAP_FOWNER, owner);
}

/** The text for a place as seen from `root`. Null when it cannot be reached from there. */
export function pathString(place: Place, root: Place): ByteString | null {
  let { mount, dentry } = place;
  const parts: ByteString[] = [];
  let guard = 0;
  while (!(mount === root.mount && dentry === root.dentry)) {
    if (guard++ > 100000) fail(EINVAL);
    if (dentry === mount.root) {
      if (!mount.parent) return parts.length === 0 && samePlace({ mount, dentry }, root) ? '/' : null;
      dentry = mount.mountpoint!;
      mount = mount.parent;
      continue;
    }
    parts.push(dentry.name);
    if (!dentry.parent) return null;
    dentry = dentry.parent;
  }
  return '/' + parts.reverse().join('/');
}
