/** The file system calls behind their numbers: what open, rename, chmod and friends do. */
import { PAGE_SIZE } from '../cpu/layout.ts';
import {
  CAP_CHOWN,
  CAP_DAC_READ_SEARCH,
  CAP_FOWNER,
  CAP_FSETID,
  CAP_LINUX_IMMUTABLE,
  CAP_MKNOD,
  CAP_SETFCAP,
  CAP_SYS_ADMIN,
} from '../kernel/cred.ts';
import {
  EACCES,
  EADDRINUSE,
  EBUSY,
  EEXIST,
  EFBIG,
  EINVAL,
  EISDIR,
  ELOOP,
  ENODATA,
  ENOENT,
  ENOTDIR,
  ENOTEMPTY,
  ENXIO,
  EOPNOTSUPP,
  EOVERFLOW,
  EPERM,
  EROFS,
  Errno,
  ETXTBSY,
  EXDEV,
  fail,
} from '../kernel/errno.ts';
import type { Kernel } from '../kernel/kernel.ts';
import { FS_EXECUTE, FS_READ_FILE, FS_TRUNCATE } from '../kernel/landlock.ts';
import { RLIMIT_FSIZE } from '../kernel/limits.ts';
import { SIGXFSZ } from '../kernel/signals.ts';
import type { Task } from '../kernel/task.ts';
import { after, isBlocking, settle } from '../kernel/wait.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import type { ByteString } from '../lib/bytes.ts';
import { FILE_CAPS, showFileCaps, storeFileCaps } from './filecaps.ts';
import { isUnmapped } from './owner.ts';
import { ACL_ACCESS, ACL_DEFAULT, aclMode, chmodAcl, forgetAcl, formatAcl, inheritAcl, isMinimal, parseAcl, validateAcl } from './acl.ts';
import { DentryNode } from './dentry.ts';
import { FAN_ACCESS_PERM, FAN_OPEN_EXEC, FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM, FAN_PRE_ACCESS } from './fanotify.ts';
import type { Happening } from './fanotify.ts';
import { MS_NOATIME, MS_NODEV, MS_NODIRATIME, MS_RELATIME, PathRef } from './mount.ts';
import type { MountNode } from './mount.ts';
import type { Notifier } from './inotify.ts';
import { IN_ATTRIB, IN_CREATE, IN_DELETE, IN_MODIFY, IN_MOVED_FROM, IN_MOVED_TO, IN_OPEN, IN_SAME_DIR } from './inotify.ts';
import { openFifo } from './pipe.ts';
import { DevPts } from '../tty/pty.ts';
import { countWriter, DirectoryFile, PathFile, RegularFile, writersOf } from './regular.ts';
import {
  FS_APPEND_FL,
  FS_IMMUTABLE_FL,
  FS_NOATIME_FL,
  isDir,
  isLink,
  isReg,
  O_ACCMODE,
  O_APPEND,
  O_CLOEXEC,
  O_CREAT,
  O_DIRECTORY,
  O_EXCL,
  O_NOATIME,
  O_NOCTTY,
  O_NOFOLLOW,
  O_NONBLOCK,
  O_PATH,
  O_RDONLY,
  O_TMPFILE,
  O_TRUNC,
  O_WRONLY,
  S_IFBLK,
  S_IFCHR,
  S_IFIFO,
  S_IFMT,
  S_IFREG,
  S_IFSOCK,
  S_ISGID,
  S_ISUID,
  S_ISVTX,
  XATTR_CREATE,
  XATTR_REPLACE,
} from './vfs.ts';
import type { AttrChange, Inode, OpenFile, Owner } from './vfs.ts';
import {
  demand,
  demandDirWrite,
  descend,
  MAY_READ,
  MAY_WRITE,
  mayRemove,
  permitted,
  permittedAt,
  walk,
  walkCreate,
  walkSlot,
} from './walk.ts';
import type { Place, Slot, WalkOptions } from './walk.ts';

const DAY = 86400n * 1000000000n;

export const RENAME_NOREPLACE = 1;
export const RENAME_EXCHANGE = 2;
export const RENAME_WHITEOUT = 4;

/** Times for utimensat(2): a value, now, or leave it alone. */
export type TimeChange = bigint | 'now' | null;

const isPlace = (s: Slot | Place): s is Place => 'dentry' in s;

export class FileOps {
  private readonly kernel: Kernel;
  readonly notifier: Notifier;

  constructor(kernel: Kernel, notifier: Notifier) {
    this.kernel = kernel;
    this.notifier = notifier;
  }

  // -------------------------------------------------------------------------
  // Opening
  // -------------------------------------------------------------------------

  writers(inode: Inode): number {
    return writersOf(inode);
  }

  /** Open a program that is to be started. It cannot be written to while it runs. */
  *openForExec(t: Task, place: Place): Blocking<OpenFile> {
    t.cred.domain?.demand(place, FS_EXECUTE | FS_READ_FILE);
    const { inode } = place.dentry;
    const { marks } = this.notifier;
    let provided = false;
    if (marks.asking > 0) {
      for (const what of [FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM]) {
        const asked = marks.ask(t, this.happening(place, what));
        if (asked) yield* asked;
      }
      // Whoever fills files in as they are used has to be able to write to this one.
      provided = marks.providesContent(this.happening(place, FAN_PRE_ACCESS));
    }
    if (!provided && writersOf(inode) > 0) fail(ETXTBSY);
    const path = new PathRef(place.mount, place.dentry);
    const file = provided ? new RegularFile(inode, path, O_RDONLY) : new ExecFile(inode, path, O_RDONLY);
    this.notifier.event(place.dentry, IN_OPEN | FAN_OPEN_EXEC, place.mount);
    return file;
  }

  private happening(place: Place, mask: number): Happening {
    const { mount, dentry } = place;
    return { mask, inode: dentry.inode, dir: dentry.parent?.inode ?? null, name: dentry.name, path: { mount, dentry } };
  }

  /**
   * Ask those who guard a file before it is used, see fanotify(7). `reads` is
   * false for a change of the content or a mapping. Null when nobody guards it,
   * which is nearly always.
   */
  guard(t: Task, f: OpenFile, reads: boolean, at: number, length: number): Blocking<void> | null {
    const { marks } = this.notifier;
    if (marks.asking === 0 || !f.path || f.quiet) return null;
    return this.guardPlace(t, f.path as PathRef, reads, at, length);
  }
  guardPlace(t: Task, place: Place, reads: boolean, at: number, length: number): Blocking<void> | null {
    const { marks } = this.notifier;
    if (marks.asking === 0) return null;
    let content: Blocking<void> | null = null;
    if (isReg(place.dentry.inode.mode)) {
      const start = Math.floor(at / PAGE_SIZE) * PAGE_SIZE;
      const end = Math.ceil((at + length) / PAGE_SIZE) * PAGE_SIZE;
      content = marks.ask(t, { ...this.happening(place, FAN_PRE_ACCESS), range: { offset: start, count: end - start } });
    }
    const access = reads ? marks.ask(t, this.happening(place, FAN_ACCESS_PERM)) : null;
    if (!content || !access) return content ?? access;
    return (function* () {
      yield* content;
      yield* access;
    })();
  }

  /** For a listener that was told about this file: nobody hears about what it does with it. */
  openQuietly(t: Task, place: Place, flags: number): OpenFile {
    const { inode } = place.dentry;
    const accessMode = flags & O_ACCMODE;
    if (isDir(inode.mode) && accessMode !== O_RDONLY) fail(EISDIR);
    if (accessMode !== O_RDONLY) {
      if (isReg(inode.mode) && writersOf(inode) < 0) fail(ETXTBSY);
      if (place.mount.readOnly) fail(EROFS);
    }
    const path = new PathRef(place.mount, place.dentry);
    try {
      // Nothing that a listener opens may keep it waiting.
      const file = this.openInode(t, path, flags | O_NONBLOCK);
      if (isBlocking(file)) return fail(ENXIO);
      file.flags = (file.flags & ~O_NONBLOCK) | (flags & O_NONBLOCK);
      file.quiet = true;
      return file;
    } catch (e) {
      path.release();
      throw e;
    }
  }

  open(t: Task, path: ByteString, flags: number, mode: number, options: WalkOptions = {}): Maybe<OpenFile> {
    if (flags & O_PATH) flags &= O_PATH | O_DIRECTORY | O_NOFOLLOW | 0o2000000;
    const accessMode = flags & O_ACCMODE;
    if ((flags & O_TMPFILE) === O_TMPFILE) {
      if (accessMode === O_RDONLY) fail(EINVAL);
      return this.openTmpfile(t, walk(t, path, options), flags, mode);
    }
    if (flags & O_CREAT && flags & O_DIRECTORY) fail(EINVAL);
    const follow = !(flags & O_NOFOLLOW);
    if (flags & O_CREAT && !(flags & O_PATH)) {
      const slot = walkCreate(t, path, { ...options, follow: follow && !(flags & O_EXCL) });
      if (!isPlace(slot)) {
        if (slot.special || slot.mustBeDir) {
          if (slot.mustBeDir && !slot.special && !slot.found) fail(EISDIR);
          if (flags & O_EXCL && slot.found) fail(EEXIST);
          if (slot.found && !slot.special && !isDir(slot.found.inode.mode)) fail(slot.mustBeDir ? ENOTDIR : EISDIR);
          fail(EISDIR);
        }
        if (!slot.found) {
          const d = this.create(t, slot, S_IFREG | (mode & 0o7777), 0);
          // The creator may write to it even when the mode forbids it.
          return after(this.openPlace(t, { mount: slot.dir.mount, dentry: d }, flags & ~O_TRUNC, true), (file) => {
            file.created = true;
            return file;
          });
        }
        if (flags & O_EXCL) fail(EEXIST);
        if (isLink(slot.found.inode.mode)) fail(ELOOP);
        const place = descend({ mount: slot.dir.mount, dentry: slot.found });
        if (isDir(place.dentry.inode.mode)) fail(EISDIR);
        this.checkSticky(t, slot.dir, place);
        return this.openPlace(t, place, flags, false);
      }
      if (isDir(slot.dentry.inode.mode)) fail(EISDIR);
      return this.openPlace(t, slot, flags, false);
    }
    const place = walk(t, path, { ...options, follow });
    if (isLink(place.dentry.inode.mode) && !(flags & O_PATH)) fail(flags & O_DIRECTORY ? ENOTDIR : ELOOP);
    return this.openPlace(t, place, flags, false);
  }

  /** /proc/sys/fs/protected_regular and protected_fifos: no tricks with files of others in /tmp. */
  private checkSticky(t: Task, inside: Place, place: Place): void {
    const dir = inside.dentry.inode;
    const { inode } = place.dentry;
    const s = this.kernel.settings;
    const type = inode.mode & S_IFMT;
    const level = type === S_IFIFO ? s.protectedFifos : type === S_IFREG ? s.protectedRegular : 0;
    if (level === 0 || !(dir.mode & S_ISVTX) || inode.uid === dir.uid || place.mount.ownerOf(inode).uid === t.cred.fsuid) return;
    if (dir.mode & 0o002 || (dir.mode & 0o020 && level >= 2)) fail(EACCES);
  }

  /** Open what is at a place. */
  openPlace(t: Task, place: Place, flags: number, created: boolean): Maybe<OpenFile> {
    const { inode } = place.dentry;
    const { mode } = inode;
    if (flags & O_DIRECTORY && !isDir(mode)) fail(ENOTDIR);
    if (flags & O_PATH) return new PathFile(inode, new PathRef(place.mount, place.dentry), flags);
    const accessMode = flags & O_ACCMODE;
    const wantsWrite = accessMode !== O_RDONLY || (flags & O_TRUNC) !== 0;
    if (isDir(mode) && accessMode !== O_RDONLY) fail(EISDIR);
    if (!created) {
      let mask = accessMode === O_WRONLY ? MAY_WRITE : accessMode === O_RDONLY ? MAY_READ : MAY_READ | MAY_WRITE;
      if (flags & O_TRUNC) mask |= MAY_WRITE;
      demand(t, place, mask);
      if (inode.attributes & FS_APPEND_FL && wantsWrite && (!(flags & O_APPEND) || flags & O_TRUNC)) fail(EPERM);
    }
    if (flags & O_NOATIME && !ownsOrMay(t, place.mount.ownerOf(inode))) fail(EPERM);
    if (wantsWrite && isReg(mode) && writersOf(inode) < 0) fail(ETXTBSY);
    const denied = t.cred.domain?.demandOpen(place, flags) ?? 0;
    if (denied === 0) return this.openAsked(t, place, flags, created);
    return after(this.openAsked(t, place, flags, created), (file) => {
      file.denied = denied;
      return file;
    });
  }

  /** Open it once those who guard the file agree. */
  private openAsked(t: Task, place: Place, flags: number, created: boolean): Maybe<OpenFile> {
    if (this.notifier.marks.asking > 0) {
      const asked = this.notifier.marks.ask(t, this.happening(place, FAN_OPEN_PERM));
      if (asked) {
        const { mount, dentry } = place;
        const held = new PathRef(mount, dentry);
        const go = (): Maybe<OpenFile> => this.openAllowed(t, held, flags, created);
        return (function* () {
          try {
            yield* asked;
            return yield* settle(go());
          } finally {
            held.release();
          }
        })();
      }
    }
    return this.openAllowed(t, place, flags, created);
  }

  private openAllowed(t: Task, place: Place, flags: number, created: boolean): Maybe<OpenFile> {
    const opened = (file: OpenFile): OpenFile => {
      if (file.quiet || this.notifier.total === 0) return file;
      this.notifier.event(place.dentry, IN_OPEN, place.mount);
      if (flags & O_TRUNC && !created && isReg(place.dentry.inode.mode)) this.notifier.event(place.dentry, IN_MODIFY);
      return file;
    };
    // The new file takes this reference over. When there is no new file it has to go again.
    const path = new PathRef(place.mount, place.dentry);
    let made: Maybe<OpenFile>;
    try {
      made = this.openInode(t, path, flags);
    } catch (e) {
      path.release();
      throw e;
    }
    if (!isBlocking(made)) return opened(made);
    const waiting = made;
    return (function* () {
      let file: OpenFile | null = null;
      try {
        file = yield* waiting;
        return opened(file);
      } finally {
        if (!file) path.release();
      }
    })();
  }

  private openInode(t: Task, path: PathRef, flags: number): Maybe<OpenFile> {
    const { inode } = path.dentry;
    const keep = flags & ~(O_CREAT | O_EXCL | O_TRUNC | O_NOCTTY | O_CLOEXEC);
    const own = inode.open(t, path, keep);
    if (own !== null) return own;
    switch (inode.mode & S_IFMT) {
      case S_IFREG: {
        if (!inode.pages) return fail(EINVAL);
        const wantsWrite = (flags & O_ACCMODE) !== O_RDONLY || (flags & O_TRUNC) !== 0;
        const leases = this.kernel.filesystems.locks.breakLeases(t, inode, wantsWrite, flags);
        const finish = (): OpenFile => {
          if (flags & O_TRUNC && inode.size > 0) this.setSize(t, inode, 0, path.mount.ownerOf(inode));
          else if (flags & O_TRUNC) this.touchTimes(inode, true);
          return new RegularFile(inode, path, keep);
        };
        if (!leases) return finish();
        return (function* () {
          yield* leases;
          return finish();
        })();
      }
      case 0o040000:
        return new DirectoryFile(inode, path, keep);
      case S_IFIFO:
        return openFifo(t, inode, path, keep, this.kernel.filesystems.pipes);
      case S_IFCHR:
      case S_IFBLK:
        if (path.mount.flags & MS_NODEV || (inode.sb.userns !== null && !(inode.sb instanceof DevPts))) fail(EACCES);
        return this.kernel.devices.open(t, inode, path, keep | (flags & (O_NOCTTY | O_EXCL)));
      case S_IFSOCK:
        return fail(ENXIO);
      default:
        return fail(ELOOP);
    }
  }

  private openTmpfile(t: Task, dir: Place, flags: number, mode: number): OpenFile {
    const { inode } = dir.dentry;
    if (!isDir(inode.mode)) fail(ENOTDIR);
    if (dir.mount.readOnly) fail(EROFS);
    demandNewFile(t, dir);
    const made = this.ownerAndMode(t, dir, S_IFREG | (mode & 0o7777));
    const denied = t.cred.domain?.demandOpen(dir, flags & O_ACCMODE, S_IFREG) ?? 0;
    const file = inode.tmpfile(made.mode, made.owner);
    this.setBirth(file);
    if (flags & O_EXCL) file.attached.set(noLink, true);
    const d = new DentryNode(`#${file.ino}`, dir.dentry, file);
    const ref = new PathRef(dir.mount, d);
    d.forget();
    const opened = new RegularFile(file, ref, flags & ~(O_TMPFILE | O_EXCL | O_TRUNC | 0o2000000));
    opened.denied = denied;
    this.notifier.event(d, IN_OPEN, dir.mount);
    return opened;
  }

  // -------------------------------------------------------------------------
  // Creating names
  // -------------------------------------------------------------------------

  private setBirth(inode: Inode): void {
    inode.atime = inode.mtime = inode.ctime = inode.btime = this.kernel.realtime();
    inode.markDirty();
  }
  /** A change in a directory or of a file's content. */
  touchTimes(inode: Inode, content: boolean): void {
    inode.ctime = this.kernel.realtime();
    if (content) inode.mtime = inode.ctime;
    inode.markDirty();
  }

  /** Group and mode of a new file: set-group-ID directories, default access lists, umask. */
  private ownerAndMode(t: Task, place: Place, mode: number): { owner: Owner; mode: number; acl: ReturnType<typeof inheritAcl> } {
    const { cred } = t;
    const { mount } = place;
    const dir = place.dentry.inode;
    const owner = { uid: mount.storedUid(cred.fsuid), gid: mount.storedGid(cred.fsgid) };
    if (dir.mode & S_ISGID) {
      owner.gid = dir.gid;
      if (isDir(mode)) mode |= S_ISGID;
      else if ((mode & (S_ISGID | 0o010)) === (S_ISGID | 0o010)) {
        const seen = mount.ownerOf(dir);
        if (!cred.inGroup(seen.gid) && !t.capableOver(CAP_FSETID, seen)) mode &= ~S_ISGID;
      }
    }
    const acl = isLink(mode) ? null : inheritAcl(dir, mode);
    return { owner, mode: acl ? acl.mode : isLink(mode) ? mode : mode & ~t.fs.umask, acl };
  }

  private applyAcl(inode: Inode, acl: ReturnType<typeof inheritAcl>): void {
    if (!acl) return;
    try {
      if (acl.access) inode.setXattr(ACL_ACCESS, formatAcl(acl.access), 0);
      if (isDir(inode.mode)) inode.setXattr(ACL_DEFAULT, formatAcl(acl.default), 0);
    } catch (e) {
      if (!(e instanceof Errno && e.errno === EOPNOTSUPP)) throw e;
    }
    forgetAcl(inode);
  }

  private mayCreate(t: Task, slot: Slot, mode: number): void {
    if (slot.found || slot.special) fail(EEXIST);
    if (slot.dir.mount.readOnly) fail(EROFS);
    t.cred.domain?.demandCreate(slot.dir, mode);
    demandNewFile(t, slot.dir);
  }

  /** A new regular file, FIFO, socket or device. */
  create(t: Task, slot: Slot, mode: number, rdev: number): DentryNode {
    this.mayCreate(t, slot, mode);
    const dir = slot.dir.dentry;
    const made = this.ownerAndMode(t, slot.dir, mode);
    const inode = dir.inode.create(slot.name, made.mode, made.owner, rdev);
    this.setBirth(inode);
    this.applyAcl(inode, made.acl);
    const d = dir.adopt(slot.name, inode);
    this.touchTimes(dir.inode, true);
    this.notifier.event(d, IN_CREATE);
    return d;
  }

  mknod(t: Task, path: ByteString, mode: number, rdev: number, options: WalkOptions): void {
    const type = mode & S_IFMT || S_IFREG;
    if (type === 0o040000) fail(EPERM);
    if (![S_IFREG, S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK].includes(type)) fail(EINVAL);
    const slot = walkSlot(t, path, options);
    if (slot.found || slot.special) fail(EEXIST);
    if (slot.mustBeDir) fail(ENOENT);
    if (slot.dir.mount.readOnly) fail(EROFS);
    t.cred.domain?.demandCreate(slot.dir, type);
    // Overlay whiteouts (0:0) are harmless.
    if ((type === S_IFCHR || type === S_IFBLK) && !(type === S_IFCHR && rdev === 0) && !t.capable(CAP_MKNOD)) fail(EPERM);
    this.create(t, slot, type | (mode & 0o7777), type === S_IFCHR || type === S_IFBLK ? rdev : 0);
  }

  mkdir(t: Task, path: ByteString, mode: number, options: WalkOptions): void {
    const slot = walkSlot(t, path, options);
    this.mayCreate(t, slot, 0o040000);
    const dir = slot.dir.dentry;
    const made = this.ownerAndMode(t, slot.dir, 0o040000 | (mode & 0o1777));
    const inode = dir.inode.mkdir(slot.name, made.mode, made.owner);
    this.setBirth(inode);
    this.applyAcl(inode, made.acl);
    const d = dir.adopt(slot.name, inode);
    this.touchTimes(dir.inode, true);
    this.notifier.event(d, IN_CREATE);
  }

  symlink(t: Task, target: ByteString, path: ByteString, options: WalkOptions): void {
    if (target === '') fail(ENOENT);
    const slot = walkSlot(t, path, options);
    if (slot.mustBeDir && !slot.found) fail(ENOENT);
    this.mayCreate(t, slot, 0o120000);
    const dir = slot.dir.dentry;
    const made = this.ownerAndMode(t, slot.dir, 0o120777);
    const inode = dir.inode.symlink(slot.name, target, made.owner);
    this.setBirth(inode);
    const d = dir.adopt(slot.name, inode);
    this.touchTimes(dir.inode, true);
    this.notifier.event(d, IN_CREATE);
  }

  link(t: Task, source: Place, path: ByteString, options: WalkOptions): void {
    const { inode } = source.dentry;
    const slot = walkSlot(t, path, options);
    if (slot.found || slot.special) fail(EEXIST);
    if (slot.mustBeDir) fail(ENOENT);
    if (slot.dir.mount.readOnly) fail(EROFS);
    if (slot.dir.mount !== source.mount && !(slot.dir.mount.sb === source.mount.sb && source.dentry.gone)) fail(EXDEV);
    const owner = source.mount.ownerOf(inode);
    if (isUnmapped(owner)) fail(EOVERFLOW);
    const mayLink = isDir(inode.mode) || !this.kernel.settings.protectedHardlinks || this.mayLink(t, inode, owner);
    if (!mayLink) fail(EPERM);
    t.cred.domain?.demandMove({ mount: source.mount, dentry: source.dentry.parent ?? source.dentry }, source.dentry, slot.dir, null, false, false);
    if (isDir(inode.mode)) fail(EPERM);
    if (inode.attributes & (FS_APPEND_FL | FS_IMMUTABLE_FL)) fail(EPERM);
    if (inode.nlink === 0 && (inode.attached.has(noLink) || !source.dentry.name.startsWith('#'))) fail(ENOENT);
    this.mayCreate(t, slot, inode.mode);
    const dir = slot.dir.dentry;
    dir.inode.link(slot.name, inode);
    const d = dir.adopt(slot.name, inode);
    this.touchTimes(inode, false);
    this.touchTimes(dir.inode, true);
    this.notifier.inodeEvent(inode, IN_ATTRIB);
    this.notifier.event(d, IN_CREATE);
  }

  /** /proc/sys/fs/protected_hardlinks */
  private mayLink(t: Task, inode: Inode, owner: Owner): boolean {
    if (ownsOrMay(t, owner)) return true;
    if (!isReg(inode.mode) || inode.mode & S_ISUID) return false;
    if ((inode.mode & (S_ISGID | 0o010)) === (S_ISGID | 0o010)) return false;
    return permitted(t, inode, MAY_READ | MAY_WRITE, owner);
  }

  // -------------------------------------------------------------------------
  // Removing and moving names
  // -------------------------------------------------------------------------

  private mayDelete(t: Task, dir: Place, victim: DentryNode, isDirWanted: boolean | null): void {
    const { inode } = victim;
    if (isUnmapped(dir.mount.ownerOf(inode))) fail(EOVERFLOW);
    demandDirWrite(t, dir);
    if (dir.dentry.inode.attributes & FS_APPEND_FL) fail(EPERM);
    if (!mayRemove(t, dir.dentry.inode, inode, dir.mount) || inode.attributes & (FS_APPEND_FL | FS_IMMUTABLE_FL)) fail(EPERM);
    if (isDirWanted === true && !isDir(inode.mode)) fail(ENOTDIR);
    if (isDirWanted === false && isDir(inode.mode)) fail(EISDIR);
  }

  unlink(t: Task, path: ByteString, options: WalkOptions): void {
    const slot = walkSlot(t, path, options);
    if (slot.special) fail(EISDIR);
    if (slot.dir.mount.readOnly) fail(EROFS);
    const victim = slot.found ?? fail(ENOENT);
    if (slot.mustBeDir) fail(isDir(victim.inode.mode) ? EISDIR : ENOTDIR);
    t.cred.domain?.demandRemove(slot.dir, victim);
    this.mayDelete(t, slot.dir, victim, false);
    if (this.isMountpoint(victim)) fail(EBUSY);
    const dir = slot.dir.dentry.inode;
    const { inode } = victim;
    dir.unlink(slot.name, inode);
    this.touchTimes(inode, false);
    this.touchTimes(dir, true);
    this.notifier.inodeEvent(inode, IN_ATTRIB);
    this.notifier.event(victim, IN_DELETE);
    victim.forget();
  }

  rmdir(t: Task, path: ByteString, options: WalkOptions): void {
    const slot = walkSlot(t, path, options);
    if (slot.name === '.') fail(EINVAL);
    if (slot.name === '..') fail(ENOTEMPTY);
    if (slot.special) fail(EBUSY);
    if (slot.dir.mount.readOnly) fail(EROFS);
    const victim = slot.found ?? fail(ENOENT);
    t.cred.domain?.demandRemove(slot.dir, victim);
    this.mayDelete(t, slot.dir, victim, true);
    if (this.isMountpoint(victim)) fail(EBUSY);
    const dir = slot.dir.dentry.inode;
    dir.rmdir(slot.name, victim.inode);
    this.touchTimes(victim.inode, false);
    this.touchTimes(dir, true);
    this.notifier.event(victim, IN_DELETE | 0x40000000);
    victim.forget();
  }

  private isMountpoint(d: DentryNode): boolean {
    return d.covered > 0;
  }

  rename(t: Task, from: ByteString, to: ByteString, fromOptions: WalkOptions, toOptions: WalkOptions, flags: number): void {
    if (flags & ~7 || (flags & RENAME_EXCHANGE && flags & (RENAME_NOREPLACE | RENAME_WHITEOUT))) fail(EINVAL);
    const a = walkSlot(t, from, fromOptions);
    const b = walkSlot(t, to, toOptions);
    if (a.dir.mount !== b.dir.mount) fail(EXDEV);
    if (a.special || b.special) fail(flags & RENAME_NOREPLACE && b.special ? EEXIST : EBUSY);
    if (a.dir.mount.readOnly) fail(EROFS);
    const source = a.found ?? fail(ENOENT);
    const target = b.found;
    if (flags & RENAME_NOREPLACE && target) fail(EEXIST);
    if (flags & RENAME_EXCHANGE && !target) fail(ENOENT);
    const sourceIsDir = isDir(source.inode.mode);
    if (!sourceIsDir && (a.mustBeDir || (b.mustBeDir && !(flags & RENAME_EXCHANGE)))) fail(ENOTDIR);
    if (flags & RENAME_EXCHANGE && b.mustBeDir && !isDir(target!.inode.mode)) fail(ENOTDIR);
    // A directory cannot move below itself.
    if (b.dir.dentry.isBelow(source)) fail(EINVAL);
    if (target && a.dir.dentry.isBelow(target)) fail(flags & RENAME_EXCHANGE ? EINVAL : ENOTEMPTY);
    t.cred.domain?.demandMove(a.dir, source, b.dir, target, true, (flags & RENAME_EXCHANGE) !== 0);
    if (target?.inode === source.inode) return;
    this.mayDelete(t, a.dir, source, null);
    if (target) {
      this.mayDelete(t, b.dir, target, flags & RENAME_EXCHANGE ? null : sourceIsDir);
    } else {
      demandNewFile(t, b.dir);
    }
    if (this.isMountpoint(source) || (target && this.isMountpoint(target))) fail(EBUSY);
    // Moving a directory changes its "..", so it has to be writable itself.
    if (a.dir.dentry !== b.dir.dentry && sourceIsDir && !permittedAt(t, { mount: a.dir.mount, dentry: source }, MAY_WRITE)) fail(EACCES);
    if (flags & RENAME_EXCHANGE && a.dir.dentry !== b.dir.dentry && isDir(target!.inode.mode) && !permittedAt(t, { mount: b.dir.mount, dentry: target! }, MAY_WRITE)) fail(EACCES);

    const from_ = a.dir.dentry;
    const to_ = b.dir.dentry;
    const exchange = (flags & RENAME_EXCHANGE) !== 0;
    from_.inode.rename(a.name, source.inode, to_.inode, b.name, target?.inode ?? null, exchange);
    if (flags & RENAME_WHITEOUT) from_.inode.create(a.name, S_IFCHR, { uid: a.dir.mount.storedUid(t.cred.fsuid), gid: a.dir.mount.storedGid(t.cred.fsgid) }, 0);
    const cookie = this.notifier.newCookie();
    const inPlace = from_ === to_ ? IN_SAME_DIR : 0;
    this.notifier.renamed(from_, a.name, to_, b.name, source.inode);
    this.notifier.nameEvent(from_, a.name, source.inode, IN_MOVED_FROM | inPlace, cookie);
    if (exchange) {
      target!.moveTo(from_, a.name);
      source.moveTo(to_, b.name);
      this.touchTimes(target!.inode, false);
    } else {
      if (target) {
        this.touchTimes(target.inode, false);
        target.forget();
        this.notifier.inodeEvent(target.inode, IN_ATTRIB);
      }
      source.moveTo(to_, b.name);
    }
    this.touchTimes(source.inode, false);
    this.touchTimes(from_.inode, true);
    if (to_ !== from_) this.touchTimes(to_.inode, true);
    this.notifier.nameEvent(to_, b.name, source.inode, IN_MOVED_TO | inPlace, cookie);
    this.notifier.moved(source.inode);
    if (exchange) {
      const back = this.notifier.newCookie();
      this.notifier.renamed(to_, b.name, from_, a.name, target!.inode);
      this.notifier.nameEvent(to_, b.name, target!.inode, IN_MOVED_FROM | inPlace, back);
      this.notifier.nameEvent(from_, a.name, target!.inode, IN_MOVED_TO | inPlace, back);
      this.notifier.moved(target!.inode);
    }
  }

  // -------------------------------------------------------------------------
  // Attributes
  // -------------------------------------------------------------------------

  private frozen(inode: Inode): boolean {
    return (inode.attributes & (FS_IMMUTABLE_FL | FS_APPEND_FL)) !== 0;
  }

  chmod(t: Task, place: Place, mode: number): void {
    const { inode } = place.dentry;
    if (place.mount.readOnly) fail(EROFS);
    if (this.frozen(inode)) fail(EPERM);
    if (isLink(inode.mode)) fail(EOPNOTSUPP);
    const owner = place.mount.ownerOf(inode);
    if (isUnmapped(owner)) fail(EOVERFLOW);
    if (!ownsOrMay(t, owner)) fail(EPERM);
    mode &= 0o7777;
    if (mode & S_ISGID && !t.cred.inGroup(owner.gid) && !t.capableOver(CAP_FSETID, owner)) mode &= ~S_ISGID;
    inode.setAttributes({ mode, ctime: this.kernel.realtime() });
    chmodAcl(inode, mode);
    this.notifier.event(place.dentry, IN_ATTRIB);
  }

  /** Ids are host ids, -1 leaves one unchanged. */
  chown(t: Task, place: Place, uid: number, gid: number): void {
    const { inode } = place.dentry;
    const { cred } = t;
    if (place.mount.readOnly) fail(EROFS);
    if ((uid !== -1 || gid !== -1) && this.frozen(inode)) fail(EPERM);
    const { mount } = place;
    const owner = mount.ownerOf(inode);
    const change: AttrChange = { ctime: this.kernel.realtime() };
    if (uid !== -1) change.uid = mount.storedUid(uid);
    if (gid !== -1) change.gid = mount.storedGid(gid);
    // Both have to exist in the filesystem afterwards.
    if ((change.uid ?? owner.uid) < 0 || (change.gid ?? owner.gid) < 0) fail(EOVERFLOW);
    // A file of nobody can be given to somebody by who runs the filesystem.
    const may = (id: number): boolean => (id < 0 ? t.capable(CAP_CHOWN, inode.sb.userns ?? undefined) : t.capableOver(CAP_CHOWN, owner));
    if (uid !== -1 && !(cred.fsuid === owner.uid && uid === owner.uid) && !may(owner.uid)) fail(EPERM);
    if (gid !== -1 && !(cred.fsuid === owner.uid && (gid === owner.gid || cred.inGroup(gid))) && !may(owner.gid)) fail(EPERM);
    if (!isDir(inode.mode)) {
      let mode = inode.mode & 0o7777;
      if (mode & S_ISUID) mode &= ~S_ISUID;
      if (mode & 0o010) mode &= ~S_ISGID;
      if (mode !== (inode.mode & 0o7777)) change.mode = mode;
      this.dropFileCaps(inode);
    }
    inode.setAttributes(change);
    this.notifier.event(place.dentry, IN_ATTRIB);
  }

  private dropFileCaps(inode: Inode): void {
    try {
      inode.removeXattr(FILE_CAPS);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
    }
  }

  /** Writing to a program takes its special rights away. */
  beforeWrite(t: Task, inode: Inode, owner: Owner): void {
    if (!(inode.mode & (S_ISUID | S_ISGID)) || !isReg(inode.mode)) return;
    if (t.capableOver(CAP_FSETID, owner)) return;
    let mode = inode.mode & 0o7777 & ~S_ISUID;
    if (mode & 0o010) mode &= ~S_ISGID;
    if (mode !== (inode.mode & 0o7777)) inode.setAttributes({ mode });
  }

  utimes(t: Task, place: Place, atime: TimeChange, mtime: TimeChange): void {
    const { inode } = place.dentry;
    if (atime === null && mtime === null) return;
    if (place.mount.readOnly) fail(EROFS);
    const owner = place.mount.ownerOf(inode);
    const mine = ownsOrMay(t, owner);
    if (atime === 'now' && mtime === 'now') {
      if (inode.attributes & FS_IMMUTABLE_FL) fail(EPERM);
      if (!mine && !permitted(t, inode, MAY_WRITE, owner)) fail(EACCES);
    } else {
      if (this.frozen(inode)) fail(EPERM);
      if (isUnmapped(owner)) fail(EOVERFLOW);
      if (!mine) fail(EPERM);
    }
    const now = this.kernel.realtime();
    const change: AttrChange = { ctime: now };
    if (atime !== null) change.atime = atime === 'now' ? now : atime;
    if (mtime !== null) change.mtime = mtime === 'now' ? now : mtime;
    inode.setAttributes(change);
    this.notifier.event(place.dentry, IN_ATTRIB);
  }

  /** A file was read. */
  touchAtime(t: Task, place: { mount: { flags: number; readOnly?: boolean }; dentry: { inode: Inode } }): void {
    const { inode } = place.dentry;
    const { flags } = place.mount;
    if (flags & MS_NOATIME || (place.mount as MountNode).readOnly || inode.attributes & FS_NOATIME_FL) return;
    if (flags & MS_NODIRATIME && isDir(inode.mode)) return;
    const now = this.kernel.realtime();
    if (flags & MS_RELATIME && inode.atime > inode.mtime && inode.atime > inode.ctime && now - inode.atime < DAY) return;
    if (inode.atime === now) return;
    void t;
    inode.atime = now;
    inode.markDirty();
  }

  /** The new length of a file, after all checks. */
  setSize(t: Task, inode: Inode, size: number, owner: Owner): void {
    if (size > inode.sb.maxFileSize) fail(EFBIG);
    if (size > inode.size && size > t.limit(RLIMIT_FSIZE)) {
      t.raise(SIGXFSZ);
      fail(EFBIG);
    }
    this.beforeWrite(t, inode, owner);
    const old = inode.size;
    if (size < old) {
      // The storage may need the page that is cut, so write it out first.
      inode.pages?.truncate(size);
      inode.resize(size);
    } else if (size > old) {
      inode.resize(size);
    }
    this.touchTimes(inode, true);
  }

  truncate(t: Task, place: Place, size: number): Maybe<number> {
    const { inode } = place.dentry;
    if (isDir(inode.mode)) fail(EISDIR);
    if (!isReg(inode.mode)) fail(EINVAL);
    demand(t, place, MAY_WRITE);
    if (this.frozen(inode)) fail(EPERM);
    if (writersOf(inode) < 0) fail(ETXTBSY);
    t.cred.domain?.demand(place, FS_TRUNCATE);
    const { mount, dentry } = place;
    const cut = (): number => {
      this.setSize(t, inode, size, mount.ownerOf(inode));
      this.notifier.event(dentry, IN_MODIFY);
      return 0;
    };
    const leases = this.kernel.filesystems.locks.breakLeases(t, inode, true, 0);
    if (!leases) return cut();
    const held = new PathRef(mount, dentry);
    return (function* () {
      try {
        yield* leases;
        return cut();
      } finally {
        held.release();
      }
    })();
  }

  // -------------------------------------------------------------------------
  // Extended attributes, see xattr(7)
  // -------------------------------------------------------------------------

  private xattrAccess(t: Task, place: Place, name: ByteString, mask: number): void {
    const { inode } = place.dentry;
    const owner = place.mount.ownerOf(inode);
    const write = (mask & MAY_WRITE) !== 0;
    if (write) {
      if (place.mount.readOnly) fail(EROFS);
      if (this.frozen(inode) || isUnmapped(owner)) fail(EPERM);
    }
    if (name.startsWith('user.')) {
      const type = inode.mode & S_IFMT;
      if (type !== S_IFREG && type !== 0o040000) fail(write ? EPERM : ENODATA);
      if (type === 0o040000 && inode.mode & S_ISVTX && write && !ownsOrMay(t, owner)) fail(EPERM);
      if (!permitted(t, inode, mask, owner)) fail(EACCES);
    } else if (name.startsWith('trusted.')) {
      if (!t.capable(CAP_SYS_ADMIN)) fail(write ? EPERM : ENODATA);
    } else if (name.startsWith('security.')) {
      if (!write) return;
      if (name === FILE_CAPS) {
        if (!t.capableOver(CAP_SETFCAP, owner)) fail(EPERM);
      } else if (!t.capable(CAP_SYS_ADMIN)) fail(EPERM);
    } else if (name === ACL_ACCESS || name === ACL_DEFAULT) {
      if (!write) return;
      if (!ownsOrMay(t, owner)) fail(EPERM);
      if (isLink(inode.mode)) fail(EOPNOTSUPP);
    } else {
      fail(EOPNOTSUPP);
    }
  }

  getXattr(t: Task, place: Place, name: ByteString): Uint8Array {
    this.xattrAccess(t, place, name, MAY_READ);
    const value = place.dentry.inode.getXattr(name);
    const { userns } = t.cred;
    if (name === FILE_CAPS) return showFileCaps(value, place.mount, userns);
    if (name !== ACL_ACCESS && name !== ACL_DEFAULT) return value;
    const { ids } = place.mount;
    return this.convertAcl(value, (id) => userns.uidFromHost(ids ? ids.seenUid(id) : id), (id) => userns.gidFromHost(ids ? ids.seenGid(id) : id));
  }

  private convertAcl(value: Uint8Array, uid: (n: number) => number, gid: (n: number) => number): Uint8Array {
    return formatAcl(parseAcl(value).map((e) => (e.tag === 2 ? { ...e, id: uid(e.id) } : e.tag === 8 ? { ...e, id: gid(e.id) } : e)));
  }

  setXattr(t: Task, place: Place, name: ByteString, value: Uint8Array, flags: number): void {
    if (flags & ~(XATTR_CREATE | XATTR_REPLACE)) fail(EINVAL);
    this.xattrAccess(t, place, name, MAY_WRITE);
    const { inode } = place.dentry;
    if (name === ACL_ACCESS || name === ACL_DEFAULT) {
      const { userns } = t.cred;
      const { mount } = place;
      const need = (id: number): number => (id < 0 ? fail(EINVAL) : id);
      value = this.convertAcl(value, (id) => need(mount.storedUid(userns.needUid(id))), (id) => need(mount.storedGid(userns.needGid(id))));
      const acl = parseAcl(value);
      if (name === ACL_DEFAULT && !isDir(inode.mode)) fail(acl.length > 0 ? EACCES : EINVAL);
      if (acl.length === 0) return this.removeXattr(t, place, name);
      validateAcl(acl);
      forgetAcl(inode);
      if (name === ACL_ACCESS) {
        inode.setAttributes({ mode: (inode.mode & 0o7000) | aclMode(acl) });
        if (isMinimal(acl)) {
          try {
            inode.removeXattr(name);
          } catch (e) {
            if (!(e instanceof Errno)) throw e;
          }
          return;
        }
      }
    }
    if (name === FILE_CAPS) value = storeFileCaps(value, place.mount, t.cred.userns);
    inode.setXattr(name, value, flags);
    this.touchTimes(inode, false);
    this.notifier.event(place.dentry, IN_ATTRIB);
  }

  removeXattr(t: Task, place: Place, name: ByteString): void {
    this.xattrAccess(t, place, name, MAY_WRITE);
    const { inode } = place.dentry;
    inode.removeXattr(name);
    forgetAcl(inode);
    this.touchTimes(inode, false);
    this.notifier.event(place.dentry, IN_ATTRIB);
  }

  listXattr(t: Task, place: Place): ByteString[] {
    return place.dentry.inode.listXattr().filter((n) => !n.startsWith('trusted.') || t.capable(CAP_SYS_ADMIN));
  }

  mayChangeFlags(t: Task, place: Place): void {
    const { inode } = place.dentry;
    if (place.mount.readOnly) fail(EROFS);
    if (!ownsOrMay(t, place.mount.ownerOf(inode))) fail(EPERM);
  }
  /** chattr(1) */
  setFlags(t: Task, place: Place, flags: number): void {
    const { inode } = place.dentry;
    this.mayChangeFlags(t, place);
    const special = FS_IMMUTABLE_FL | FS_APPEND_FL;
    if ((flags ^ inode.attributes) & special && !t.capable(CAP_LINUX_IMMUTABLE)) fail(EPERM);
    inode.setFlags(flags);
    this.touchTimes(inode, false);
  }

  // -------------------------------------------------------------------------
  // For the network
  // -------------------------------------------------------------------------

  createSocket(t: Task, path: ByteString): Inode {
    const slot = walkSlot(t, path);
    if (slot.found || slot.special) fail(EADDRINUSE);
    return this.create(t, slot, S_IFSOCK | 0o777, 0).inode;
  }
  findSocket(t: Task, path: ByteString): Inode {
    const place = walk(t, path);
    demand(t, place, MAY_WRITE);
    return place.dentry.inode;
  }

  /** open_by_handle_at(2) may look at any file. */
  mayOpenByHandle(t: Task): boolean {
    return t.capable(CAP_DAC_READ_SEARCH);
  }
}

const noLink = Symbol('O_EXCL temporary file');

/** What only the owner of a file may do, or somebody with CAP_FOWNER. */
const ownsOrMay = (t: Task, owner: Owner): boolean => t.cred.fsuid === owner.uid || t.capableOver(CAP_FOWNER, owner);

/** The caller will own something in `dir`, so the filesystem has to know who that is. */
function demandNewFile(t: Task, dir: Place): void {
  if (dir.mount.storedUid(t.cred.fsuid) < 0 || dir.mount.storedGid(t.cred.fsgid) < 0) fail(EOVERFLOW);
  demandDirWrite(t, dir);
}

/** Holds a program file while it runs, so that nobody writes to it. */
class ExecFile extends RegularFile {
  constructor(inode: Inode, path: PathRef, flags: number) {
    super(inode, path, flags);
    countWriter(inode, -1);
  }
  protected override release(): void {
    countWriter(this.inode, 1);
  }
}

