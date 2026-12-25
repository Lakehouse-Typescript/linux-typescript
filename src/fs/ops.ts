/** The file system calls behind their numbers: what open, rename, chmod and friends do. */
import { demandDevice, deviceAccess, MAKE } from '../kernel/bpf/cgroup.ts';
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
import { StructWriter } from '../lib/struct.ts';
import { FILE_CAPS, showFileCaps, storeFileCaps } from './filecaps.ts';
import { isUnmapped } from './owner.ts';
import { ACL_ACCESS, ACL_DEFAULT, aclMode, chmodAcl, convertAcl, forgetAcl, formatAcl, inheritAcl, isMinimal, parseAcl, validateAcl } from './acl.ts';
import { DentryNode } from './dentry.ts';
import { FAN_ACCESS_PERM, FAN_OPEN_EXEC, FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM, FAN_PRE_ACCESS } from './fanotify.ts';
import type { Happening } from './fanotify.ts';
import { detachMountsAt, MS_NOATIME, MS_NODEV, MS_NODIRATIME, MS_RELATIME, PathRef } from './mount.ts';
import type { MountNode } from './mount.ts';
import type { Notifier } from './inotify.ts';
import { IN_ATTRIB, IN_CREATE, IN_DELETE, IN_ISDIR, IN_MODIFY, IN_MOVED_FROM, IN_MOVED_TO, IN_OPEN, IN_SAME_DIR } from './inotify.ts';
import { openFifo } from './pipe.ts';
import { DevPts } from '../tty/pty.ts';
import { countWriter, DirectoryFile, PathFile, RegularFile, writersOf } from './regular.ts';
import {
  FS_APPEND_FL,
  FS_IMMUTABLE_FL,
  FS_IOC_FSGETXATTR,
  FS_IOC_SETFLAGS,
  FS_NOATIME_FL,
  isDir,
  isLink,
  isReg,
  O_ACCMODE,
  O_APPEND,
  O_CLOEXEC,
  O_CREAT,
  O_DIRECT,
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
  findIn,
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

/** What programs are opened with. The number says that they are going to run. */
const O_RUN = O_RDONLY | 0x20;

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
    let file: OpenFile;
    if (inode.sb.remote) {
      try {
        file = yield* t.kernel.patiently(t, () => inode.open(t, path, O_RUN) as OpenFile);
      } catch (e) {
        path.release();
        throw e;
      }
    } else {
      file = provided ? new RegularFile(inode, path, O_RDONLY) : new ExecFile(inode, path, O_RDONLY);
    }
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

  /** Flags that contradict each other. */
  checkFlags(flags: number): void {
    if (flags & O_PATH) return;
    if ((flags & O_TMPFILE) === O_TMPFILE ? (flags & O_ACCMODE) === O_RDONLY : flags & O_CREAT && flags & O_DIRECTORY) fail(EINVAL);
  }
  open(t: Task, path: ByteString, flags: number, mode: number, options: WalkOptions = {}): Maybe<OpenFile> {
    this.checkFlags(flags);
    if (flags & O_PATH) flags &= O_PATH | O_DIRECTORY | O_NOFOLLOW | 0o2000000;
    if ((flags & O_TMPFILE) === O_TMPFILE) {
      return this.openTmpfile(t, walk(t, path, options), flags, mode);
    }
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
          const d = this.create(t, slot, S_IFREG | (mode & 0o7777), 0, flags);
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
    if (flags & O_PATH) return new PathFile(inode, new PathRef(place.mount, place.dentry), flags & ~O_CLOEXEC);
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
            // The listener has answered, so the rest starts again from here if it has to.
            return yield* dentry.inode.sb.remote ? t.kernel.patiently(t, go) : settle(go());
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
      try {
        if (flags & O_DIRECT && !file.direct) fail(EINVAL);
        if (flags & O_TRUNC) file.inode.checkSize();
      } catch (e) {
        file.drop();
        throw e;
      }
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
    const own = inode.open(t, path, inode.sb.remote ? keep | (flags & O_TRUNC) : keep);
    if (own !== null) return own;
    switch (inode.mode & S_IFMT) {
      case S_IFREG: {
        if (!inode.pages) return fail(EINVAL);
        const wantsWrite = (flags & O_ACCMODE) !== O_RDONLY || (flags & O_TRUNC) !== 0;
        const leases = this.kernel.filesystems.locks.breakLeases(t, inode, wantsWrite, flags);
        const finish = (): OpenFile => {
          if (wantsWrite) inode.willChange(flags & O_TRUNC ? 0 : Infinity);
          if (flags & O_TRUNC && (inode.size > 0 || inode.swapping)) this.setSize(t, inode, 0, path.mount.ownerOf(inode));
          else if (flags & O_TRUNC) this.touchTimes(inode, true);
          return inode.openContent(path, keep) ?? new RegularFile(inode, path, keep);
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
        demandDevice(t, inode.mode, inode.rdev, deviceAccess(flags));
        return this.kernel.devices.open(t, inode, path, keep | (flags & (O_NOCTTY | O_EXCL)));
      case S_IFSOCK:
        return fail(ENXIO);
      default:
        return fail(ELOOP);
    }
  }

  private openTmpfile(t: Task, dir: Place, flags: number, mode: number): Maybe<OpenFile> {
    const { inode } = dir.dentry;
    if (!isDir(inode.mode)) fail(ENOTDIR);
    if (dir.mount.readOnly) fail(EROFS);
    demandNewFile(t, dir);
    const made = this.ownerAndMode(t, dir, S_IFREG | (mode & 0o7777));
    const denied = t.cred.domain?.demandOpen(dir, flags & O_ACCMODE, S_IFREG) ?? 0;
    const file = inode.tmpfile(made.mode, made.owner, flags);
    this.setBirth(file);
    if (flags & O_EXCL) file.attached.set(noLink, true);
    const d = new DentryNode(`#${file.ino}`, dir.dentry, file);
    const ref = new PathRef(dir.mount, d);
    d.forget();
    const kept = flags & ~(O_TMPFILE | O_EXCL | O_TRUNC | 0o2000000);
    const opened = (file.sb.remote && file.open(t, ref, kept)) || new RegularFile(file, ref, kept);
    return after(opened, (f) => {
      f.denied = denied;
      this.notifier.event(d, IN_OPEN, dir.mount);
      return f;
    });
  }

  // -------------------------------------------------------------------------
  // Creating names
  // -------------------------------------------------------------------------

  private setBirth(inode: Inode): void {
    if (inode.sb.remote) return;
    inode.atime = inode.mtime = inode.ctime = inode.btime = this.kernel.realtime();
    inode.markDirty();
  }
  /** A change in a directory or of a file's content. */
  touchTimes(inode: Inode, content: boolean): void {
    if (inode.sb.remote) return;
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
    if (dir.sb.remote) return { owner, mode, acl: null };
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
  create(t: Task, slot: Slot, mode: number, rdev: number, opening?: number): DentryNode {
    this.mayCreate(t, slot, mode);
    const dir = slot.dir.dentry;
    const made = this.ownerAndMode(t, slot.dir, mode);
    return this.addFile(dir, slot.name, made.mode, made.owner, rdev, made.acl, opening);
  }

  mknod(t: Task, path: ByteString, mode: number, rdev: number, options: WalkOptions): void {
    const type = mode & S_IFMT || S_IFREG;
    if (type === 0o040000) fail(EPERM);
    if (![S_IFREG, S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK].includes(type)) fail(EINVAL);
    const slot = walkSlot(t, path, { ...options, creating: true });
    if (slot.found || slot.special) fail(EEXIST);
    if (slot.mustBeDir) fail(ENOENT);
    if (slot.dir.mount.readOnly) fail(EROFS);
    t.cred.domain?.demandCreate(slot.dir, type);
    // Overlay whiteouts (0:0) are harmless.
    if ((type === S_IFCHR || type === S_IFBLK) && !(type === S_IFCHR && rdev === 0) && !t.capable(CAP_MKNOD)) fail(EPERM);
    if (!(type === S_IFCHR && rdev === 0)) demandDevice(t, type, rdev, MAKE);
    this.create(t, slot, type | (mode & 0o7777), type === S_IFCHR || type === S_IFBLK ? rdev : 0);
  }

  mkdir(t: Task, path: ByteString, mode: number, options: WalkOptions): void {
    const slot = walkSlot(t, path, { ...options, creating: true });
    this.mayCreate(t, slot, 0o040000);
    const dir = slot.dir.dentry;
    const made = this.ownerAndMode(t, slot.dir, 0o040000 | (mode & 0o1777));
    this.addDirectory(dir, slot.name, made.mode, made.owner, made.acl);
  }

  symlink(t: Task, target: ByteString, path: ByteString, options: WalkOptions): void {
    if (target === '') fail(ENOENT);
    const slot = walkSlot(t, path, { ...options, creating: true });
    if (slot.mustBeDir && !slot.found) fail(ENOENT);
    this.mayCreate(t, slot, 0o120000);
    const dir = slot.dir.dentry;
    const made = this.ownerAndMode(t, slot.dir, 0o120777);
    this.addSymlink(dir, slot.name, target, made.owner);
  }

  link(t: Task, source: Place, path: ByteString, options: WalkOptions): void {
    const { inode } = source.dentry;
    const slot = walkSlot(t, path, { ...options, creating: true });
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
    if (inode.removed && !isDir(inode.mode) && (inode.attached.has(noLink) || !source.dentry.name.startsWith('#'))) fail(ENOENT);
    this.mayCreate(t, slot, inode.mode);
    this.addLink(slot.dir.dentry, slot.name, inode);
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
    if (!mayRemove(t, dir.dentry.inode, inode, dir.mount) || inode.attributes & (FS_APPEND_FL | FS_IMMUTABLE_FL) || inode.swapping) fail(EPERM);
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
    if (this.isMountpoint(t, victim)) fail(EBUSY);
    this.remove(victim);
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
    if (this.isMountpoint(t, victim)) fail(EBUSY);
    this.remove(victim);
  }

  /** For this program. What others have mounted does not count. */
  private isMountpoint(t: Task, d: DentryNode): boolean {
    return d.covered && [...d.covers!].some((m) => m.namespace === t.ns.mount);
  }

  rename(t: Task, from: ByteString, to: ByteString, fromOptions: WalkOptions, toOptions: WalkOptions, flags: number): void {
    if (flags & ~7 || (flags & RENAME_EXCHANGE && flags & (RENAME_NOREPLACE | RENAME_WHITEOUT))) fail(EINVAL);
    const a = walkSlot(t, from, { ...fromOptions, later: true });
    const b = walkSlot(t, to, { ...toOptions, later: true });
    if (a.dir.mount !== b.dir.mount) fail(EXDEV);
    if (a.special || b.special) fail(flags & RENAME_NOREPLACE && b.special ? EEXIST : EBUSY);
    if (a.dir.mount.readOnly) fail(EROFS);
    const source = findIn(a) ?? fail(ENOENT);
    const target = findIn(b, true);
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
    if (this.isMountpoint(t, source) || (target && this.isMountpoint(t, target))) fail(EBUSY);
    // Moving a directory changes its "..", so it has to be writable itself.
    if (a.dir.dentry !== b.dir.dentry && sourceIsDir && !permittedAt(t, { mount: a.dir.mount, dentry: source }, MAY_WRITE)) fail(EACCES);
    if (flags & RENAME_EXCHANGE && a.dir.dentry !== b.dir.dentry && isDir(target!.inode.mode) && !permittedAt(t, { mount: b.dir.mount, dentry: target! }, MAY_WRITE)) fail(EACCES);

    const { mount } = a.dir;
    if (flags & RENAME_WHITEOUT && !mount.sb.storesWhiteouts) fail(EINVAL);
    const whiteout = flags & RENAME_WHITEOUT ? { uid: mount.storedUid(t.cred.fsuid), gid: mount.storedGid(t.cred.fsgid) } : null;
    this.move(source, b.dir.dentry, b.name, target, (flags & RENAME_EXCHANGE) !== 0, whiteout, (flags & RENAME_NOREPLACE) !== 0);
  }

  // -------------------------------------------------------------------------
  // Names, for those who know that the change may be made. A filesystem that
  // keeps its files in others works on them with these, so that cached names,
  // times and watchers are right there as well.
  // -------------------------------------------------------------------------

  private enter(dir: DentryNode, name: ByteString, inode: Inode, acl: ReturnType<typeof inheritAcl>): DentryNode {
    this.setBirth(inode);
    this.applyAcl(inode, acl);
    const d = dir.adopt(name, inode);
    this.touchTimes(dir.inode, true);
    const tell = (): null => {
      this.notifier.event(d, IN_CREATE);
      return null;
    };
    // When it is opened next, the call may have to start again.
    const talk = dir.inode.sb.remote ? this.kernel.patience?.talk : null;
    if (talk) talk.once(`made ${name}`, tell);
    else tell();
    return d;
  }
  addFile(dir: DentryNode, name: ByteString, mode: number, owner: Owner, rdev = 0, acl: ReturnType<typeof inheritAcl> = null, opening?: number): DentryNode {
    return this.enter(dir, name, dir.inode.create(name, mode, owner, rdev, opening), acl);
  }
  addDirectory(dir: DentryNode, name: ByteString, mode: number, owner: Owner, acl: ReturnType<typeof inheritAcl> = null): DentryNode {
    return this.enter(dir, name, dir.inode.mkdir(name, mode, owner), acl);
  }
  addSymlink(dir: DentryNode, name: ByteString, target: ByteString, owner: Owner): DentryNode {
    return this.enter(dir, name, dir.inode.symlink(name, target, owner), null);
  }
  addLink(dir: DentryNode, name: ByteString, inode: Inode): DentryNode {
    dir.inode.link(name, inode);
    const d = dir.adopt(name, inode);
    this.touchTimes(inode, false);
    this.touchTimes(dir.inode, true);
    this.notifier.inodeEvent(inode, IN_ATTRIB);
    this.notifier.event(d, IN_CREATE);
    return d;
  }

  /** Take a name away. Directories have to be empty. */
  remove(victim: DentryNode): void {
    const { inode, name } = victim;
    const dir = victim.parent!.inode;
    const isDirectory = isDir(inode.mode);
    if (isDirectory) dir.rmdir(name, inode);
    else dir.unlink(name, inode);
    this.touchTimes(inode, false);
    this.touchTimes(dir, true);
    if (!isDirectory) this.notifier.inodeEvent(inode, IN_ATTRIB);
    this.notifier.event(victim, isDirectory ? IN_DELETE | IN_ISDIR : IN_DELETE);
    detachMountsAt(victim);
    victim.forget();
  }

  /** A name is gone, and no call of ours did that. */
  nameLost(victim: DentryNode): void {
    this.notifier.event(victim, isDir(victim.inode.mode) ? IN_DELETE | IN_ISDIR : IN_DELETE);
  }

  /**
   * Give a file another name. `target` is what is called that now: it goes away,
   * or trades places with `exchange`. With `whiteout` a whiteout of that owner
   * takes the old name.
   */
  move(source: DentryNode, to: DentryNode, name: ByteString, target: DentryNode | null, exchange = false, whiteout: Owner | null = null, onlyNew = false): void {
    const from = source.parent!;
    const old = source.name;
    from.inode.rename(old, source.inode, to.inode, name, target?.inode ?? null, exchange, onlyNew);
    if (whiteout) from.inode.create(old, S_IFCHR, whiteout, 0);
    const cookie = this.notifier.newCookie();
    const inPlace = from === to ? IN_SAME_DIR : 0;
    this.notifier.renamed(from, old, to, name, source.inode);
    this.notifier.nameEvent(from, old, source.inode, IN_MOVED_FROM | inPlace, cookie);
    if (exchange) {
      source.trade(target!);
      this.touchTimes(target!.inode, false);
    } else {
      if (target) {
        this.touchTimes(target.inode, false);
        detachMountsAt(target);
        target.forget();
        this.notifier.inodeEvent(target.inode, IN_ATTRIB);
      }
      source.moveTo(to, name);
    }
    this.touchTimes(source.inode, false);
    this.touchTimes(from.inode, true);
    if (to !== from) this.touchTimes(to.inode, true);
    this.notifier.nameEvent(to, name, source.inode, IN_MOVED_TO | inPlace, cookie);
    this.notifier.moved(source.inode);
    if (exchange) {
      const back = this.notifier.newCookie();
      this.notifier.renamed(to, name, from, old, target!.inode);
      this.notifier.nameEvent(to, name, target!.inode, IN_MOVED_FROM | inPlace, back);
      this.notifier.nameEvent(from, old, target!.inode, IN_MOVED_TO | inPlace, back);
      this.notifier.moved(target!.inode);
    }
  }

  // -------------------------------------------------------------------------
  // Attributes
  // -------------------------------------------------------------------------

  private frozen(inode: Inode): boolean {
    return (inode.attributes & (FS_IMMUTABLE_FL | FS_APPEND_FL)) !== 0;
  }
  /** Whether attributes are for the caller to change, or for somebody else to decide about. */
  private mayManage(t: Task, inode: Inode, owner: Owner): boolean {
    return !inode.sb.checksOwners || ownsOrMay(t, owner);
  }

  chmod(t: Task, place: Place, mode: number): void {
    const { inode } = place.dentry;
    if (place.mount.readOnly) fail(EROFS);
    if (this.frozen(inode)) fail(EPERM);
    if (isLink(inode.mode)) fail(EOPNOTSUPP);
    const owner = place.mount.ownerOf(inode);
    if (isUnmapped(owner)) fail(EOVERFLOW);
    if (!this.mayManage(t, inode, owner)) fail(EPERM);
    mode &= 0o7777;
    if (mode & S_ISGID && inode.sb.checksOwners && !t.cred.inGroup(owner.gid) && !t.capableOver(CAP_FSETID, owner)) mode &= ~S_ISGID;
    inode.setAttributes({ mode, ctime: this.kernel.realtime() });
    if (!inode.sb.remote) chmodAcl(inode, mode);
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
    if (inode.sb.checksOwners) {
      if (uid !== -1 && !(cred.fsuid === owner.uid && uid === owner.uid) && !may(owner.uid)) fail(EPERM);
      if (gid !== -1 && !(cred.fsuid === owner.uid && (gid === owner.gid || cred.inGroup(gid))) && !may(owner.gid)) fail(EPERM);
    }
    if (inode.beforeOwner) {
      inode.beforeOwner(change);
    } else if (!isDir(inode.mode)) {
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
    if (inode.sb.remote) return;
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
    const mine = this.mayManage(t, inode, owner);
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
    if (inode.sb.remote) [change.atimeNow, change.mtimeNow] = [atime === 'now', mtime === 'now'];
    inode.setAttributes(change);
    this.notifier.event(place.dentry, IN_ATTRIB);
  }

  /** A file was read. */
  touchAtime(t: Task, place: { mount: { flags: number; readOnly?: boolean }; dentry: { inode: Inode } }): void {
    const { inode } = place.dentry;
    const { flags } = place.mount;
    if (inode.sb.remote) return;
    if (flags & MS_NOATIME || (place.mount as MountNode).readOnly || inode.attributes & FS_NOATIME_FL) return;
    if (flags & MS_NODIRATIME && isDir(inode.mode)) return;
    const now = this.kernel.realtime();
    if (flags & MS_RELATIME && inode.atime > inode.mtime && inode.atime > inode.ctime && now - inode.atime < DAY) return;
    if (inode.atime === now) return;
    void t;
    inode.atime = now;
    inode.markDirty();
  }

  /** The new length of a file, after all checks. `via` is the open file it is done with. */
  setSize(t: Task, inode: Inode, size: number, owner: Owner, via?: OpenFile): void {
    if (inode.swapping) fail(ETXTBSY);
    inode.checkSize();
    if (size > inode.sb.maxFileSize) fail(EFBIG);
    if (size > inode.size && size > t.limit(RLIMIT_FSIZE)) {
      t.raise(SIGXFSZ);
      fail(EFBIG);
    }
    if (inode.sb.remote) return inode.resize(size, via);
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
      inode.willChange(size);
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
      if (type === 0o040000 && inode.mode & S_ISVTX && write && !this.mayManage(t, inode, owner)) fail(EPERM);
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
      if (!this.mayManage(t, inode, owner)) fail(EPERM);
      if (isLink(inode.mode)) fail(EOPNOTSUPP);
    } else if (!inode.sb.remote && (write || !inode.ownXattrs.includes(name))) {
      if (!name.startsWith('system.') && !permitted(t, inode, mask, owner)) fail(EACCES);
      fail(EOPNOTSUPP);
    }
  }

  /** `room` is how much the caller takes, 0 when only the length counts. */
  getXattr(t: Task, place: Place, name: ByteString, room: number): Uint8Array {
    this.xattrAccess(t, place, name, MAY_READ);
    const { inode } = place.dentry;
    const isAcl = name === ACL_ACCESS || name === ACL_DEFAULT;
    const value = inode.getXattr(name, isAcl ? PAGE_SIZE : room);
    const { userns } = t.cred;
    if (name === FILE_CAPS && !inode.sb.remote) return showFileCaps(value, place.mount, userns);
    if (!isAcl) return value;
    const { ids } = place.mount;
    return convertAcl(value, (id) => userns.uidFromHost(ids ? ids.seenUid(id) : id), (id) => userns.gidFromHost(ids ? ids.seenGid(id) : id));
  }

  setXattr(t: Task, place: Place, name: ByteString, value: Uint8Array, flags: number): void {
    if (flags & ~(XATTR_CREATE | XATTR_REPLACE)) fail(EINVAL);
    this.xattrAccess(t, place, name, MAY_WRITE);
    const { inode } = place.dentry;
    if (name === ACL_ACCESS || name === ACL_DEFAULT) {
      const { userns } = t.cred;
      const { mount } = place;
      const need = (id: number): number => (id < 0 ? fail(EINVAL) : id);
      value = convertAcl(value, (id) => need(mount.storedUid(userns.needUid(id))), (id) => need(mount.storedGid(userns.needGid(id))));
      const acl = parseAcl(value);
      if (name === ACL_DEFAULT && !isDir(inode.mode)) fail(acl.length > 0 ? EACCES : EINVAL);
      if (acl.length === 0) return this.removeXattr(t, place, name);
      validateAcl(acl);
      forgetAcl(inode);
      if (name === ACL_ACCESS && !inode.sb.remote) {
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

  listXattr(t: Task, place: Place, room: number): ByteString[] {
    if (place.dentry.inode.sb.remote) return place.dentry.inode.listXattr(room);
    return place.dentry.inode.listXattr().filter((n) => !n.startsWith('trusted.') || t.cred.capable(CAP_SYS_ADMIN, this.kernel.initUserns));
  }

  mayChangeFlags(t: Task, place: Place): void {
    const { inode } = place.dentry;
    if (place.mount.readOnly) fail(EROFS);
    if (!this.mayManage(t, inode, place.mount.ownerOf(inode))) fail(EPERM);
  }
  /** chattr(1) */
  setFlags(t: Task, place: Place, flags: number): void {
    const { inode } = place.dentry;
    this.mayChangeFlags(t, place);
    if (inode.attributeCall) {
      inode.attributeCall(FS_IOC_FSGETXATTR, 28);
      inode.attributeCall(FS_IOC_SETFLAGS, 0, new StructWriter(4).u32(flags).bytes);
      return;
    }
    const special = FS_IMMUTABLE_FL | FS_APPEND_FL;
    if ((flags ^ inode.attributes) & special && !t.capable(CAP_LINUX_IMMUTABLE)) fail(EPERM);
    inode.setFlags(flags);
    this.touchTimes(inode, false);
  }

  // -------------------------------------------------------------------------
  // For the network
  // -------------------------------------------------------------------------

  createSocket(t: Task, path: ByteString): Inode {
    const slot = walkSlot(t, path, { creating: true });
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

