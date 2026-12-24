/** fanotify_init(2) and fanotify_mark(2). What the marks do is in src/fs/fanotify.ts. */
import {
  ENTRY_EVENTS, FAN_CLASS_CONTENT, FAN_CLASS_PRE_CONTENT, FAN_CLOEXEC, FAN_ENABLE_AUDIT, FAN_EVENT_ON_CHILD, FAN_FS_ERROR,
  FAN_MARK_EVICTABLE, FAN_MARK_IGNORE, FAN_MARK_IGNORED_SURV_MODIFY, FAN_MNT_ATTACH, FAN_MNT_DETACH, FAN_NONBLOCK, FAN_ONDIR, FAN_PRE_ACCESS, FAN_RENAME, FAN_REPORT_DIR_FID, FAN_REPORT_FD_ERROR, FAN_REPORT_FID, FAN_REPORT_MNT, FAN_REPORT_NAME,
  FAN_REPORT_PIDFD, FAN_REPORT_TARGET_FID, FAN_REPORT_TID, FAN_UNLIMITED_MARKS, FAN_UNLIMITED_QUEUE, FanotifyGroup, INODE_EVENTS, MOUNT_EVENTS,
  PATH_EVENTS, QUESTIONS,
} from '../../fs/fanotify.ts';
import type { MarkKind, MarkTarget } from '../../fs/fanotify.ts';
import { hasHandles } from '../../fs/handle.ts';
import type { MountNode } from '../../fs/mount.ts';
import { NsInode } from '../../fs/nsfs.ts';
import {
  isDir, O_ACCMODE, O_APPEND, O_CLOEXEC, O_DSYNC, O_LARGEFILE, O_NOATIME, O_NONBLOCK, O_SYNC,
} from '../../fs/vfs.ts';
import type { Inode } from '../../fs/vfs.ts';
import { MAY_READ, permitted, walk } from '../../fs/walk.ts';
import type { Place } from '../../fs/walk.ts';
import { CAP_SYS_ADMIN } from '../cred.ts';
import {
  EACCES, EBADF, EEXIST, EINVAL, EISDIR, EMFILE, ENOENT, ENOTDIR, EOPNOTSUPP, EPERM, fail,
} from '../errno.ts';
import { RLIMIT_NOFILE } from '../limits.ts';
import type { Task } from '../task.ts';
import { AT_FDCWD, pathArg, placeOf } from './common.ts';
import type { Table } from './common.ts';

const FID_MODE = FAN_REPORT_FID | FAN_REPORT_DIR_FID | FAN_REPORT_NAME | FAN_REPORT_TARGET_FID;
const INIT_FLAGS =
  FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT | FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS | FAN_ENABLE_AUDIT |
  FAN_REPORT_PIDFD | FAN_REPORT_TID | FID_MODE | FAN_REPORT_FD_ERROR | FAN_REPORT_MNT;
/** What a group without CAP_SYS_ADMIN may ask for. */
const OPEN_TO_ALL = FAN_CLOEXEC | FAN_NONBLOCK | FID_MODE;
const EVENT_FLAGS = O_ACCMODE | O_APPEND | O_DSYNC | O_NOATIME | O_NONBLOCK | O_SYNC | O_CLOEXEC | O_LARGEFILE;

function init(t: Task, flags: number, eventFlags: number): number {
  const trusted = t.capable(CAP_SYS_ADMIN);
  if (!trusted && (flags & ~OPEN_TO_ALL || !(flags & FID_MODE))) fail(EPERM);
  if (flags & ~INIT_FLAGS) fail(EINVAL);
  if (flags & FAN_REPORT_PIDFD && flags & FAN_REPORT_TID) fail(EINVAL);
  if (eventFlags & ~EVENT_FLAGS || (eventFlags & O_ACCMODE) === O_ACCMODE) fail(EINVAL);
  const level = flags & (FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT);
  if (level === (FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT)) fail(EINVAL);
  if (flags & (FID_MODE | FAN_REPORT_MNT) && level !== 0) fail(EINVAL);
  if (flags & FID_MODE && flags & FAN_REPORT_MNT) fail(EINVAL);
  if (flags & FAN_REPORT_NAME && !(flags & FAN_REPORT_DIR_FID)) fail(EINVAL);
  if (flags & FAN_REPORT_TARGET_FID && !(flags & FAN_REPORT_NAME && flags & FAN_REPORT_FID)) fail(EINVAL);
  if (t.files.size >= t.limit(RLIMIT_NOFILE) && t.files.reserve() < 0) fail(EMFILE);
  return t.files.install(new FanotifyGroup(t.kernel, t.cred.uid, flags, eventFlags, !trusted), (flags & FAN_CLOEXEC) !== 0);
}

// Flags of fanotify_mark(2).
const ADD = 0x1;
const REMOVE = 0x2;
const DONT_FOLLOW = 0x4;
const ONLYDIR = 0x8;
const MOUNT = 0x10;
const IGNORED_MASK = 0x20;
const FLUSH = 0x80;
const FILESYSTEM = 0x100;
const KIND = MOUNT | FILESYSTEM;
const MARK_FLAGS =
  ADD | REMOVE | DONT_FOLLOW | ONLYDIR | KIND | IGNORED_MASK | FAN_MARK_IGNORED_SURV_MODIFY | FLUSH | FAN_MARK_EVICTABLE | FAN_MARK_IGNORE;
const EXTRA = FAN_ONDIR | FAN_EVENT_ON_CHILD;
const ALL_EVENTS = PATH_EVENTS | INODE_EVENTS | QUESTIONS | FAN_FS_ERROR | EXTRA;
/** Filesystems where a file can be filled in while it is used. */
const PROVIDABLE = new Set(['ext2', 'ext3', 'ext4', 'xfs', 'btrfs']);

function markAt(t: Task, dirfd: number, path: number, flags: number): Place | { inode: Inode } {
  if (path === 0) {
    if (dirfd === AT_FDCWD) fail(EBADF);
    const f = t.files.get(dirfd);
    if (flags & ONLYDIR && !isDir(f.inode.mode)) fail(ENOTDIR);
    return f.path ? placeOf(f) : f;
  }
  const base = dirfd === AT_FDCWD ? undefined : placeOf(t.files.get(dirfd, true));
  const place = walk(t, pathArg(t, path), { base, follow: !(flags & DONT_FOLLOW) });
  if (flags & ONLYDIR && !isDir(place.dentry.inode.mode)) fail(ENOTDIR);
  return place;
}

function mark(t: Task, fd: number, flags: number, mask: number, dirfd: number, path: number): number {
  if (mask >= 2 ** 32) fail(EINVAL);
  mask |= 0;
  if (flags & ~MARK_FLAGS) fail(EINVAL);
  const kinds: Record<number, MarkKind> = { 0: 'inode', [MOUNT]: 'mount', [FILESYSTEM]: 'filesystem', [KIND]: 'namespace' };
  const kind = kinds[flags & KIND]!;
  const action = flags & (ADD | REMOVE | FLUSH);
  if (action === FLUSH) {
    if (flags & ~(KIND | FLUSH)) fail(EINVAL);
  } else {
    if (action !== ADD && action !== REMOVE) fail(EINVAL);
    if (mask === 0) fail(EINVAL);
  }
  const ownRules = (flags & FAN_MARK_IGNORE) !== 0;
  const ignoring = (flags & (IGNORED_MASK | FAN_MARK_IGNORE)) !== 0;
  if (ownRules && flags & IGNORED_MASK) fail(EINVAL);
  if (mask & ~(kind === 'namespace' ? MOUNT_EVENTS : ALL_EVENTS)) fail(EINVAL);
  if (flags & FAN_MARK_EVICTABLE && kind !== 'inode') fail(EINVAL);
  // Without the promise to survive changes, an ignore mask with its own rules is for single files.
  const lasting = (flags & FAN_MARK_IGNORED_SURV_MODIFY) !== 0;
  if (ownRules && !lasting && action === ADD && kind !== 'inode') fail(EINVAL);

  const g = t.files.get(fd);
  if (!(g instanceof FanotifyGroup)) return fail(EINVAL);
  const { settings } = g;
  if (g.restricted && kind !== 'inode') fail(EPERM);
  if ((kind === 'namespace') !== ((settings & FAN_REPORT_MNT) !== 0)) fail(EINVAL);
  const questions = mask & QUESTIONS;
  if (questions && g.level === 0) fail(EINVAL);
  if (questions & FAN_PRE_ACCESS && (!(g.level & FAN_CLASS_PRE_CONTENT) || mask & FAN_ONDIR)) fail(EINVAL);
  if (mask & FAN_FS_ERROR && kind !== 'filesystem') fail(EINVAL);
  if (mask & (INODE_EVENTS | FAN_FS_ERROR) && (!g.byHandle || kind === 'mount')) fail(EINVAL);
  if (mask & FAN_RENAME && !(settings & FAN_REPORT_NAME)) fail(EINVAL);
  if (action === FLUSH) {
    g.flushMarks(kind);
    return 0;
  }

  const place = markAt(t, dirfd, path, flags);
  const inode = 'dentry' in place ? place.dentry.inode : place.inode;
  if (!permitted(t, inode, MAY_READ, 'dentry' in place ? place.mount.ownerOf(inode) : inode)) fail(EACCES);
  const onDir = isDir(inode.mode);
  if (questions && inode.sb.type.name === 'proc') fail(EINVAL);
  if (questions & FAN_PRE_ACCESS && !PROVIDABLE.has(inode.sb.type.name)) fail(EOPNOTSUPP);
  if (g.byHandle && kind !== 'inode' && !hasHandles(inode)) fail(EOPNOTSUPP);
  let on: MarkTarget = inode;
  if (kind !== 'inode') {
    if (kind === 'namespace') on = inode instanceof NsInode && inode.target.kind === 'mnt' ? inode.target.ns : fail(EINVAL);
    else if (!('dentry' in place)) return fail(EINVAL);
    else on = kind === 'mount' ? (place.mount as MountNode) : inode.sb;
  } else if (!onDir && mask & (ENTRY_EVENTS | EXTRA) && (settings & FAN_REPORT_TARGET_FID || mask & FAN_RENAME || ownRules)) {
    // Events of a directory make no sense for a file. Older kinds of groups let that pass.
    fail(ENOTDIR);
  }
  if (ownRules && !lasting && onDir && action === ADD) fail(EISDIR);

  const have = g.marks.get(on);
  if (action === REMOVE) {
    if (!have) return fail(ENOENT);
    if (ignoring) have.ignore &= ~mask;
    else g.setMask(have, have.mask & ~mask);
    if (have.mask === 0 && have.ignore === 0) g.removeMark(have);
    return 0;
  }
  if (have) {
    if (flags & FAN_MARK_EVICTABLE && !(have.flags & FAN_MARK_EVICTABLE)) fail(EEXIST);
    if (ignoring && have.flags & FAN_MARK_IGNORE) {
      if (!ownRules) fail(EEXIST);
      if (!lasting && have.flags & FAN_MARK_IGNORED_SURV_MODIFY) fail(EEXIST);
    }
  }
  const m = have ?? g.addMark(on, kind, flags & FAN_MARK_EVICTABLE);
  if (!(flags & FAN_MARK_EVICTABLE) && m.flags & FAN_MARK_EVICTABLE) g.settle(m);
  if (ignoring) {
    m.ignore |= mask;
    if (lasting) m.flags |= FAN_MARK_IGNORED_SURV_MODIFY;
    if (ownRules) m.flags |= FAN_MARK_IGNORE;
  } else {
    g.setMask(m, m.mask | mask);
  }
  if (kind === 'namespace') {
    const { marks } = t.kernel.files.notifier;
    const ns = on as MountNode['namespace'] & object;
    ns.onMount ??= (mount, what) => marks.mountChanged(ns, mount, { comes: FAN_MNT_ATTACH, goes: FAN_MNT_DETACH, moves: MOUNT_EVENTS }[what]);
  }
  return 0;
}

export const fanotifyCalls: Table = {
  fanotify_init: (t, flags, eventFlags) => init(t, flags | 0, eventFlags | 0),
  fanotify_mark: (t, fd, flags, mask, dirfd, path) => mark(t, fd | 0, flags | 0, mask, dirfd | 0, path),
};
