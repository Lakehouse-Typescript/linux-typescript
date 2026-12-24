import { EINVAL, fail } from '../../kernel/errno.ts';
import type { ByteString } from '../../lib/bytes.ts';

/** Mount options, see ext4(5). */
export interface Options {
  /** What to do when the disk turns out to be damaged. Null: as the superblock says. */
  errors: 'continue' | 'remount-ro' | 'panic' | null;
  /** Read this copy of the superblock, in units of 1024 bytes. */
  superBlock: number | null;
  /** Ignore the journal. */
  noload: boolean;
  /** Wait for the disk to write its cache. */
  barrier: boolean;
  /** Seconds between commits. */
  commit: number;
  discard: boolean;
  acl: boolean;
  userXattr: boolean;
  /** Who may use reserved blocks. Null: as the superblock says. */
  resuid: number | null;
  resgid: number | null;
  /** Give up, as after an error of the disk. Takes effect when the options change. */
  abort: boolean;
  /** Shown in /proc/mounts. All modes work like "ordered". */
  data: 'ordered' | 'journal' | 'writeback' | null;
}

export const defaultOptions = (): Options => ({
  errors: null, superBlock: null, noload: false, barrier: true, commit: 5, discard: false, acl: true, userXattr: true, resuid: null, resgid: null, abort: false, data: null,
});

/** Options that change nothing here, but are known to be used. */
const IGNORED = new Set([
  'delalloc', 'nodelalloc', 'auto_da_alloc', 'noauto_da_alloc', 'block_validity', 'noblock_validity', 'dioread_lock', 'dioread_nolock',
  'dioread_nolock', 'init_itable', 'noinit_itable', 'journal_checksum', 'nojournal_checksum', 'journal_async_commit', 'i_version', 'grpid',
  'nogrpid', 'bsdgroups', 'sysvgroups', 'usrquota', 'grpquota', 'prjquota', 'quota', 'noquota', 'lazytime', 'nolazytime', 'orlov', 'oldalloc',
  'bh', 'nobh', 'mblk_io_submit', 'nomblk_io_submit', 'minixdf', 'bsddf', 'debug', 'nouid32', 'prefetch_block_bitmaps',
  'no_prefetch_block_bitmaps', 'nombcache', 'warn_on_error', 'nowarn_on_error', 'defaults', 'rw', 'ro',
]);
const IGNORED_WITH_VALUE = new Set([
  'stripe', 'inode_readahead_blks', 'journal_ioprio', 'max_batch_time', 'min_batch_time', 'max_dir_size_kb', 'init_itable', 'auto_da_alloc',
  'usrjquota', 'grpjquota', 'jqfmt', 'mb_optimize_scan',
]);

export function parseOptions(text: ByteString, into: Options): Options {
  const o = { ...into };
  const number = (v: string | undefined): number => (v !== undefined && /^\d+$/.test(v) ? Number(v) : fail(EINVAL));
  for (const item of text.split(',')) {
    if (item === '') continue;
    const eq = item.indexOf('=');
    const key = eq < 0 ? item : item.slice(0, eq);
    const value = eq < 0 ? undefined : item.slice(eq + 1);
    switch (key) {
      case 'errors':
        if (value !== 'continue' && value !== 'remount-ro' && value !== 'panic') return fail(EINVAL);
        o.errors = value;
        break;
      case 'data':
        if (value !== 'ordered' && value !== 'journal' && value !== 'writeback') return fail(EINVAL);
        o.data = value;
        break;
      case 'sb': o.superBlock = number(value); break;
      case 'noload': case 'norecovery': o.noload = true; break;
      case 'barrier': o.barrier = value === undefined || number(value) !== 0; break;
      case 'nobarrier': o.barrier = false; break;
      case 'commit': o.commit = number(value) || 5; break;
      case 'discard': o.discard = true; break;
      case 'nodiscard': o.discard = false; break;
      case 'acl': o.acl = true; break;
      case 'noacl': o.acl = false; break;
      case 'user_xattr': o.userXattr = true; break;
      case 'nouser_xattr': o.userXattr = false; break;
      case 'abort': o.abort = true; break;
      case 'resuid': o.resuid = number(value); break;
      case 'resgid': o.resgid = number(value); break;
      default:
        if (value === undefined ? !IGNORED.has(key) && !IGNORED_WITH_VALUE.has(key) : !IGNORED_WITH_VALUE.has(key)) fail(EINVAL);
    }
  }
  return o;
}

/** The part of /proc/mounts after the general options. Only what differs from the default. */
export function showOptions(o: Options): ByteString {
  const list: string[] = [];
  if (o.superBlock !== null) list.push(`sb=${o.superBlock}`);
  if (o.resuid !== null) list.push(`resuid=${o.resuid}`);
  if (o.resgid !== null) list.push(`resgid=${o.resgid}`);
  if (o.errors !== null) list.push(`errors=${o.errors}`);
  if (!o.userXattr) list.push('nouser_xattr');
  if (!o.acl) list.push('noacl');
  if (!o.barrier) list.push('nobarrier');
  if (o.commit !== 5) list.push(`commit=${o.commit}`);
  if (o.discard) list.push('discard');
  if (o.noload) list.push('norecovery');
  if (o.abort) list.push('abort');
  if (o.data !== null) list.push(`data=${o.data}`);
  return list.map((s) => `,${s}`).join('');
}
