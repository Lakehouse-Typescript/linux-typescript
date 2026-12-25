/** POSIX access control lists, see acl(5). They are stored as extended attributes. */
import type { Cred } from '../kernel/cred.ts';
import { EINVAL, EIO, ENODATA, EOPNOTSUPP, Errno, fail } from '../kernel/errno.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { SeenOwner } from './owner.ts';
import type { Inode, Owner } from './vfs.ts';

export const ACL_ACCESS = 'system.posix_acl_access';
export const ACL_DEFAULT = 'system.posix_acl_default';

const USER_OBJ = 0x01;
const USER = 0x02;
const GROUP_OBJ = 0x04;
const GROUP = 0x08;
const MASK = 0x10;
const OTHER = 0x20;

export interface AclEntry {
  tag: number;
  perm: number;
  id: number;
}

const cached = Symbol('acl');

export function parseAcl(value: Uint8Array): AclEntry[] {
  if (value.length < 4 || (value.length - 4) % 8 !== 0) fail(EINVAL);
  const r = new StructReader(value);
  if (r.u32() !== 2) fail(EOPNOTSUPP);
  const out: AclEntry[] = [];
  while (r.left >= 8) out.push({ tag: r.u16(), perm: r.u16(), id: r.u32() });
  return out;
}

export function formatAcl(entries: readonly AclEntry[]): Uint8Array {
  const w = new StructWriter(4 + entries.length * 8).u32(2);
  for (const e of entries) w.u16(e.tag).u16(e.perm).u32(e.id >>> 0);
  return w.bytes;
}

/** The same list with other ids. */
export function convertAcl(value: Uint8Array, uid: (n: number) => number, gid: (n: number) => number): Uint8Array {
  return formatAcl(parseAcl(value).map((e) => (e.tag === USER ? { ...e, id: uid(e.id) } : e.tag === GROUP ? { ...e, id: gid(e.id) } : e)));
}

/** The rules of acl(5) for a valid list. */
export function validateAcl(entries: readonly AclEntry[]): void {
  const count = (tag: number): number => entries.filter((e) => e.tag === tag).length;
  if (entries.some((e) => e.perm & ~7)) fail(EINVAL);
  if (count(USER_OBJ) !== 1 || count(GROUP_OBJ) !== 1 || count(OTHER) !== 1 || count(MASK) > 1) fail(EINVAL);
  const named = count(USER) + count(GROUP);
  if (named > 0 && count(MASK) === 0) fail(EINVAL);
  if (entries.length !== 3 + named + count(MASK)) fail(EINVAL);
}

function load(inode: Inode, name: string): AclEntry[] | null {
  if (!inode.sb.usesAcls) return null;
  try {
    const acl = parseAcl(inode.getXattr(name));
    validateAcl(acl);
    return acl;
  } catch (e) {
    if (e instanceof Errno && (e.errno === ENODATA || e.errno === EOPNOTSUPP)) return null;
    // A disk that is damaged, or a server that makes things up.
    if (e instanceof Errno && e.errno === EINVAL) fail(EIO);
    throw e;
  }
}

export function accessAcl(inode: Inode): AclEntry[] | null {
  let acl = inode.attached.get(cached) as AclEntry[] | null | undefined;
  if (acl === undefined) inode.attached.set(cached, (acl = load(inode, ACL_ACCESS)));
  return acl;
}

/** The attribute changed. */
export function forgetAcl(inode: Inode): void {
  inode.attached.delete(cached);
}

/** Decide by the access list for someone who is not the owner. Null when the file has none. */
export function checkAcl(cred: Cred, inode: Inode, mask: number, owner: Owner): boolean | null {
  const acl = accessAcl(inode);
  if (!acl) return null;
  const ids = owner instanceof SeenOwner ? owner.ids : null;
  const limit = acl.find((e) => e.tag === MASK)?.perm ?? 7;
  const user = acl.find((e) => e.tag === USER && (ids ? ids.seenUid(e.id) : e.id) === cred.fsuid);
  if (user) return (user.perm & limit & mask) === mask;
  let member = false;
  for (const e of acl) {
    if ((e.tag === GROUP_OBJ && cred.inGroup(owner.gid)) || (e.tag === GROUP && cred.inGroup(ids ? ids.seenGid(e.id) : e.id))) {
      member = true;
      if ((e.perm & limit & mask) === mask) return true;
    }
  }
  if (member) return false;
  return (acl.find((e) => e.tag === OTHER)!.perm & mask) === mask;
}

/** What chmod does to a file with a list: the group bits become the mask. */
export function chmodAcl(inode: Inode, mode: number): void {
  const acl = accessAcl(inode);
  if (!acl) return;
  const hasMask = acl.some((e) => e.tag === MASK);
  const next = acl.map((e) => {
    if (e.tag === USER_OBJ) return { ...e, perm: (mode >>> 6) & 7 };
    if (e.tag === (hasMask ? MASK : GROUP_OBJ)) return { ...e, perm: (mode >>> 3) & 7 };
    if (e.tag === OTHER) return { ...e, perm: mode & 7 };
    return e;
  });
  inode.setXattr(ACL_ACCESS, formatAcl(next), 0);
  forgetAcl(inode);
}

/** Mode bits that belong to an access list. */
export function aclMode(acl: readonly AclEntry[]): number {
  const perm = (tag: number): number => acl.find((e) => e.tag === tag)?.perm ?? 0;
  const group = acl.some((e) => e.tag === MASK) ? perm(MASK) : perm(GROUP_OBJ);
  return (perm(USER_OBJ) << 6) | (group << 3) | perm(OTHER);
}

/** Whether a list says more than the mode bits do. */
export const isMinimal = (acl: readonly AclEntry[]): boolean => acl.length === 3;

/**
 * A new file in a directory with a default list inherits it. Returns the mode to
 * use (the umask does not apply then), or null when there is no default list.
 */
export function inheritAcl(dir: Inode, mode: number): { mode: number; access: AclEntry[] | null; default: AclEntry[] } | null {
  const base = load(dir, ACL_DEFAULT);
  if (!base) return null;
  const hasMask = base.some((e) => e.tag === MASK);
  const access = base.map((e) => {
    if (e.tag === USER_OBJ) return { ...e, perm: e.perm & (mode >>> 6) & 7 };
    if (e.tag === (hasMask ? MASK : GROUP_OBJ)) return { ...e, perm: e.perm & (mode >>> 3) & 7 };
    if (e.tag === OTHER) return { ...e, perm: e.perm & mode & 7 };
    return e;
  });
  return { mode: (mode & ~0o777) | aclMode(access), access: isMinimal(access) ? null : access, default: base };
}
