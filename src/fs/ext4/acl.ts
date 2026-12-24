import { EINVAL, EUCLEAN, fail } from '../../kernel/errno.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';

/**
 * POSIX access control lists, see acl(5). User space passes them as attributes
 * in one form (version 2, every entry with an id), the disk has a shorter one
 * (version 1, an id only for named users and groups).
 */
export interface AclEntry {
  tag: number;
  perm: number;
  id: number;
}

export const ACL_USER_OBJ = 1;
export const ACL_USER = 2;
export const ACL_GROUP_OBJ = 4;
export const ACL_GROUP = 8;
export const ACL_MASK = 0x10;
export const ACL_OTHER = 0x20;

const NO_ID = 0xffffffff;
const named = (tag: number): boolean => tag === ACL_USER || tag === ACL_GROUP;

/** Entries in the prescribed order, one of each basic kind, and a mask if someone is named. */
function isValid(list: readonly AclEntry[]): boolean {
  let previous = 0;
  const seen = new Set<number>();
  for (const e of list) {
    if (![ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_GROUP, ACL_MASK, ACL_OTHER].includes(e.tag) || e.perm > 7) return false;
    if (e.tag < previous || (e.tag === previous && !named(e.tag))) return false;
    if (named(e.tag) && e.id === NO_ID) return false;
    previous = e.tag;
    seen.add(e.tag);
  }
  if (!seen.has(ACL_USER_OBJ) || !seen.has(ACL_GROUP_OBJ) || !seen.has(ACL_OTHER)) return false;
  return seen.has(ACL_MASK) || (!seen.has(ACL_USER) && !seen.has(ACL_GROUP));
}

export function aclFromUser(value: Uint8Array): AclEntry[] {
  if (value.length < 4 || (value.length - 4) % 8 !== 0) fail(EINVAL);
  const r = new StructReader(value);
  if (r.u32() !== 2) fail(EINVAL);
  const list: AclEntry[] = [];
  while (r.left > 0) list.push({ tag: r.u16(), perm: r.u16(), id: r.u32() });
  if (list.length > 0 && !isValid(list)) fail(EINVAL);
  return list;
}

export function aclToUser(list: readonly AclEntry[]): Uint8Array {
  const w = new StructWriter(4 + 8 * list.length).u32(2);
  for (const e of list) w.u16(e.tag).u16(e.perm).u32(named(e.tag) ? e.id : NO_ID);
  return w.bytes;
}

export function aclFromDisk(value: Uint8Array): AclEntry[] {
  const r = new StructReader(value);
  if (r.left < 4 || r.u32() !== 1) fail(EUCLEAN);
  const list: AclEntry[] = [];
  while (r.left > 0) {
    if (r.left < 4) fail(EUCLEAN);
    const tag = r.u16();
    const perm = r.u16();
    if (named(tag) && r.left < 4) fail(EUCLEAN);
    list.push({ tag, perm, id: named(tag) ? r.u32() : NO_ID });
  }
  if (!isValid(list)) fail(EUCLEAN);
  return list;
}

export function aclToDisk(list: readonly AclEntry[]): Uint8Array {
  const size = list.reduce((n, e) => n + (named(e.tag) ? 8 : 4), 4);
  const w = new StructWriter(size).u32(1);
  for (const e of list) {
    w.u16(e.tag).u16(e.perm);
    if (named(e.tag)) w.u32(e.id);
  }
  return w.bytes;
}
