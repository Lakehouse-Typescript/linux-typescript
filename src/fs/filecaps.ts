/**
 * Capabilities of program files, see "File capabilities" and "Namespaced file
 * capabilities" in capabilities(7). Version 3 of the attribute names the root
 * user of the user namespace in which they count. Version 2 has no such name
 * and counts where the filesystem was mounted.
 */
import { CAPS_ALL } from '../kernel/cred.ts';
import type { CapSet, Cred, UserNamespace } from '../kernel/cred.ts';
import { EINVAL, ENODATA, ENOTDIR, EOPNOTSUPP, EOVERFLOW, Errno, fail } from '../kernel/errno.ts';
import { StructReader } from '../lib/struct.ts';
import type { MountNode } from './mount.ts';
import type { Inode } from './vfs.ts';

export const FILE_CAPS = 'security.capability';

const V2_SIZE = 20;
const V3_SIZE = 24;

export interface FileCaps {
  permitted: CapSet;
  inheritable: CapSet;
  effective: boolean;
}

const revision = (value: Uint8Array): number => value[3] ?? 0;
const rootIn = (value: Uint8Array): number => new StructReader(value).at(V2_SIZE).u32();

function version2(value: Uint8Array): Uint8Array {
  const out = value.slice(0, V2_SIZE);
  out[3] = 2;
  return out;
}
function version3(value: Uint8Array, root: number): Uint8Array {
  const out = new Uint8Array(V3_SIZE);
  out.set(value.subarray(0, V2_SIZE));
  out[3] = 3;
  new DataView(out.buffer).setUint32(V2_SIZE, root, true);
  return out;
}

/** Root of the namespace that mounted the filesystem. */
const rootOfMounter = (mount: MountNode): number => mount.sb.userns?.uidToHost(0) ?? 0;

/** Host id of the root user for whom the capabilities count, -1 if there is none. */
function rootFor(value: Uint8Array, mount: MountNode): number {
  const stored = revision(value) === 3 && value.length >= V3_SIZE ? rootIn(value) : rootOfMounter(mount);
  return mount.ids ? mount.ids.seenUid(stored) : stored;
}

/** That root is the root of `ns` or of a namespace above it. */
function countsIn(ns: UserNamespace, root: number): boolean {
  if (root < 0) return false;
  for (let at: UserNamespace | null = ns; at; at = at.parent) if (at.uidToHost(0) === root) return true;
  return false;
}

/** The attribute as a program in `ns` reads it. */
export function showFileCaps(value: Uint8Array, mount: MountNode, ns: UserNamespace): Uint8Array {
  if (value.length !== V2_SIZE && value.length !== V3_SIZE) return value;
  if (revision(value) !== 3 && !mount.ids) return value;
  const root = rootFor(value, mount);
  const id = root < 0 ? -1 : ns.uidFromHost(root);
  if (id > 0) return version3(value, id);
  return countsIn(ns, root) ? version2(value) : fail(EOVERFLOW);
}

/** What to store for an attribute that a program in `ns` wrote. */
export function storeFileCaps(value: Uint8Array, mount: MountNode, ns: UserNamespace): Uint8Array {
  const v = revision(value);
  if (!(v === 2 && value.length === V2_SIZE) && !(v === 3 && value.length === V3_SIZE)) fail(EINVAL);
  const seen = ns.uidToHost(v === 3 ? rootIn(value) : 0);
  const root = seen < 0 ? -1 : mount.storedUid(seen);
  if (root < 0) fail(EINVAL);
  return root === rootOfMounter(mount) ? version2(value) : version3(value, root);
}

/** What a program file gives to someone who runs it. Null for nothing. */
export function readFileCaps(inode: Inode, mount: MountNode, cred: Cred): FileCaps | null {
  let raw: Uint8Array;
  try {
    raw = inode.getXattr(FILE_CAPS, V3_SIZE);
  } catch (e) {
    if (e instanceof Errno && (e.errno === ENODATA || e.errno === EOPNOTSUPP || e.errno === ENOTDIR)) return null;
    throw e;
  }
  if (raw.length < 12 || !countsIn(cred.userns, rootFor(raw, mount))) return null;
  const r = new StructReader(raw);
  const magic = r.u32();
  let permitted = BigInt(r.u32());
  let inheritable = BigInt(r.u32());
  if (magic >>> 24 >= 2 && raw.length >= V2_SIZE) {
    permitted |= BigInt(r.u32()) << 32n;
    inheritable |= BigInt(r.u32()) << 32n;
  }
  return { permitted: permitted & CAPS_ALL, inheritable: inheritable & CAPS_ALL, effective: (magic & 1) !== 0 };
}
