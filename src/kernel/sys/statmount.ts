/** statmount(2) and listmount(2): questions about mounts by their number. */
import {
  MountNode, MS_DIRSYNC, MS_LAZYTIME, MS_NOATIME, MS_NODEV, MS_NODIRATIME, MS_NOEXEC, MS_NOSUID, MS_NOSYMFOLLOW, MS_PRIVATE, MS_RDONLY, MS_RELATIME, MS_SHARED,
  MS_SLAVE, MS_SYNCHRONOUS, MS_UNBINDABLE,
} from '../../fs/mount.ts';
import type { MountNamespace, PeerGroup } from '../../fs/mount.ts';
import { NsFile } from '../../fs/nsfs.ts';
import { mountRootPath, upstream } from '../../fs/proc/format.ts';
import { devMajor, devMinor } from '../../fs/vfs.ts';
import { pathString } from '../../fs/walk.ts';
import type { Place } from '../../fs/walk.ts';
import { toBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { StructWriter } from '../../lib/struct.ts';
import { CAP_SYS_ADMIN } from '../cred.ts';
import type { IdRange, UserNamespace } from '../cred.ts';
import { E2BIG, EINVAL, ENOENT, EOVERFLOW, EPERM, fail } from '../errno.ts';
import type { Task } from '../task.ts';
import { readGrowing } from './common.ts';
import type { Table } from './common.ts';

/** Numbers up to here were never given to a mount by statx(2) with STATX_MNT_ID_UNIQUE. */
const LAST_OLD_ID = 2n ** 31n;
const LSMT_ROOT = 2n ** 64n - 1n;
const LISTMOUNT_REVERSE = 1;
const MAX_LIST = 1000000;

const SB_BASIC = 0x1;
const MNT_BASIC = 0x2;
const PROPAGATE_FROM = 0x4;
const MNT_ROOT = 0x8;
const MNT_POINT = 0x10;
const FS_TYPE = 0x20;
const MNT_NS_ID = 0x40;
const MNT_OPTS = 0x80;
const FS_SUBTYPE = 0x100;
const SB_SOURCE = 0x200;
const OPT_ARRAY = 0x400;
const OPT_SEC_ARRAY = 0x800;
const SUPPORTED_MASK = 0x1000;
const MNT_UIDMAP = 0x2000;
const MNT_GIDMAP = 0x4000;
const SUPPORTED = 0x7fff;
const STRINGS = MNT_ROOT | MNT_POINT | FS_TYPE | MNT_OPTS | FS_SUBTYPE | SB_SOURCE | OPT_ARRAY | OPT_SEC_ARRAY | MNT_UIDMAP | MNT_GIDMAP;

interface Request {
  id: bigint;
  param: bigint;
  /** The namespace that is asked about, and from where its mounts are seen. */
  ns: MountNamespace;
  root: Place;
  privileged: boolean;
}

/** Another namespace can be named by a descriptor, or by its number. For the second the caller needs rights over it. */
function readRequest(t: Task, addr: number, denied: number, listing: boolean): Request {
  const r = readGrowing(t, addr, t.mem.readU32(addr), 24, 32, E2BIG);
  r.u32();
  const fd = r.i32();
  const id = r.big();
  const param = r.big();
  const nsId = r.big();
  if (id <= LAST_OLD_ID || (listing && param !== 0n && param <= LAST_OLD_ID)) fail(EINVAL);
  if (fd !== 0 && nsId !== 0n) fail(EINVAL);
  let ns = t.ns.mount;
  if (fd !== 0) {
    const f = t.files.get(fd);
    const target = f instanceof NsFile ? f.target : fail(EINVAL);
    ns = target.kind === 'mnt' ? target.ns : fail(EINVAL);
  } else if (nsId !== 0n) {
    ns = t.kernel.mountNamespaces.get(Number(nsId)) ?? fail(ENOENT);
  }
  const own = ns === t.ns.mount;
  const privileged = t.capable(CAP_SYS_ADMIN, ns.userns);
  if (!own && fd === 0 && !privileged) fail(denied);
  return { id, param, ns, root: own ? t.fs.root : { mount: ns.root, dentry: ns.root.root }, privileged };
}

/** The mount that was asked about. Without rights only those that can be reached. */
function findMount(q: Request): MountNode {
  for (const m of q.ns.root.subtree()) {
    if (BigInt(m.uniqueId) !== q.id) continue;
    if (!q.privileged && pointOf(m, q.root) === null) fail(EPERM);
    return m;
  }
  return fail(ENOENT);
}
const pointOf = (m: MountNode, root: Place): ByteString | null => pathString({ mount: m, dentry: m.root }, root);

function attributes(m: MountNode): number {
  const { flags } = m;
  let a = 0;
  if (flags & MS_RDONLY) a |= 1;
  if (flags & MS_NOSUID) a |= 2;
  if (flags & MS_NODEV) a |= 4;
  if (flags & MS_NOEXEC) a |= 8;
  if (flags & MS_NOATIME) a |= 0x10;
  else if (!(flags & MS_RELATIME)) a |= 0x20;
  if (flags & MS_NODIRATIME) a |= 0x80;
  if (m.idmap) a |= 0x100000;
  if (flags & MS_NOSYMFOLLOW) a |= 0x200000;
  return a;
}

/** The strings behind the fixed part. The empty one comes first, so that 0 stands for it. */
class Strings {
  text: ByteString = '\0';
  add(...parts: ByteString[]): number {
    const at = this.text.length;
    for (const p of parts) this.text += `${p}\0`;
    return at;
  }
}

function idMap(strings: Strings, ranges: readonly IdRange[], show: (host: number) => number): [number, number] {
  const lines = ranges.map((r) => [r.inside, show(r.host), r.count]).filter(([, id]) => id! >= 0).map((l) => l.join(' '));
  return lines.length === 0 ? [0, 0] : [lines.length, strings.add(...lines, '')];
}

const unescape = (s: ByteString): ByteString => s.replace(/\\([0-7]{3})/g, (_, n: string) => String.fromCharCode(parseInt(n, 8)));
const FIXED = 512;

function statmount(t: Task, request: number, buf: number, size: number, flags: number): number {
  if (flags !== 0) fail(EINVAL);
  const q = readRequest(t, request, EPERM, false);
  const m = findMount(q);
  const { sb } = m;
  const want = Number(q.param & BigInt(SUPPORTED));
  const strings = new Strings();
  let mask = want & (SB_BASIC | MNT_BASIC | PROPAGATE_FROM | MNT_NS_ID | SUPPORTED_MASK);
  /** Add a string if it was asked for and there is one. */
  const text = (bit: number, make: () => ByteString | null): number => {
    const s = want & bit ? make() : null;
    if (s === null || s === '') return 0;
    mask |= bit;
    return strings.add(s);
  };
  const type = text(FS_TYPE, () => sb.type.name);
  const top = text(MNT_ROOT, () => mountRootPath(m));
  const point = text(MNT_POINT, () => pointOf(m, q.root));
  const shown = want & (MNT_OPTS | OPT_ARRAY) ? sb.showOptions().slice(1) : '';
  const options = text(MNT_OPTS, () => shown);
  const each = want & OPT_ARRAY && shown !== '' ? shown.split(',').map(unescape) : [];
  const list = text(OPT_ARRAY, () => each.join('\0'));
  const source = text(SB_SOURCE, () => m.source);
  const maps = (bit: number, ranges: (u: UserNamespace) => readonly IdRange[], show: (host: number) => number): [number, number] => {
    if (!(want & bit) || !m.idmap) return [0, 0];
    mask |= bit;
    return idMap(strings, ranges(m.idmap), show);
  };
  const { userns } = t.cred;
  const uids = maps(MNT_UIDMAP, (u) => u.uidMap, (id) => userns.uidFromHost(id));
  const gids = maps(MNT_GIDMAP, (u) => u.gidMap, (id) => userns.gidFromHost(id));

  const total = FIXED + (want & STRINGS ? strings.text.length : 0);
  if (total > FIXED && size < total) fail(EOVERFLOW);
  const has = (bit: number, value: number): number => (mask & bit ? value : 0);
  const group = (g: PeerGroup | null): number => g?.id ?? 0;
  const w = new StructWriter(total).u32(Math.min(size, total)).u32(options).u64(mask);
  w.u32(has(SB_BASIC, devMajor(sb.dev))).u32(has(SB_BASIC, devMinor(sb.dev))).u64(has(SB_BASIC, sb.statfs().type));
  w.u32(has(SB_BASIC, (sb.readOnly ? 1 : 0) | (sb.syncFlags & (MS_SYNCHRONOUS | MS_DIRSYNC | MS_LAZYTIME)))).u32(type);
  w.u64(has(MNT_BASIC, m.uniqueId)).u64(has(MNT_BASIC, (m.parent ?? m).uniqueId)).u32(has(MNT_BASIC, m.id)).u32(has(MNT_BASIC, (m.parent ?? m).id));
  const propagation = (m.peers ? MS_SHARED : 0) | (m.master ? MS_SLAVE : 0) | (m.unbindable ? MS_UNBINDABLE : 0);
  w.u64(has(MNT_BASIC, attributes(m))).u64(has(MNT_BASIC, propagation || MS_PRIVATE)).u64(has(MNT_BASIC, group(m.peers))).u64(has(MNT_BASIC, group(m.master)));
  w.u64(has(PROPAGATE_FROM, group(upstream(m, q.root)))).u32(top).u32(point).u64(has(MNT_NS_ID, q.ns.inum));
  w.u32(0).u32(source).u32(each.length).u32(list).u32(0).u32(0).u64(has(SUPPORTED_MASK, SUPPORTED));
  w.u32(uids[0]).u32(uids[1]).u32(gids[0]).u32(gids[1]).at(FIXED);
  if (total > FIXED) w.raw(toBytes(strings.text));
  t.mem.write(buf, w.bytes.subarray(0, Math.min(size, total)));
  return 0;
}

function listmount(t: Task, request: number, ids: number, count: number, flags: number): number {
  if (flags & ~LISTMOUNT_REVERSE) fail(EINVAL);
  if (count > MAX_LIST) fail(EOVERFLOW);
  const q = readRequest(t, request, ENOENT, true);
  const parent = q.id === LSMT_ROOT ? null : findMount(q);
  const root = parent ? { mount: parent, dentry: parent.root } : q.root;
  const from = Number(q.param);
  const found = [...q.ns.root.subtree()].filter((m) => m !== parent && pointOf(m, root) !== null).map((m) => m.uniqueId);
  const sorted = flags & LISTMOUNT_REVERSE
    ? found.filter((id) => from === 0 || id < from).sort((a, b) => b - a)
    : found.filter((id) => id > from).sort((a, b) => a - b);
  const part = sorted.slice(0, count);
  if (part.length === 0) return 0;
  const w = new StructWriter(part.length * 8);
  for (const id of part) w.u64(id);
  t.mem.write(ids, w.bytes);
  return part.length;
}

export const statmountCalls: Table = {
  statmount: (t, request, buf, size, flags) => statmount(t, request, buf, size, flags >>> 0),
  listmount: (t, request, ids, count, flags) => listmount(t, request, ids, count, flags >>> 0),
};
