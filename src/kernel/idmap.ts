/** Reading and writing the id maps of user namespaces, see user_namespaces(7). */
import type { ByteString } from '../lib/bytes.ts';
import { CAP_SETFCAP, CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN } from './cred.ts';
import type { Cred, IdRange, UserNamespace } from './cred.ts';
import { EINVAL, EPERM, fail } from './errno.ts';

export type MapKind = 'uid' | 'gid';
const MAX_LINES = 340;

const mapOf = (ns: UserNamespace, kind: MapKind): readonly IdRange[] => (kind === 'uid' ? ns.uidMap : ns.gidMap);

/** The map as someone in `viewer` sees it. */
export function showMap(ns: UserNamespace, kind: MapKind, viewer: UserNamespace): string {
  const other = viewer === ns ? (ns.parent ?? ns) : viewer;
  return mapOf(ns, kind)
    .map((r) => {
      const seen = ns.parent === null ? r.host : kind === 'uid' ? other.uidFromHost(r.host) : other.gidFromHost(r.host);
      return `${String(r.inside).padStart(10)} ${String(seen >>> 0).padStart(10)} ${String(r.count).padStart(10)}\n`;
    })
    .join('');
}

function parse(text: ByteString): { inside: number; outside: number; count: number }[] {
  const lines = text.replace(/\n$/, '').split('\n');
  if (text === '' || lines.length > MAX_LINES || text.length >= 4096) fail(EINVAL);
  const out = lines.map((line) => {
    const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s*$/.exec(line) ?? fail(EINVAL);
    const [inside, outside, count] = [Number(m[1]), Number(m[2]), Number(m[3])];
    if (count < 1 || inside + count > 0xffffffff || outside + count > 0xffffffff) fail(EINVAL);
    return { inside, outside, count };
  });
  const cross = (a: number, b: number, n: number, m: number): boolean => a < b + m && b < a + n;
  out.forEach((a, i) => {
    for (const b of out.slice(0, i)) if (cross(a.inside, b.inside, a.count, b.count) || cross(a.outside, b.outside, a.count, b.count)) fail(EINVAL);
  });
  return out;
}

/** Set a map. `cred` belongs to the writer. */
export function writeMap(ns: UserNamespace, kind: MapKind, cred: Cred, text: ByteString): void {
  const { parent } = ns;
  if (!parent) return fail(EPERM);
  if (mapOf(ns, kind).length > 0) fail(EPERM);
  if (cred.userns !== ns && cred.userns !== parent) fail(EPERM);
  if (!cred.capable(CAP_SYS_ADMIN, ns)) fail(EPERM);
  const lines = parse(text);
  const cap = kind === 'uid' ? CAP_SETUID : CAP_SETGID;
  if (kind === 'uid' && lines.some((l) => l.outside === 0)) {
    const may = cred.userns === parent ? cred.capable(CAP_SETFCAP, parent) : ns.ownerMaySetFcap;
    if (!may) fail(EPERM);
  }
  if (!(cred.capable(cap, parent) && cred.capable(cap, ns))) {
    // Without privileges only the own id can be mapped.
    const own = kind === 'uid' ? parent.uidFromHost(cred.euid) : parent.gidFromHost(cred.egid);
    const [only] = lines;
    if (lines.length !== 1 || only!.count !== 1 || only!.outside !== own || cred.euid !== ns.owner) fail(EPERM);
    if (kind === 'gid' && ns.setgroupsAllowed) fail(EPERM);
  }
  const map: IdRange[] = [];
  for (const { inside, outside, count } of lines) {
    // A range may be spread over several ranges of the parent, but has to be mapped there completely.
    for (let done = 0; done < count; ) {
      const at = outside + done;
      const r = mapOf(parent, kind).find((x) => at >= x.inside && at < x.inside + x.count) ?? fail(EPERM);
      const n = Math.min(count - done, r.inside + r.count - at);
      if (n < count && map.length > 0 && map[map.length - 1]!.host + map[map.length - 1]!.count === r.host + at - r.inside && done > 0) {
        map[map.length - 1] = { ...map[map.length - 1]!, count: map[map.length - 1]!.count + n };
      } else {
        map.push({ inside: inside + done, outside: at, host: r.host + (at - r.inside), count: n });
      }
      done += n;
    }
  }
  if (kind === 'uid') ns.uidMap = map;
  else ns.gidMap = map;
}

export function writeSetgroups(ns: UserNamespace, cred: Cred, text: ByteString): void {
  const word = text.replace(/\s+$/, '');
  if (word !== 'allow' && word !== 'deny') fail(EINVAL);
  if (!cred.capable(CAP_SYS_ADMIN, ns)) fail(EPERM);
  if (word === 'allow') {
    if (!ns.setgroupsAllowed) fail(EPERM);
  } else {
    if (ns.gidMap.length > 0) fail(EPERM);
    ns.setgroupsAllowed = false;
  }
}
