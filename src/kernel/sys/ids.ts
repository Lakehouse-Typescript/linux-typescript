/** Who a process is: credentials(7) and capabilities(7). */
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { CAP_SETGID, CAP_SETPCAP, CAP_SETUID, CAPS_ALL, CAPS_NONE } from '../cred.ts';
import type { Cred } from '../cred.ts';
import { EAGAIN, EINVAL, EPERM, ESRCH, fail } from '../errno.ts';
import { RLIMIT_NPROC } from '../limits.ts';
import type { Task } from '../task.ts';
import type { Table } from './common.ts';

const NO_SETUID_FIXUP = 4;
const KEEP_CAPS = 0x10;

const UIDS = ['uid', 'euid', 'suid', 'fsuid'] as const;
const GIDS = ['gid', 'egid', 'sgid', 'fsgid'] as const;

/** Take on new ids, with what that means for capabilities. */
export function changeIds(t: Task, change: Partial<Cred>): void {
  const old = t.cred;
  let next = old.with(change);
  const root = old.userns.uidToHost(0);
  if (!(old.securebits & NO_SETUID_FIXUP) && root >= 0) {
    const had = [old.uid, old.euid, old.suid].includes(root);
    const has = [next.uid, next.euid, next.suid].includes(root);
    if (had && !has) {
      if (!(old.securebits & KEEP_CAPS)) next = next.with({ permitted: CAPS_NONE, effective: CAPS_NONE });
      next = next.with({ ambient: CAPS_NONE });
    }
    if (old.euid === root && next.euid !== root) next = next.with({ effective: CAPS_NONE });
    if (old.euid !== root && next.euid === root) next = next.with({ effective: next.permitted });
    if (old.fsuid !== next.fsuid) next = fileCaps(old, next, root);
  }
  if (old.uid !== next.uid) t.kernel.processes.moveUser(old.uid, next.uid);
  if (old.euid !== next.euid || old.egid !== next.egid || old.fsuid !== next.fsuid || old.fsgid !== next.fsgid) {
    if (t.space) t.space.dumpable = t.kernel.settings.suidDumpable;
    t.parentDeathSignal = 0;
  }
  t.cred = next;
  tellIds(t, old);
}
/** Tell those who watch processes. */
export function tellIds(t: Task, old: Cred): void {
  const { onEvent } = t.kernel.processes;
  if (!onEvent) return;
  const { cred } = t;
  if (UIDS.some((id) => cred[id] !== old[id])) onEvent('uid', t, [cred.uid, cred.euid]);
  if (GIDS.some((id) => cred[id] !== old[id])) onEvent('gid', t, [cred.gid, cred.egid]);
}
/** chown, dac_override, dac_read_search, fowner, fsetid, linux_immutable, mknod, mac_override: they follow the filesystem uid. */
const FS_CAPS = [0, 1, 2, 3, 4, 9, 27, 32].reduce((s, c) => s | (1n << BigInt(c)), 0n);
function fileCaps(old: Cred, next: Cred, root: number): Cred {
  if (old.fsuid === root && next.fsuid !== root) return next.with({ effective: next.effective & ~FS_CAPS });
  if (old.fsuid !== root && next.fsuid === root) return next.with({ effective: next.effective | (next.permitted & FS_CAPS) });
  return next;
}

const privileged = (t: Task, cap: number): boolean => t.capable(cap, t.cred.userns);
/** -1 keeps the value. */
const uidArg = (t: Task, id: number): number => ((id | 0) === -1 ? -1 : t.cred.userns.needUid(id));
const gidArg = (t: Task, id: number): number => ((id | 0) === -1 ? -1 : t.cred.userns.needGid(id));

function checkProcesses(t: Task, uid: number): void {
  if (uid !== t.cred.uid && uid !== 0 && t.kernel.processes.userThreads(uid) >= t.limit(RLIMIT_NPROC) && !t.capable(24)) fail(EAGAIN);
}

function setResIds(t: Task, r: number, e: number, s: number, group: boolean): number {
  const c = t.cred;
  const [cr, ce, cs] = group ? [c.gid, c.egid, c.sgid] : [c.uid, c.euid, c.suid];
  if (!privileged(t, group ? CAP_SETGID : CAP_SETUID)) {
    for (const id of [r, e, s]) if (id !== -1 && id !== cr && id !== ce && id !== cs) fail(EPERM);
  }
  const nr = r === -1 ? cr : r;
  const ne = e === -1 ? ce : e;
  const ns = s === -1 ? cs : s;
  if (group) changeIds(t, { gid: nr, egid: ne, sgid: ns, fsgid: ne });
  else {
    checkProcesses(t, nr);
    changeIds(t, { uid: nr, euid: ne, suid: ns, fsuid: ne });
  }
  return 0;
}

function setReIds(t: Task, r: number, e: number, group: boolean): number {
  const c = t.cred;
  const [cr, ce, cs] = group ? [c.gid, c.egid, c.sgid] : [c.uid, c.euid, c.suid];
  if (!privileged(t, group ? CAP_SETGID : CAP_SETUID)) {
    if (r !== -1 && r !== cr && r !== ce) fail(EPERM);
    if (e !== -1 && e !== cr && e !== ce && e !== cs) fail(EPERM);
  }
  const nr = r === -1 ? cr : r;
  const ne = e === -1 ? ce : e;
  const ns = r !== -1 || (e !== -1 && e !== cr) ? ne : cs;
  if (group) changeIds(t, { gid: nr, egid: ne, sgid: ns, fsgid: ne });
  else {
    checkProcesses(t, nr);
    changeIds(t, { uid: nr, euid: ne, suid: ns, fsuid: ne });
  }
  return 0;
}

// ---- capget and capset

const VERSION_1 = 0x19980330;
const VERSION_2 = 0x20071026;
const VERSION_3 = 0x20080522;

function capHeader(t: Task, addr: number): { words: number; pid: number } {
  const version = t.mem.readU32(addr);
  const pid = t.mem.readI32(addr + 4);
  if (version === VERSION_1) return { words: 1, pid };
  if (version === VERSION_2 || version === VERSION_3) return { words: 2, pid };
  t.mem.writeU32(addr, VERSION_3);
  return { words: 0, pid };
}

function capget(t: Task, header: number, data: number): number {
  const { words, pid } = capHeader(t, header);
  if (words === 0) return data === 0 ? 0 : fail(EINVAL);
  if (pid < 0) fail(EINVAL);
  const target = pid === 0 ? t : (t.pidRef.ns.numbers.get(pid)?.task ?? fail(ESRCH));
  if (data === 0) return 0;
  const c = target.cred;
  const w = new StructWriter(words * 12);
  for (let i = 0; i < words; i++) {
    const shift = BigInt(i * 32);
    for (const set of [c.effective, c.permitted, c.inheritable]) w.u32(Number((set >> shift) & 0xffffffffn));
  }
  t.mem.write(data, w.bytes);
  return 0;
}
function capset(t: Task, header: number, data: number): number {
  const { words, pid } = capHeader(t, header);
  if (words === 0) fail(EINVAL);
  if (pid !== 0 && pid !== t.pidRef.in(t.pidRef.ns)) fail(EPERM);
  const r = new StructReader(t.mem.read(data, words * 12));
  let [effective, permitted, inheritable] = [0n, 0n, 0n];
  for (let i = 0; i < words; i++) {
    const shift = BigInt(i * 32);
    effective |= BigInt(r.u32()) << shift;
    permitted |= BigInt(r.u32()) << shift;
    inheritable |= BigInt(r.u32()) << shift;
  }
  [effective, permitted, inheritable] = [effective & CAPS_ALL, permitted & CAPS_ALL, inheritable & CAPS_ALL];
  const c = t.cred;
  if (inheritable & ~(c.inheritable | c.permitted) && !privileged(t, CAP_SETPCAP)) fail(EPERM);
  if (inheritable & ~(c.inheritable | c.bounding)) fail(EPERM);
  if (permitted & ~c.permitted) fail(EPERM);
  if (effective & ~permitted) fail(EPERM);
  t.cred = c.with({ effective, permitted, inheritable, ambient: c.ambient & permitted & inheritable });
  return 0;
}

export const idCalls: Table = {
  getuid: (t) => t.cred.userns.showUid(t.cred.uid),
  geteuid: (t) => t.cred.userns.showUid(t.cred.euid),
  getgid: (t) => t.cred.userns.showGid(t.cred.gid),
  getegid: (t) => t.cred.userns.showGid(t.cred.egid),
  getresuid: (t, r, e, s) => {
    const { cred: c } = t;
    [[r, c.uid], [e, c.euid], [s, c.suid]].forEach(([at, id]) => t.mem.writeU32(at!, c.userns.showUid(id!)));
    return 0;
  },
  getresgid: (t, r, e, s) => {
    const { cred: c } = t;
    [[r, c.gid], [e, c.egid], [s, c.sgid]].forEach(([at, id]) => t.mem.writeU32(at!, c.userns.showGid(id!)));
    return 0;
  },
  setuid: (t, id) => {
    const uid = t.cred.userns.needUid(id);
    if (privileged(t, CAP_SETUID)) return setResIds(t, uid, uid, uid, false);
    if (uid !== t.cred.uid && uid !== t.cred.suid) fail(EPERM);
    changeIds(t, { euid: uid, fsuid: uid });
    return 0;
  },
  setgid: (t, id) => {
    const gid = t.cred.userns.needGid(id);
    if (privileged(t, CAP_SETGID)) return setResIds(t, gid, gid, gid, true);
    if (gid !== t.cred.gid && gid !== t.cred.sgid) fail(EPERM);
    changeIds(t, { egid: gid, fsgid: gid });
    return 0;
  },
  setreuid: (t, r, e) => setReIds(t, uidArg(t, r), uidArg(t, e), false),
  setregid: (t, r, e) => setReIds(t, gidArg(t, r), gidArg(t, e), true),
  setresuid: (t, r, e, s) => setResIds(t, uidArg(t, r), uidArg(t, e), uidArg(t, s), false),
  setresgid: (t, r, e, s) => setResIds(t, gidArg(t, r), gidArg(t, e), gidArg(t, s), true),
  // These two never fail, they return the old value either way.
  setfsuid: (t, id) => {
    const c = t.cred;
    const uid = c.userns.uidToHost(id >>> 0);
    if (uid >= 0 && ([c.uid, c.euid, c.suid, c.fsuid].includes(uid) || privileged(t, CAP_SETUID))) changeIds(t, { fsuid: uid });
    return c.userns.showUid(c.fsuid);
  },
  setfsgid: (t, id) => {
    const c = t.cred;
    const gid = c.userns.gidToHost(id >>> 0);
    if (gid >= 0 && ([c.gid, c.egid, c.sgid, c.fsgid].includes(gid) || privileged(t, CAP_SETGID))) changeIds(t, { fsgid: gid });
    return c.userns.showGid(c.fsgid);
  },
  getgroups: (t, size, list) => {
    size |= 0;
    const { groups, userns } = t.cred;
    if (size < 0) fail(EINVAL);
    if (size === 0) return groups.length;
    if (size < groups.length) fail(EINVAL);
    const w = new StructWriter(groups.length * 4);
    for (const g of groups) w.u32(userns.showGid(g));
    if (groups.length > 0) t.mem.write(list, w.bytes);
    return groups.length;
  },
  setgroups: (t, size, list) => {
    size |= 0;
    const { userns } = t.cred;
    if (!privileged(t, CAP_SETGID) || !userns.setgroupsAllowed || userns.gidMap.length === 0) fail(EPERM);
    if (size < 0 || size > 65536) fail(EINVAL);
    const groups: number[] = [];
    if (size > 0) {
      const r = new StructReader(t.mem.read(list, size * 4));
      for (let i = 0; i < size; i++) groups.push(userns.needGid(r.u32()));
    }
    t.cred = t.cred.with({ groups: groups.sort((a, b) => a - b) });
    return 0;
  },
  capget: (t, header, data) => capget(t, header, data),
  capset: (t, header, data) => capset(t, header, data),
};

