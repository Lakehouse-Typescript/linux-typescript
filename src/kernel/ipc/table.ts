/** What the three kinds of System V IPC objects have in common, see sysvipc(7) and ipc_namespaces(7). */
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { CAP_IPC_OWNER, CAP_SYS_ADMIN } from '../cred.ts';
import type { UserNamespace } from '../cred.ts';
import { EACCES, EEXIST, EIDRM, EINVAL, ENOENT, ENOSPC, EPERM, fail } from '../errno.ts';
import type { Pid } from '../pid.ts';
import type { Task } from '../task.ts';

export const IPC_CREAT = 0o1000;
export const IPC_EXCL = 0o2000;
export const IPC_NOWAIT = 0o4000;
export const IPC_RMID = 0;
export const IPC_SET = 1;
export const IPC_STAT = 2;
export const IPC_INFO = 3;

/** An id is a sequence number times this plus the position in the table. */
const SLOTS = 32768;

export abstract class IpcObject {
  id = 0;
  key: number;
  uid: number;
  gid: number;
  readonly cuid: number;
  readonly cgid: number;
  mode: number;
  /** Seconds, creation or last change. */
  changed: number;
  removed = false;
  readonly owner: UserNamespace;

  constructor(t: Task, key: number, mode: number) {
    this.key = key;
    this.uid = this.cuid = t.cred.euid;
    this.gid = this.cgid = t.cred.egid;
    this.mode = mode & 0o777;
    this.changed = seconds(t);
    this.owner = t.ns.ipc.userns;
  }

  /** `wanted` has the bits for one class, as in rwx. */
  allows(t: Task, wanted: number): boolean {
    const { cred } = t;
    let bits = this.mode;
    if (cred.euid === this.uid || cred.euid === this.cuid) bits >>>= 6;
    else if (inGroup(t, this.gid) || inGroup(t, this.cgid)) bits >>>= 3;
    return (bits & wanted) === wanted || cred.capable(CAP_IPC_OWNER, this.owner);
  }
  demand(t: Task, wanted: number): void {
    if (!this.allows(t, wanted)) fail(EACCES);
  }
  /** For IPC_SET and IPC_RMID. */
  demandOwner(t: Task): void {
    if (t.cred.euid !== this.uid && t.cred.euid !== this.cuid && !t.cred.capable(CAP_SYS_ADMIN, this.owner)) fail(EPERM);
  }
  /** struct ipc_perm */
  writePerm(t: Task, w: StructWriter, extraMode = 0): StructWriter {
    const { userns } = t.cred;
    w.u32(this.key).u32(userns.showUid(this.uid)).u32(userns.showGid(this.gid)).u32(userns.showUid(this.cuid)).u32(userns.showGid(this.cgid));
    return w.u32(this.mode | extraMode).u32(Math.floor(this.id / SLOTS)).at(48);
  }
  /** The part of IPC_SET that all kinds share. */
  setPerm(t: Task, bytes: Uint8Array): void {
    const r = new StructReader(bytes).skip(4);
    const uid = t.cred.userns.uidToHost(r.u32());
    const gid = t.cred.userns.gidToHost(r.u32());
    const mode = r.skip(8).u32();
    if (uid < 0 || gid < 0) fail(EINVAL);
    this.uid = uid;
    this.gid = gid;
    this.mode = mode & 0o777;
    this.changed = seconds(t);
  }
}

const inGroup = (t: Task, gid: number): boolean => gid === t.cred.egid || t.cred.groups.includes(gid);
export const seconds = (t: Task): number => Number(t.kernel.realtime() / 1000000000n);
export const showPid = (t: Task, pid: Pid | null): number => pid?.in(t.pidRef.ns) ?? 0;

export class IpcTable<T extends IpcObject> {
  private readonly slots = new Map<number, T>();
  private readonly keys = new Map<number, T>();
  private last = -1;
  /** /proc/sys/kernel/*_next_id: the id that the next object should get, or -1. */
  next = -1;
  private sequence = 0;

  get size(): number {
    return this.slots.size;
  }
  all(): T[] {
    return [...this.slots].sort((a, b) => a[0] - b[0]).map(([, o]) => o);
  }
  /** What the *_INFO commands return. */
  get highest(): number {
    return Math.max(0, ...this.slots.keys());
  }
  add(o: T, limit: number): number {
    if (this.slots.size >= limit) fail(ENOSPC);
    if (o.key !== 0) this.keys.set(o.key, o);
    const wanted = this.next;
    this.next = -1;
    if (wanted >= 0 && !this.slots.has(wanted % SLOTS)) {
      o.id = wanted;
      this.slots.set(wanted % SLOTS, o);
      return wanted;
    }
    // Numbers go round, so that an old id does not soon mean something else.
    do {
      if (++this.last >= SLOTS) {
        this.last = 0;
        this.sequence = (this.sequence + 1) % 65536;
      }
    } while (this.slots.has(this.last));
    o.id = this.sequence * SLOTS + this.last;
    this.slots.set(this.last, o);
    return o.id;
  }
  /** Nobody finds it by its key any more, although it is still there. */
  hide(o: T): void {
    this.keys.delete(o.key);
    o.key = 0;
  }
  remove(o: T): void {
    this.keys.delete(o.key);
    o.removed = true;
    this.slots.delete(o.id % SLOTS);
  }
  get(id: number): T {
    if (id < 0) fail(EINVAL);
    const o = this.slots.get(id % SLOTS);
    if (!o) return fail(EINVAL);
    return o.id === id ? o : fail(EIDRM);
  }
  at(index: number): T {
    return this.slots.get(index) ?? fail(EINVAL);
  }
  byKey(key: number): T | undefined {
    return this.keys.get(key);
  }

  /** shmget, semget and msgget. */
  open(t: Task, key: number, flags: number, limit: number, make: () => T, fits: (o: T) => void): number {
    const have = key === 0 ? undefined : this.byKey(key);
    if (!have) {
      if (key !== 0 && !(flags & IPC_CREAT)) fail(ENOENT);
      return this.add(make(), limit);
    }
    if (flags & IPC_CREAT && flags & IPC_EXCL) fail(EEXIST);
    fits(have);
    const wanted = ((flags >>> 6) | (flags >>> 3) | flags) & 7;
    have.demand(t, wanted & 6);
    return have.id;
  }
}
