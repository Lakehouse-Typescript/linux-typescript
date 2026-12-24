/** Keys and keyrings, see keyrings(7), add_key(2), request_key(2) and keyctl(2). */
import { StructWriter } from '../lib/struct.ts';
import { toBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { CAP_SETUID, CAP_SYS_ADMIN } from './cred.ts';
import type { UserNamespace } from './cred.ts';
import {
  EACCES, EDEADLK, EDQUOT, EEXIST, EINVAL, EKEYEXPIRED, EKEYREVOKED, ELOOP, ENODEV, ENOENT, ENOKEY, ENOTDIR, EOPNOTSUPP, EPERM, Errno, fail,
} from './errno.ts';
import type { Kernel } from './kernel.ts';
import type { Table } from './sys/common.ts';
import type { Process, Task } from './task.ts';

const VIEW = 1;
const READ = 2;
const WRITE = 4;
const SEARCH = 8;
const LINK = 16;
const SETATTR = 32;
const ALL_BITS = 0x3f3f3f3f;

const [THREAD, PROCESS, SESSION, USER, USER_SESSION, GROUP, AUTHORITY, REQUESTOR] = [-1, -2, -3, -4, -5, -6, -7, -8];

/** How deep keyrings may be nested. */
const MAX_DEPTH = 6;
const LINK_COST = 4;
const MAX_PAYLOAD = (1 << 20) - 1;
const NEGATIVE_FOR = 60_000_000_000n;

interface KeyType {
  readonly name: string;
  readonly max: number;
  readonly readable: boolean;
}
const KEYRING: KeyType = { name: 'keyring', max: 0, readable: true };
const TYPES = new Map<ByteString, KeyType>([KEYRING, { name: 'user', max: 32767, readable: true }, { name: 'logon', max: 32767, readable: false }, { name: 'big_key', max: MAX_PAYLOAD, readable: true }].map((x) => [x.name, x]));

class Key {
  readonly id: number;
  readonly type: KeyType;
  readonly description: ByteString;
  uid: number;
  /** -1 for keyrings that the kernel makes for a user. */
  gid: number;
  permissions: number;
  payload: Uint8Array = new Uint8Array(0);
  readonly links: Key[] = [];
  /** Links to it, and threads and processes that hold on to it. */
  uses = 0;
  /** Nanoseconds since 1970, or null. */
  expires: bigint | null = null;
  revoked = false;
  invalid = false;
  /** Stands for "there is no such key", so that nobody has to look again for a while. */
  negative = false;
  /** KEYCTL_RESTRICT_KEYRING: no more links. */
  closed = false;
  readonly owner: UserNamespace;
  constructor(id: number, type: KeyType, description: ByteString, uid: number, gid: number, permissions: number, owner: UserNamespace) {
    this.id = id;
    this.type = type;
    this.description = description;
    this.uid = uid;
    this.gid = gid;
    this.permissions = permissions;
    this.owner = owner;
  }
  get isRing(): boolean {
    return this.type === KEYRING;
  }
  get cost(): number {
    return this.description.length + 1 + this.payload.length + this.links.length * LINK_COST;
  }
}
export type { Key };

interface UserKeys {
  user: Key;
  session: Key;
}
/** What a thread and a process hold. */
export interface TaskKeys {
  thread: Key | null;
  session: Key | null;
  /** KEYCTL_SET_REQKEY_KEYRING */
  defaultRing: number;
}

export class Keys {
  private readonly kernel: Kernel;
  private readonly all = new Map<number, Key>();
  private readonly users = new WeakMap<UserNamespace, Map<number, UserKeys>>();
  private readonly persistent = new WeakMap<UserNamespace, Map<number, Key>>();
  private readonly ofProcess = new WeakMap<Process, Key>();

  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }

  // ---- life of a key

  private quota(uid: number, keys: number, bytes: number): void {
    const s = this.kernel.settings;
    const [count, size] = this.usage(uid);
    if (count + keys > (uid === 0 ? s.keysRootMax : s.keysMax) || size + bytes > (uid === 0 ? s.keysRootMaxBytes : s.keysMaxBytes)) fail(EDQUOT);
  }
  private usage(uid: number): [number, number] {
    let count = 0;
    let size = 0;
    for (const k of this.all.values()) {
      if (k.uid !== uid) continue;
      count++;
      size += k.cost;
    }
    return [count, size];
  }
  make(type: KeyType, description: ByteString, uid: number, gid: number, permissions: number, owner: UserNamespace, payload: Uint8Array = new Uint8Array(0)): Key {
    this.quota(uid, 1, description.length + 1 + payload.length);
    let id: number;
    do {
      id = new DataView(this.kernel.random(4).buffer).getUint32(0) >>> 1;
    } while (id < 1000 || this.all.has(id));
    const k = new Key(id, type, description, uid, gid, permissions, owner);
    k.payload = payload;
    this.all.set(id, k);
    return k;
  }
  hold(k: Key): Key {
    k.uses++;
    return k;
  }
  drop(k: Key | null): void {
    if (!k || --k.uses > 0) return;
    this.all.delete(k.id);
    for (const l of k.links.splice(0)) this.drop(l);
  }
  private attach(ring: Key, k: Key): void {
    this.hold(k);
    const i = ring.links.findIndex((o) => o.type === k.type && o.description === k.description);
    if (i < 0) {
      ring.links.push(k);
      return;
    }
    const old = ring.links[i]!;
    ring.links[i] = k;
    this.drop(old);
  }
  private detach(ring: Key, k: Key): void {
    const i = ring.links.indexOf(k);
    if (i < 0) fail(ENOENT);
    ring.links.splice(i, 1);
    this.drop(k);
  }
  /** Keys that ended some time ago lose their links. */
  private sweep(): void {
    const limit = this.kernel.realtime() - BigInt(this.kernel.settings.keysGcDelay) * 1000000000n;
    const old = (k: Key): boolean => k.invalid || (k.expires !== null && k.expires < (k.negative ? this.kernel.realtime() : limit));
    for (const ring of [...this.all.values()]) {
      for (const k of ring.links.filter(old)) this.detach(ring, k);
    }
  }
  private state(k: Key): number {
    if (k.revoked) return EKEYREVOKED;
    if (k.negative) return ENOKEY;
    if (k.expires !== null && k.expires <= this.kernel.realtime()) return EKEYEXPIRED;
    return 0;
  }
  private demandAlive(k: Key): Key {
    const e = this.state(k);
    return e === 0 ? k : fail(e);
  }

  // ---- the keyrings that everybody has

  private userKeys(t: Task): UserKeys {
    const { userns, uid } = t.cred;
    let map = this.users.get(userns);
    if (!map) this.users.set(userns, (map = new Map()));
    let have = map.get(uid);
    if (!have) {
      const name = userns.showUid(uid);
      const perm = 0x1f3f0000;
      have = { user: this.hold(this.make(KEYRING, `_uid.${name}`, uid, -1, perm, userns)), session: this.hold(this.make(KEYRING, `_uid_ses.${name}`, uid, -1, perm, userns)) };
      this.attach(have.session, have.user);
      map.set(uid, have);
    }
    return have;
  }
  private ring(t: Task, name: string, permissions = 0x3f010000): Key {
    return this.hold(this.make(KEYRING, name, t.cred.euid, t.cred.egid, permissions, t.cred.userns));
  }
  processRing(p: Process): Key | null {
    return this.ofProcess.get(p) ?? null;
  }

  // ---- finding

  /** Rights of the caller apart from those that come with possession. */
  private classBits(t: Task, k: Key): number {
    const { cred } = t;
    if (k.uid === cred.fsuid) return k.permissions >>> 16;
    if (k.gid >= 0 && cred.inGroup(k.gid) && (k.permissions & 0x3f00) !== 0) return k.permissions >>> 8;
    return k.permissions;
  }
  private grants(t: Task, k: Key, wanted: number, possessed: boolean): boolean {
    const bits = this.classBits(t, k) | (possessed ? k.permissions >>> 24 : 0);
    return (bits & wanted) === wanted;
  }
  private roots(t: Task): Key[] {
    const out: Key[] = [];
    if (t.keys.thread) out.push(t.keys.thread);
    const p = this.processRing(t.process);
    if (p) out.push(p);
    out.push(t.keys.session ?? this.userKeys(t).session);
    return out;
  }
  /** Breadth first through everything that may be searched. Stops when `found` says so. */
  private search(t: Task, root: Key, possessed: boolean, found: (k: Key) => boolean): Key | null {
    if (root.invalid || !this.grants(t, root, SEARCH, possessed)) return null;
    if (found(root)) return root;
    let level = [root];
    const seen = new Set<Key>(level);
    for (let depth = 0; level.length > 0 && depth <= MAX_DEPTH; depth++) {
      const next: Key[] = [];
      for (const ring of level) {
        if (this.state(ring) !== 0) continue;
        for (const k of ring.links) {
          if (k.invalid || !this.grants(t, k, SEARCH, possessed)) continue;
          if (found(k)) return k;
          if (k.isRing && !seen.has(k)) {
            seen.add(k);
            next.push(k);
          }
        }
      }
      level = next;
    }
    return null;
  }
  private possesses(t: Task, key: Key): boolean {
    return this.roots(t).some((r) => this.search(t, r, true, (k) => k === key) !== null);
  }

  /** The key behind a number. Asks for rights, and unless `anyState` also that it is good. */
  find(t: Task, id: number, wanted: number, options: { create?: boolean; anyState?: boolean; negative?: boolean } = {}): Key {
    let key: Key | null = null;
    let possessed = true;
    switch (id) {
      case THREAD:
        key = t.keys.thread;
        if (!key && options.create) key = t.keys.thread = this.ring(t, '_tid');
        break;
      case PROCESS:
        key = this.processRing(t.process);
        if (!key && options.create) this.ofProcess.set(t.process, (key = this.ring(t, '_pid')));
        break;
      case SESSION:
        key = t.keys.session;
        if (!key) key = t.keys.session = this.hold(this.userKeys(t).session);
        break;
      case USER:
        key = this.userKeys(t).user;
        break;
      case USER_SESSION:
        key = this.userKeys(t).session;
        break;
      case AUTHORITY:
      case REQUESTOR:
        return fail(ENOKEY);
      case GROUP:
      default:
        if (id < 1) return fail(EINVAL);
        key = this.all.get(id) ?? null;
        possessed = key !== null && this.possesses(t, key);
    }
    if (!key || key.invalid) return fail(ENOKEY);
    if (!options.anyState && !(options.negative && key.negative)) this.demandAlive(key);
    if (!this.grants(t, key, wanted, possessed)) fail(EACCES);
    return key;
  }
  private findRing(t: Task, id: number, wanted: number, create = true): Key {
    const k = this.find(t, id, wanted, { create });
    return k.isRing ? k : fail(ENOTDIR);
  }
  private match(t: Task, roots: readonly Key[], possessed: boolean, type: KeyType, description: ByteString): Key {
    let problem = ENOKEY;
    for (const root of roots) {
      const k = this.search(t, root, possessed, (o) => {
        if (o.type !== type || o.description !== description) return false;
        const e = this.state(o);
        if (e !== 0 && problem === ENOKEY) problem = e;
        return e === 0;
      });
      if (k) return k;
    }
    return fail(problem);
  }

  // ---- links

  private levels(k: Key): number {
    return k.isRing ? 1 + Math.max(0, ...k.links.map((l) => this.levels(l))) : 0;
  }
  private contains(k: Key, inner: Key): boolean {
    return k === inner || k.links.some((l) => l.isRing && this.contains(l, inner));
  }
  private link(ring: Key, k: Key): void {
    if (ring.closed) fail(EPERM);
    if (k.isRing) {
      if (this.contains(k, ring)) fail(EDEADLK);
      if (this.levels(k) > MAX_DEPTH) fail(ELOOP);
    }
    if (!ring.links.some((o) => o.type === k.type && o.description === k.description)) this.quota(ring.uid, 0, LINK_COST);
    this.attach(ring, k);
  }

  // ---- calls

  add(t: Task, typeAt: number, descriptionAt: number, at: number, length: number, ringId: number): number {
    const typeName = this.typeArg(t, typeAt);
    const description = descriptionAt === 0 ? '' : this.descriptionArg(t, descriptionAt);
    if (typeName === 'keyring' && description.startsWith('.')) fail(EPERM);
    if (length > MAX_PAYLOAD) fail(EINVAL);
    const payload = length > 0 ? t.mem.read(at, length) : new Uint8Array(0);
    this.sweep();
    const ring = this.findRing(t, ringId, WRITE);
    const type = TYPES.get(typeName) ?? fail(ENODEV);
    this.checkPayload(type, payload);
    if (description === '') fail(EINVAL);
    if (type.name === 'logon' && description.indexOf(':') < 1) fail(EINVAL);
    if (ring.closed) fail(EPERM);
    const old = ring.links.find((k) => k.type === type && k.description === description);
    if (old && type !== KEYRING && !old.invalid && !old.revoked) {
      if (!this.grants(t, old, WRITE, this.possesses(t, old))) fail(EACCES);
      this.setPayload(old, payload);
      return old.id;
    }
    const possessor = VIEW | SEARCH | LINK | SETATTR | WRITE | (type.readable ? READ : 0);
    const k = this.make(type, description, t.cred.fsuid, t.cred.fsgid, ((possessor << 24) | (VIEW << 16)) >>> 0, t.cred.userns, payload);
    this.hold(k);
    try {
      this.link(ring, k);
    } finally {
      this.drop(k);
    }
    return k.id;
  }
  private checkPayload(type: KeyType, payload: Uint8Array): void {
    if (type === KEYRING ? payload.length > 0 : payload.length === 0 || payload.length > type.max) fail(EINVAL);
  }
  private setPayload(k: Key, payload: Uint8Array): void {
    this.quota(k.uid, 0, payload.length - k.payload.length);
    k.payload = payload;
    k.expires = null;
    k.negative = false;
  }
  private typeArg(t: Task, at: number): ByteString {
    const s = t.mem.readString(at, 32, EINVAL);
    if (s === '') fail(EINVAL);
    if (s.startsWith('.')) fail(EPERM);
    return s;
  }
  private descriptionArg(t: Task, at: number): ByteString {
    return t.mem.readString(at, 4096, EINVAL);
  }

  request(t: Task, typeAt: number, descriptionAt: number, calloutAt: number, ringId: number): number {
    const typeName = this.typeArg(t, typeAt);
    const description = this.descriptionArg(t, descriptionAt);
    if (calloutAt !== 0) t.mem.readString(calloutAt, 4096, EINVAL);
    const ring = ringId === 0 ? null : this.findRing(t, ringId, WRITE);
    const type = TYPES.get(typeName) ?? fail(ENOKEY);
    this.sweep();
    try {
      const k = this.match(t, this.roots(t), true, type, description);
      if (ring) this.link(ring, k);
      return k.id;
    } catch (e) {
      if (!(e instanceof Errno) || e.errno !== ENOKEY || calloutAt === 0) throw e;
    }
    const known = this.roots(t).some((root) => this.search(t, root, true, (k) => k.negative && k.type === type && k.description === description));
    if (known) fail(ENOKEY);
    // There is no helper program that could make the key.
    const to = ring ?? this.defaultRing(t);
    if (!this.grants(t, to, WRITE, true)) fail(EACCES);
    const k = this.hold(this.make(type, description, t.cred.fsuid, t.cred.fsgid, 0x3f010000, t.cred.userns));
    k.negative = true;
    k.expires = this.kernel.realtime() + NEGATIVE_FOR;
    try {
      this.link(to, k);
    } finally {
      this.drop(k);
    }
    return fail(ENOENT);
  }
  /** Where request_key puts a new key when the caller names no keyring, see keyctl(2). */
  private defaultRing(t: Task): Key {
    const chosen = t.keys.defaultRing;
    if (chosen >= 1 && chosen <= 5) return this.findRing(t, -chosen, 0);
    return t.keys.thread ?? this.processRing(t.process) ?? t.keys.session ?? this.userKeys(t).session;
  }

  private joinSession(t: Task, nameAt: number): number {
    const name = nameAt === 0 ? null : this.descriptionArg(t, nameAt);
    if (name === '') fail(EINVAL);
    if (name?.startsWith('.')) fail(EPERM);
    let ring: Key | null = null;
    if (name !== null) {
      for (const k of this.all.values()) {
        if (!k.isRing || k.description !== name || k.owner !== t.cred.userns || k.revoked || k.invalid) continue;
        if (!this.grants(t, k, SEARCH, false)) continue;
        ring = this.hold(k);
        break;
      }
    }
    ring ??= name === null ? this.ring(t, '_ses', 0x3f030000) : this.ring(t, name, 0x3f130000);
    this.drop(t.keys.session);
    t.keys.session = ring;
    return ring.id;
  }
  private describe(t: Task, id: number, out: number, size: number): number {
    const k = this.find(t, id, VIEW, { negative: true });
    const { userns } = t.cred;
    const text = toBytes(`${k.type.name};${userns.showUid(k.uid)};${k.gid < 0 ? 65534 : userns.showGid(k.gid)};${k.permissions.toString(16).padStart(8, '0')};${k.description}\0`);
    if (out !== 0 && size >= text.length) t.mem.write(out, text);
    return text.length;
  }
  private read(t: Task, id: number, out: number, size: number): number {
    const k = this.find(t, id, 0, { anyState: true });
    const possessed = id < 0 || this.possesses(t, k);
    if (!this.grants(t, k, READ, possessed) && !possessed) fail(EACCES);
    if (!k.type.readable) fail(EOPNOTSUPP);
    this.demandAlive(k);
    const data = k.isRing ? k.links.reduce((w, l) => w.u32(l.id), new StructWriter(k.links.length * 4)).bytes : k.payload;
    if (out !== 0 && size > 0) t.mem.write(out, data.subarray(0, k.isRing ? size - (size % 4) : size));
    return data.length;
  }
  private chown(t: Task, id: number, uid: number, gid: number): number {
    const k = this.find(t, id, SETATTR);
    const { cred } = t;
    const admin = t.capable(CAP_SYS_ADMIN);
    const newUid = uid === -1 ? k.uid : cred.userns.uidToHost(uid >>> 0);
    const newGid = gid === -1 ? k.gid : cred.userns.gidToHost(gid >>> 0);
    if (newUid < 0 || (gid !== -1 && newGid < 0)) fail(EINVAL);
    if (!admin && (newUid !== k.uid || (newGid !== k.gid && !cred.inGroup(newGid)))) fail(EACCES);
    if (newUid !== k.uid) this.quota(newUid, 1, k.cost);
    k.uid = newUid;
    k.gid = newGid;
    return 0;
  }
  private setPermissions(t: Task, id: number, permissions: number): number {
    if (permissions & ~ALL_BITS) fail(EINVAL);
    const k = this.find(t, id, SETATTR);
    if (k.uid !== t.cred.fsuid && !t.capable(CAP_SYS_ADMIN)) fail(EACCES);
    k.permissions = permissions;
    return 0;
  }
  private getPersistent(t: Task, uid: number, ringId: number): number {
    const { cred } = t;
    const { userns } = cred;
    const host = uid === -1 ? cred.uid : userns.uidToHost(uid >>> 0);
    if (host < 0) fail(EINVAL);
    if (host !== cred.uid && host !== cred.euid && !t.capable(CAP_SETUID)) fail(EPERM);
    const ring = this.findRing(t, ringId, WRITE);
    let map = this.persistent.get(userns);
    if (!map) this.persistent.set(userns, (map = new Map()));
    let k = map.get(host);
    if (k && this.state(k) !== 0) {
      this.drop(k);
      k = undefined;
    }
    if (!k) map.set(host, (k = this.hold(this.make(KEYRING, `_persistent.${userns.showUid(host)}`, host, -1, 0x1f030000, userns))));
    k.expires = this.kernel.realtime() + BigInt(this.kernel.settings.keysPersistentExpiry) * 1000000000n;
    this.link(ring, k);
    return k.id;
  }
  private sessionToParent(t: Task): number {
    const { parent } = t.process;
    const ring = this.find(t, SESSION, LINK);
    if (!parent || parent.isInit || parent.tasks.size !== 1) return fail(EPERM);
    const a = t.cred;
    const b = parent.leader.cred;
    if (b.uid !== a.euid || b.euid !== a.euid || b.suid !== a.euid || b.gid !== a.egid || b.egid !== a.egid || b.sgid !== a.egid) fail(EPERM);
    const old = parent.leader.keys.session;
    if ((old && old.uid !== a.euid) || ring.uid !== a.euid) fail(EPERM);
    parent.leader.keys.session = this.hold(ring);
    this.drop(old);
    return 0;
  }
  private restrict(t: Task, id: number, typeAt: number, restriction: number): number {
    const type = typeAt === 0 ? null : this.typeArg(t, typeAt);
    if ((type === null) !== (restriction === 0)) fail(EINVAL);
    const ring = this.findRing(t, id, SETATTR, false);
    // No type of key here knows rules of its own.
    if (type !== null) fail(TYPES.has(type) ? ENOENT : ENOKEY);
    if (ring.closed) fail(EEXIST);
    ring.closed = true;
    return 0;
  }
  private invalidate(k: Key): number {
    k.invalid = true;
    this.sweep();
    return 0;
  }

  control(t: Task, op: number, a: number, b: number, c: number, d: number): number {
    const int = (v: number): number => (v % 2 ** 32) | 0;
    switch (op) {
      case 0: return this.find(t, int(a), SEARCH, { create: int(b) !== 0 }).id;
      case 1: return this.joinSession(t, a);
      case 2: {
        if (c > MAX_PAYLOAD) fail(EINVAL);
        const payload = c > 0 ? t.mem.read(b, c) : new Uint8Array(0);
        const k = this.find(t, int(a), WRITE);
        if (k.isRing) fail(EOPNOTSUPP);
        this.checkPayload(k.type, payload);
        this.setPayload(k, payload);
        return 0;
      }
      case 3: {
        let k: Key;
        try {
          k = this.find(t, int(a), WRITE);
        } catch (e) {
          if (!(e instanceof Errno) || e.errno !== EACCES) throw e;
          k = this.find(t, int(a), SETATTR);
        }
        k.revoked = true;
        k.payload = new Uint8Array(0);
        k.expires = this.kernel.realtime();
        for (const l of k.links.splice(0)) this.drop(l);
        return 0;
      }
      case 4: return this.chown(t, int(a), int(b), int(c));
      case 5: return this.setPermissions(t, int(a), b % 2 ** 32);
      case 6: return this.describe(t, int(a), b, c);
      case 7: {
        const ring = this.findRing(t, int(a), WRITE);
        for (const k of ring.links.splice(0)) this.drop(k);
        return 0;
      }
      case 8: {
        const ring = this.findRing(t, int(b), WRITE);
        this.link(ring, this.find(t, int(a), LINK, { create: true }));
        return 0;
      }
      case 9: {
        const ring = this.findRing(t, int(b), WRITE, false);
        this.detach(ring, this.find(t, int(a), 0, { anyState: true }));
        return 0;
      }
      case 10: {
        const type = this.typeArg(t, b);
        const description = this.descriptionArg(t, c);
        const ring = this.findRing(t, int(a), SEARCH, false);
        const to = int(d) === 0 ? null : this.findRing(t, int(d), WRITE);
        const possessed = int(a) < 0 || this.possesses(t, ring);
        const k = this.match(t, [ring], possessed, TYPES.get(type) ?? fail(ENOKEY), description);
        if (to) this.link(to, k);
        return k.id;
      }
      case 11: return this.read(t, int(a), b, c);
      // Only a helper that the kernel started could make these work.
      case 12: case 13: case 19: case 20: return fail(EPERM);
      case 14: {
        const was = t.keys.defaultRing;
        const next = int(a);
        if (next === -1) return was;
        if (next < 0 || next > 7 || next === 6) fail(EINVAL);
        if (next === 1 || next === 2) this.find(t, -next, 0, { create: true });
        t.keys.defaultRing = next;
        return was;
      }
      case 15: {
        const k = this.find(t, int(a), SETATTR, { negative: true });
        k.expires = b === 0 ? null : this.kernel.realtime() + BigInt(b % 2 ** 32) * 1000000000n;
        return 0;
      }
      case 16: return int(a) === 0 ? 0 : fail(int(a) < 0 ? EINVAL : ENOKEY);
      case 17: {
        try {
          this.find(t, int(a), VIEW);
        } catch (e) {
          // Without the right to see it, only a key under construction would do.
          if (e instanceof Errno && e.errno === EACCES) fail(ENOKEY);
          throw e;
        }
        if (b !== 0 && c > 0) t.mem.write(b, new Uint8Array(1));
        return 1;
      }
      case 18: return this.sessionToParent(t);
      case 21: return this.invalidate(this.find(t, int(a), SEARCH));
      case 22: return this.getPersistent(t, int(a), int(b));
      case 29: return this.restrict(t, int(a), b, c);
      case 30: {
        const flags = int(d);
        if (flags & ~1) fail(EINVAL);
        const k = this.find(t, int(a), LINK, { create: true });
        const from = this.findRing(t, int(b), WRITE);
        const to = this.findRing(t, int(c), WRITE);
        if (from === to) return 0;
        if (!from.links.includes(k)) fail(ENOENT);
        if (flags & 1 && to.links.some((o) => o.type === k.type && o.description === k.description)) fail(EEXIST);
        this.link(to, k);
        this.detach(from, k);
        return 0;
      }
      case 31: {
        // Capabilities, persistent keyrings, big keys, invalidation, restriction, moving; names and tags per user namespace.
        const caps = Uint8Array.of(0x01 | 0x02 | 0x10 | 0x20 | 0x40 | 0x80, 0x01 | 0x02);
        if (b > 0) t.mem.write(a, Uint8Array.from({ length: Math.min(b, 4096) }, (_, i) => caps[i] ?? 0));
        return caps.length;
      }
      default: return fail(EOPNOTSUPP);
    }
  }

  // ---- threads and processes come and go

  forked(from: Task, to: Task): void {
    to.keys = { thread: null, session: from.keys.session ? this.hold(from.keys.session) : null, defaultRing: from.keys.defaultRing };
  }
  /** A new program starts without the keyrings of the thread and the process. */
  executed(t: Task): void {
    this.drop(t.keys.thread);
    t.keys.thread = null;
    this.processEnded(t.process);
  }
  threadEnded(t: Task): void {
    this.drop(t.keys.thread);
    this.drop(t.keys.session);
    t.keys = { thread: null, session: null, defaultRing: 0 };
  }
  processEnded(p: Process): void {
    this.drop(this.processRing(p));
    this.ofProcess.delete(p);
  }

  // ---- /proc

  /** /proc/keys */
  list(t: Task): string {
    this.sweep();
    const now = this.kernel.realtime();
    const { userns } = t.cred;
    const left = (k: Key): string => {
      if (k.expires === null) return 'perm';
      const s = Number((k.expires - now + 999999999n) / 1000000000n);
      if (k.expires <= now) return 'expd';
      if (s < 60) return `${s}s`;
      if (s < 3600) return `${Math.floor(s / 60)}m`;
      if (s < 86400) return `${Math.floor(s / 3600)}h`;
      return s < 604800 ? `${Math.floor(s / 86400)}d` : `${Math.floor(s / 604800)}w`;
    };
    let out = '';
    for (const k of [...this.all.values()].sort((a, b) => a.id - b.id)) {
      if (!this.grants(t, k, VIEW, this.possesses(t, k))) continue;
      const flags = `I${k.revoked ? 'R' : '-'}-Q-${k.negative ? 'N' : '-'}${k.invalid ? 'i' : '-'}`;
      const extra = k.isRing ? (k.links.length === 0 ? 'empty' : k.links.length) : k.type.name === 'big_key' ? `${k.payload.length} [buff]` : k.payload.length;
      const p = (v: string | number, n: number): string => String(v).padStart(n);
      out +=
        `${k.id.toString(16).padStart(8, '0')} ${flags} ${p(k.uses, 5)} ${p(left(k), 4)} ${k.permissions.toString(16).padStart(8, '0')} ` +
        `${p(userns.showUid(k.uid), 5)} ${p(k.gid < 0 ? 65534 : userns.showGid(k.gid), 5)} ${k.type.name.padEnd(9)} ${k.description}${k.negative ? '' : `: ${extra}`}\n`;
    }
    return out;
  }
  /** /proc/key-users */
  listUsers(t: Task): string {
    const s = this.kernel.settings;
    const uids = [...new Set([...this.all.values()].map((k) => k.uid))].filter((uid) => t.cred.userns.uidFromHost(uid) >= 0).sort((a, b) => a - b);
    return uids.map((uid) => {
      const [n, size] = this.usage(uid);
      const [most, bytes] = uid === 0 ? [s.keysRootMax, s.keysRootMaxBytes] : [s.keysMax, s.keysMaxBytes];
      return `${String(t.cred.userns.showUid(uid)).padStart(5)}: ${String(n + 1).padStart(5)} ${n}/${n} ${n}/${most} ${size}/${bytes}\n`;
    }).join('');
  }
}

export const keyCalls: Table = {
  add_key: (t, type, description, payload, length, ring) => t.kernel.keys.add(t, type, description, payload, length, (ring % 2 ** 32) | 0),
  request_key: (t, type, description, callout, ring) => t.kernel.keys.request(t, type, description, callout, (ring % 2 ** 32) | 0),
  keyctl: (t, op, a, b, c, d) => t.kernel.keys.control(t, op | 0, a, b, c, d),
};
