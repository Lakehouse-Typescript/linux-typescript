/** Filesystems that a program serves, see Documentation/filesystems/fuse/fuse.rst. */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import type { UserNamespace } from '../../kernel/cred.ts';
import { ECONNABORTED, EINVAL, EIO, ENAMETOOLONG, ENOENT, ENOTEMPTY, ESTALE, EBUSY, Errno, fail } from '../../kernel/errno.ts';
import type { Kernel } from '../../kernel/kernel.ts';
import type { Talk } from '../../kernel/talk.ts';
import type { Task } from '../../kernel/task.ts';
import { fromBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import type { DentryNode } from '../dentry.ts';
import { MS_DIRSYNC, MS_LAZYTIME, MS_MANDLOCK, MS_SYNCHRONOUS } from '../mount.ts';
import { isDir, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK, SuperBlock } from '../vfs.ts';
import type { FileHandle, FileSystemType, Inode, MountRequest, MountSetting, MountSettings, StatFs } from '../vfs.ts';
import { CAN, ENTRY_SIZE, EXPIRE_ONLY, noFields, NOTIFY, OP, readEntry, ROOT, withNames } from './abi.ts';
import type { Entry } from './abi.ts';
import { Connection, FuseDevice } from './connection.ts';
import type { Request } from './connection.ts';
import type { FuseFile } from './file.ts';
import { FuseInode } from './inode.ts';
import type { Handle } from './inode.ts';

const MAGIC = 0x65735546;
const LONGEST_NAME = 1024;
/** Directories remember that many names that do not exist. */
const MOST_MISSING = 4096;

/** Options that mount(2) understands for every filesystem. */
const SYNC: Record<string, number> = { sync: MS_SYNCHRONOUS, dirsync: MS_DIRSYNC, mand: MS_MANDLOCK, lazytime: MS_LAZYTIME };
const GENERAL = new Set(['async', 'nolazytime', 'nomand', 'silent', 'posixacl', 'rw', 'ro']);
const TYPES = new Set([S_IFREG, S_IFDIR, S_IFLNK, S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK]);

export class FuseSettings implements MountSettings {
  private readonly complain: (text: string) => void;
  private readonly onDevice: boolean;
  fd = -1;
  rootMode = -1;
  user = -1;
  group = -1;
  maxRead = Infinity;
  checksOwners = false;
  forOthers = false;
  blockSize = 0;
  subtype: ByteString = '';
  syncFlags = 0;

  constructor(complain: (text: string) => void, onDevice: boolean) {
    this.complain = complain;
    this.onDevice = onDevice;
  }
  private bad(text: string): never {
    this.complain(text);
    return fail(EINVAL);
  }
  private number(key: string, value: ByteString, base = 10): number {
    const good = base === 8 ? /^[0-7]+$/ : /^\d+$/;
    const n = good.test(value) ? parseInt(value, base) : NaN;
    return n <= 0xffffffff ? n : this.bad(`Bad value for '${key}'`);
  }

  parse(t: Task, options: ByteString): void {
    for (const part of options.split(',')) {
      if (part === '') continue;
      const eq = part.indexOf('=');
      this.set(t, { key: eq < 0 ? part : part.slice(0, eq), kind: eq < 0 ? 'flag' : 'string', value: eq < 0 ? '' : part.slice(eq + 1), place: null });
    }
  }
  set(t: Task, { key, kind, value }: MountSetting): void {
    if (kind === 'flag') {
      if (key in SYNC) this.syncFlags |= SYNC[key]!;
      else if (key === 'default_permissions') this.checksOwners = true;
      else if (key === 'allow_other') this.forOthers = true;
      else if (!GENERAL.has(key)) this.bad(`Unknown parameter '${key}'`);
      return;
    }
    const { userns } = t.cred;
    switch (key) {
      case 'fd':
        this.fd = this.number(key, kind === 'file' ? value.replace(/^.*\//, '') : value);
        break;
      case 'rootmode':
        this.rootMode = this.number(key, value, 8);
        if (!TYPES.has(this.rootMode & S_IFMT)) this.bad('Invalid rootmode');
        break;
      case 'user_id':
        this.user = userns.needUid(this.number(key, value));
        break;
      case 'group_id':
        this.group = userns.needGid(this.number(key, value));
        break;
      case 'max_read':
        this.maxRead = this.number(key, value);
        break;
      case 'subtype':
        if (this.subtype !== '') this.bad('Multiple subtypes specified');
        this.subtype = value;
        break;
      case 'blksize':
        if (!this.onDevice) this.bad('blksize only supported for fuseblk');
        this.blockSize = this.number(key, value);
        break;
      default:
        this.bad(`Unknown parameter '${key}'`);
    }
  }
  dispose(): void {}
}

/** What a name means, and how long that is good. */
interface Named {
  inode: FuseInode;
  until: number;
}

let owners = 0;
const ownerIds = new WeakMap<object, bigint>();

export class FuseFs extends SuperBlock {
  readonly kernel: Kernel;
  readonly conn: Connection;
  declare root: FuseInode;
  override remote = true;
  override storesWhiteouts = false;
  override nameMax = LONGEST_NAME;
  override usesAcls = false;
  private readonly settings: FuseSettings;
  private readonly subtype: ByteString;
  private readonly inodes = new Map<bigint, FuseInode>();
  /** Open files that wait for a notice, see poll(2). */
  readonly pollers = new Map<bigint, FuseFile>();
  private lastFile = 0n;
  /** A file that was opened when it was made, on its way to the open file. */
  private handed: { task: Task; inode: FuseInode; handle: Handle } | null = null;

  constructor(type: FileSystemType, t: Task, device: FuseDevice, settings: FuseSettings, typeName: ByteString) {
    super(type);
    this.kernel = t.kernel;
    this.settings = settings;
    this.checksOwners = settings.checksOwners;
    this.syncFlags = settings.syncFlags;
    this.subtype = settings.subtype || typeName.slice(type.name.length + 1);
    if (settings.blockSize > 0) this.blockSize = settings.blockSize;
    this.conn = new Connection(t, device);
    this.kernel.servedByPrograms++;
    this.conn.onReady = () => {
      if (!this.conn.can(CAN.POSIX_ACL)) return;
      this.usesAcls = this.checksOwners = true;
    };
    this.conn.onNotice = (code, body) => this.notice(code, new StructReader(body));
    this.root = new FuseInode(this, ROOT, 0, settings.rootMode & (S_IFMT | 0o7777));
    this.root.nlink = isDir(this.root.mode) ? 2 : 1;
    this.root.uid = settings.user;
    this.root.gid = settings.group;
    this.inodes.set(ROOT, this.root);
  }
  begin(): void {
    this.conn.begin();
  }

  // ---- what others see

  override get typeName(): string {
    return this.subtype === '' ? this.type.name : `${this.type.name}.${this.subtype}`;
  }
  override showOptions(): ByteString {
    const { user, group, maxRead, checksOwners, forOthers, blockSize } = this.settings;
    const ns: UserNamespace = this.conn.userns;
    let s = `,user_id=${ns.showUid(user)},group_id=${ns.showGid(group)}`;
    if (checksOwners) s += ',default_permissions';
    if (forOthers) s += ',allow_other';
    if (maxRead !== Infinity) s += `,max_read=${maxRead}`;
    if (blockSize > 0 && blockSize !== 512) s += `,blksize=${blockSize}`;
    return s;
  }
  override statfs(inode?: Inode): StatFs {
    const none: StatFs = { type: MAGIC, blockSize: 0, blocks: 0, free: 0, available: 0, files: 0, filesFree: 0, id: [this.dev, 0], nameMax: 0, fragment: 0 };
    const { talk } = this.conn;
    if (!inode || !talk || !this.serves(talk.task)) return none;
    return this.conn.need<StatFs>({
      op: OP.STATFS,
      node: (inode as FuseInode).node,
      reply: [56, 80],
      take: (r) => {
        const [blocks, free, available, files, filesFree] = [r.u64(), r.u64(), r.u64(), r.u64(), r.u64()];
        const [blockSize, nameMax, fragment] = [r.u32(), r.u32(), r.u32()];
        return { ...none, blocks, free, available, files, filesFree, blockSize, nameMax, fragment };
      },
    });
  }
  /** Whether a user may use this mount at all, see allow_other. */
  serves(t: Task): boolean {
    const { settings } = this;
    const { cred } = t;
    if (settings.forOthers) return cred.userns.isDescendantOf(this.conn.userns);
    const { user, group } = settings;
    return cred.uid === user && cred.euid === user && cred.suid === user && cred.gid === group && cred.egid === group && cred.sgid === group;
  }

  // ---- requests

  get pagesPerRead(): number {
    return Math.max(1, Math.min(this.conn.maxPages, Math.floor(this.settings.maxRead / PAGE_SIZE)));
  }
  get pagesPerWrite(): number {
    return Math.max(1, Math.min(this.conn.maxPages, Math.floor(this.conn.maxWrite / PAGE_SIZE)));
  }
  get pagesAhead(): number {
    return Math.floor(this.conn.readAhead / PAGE_SIZE);
  }
  newFileId(): bigint {
    return ++this.lastFile;
  }
  /** Tells apart who holds a lock: a process, that is its descriptors, or an open file. */
  ownerId(owner: object): bigint {
    let id = ownerIds.get(owner);
    if (id === undefined) ownerIds.set(owner, (id = BigInt(++owners) * 0x9e3779b97f4a7c15n & 0xffffffffffffffffn));
    return id;
  }
  lockOwner(t: Task): bigint {
    return this.ownerId(t.files);
  }
  readBody(fh: bigint, offset: number | bigint, size: number, readFlags: number, flags: number, owner = 0n): Uint8Array {
    return new StructWriter(40).u64(fh).u64(offset).u32(size).u32(readFlags).u64(owner).u32(flags).bytes;
  }
  writeBody(fh: bigint, offset: number, size: number, writeFlags: number, flags: number, owner = 0n): Uint8Array {
    return this.readBody(fh, offset, size, writeFlags, flags, owner);
  }

  // ---- files

  /** The file that an answer is about. Every answer counts as a look at it, and FORGET gives them back. */
  enter(e: Entry, q: Request): FuseInode {
    const { node, attributes, generation } = e;
    if (node === ROOT) {
      this.root.bad = true;
      fail(EIO);
    }
    const type = attributes.mode & S_IFMT;
    if (!TYPES.has(type) || attributes.size >= 2 ** 63) fail(EIO);
    let inode = this.inodes.get(node);
    // The number was used again for something else.
    if (!inode || inode.bad || (inode.mode & S_IFMT) !== type || inode.generation !== generation) {
      inode = new FuseInode(this, node, generation, attributes.mode);
      this.inodes.set(node, inode);
    }
    inode.lookups++;
    q.hold(inode);
    inode.learn(attributes, e.attributesFor, q.version);
    inode.nameUntil = this.until(e.nameFor);
    return inode;
  }
  private until(good: number): number {
    return good === 0 ? 0 : this.kernel.now() + good;
  }
  override release(inode: Inode): void {
    const file = inode as FuseInode;
    if (this.inodes.get(file.node) === file) this.inodes.delete(file.node);
    file.pages?.drop();
    this.conn.forget(file.node, file.lookups);
    file.lookups = 0;
  }
  override findInode(): Inode | null {
    return null;
  }
  override fromHandle({ type, bytes }: FileHandle): Inode | null {
    if (type !== 0x81 || bytes.length !== 12) return null;
    const r = new StructReader(bytes);
    const node = (BigInt(r.u32()) << 32n) | BigInt(r.u32());
    const generation = r.u32();
    const have = this.inodes.get(node);
    if (have) return have.generation === generation ? have : null;
    if (!this.conn.can(CAN.EXPORT_SUPPORT) || node === 0n) return null;
    const found = this.conn.need<FuseInode | null>({
      op: OP.LOOKUP, node, body: withNames(0, noFields, '.'), reply: ENTRY_SIZE, take: (r, q) => this.enter(readEntry(r), q),
      failed: (errno) => fail(errno === ENOENT ? ESTALE : errno),
    });
    return found?.generation === generation ? found : null;
  }

  handOver(inode: FuseInode, handle: Handle): void {
    this.handed = { task: this.conn.talk!.task, inode, handle };
  }
  takeOver(inode: FuseInode): Handle | null {
    const { handed } = this;
    if (!handed || handed.inode !== inode || handed.task !== this.kernel.currentTask()) return null;
    this.handed = null;
    return handed.handle;
  }

  // ---- names

  /** Ask what a name means. Null when there is nothing. */
  look(dir: FuseInode, name: ByteString): Named | null {
    if (dir.bad) fail(EIO);
    return this.conn.need<Named | null>({
      op: OP.LOOKUP,
      node: dir.node,
      body: withNames(0, noFields, name),
      reply: ENTRY_SIZE,
      take: (r, q) => {
        const e = readEntry(r);
        if (e.node === 0n) {
          if (dir.missing.size >= MOST_MISSING) dir.missing.clear();
          dir.missing.set(name, this.until(e.nameFor));
          return null;
        }
        dir.missing.delete(name);
        const inode = this.enter(e, q);
        return { inode, until: inode.nameUntil };
      },
      failed: (errno) => (errno === ENOENT ? null : fail(errno)),
    });
  }
  override findName(d: DentryNode, name: ByteString, creating: boolean): DentryNode | null {
    const dir = d.inode as FuseInode;
    dir.names.add(d);
    const { talk } = this.conn;
    if (!talk) return d.children?.get(name) ?? fail(EIO);
    if (name.length > LONGEST_NAME) fail(ENAMETOOLONG);
    return talk.once(`name ${dir.node} ${name}`, () => {
      const found = this.search(talk, d, name, creating);
      if (found) talk.hold(found.pin());
      return found;
    });
  }
  private search(talk: Talk, d: DentryNode, name: ByteString, creating: boolean): DentryNode | null {
    const dir = d.inode as FuseInode;
    const have = d.children?.get(name);
    if (have && talk.once(`check ${dir.node} ${name}`, () => this.confirm(talk, dir, have))) return have;
    if (!creating && (dir.missing.get(name) ?? 0) > talk.time) return null;
    const e = this.look(dir, name);
    if (!e) return null;
    const found = d.adopt(name, e.inode);
    found.until = e.until;
    return found;
  }
  /** Does the name still mean the same? */
  private confirm(talk: Talk, dir: FuseInode, have: DentryNode): boolean {
    if (have.until > talk.time && !(have.inode as FuseInode).bad) return true;
    let e: Named | null = null;
    try {
      if (!(have.inode as FuseInode).bad) e = this.look(dir, have.name);
    } catch (x) {
      if (!(x instanceof Errno)) throw x;
    }
    if (e && e.inode === have.inode) {
      have.until = e.until;
      return true;
    }
    have.forget();
    return false;
  }
  override named(d: DentryNode): void {
    const inode = d.inode as FuseInode;
    d.until = inode.nameUntil;
    if (!d.parent) return;
    const dir = d.parent.inode as FuseInode;
    dir.missing.delete(d.name);
    if (!isDir(inode.mode)) return;
    for (const old of inode.names) if (old.gone) inode.names.delete(old);
    inode.names.add(d);
  }
  /** Names that came with a list. */
  learnName(dir: FuseInode, name: ByteString, e: Entry, q: Request): void {
    if (e.node === 0n || name === '.' || name === '..') return;
    let inode: FuseInode;
    try {
      inode = this.enter(e, q);
    } catch (x) {
      if (x instanceof Errno) return;
      throw x;
    }
    for (const d of dir.names) if (!d.lost && !d.gone) d.adopt(name, inode);
  }
  /** The next one who needs this name has to ask. */
  expire(dir: DentryNode, name: ByteString): void {
    const d = dir.children?.get(name);
    if (d) d.until = 0;
  }

  // ---- what the program tells by itself

  private notice(code: number, r: StructReader): number {
    const exactly = (n: number): void => {
      if (r.left !== n) fail(EINVAL);
    };
    switch (code) {
      case NOTIFY.POLL:
        exactly(8);
        this.pollers.get(r.big())?.notify();
        return 0;
      case NOTIFY.INVAL_INODE:
        exactly(24);
        return this.invalidate(this.find(r.big()), r.i64(), r.i64());
      case NOTIFY.INVAL_ENTRY:
      case NOTIFY.DELETE:
        return this.nameGone(code, r);
      case NOTIFY.STORE:
        return this.store(r);
      case NOTIFY.RETRIEVE:
        exactly(32);
        return this.retrieve(r);
      case NOTIFY.RESEND:
        this.conn.resend();
        return 0;
      case NOTIFY.INC_EPOCH:
        this.newEpoch();
        return 0;
      case NOTIFY.PRUNE:
        return this.prune(r);
      default:
        return fail(EINVAL);
    }
  }
  private find(node: bigint): FuseInode {
    return this.inodes.get(node) ?? fail(ENOENT);
  }
  private invalidate(inode: FuseInode, offset: number, length: number): number {
    inode.invalidate();
    if (offset < 0 || !inode.pages) return 0;
    const from = Math.floor(offset / PAGE_SIZE);
    const to = length <= 0 ? Infinity : Math.floor((offset + length - 1) / PAGE_SIZE) + 1;
    inode.pages.writeOut(from, to);
    inode.contentChanged();
    inode.pages.drop(from, to);
    return 0;
  }
  private nameGone(code: number, r: StructReader): number {
    if (r.left < (code === NOTIFY.DELETE ? 24 : 16)) fail(EINVAL);
    const parent = r.big();
    const child = code === NOTIFY.DELETE ? r.big() : null;
    const length = r.u32();
    const flags = r.u32();
    if (length > LONGEST_NAME) fail(ENAMETOOLONG);
    if (r.left !== length + 1) fail(EINVAL);
    const name = fromBytes(r.raw(length));
    const dir = this.find(parent);
    if (!isDir(dir.mode)) fail(ENOENT);
    let known = false;
    for (const d of dir.names) {
      const have = d.gone && !d.used ? undefined : d.children?.get(name);
      if (!have) continue;
      known = true;
      if (code === NOTIFY.INVAL_ENTRY && flags & EXPIRE_ONLY) {
        have.until = 0;
        continue;
      }
      dir.namesChanged();
      if (child === null) have.forget();
      else this.deleted(have, child);
    }
    dir.missing.delete(name);
    return known ? 0 : fail(ENOENT);
  }
  private deleted(d: DentryNode, node: bigint): void {
    const inode = d.inode as FuseInode;
    if (inode.node !== node) {
      d.forget();
      fail(ENOENT);
    }
    if (d.covered > 0) fail(EBUSY);
    if (isDir(inode.mode)) {
      d.prune();
      if (d.children && d.children.size > 0) fail(ENOTEMPTY);
      inode.deleted = true;
    }
    this.kernel.files.nameLost(d);
    d.forget();
  }
  private store(r: StructReader): number {
    if (r.left < 24) fail(EINVAL);
    const inode = this.find(r.big());
    const offset = r.u64();
    const size = r.u32();
    r.skip(4);
    if (r.left !== size) fail(EINVAL);
    if (!inode.pages) fail(EINVAL);
    inode.keepStored(offset, r.raw(size));
    return 0;
  }
  private retrieve(r: StructReader): number {
    const id = r.big();
    const inode = this.find(r.big());
    const offset = r.u64();
    const size = r.u32();
    if (!inode.pages) fail(EINVAL);
    const data = inode.stored(offset, Math.min(size, this.conn.maxWrite));
    const body = new StructWriter(40).skip(8).u64(offset).u32(data.length).bytes;
    const who = this.kernel.currentTask();
    this.conn.post<void>({ op: OP.NOTIFY_REPLY, node: inode.node, id, body, data }, undefined, who && this.conn.nameOf(who));
    return 0;
  }
  /** Every name has to be asked for again. */
  private newEpoch(): void {
    const old = (d: DentryNode): void => {
      d.until = 0;
      if (d.children) for (const c of d.children.values()) old(c);
    };
    for (const inode of this.inodes.values()) {
      inode.missing.clear();
      for (const d of inode.names) old(d);
    }
    this.pruneNames();
  }
  private pruneNames(): void {
    for (const d of this.root.names) d.prune();
  }
  /** Forget files that nobody uses. */
  private prune(r: StructReader): number {
    if (r.left < 16) fail(EINVAL);
    const count = r.u32();
    r.skip(12);
    if (r.left !== count * 8) fail(EINVAL);
    const wanted = new Set<bigint>();
    for (let i = 0; i < count; i++) wanted.add(r.big());
    for (const inode of [...this.inodes.values()]) {
      for (const d of inode.names) {
        for (const c of [...(d.children?.values() ?? [])]) {
          if (!wanted.has((c.inode as FuseInode).node)) continue;
          c.prune();
          if (!c.used && !c.children?.size) c.forget();
        }
      }
    }
    return 0;
  }

  // ---- the end

  override abort(): void {
    this.conn.abort(ECONNABORTED);
  }
  override shutdown(): void {
    this.kernel.servedByPrograms--;
    this.conn.close();
  }
  override remount(readOnly: boolean, options: ByteString): void {
    for (const o of options.split(',')) if (o !== '' && !(o in SYNC) && !GENERAL.has(o)) fail(EINVAL);
    this.readOnly = readOnly;
  }
}

/** "fuse", and "fuseblk" for programs that serve what is on a device. */
export function fuseFileSystem(name: 'fuse' | 'fuseblk'): FileSystemType {
  const onDevice = name === 'fuseblk';
  return {
    name,
    nodev: !onDevice,
    userMountable: !onDevice,
    subtypes: true,
    configure: (complain) => new FuseSettings(complain, onDevice),
    mount({ task, typeName, settings, source, blockDevice }: MountRequest): FuseFs {
      const t = task as Task;
      const s = settings as FuseSettings;
      if (onDevice) blockDevice(source);
      if (s.fd < 0 || s.rootMode < 0 || s.user < 0 || s.group < 0) fail(EINVAL);
      const device = t.files.peek(s.fd);
      if (!(device instanceof FuseDevice)) return fail(EINVAL);
      if (device.openedIn !== t.cred.userns) fail(EINVAL);
      const sb = new FuseFs(this, t, device, s, typeName);
      sb.begin();
      return sb;
    },
  };
}

