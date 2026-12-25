/**
 * Landlock: programs that give up rights for themselves and their children, see
 * landlock(7) and Documentation/userspace-api/landlock.rst. Each ruleset that a
 * thread enforces adds one layer, and all layers have to agree.
 */
import { AnonFile } from '../fs/anon.ts';
import type { DentryNode } from '../fs/dentry.ts';
import type { FileSystems } from '../fs/registry.ts';
import type { Inode, SuperBlock } from '../fs/vfs.ts';
import { isDir, O_ACCMODE, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK } from '../fs/vfs.ts';
import type { Place } from '../fs/walk.ts';
import { CAP_SYS_ADMIN } from './cred.ts';
import { E2BIG, EACCES, EBADFD, EFAULT, EAFNOSUPPORT, EINVAL, ENOMSG, EPERM, ESPIPE, EXDEV, fail } from './errno.ts';
import type { UserBuf } from './iobuf.ts';
import type { Table } from './sys/common.ts';
import { readGrowing } from './sys/common.ts';
import type { Task } from './task.ts';

const VERSION = 7;
/** Which corrections this version has, one bit for each, see LANDLOCK_CREATE_RULESET_ERRATA. */
const CORRECTIONS = 7;

// LANDLOCK_ACCESS_FS_*
export const FS_EXECUTE = 1 << 0;
export const FS_WRITE_FILE = 1 << 1;
export const FS_READ_FILE = 1 << 2;
export const FS_READ_DIR = 1 << 3;
const FS_REMOVE_DIR = 1 << 4;
const FS_REMOVE_FILE = 1 << 5;
const FS_MAKE_CHAR = 1 << 6;
const FS_MAKE_DIR = 1 << 7;
const FS_MAKE_REG = 1 << 8;
const FS_MAKE_SOCK = 1 << 9;
const FS_MAKE_FIFO = 1 << 10;
const FS_MAKE_BLOCK = 1 << 11;
const FS_MAKE_SYM = 1 << 12;
const FS_REFER = 1 << 13;
export const FS_TRUNCATE = 1 << 14;
export const FS_IOCTL_DEV = 1 << 15;
const FS_ALL = 0xffff;
/** The rights that mean something for a file that is no directory. */
const FILE_RIGHTS = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;

// LANDLOCK_ACCESS_NET_*
export const NET_BIND_TCP = 1;
export const NET_CONNECT_TCP = 2;
const NET_ALL = 3;

// LANDLOCK_SCOPE_*
export const SCOPE_ABSTRACT_UNIX_SOCKET = 1;
export const SCOPE_SIGNAL = 2;
const SCOPE_ALL = 3;

const MAX_LAYERS = 16;

const MAKE: Record<number, number> = {
  [S_IFDIR]: FS_MAKE_DIR, [S_IFREG]: FS_MAKE_REG, [S_IFLNK]: FS_MAKE_SYM, [S_IFCHR]: FS_MAKE_CHAR, [S_IFBLK]: FS_MAKE_BLOCK,
  [S_IFIFO]: FS_MAKE_FIFO, [S_IFSOCK]: FS_MAKE_SOCK,
};
const makeRight = (mode: number): number => MAKE[mode & S_IFMT] ?? 0;
const removeRight = (mode: number): number => (isDir(mode) ? FS_REMOVE_DIR : FS_REMOVE_FILE);

/**
 * What a ruleset allows. Files are known by number and generation, because an
 * inode object may leave memory and come back as another one.
 */
class Rules {
  readonly files: number;
  readonly ports: number;
  readonly scopes: number;
  private readonly byFile = new Map<SuperBlock, Map<string, number>>();
  private readonly byPort = new Map<number, number>();

  constructor(files: number, ports: number, scopes: number) {
    this.files = files;
    this.ports = ports;
    this.scopes = scopes;
  }
  allowFile(inode: Inode, rights: number): void {
    let list = this.byFile.get(inode.sb);
    if (!list) this.byFile.set(inode.sb, (list = new Map()));
    const key = `${inode.ino}.${inode.generation}`;
    list.set(key, (list.get(key) ?? 0) | rights);
  }
  allowPort(port: number, rights: number): void {
    this.byPort.set(port, (this.byPort.get(port) ?? 0) | rights);
  }
  onFile(inode: Inode): number {
    return this.byFile.get(inode.sb)?.get(`${inode.ino}.${inode.generation}`) ?? 0;
  }
  onPort(port: number): number {
    return this.byPort.get(port) ?? 0;
  }
  copy(): Rules {
    const out = new Rules(this.files, this.ports, this.scopes);
    for (const [sb, list] of this.byFile) out.byFile.set(sb, new Map(list));
    for (const [port, rights] of this.byPort) out.byPort.set(port, rights);
    return out;
  }
}

/** One layer together with those below it. Belongs to credentials and never changes. */
export class Domain {
  private readonly layers: readonly Domain[];
  private readonly rules: Rules;
  /** Moving files between directories is given up with the first right on files, asked for or not. */
  private readonly files: number;

  constructor(outer: Domain | null, rules: Rules) {
    this.rules = rules;
    this.files = rules.files === 0 ? 0 : rules.files | FS_REFER;
    this.layers = outer ? [...outer.layers, this] : [this];
  }
  get depth(): number {
    return this.layers.length;
  }

  /** `other` lives in this domain or in one nested in it. */
  contains(other: Domain | null): boolean {
    return other !== null && other.layers[this.layers.length - 1] === this;
  }
  /** Whether something that belongs to `other` is within reach, where `scope` was given up. */
  reaches(other: Domain | null, scope: number): boolean {
    return this.layers.every((l) => (l.rules.scopes & scope) === 0 || l.contains(other));
  }

  /** What each layer allows at a place. Every rule between it and the top of the tree counts. */
  private allowed(place: Place): number[] {
    const out = this.layers.map(() => 0);
    let { mount } = place;
    for (let d: DentryNode | null = place.dentry; d; ) {
      for (const [i, l] of this.layers.entries()) out[i]! |= l.rules.onFile(d.inode);
      // The directory that a mount covers is not on the path.
      while (d === mount.root && mount.parent) {
        d = mount.mountpoint!;
        mount = mount.parent;
      }
      if (d === mount.root) break;
      d = d.parent;
    }
    return out;
  }
  /** Which of `rights` are missing in some layer. */
  private missing(place: Place, rights: number): number {
    // Pipes and the like are not part of what users see as the file tree.
    if (place.dentry.inode.sb.internal || !this.layers.some((l) => l.files & rights)) return 0;
    const allowed = this.allowed(place);
    let out = 0;
    for (const [i, l] of this.layers.entries()) out |= rights & l.files & ~allowed[i]!;
    return out;
  }
  demand(place: Place, rights: number): void {
    if (this.missing(place, rights)) fail(EACCES);
  }
  /** A new name in a directory for a file of this type. */
  demandCreate(dir: Place, mode: number): void {
    this.demand(dir, makeRight(mode));
  }
  demandRemove(dir: Place, victim: DentryNode): void {
    this.demand(dir, removeRight(victim.inode.mode));
  }
  /** Fails when the file may not be opened. Returns the rights that its descriptor goes without. */
  demandOpen(place: Place, flags: number, mode = place.dentry.inode.mode): number {
    const how = flags & O_ACCMODE;
    let need = 0;
    if (how === O_RDONLY || how === O_RDWR) need |= isDir(mode) ? FS_READ_DIR : FS_READ_FILE;
    if (how === O_WRONLY || how === O_RDWR) need |= FS_WRITE_FILE;
    const type = mode & S_IFMT;
    const late = type === S_IFREG ? FS_TRUNCATE : type === S_IFCHR || type === S_IFBLK ? FS_IOCTL_DEV : 0;
    if (flags & O_TRUNC && type === S_IFREG) need |= FS_TRUNCATE;
    const missing = this.missing(place, need | late);
    if (missing & need) fail(EACCES);
    return missing;
  }

  /** The tree of mounts stays as it is for those who gave up rights on files. */
  get fixesMounts(): boolean {
    return this.layers.some((l) => l.files !== 0);
  }

  /**
   * Another name for a file (`removes` false) or a new one (true). Without
   * moving to another directory it is a matter of adding and removing names.
   * Otherwise the file may not end up with more rights than it has.
   */
  demandMove(from: Place, source: DentryNode, to: Place, target: DentryNode | null, removes: boolean, exchange: boolean): void {
    if (!this.fixesMounts) return;
    const a = this.allowed(from);
    const b = this.allowed(to);
    const { inode } = source;
    let atFrom = removes ? removeRight(inode.mode) : 0;
    let atTo = makeRight(inode.mode);
    if (target) atTo |= removeRight(target.inode.mode);
    if (exchange) atFrom |= makeRight(target!.inode.mode);
    let across = false;
    for (const [i, { rules, files }] of this.layers.entries()) {
      if (files & atFrom & ~a[i]! || files & atTo & ~b[i]!) fail(EACCES);
      if (from.dentry === to.dentry || files === 0) continue;
      if (!(a[i]! & b[i]! & FS_REFER)) across = true;
      const gains = (moved: Inode, before: number, after: number): boolean =>
        (files & after & ~(before | rules.onFile(moved)) & (isDir(moved.mode) ? FS_ALL : FILE_RIGHTS)) !== 0;
      if (gains(inode, a[i]!, b[i]!) || (exchange && gains(target!.inode, b[i]!, a[i]!))) across = true;
    }
    if (across) fail(EXDEV);
  }

  /** `address` is the sockaddr of bind(2) or connect(2) on a TCP socket, `family` that of the socket. */
  demandPort(family: number, address: Uint8Array, right: typeof NET_BIND_TCP | typeof NET_CONNECT_TCP): void {
    if (!this.layers.some((l) => l.rules.ports & right)) return;
    const view = new DataView(address.buffer, address.byteOffset, address.length);
    if (address.length < 2) fail(EINVAL);
    const given = view.getUint16(0, true);
    if (given === AF_UNSPEC) {
      if (right === NET_CONNECT_TCP) return;
      if (address.length < 16) fail(EINVAL);
      if (view.getUint32(4) !== 0) fail(EAFNOSUPPORT);
    } else if (given === AF_INET || given === AF_INET6) {
      if (address.length < (given === AF_INET ? 16 : 24)) fail(EINVAL);
      if (given === AF_INET6 && family !== AF_INET6) fail(EINVAL);
    } else {
      return;
    }
    const port = view.getUint16(2);
    for (const { rules } of this.layers) if (rules.ports & right & ~rules.onPort(port)) fail(EACCES);
  }
}
const AF_UNSPEC = 0;
const AF_INET = 2;
const AF_INET6 = 10;

/** ioctl(2) requests that every descriptor of a device answers, whatever rights it has. */
const COMMON_REQUESTS = new Set([
  0x5450, 0x5451, 0x5421, 0x5452, 0x5460, // FIONCLEX FIOCLEX FIONBIO FIOASYNC FIOQSIZE
  0xc0045877, 0xc0045878, 2, 0x80111500, 0x80811501, // FIFREEZE FITHAW FIGETBSZ FS_IOC_GETFSUUID FS_IOC_GETFSSYSFSPATH
  0xc020660b, 0x40049409, 0x4020940d, 0xc0189436, // FS_IOC_FIEMAP FICLONE FICLONERANGE FIDEDUPERANGE
]);
export const isCommonRequest = (request: number): boolean => COMMON_REQUESTS.has(request);

/** A ruleset under construction. */
class RulesetFile extends AnonFile {
  readonly rules: Rules;
  constructor(fs: FileSystems, rules: Rules) {
    super(fs.anonInode, '[landlock-ruleset]', O_RDWR);
    this.rules = rules;
  }
  override seek(): never {
    return fail(ESPIPE);
  }
  override get pollable(): boolean {
    return false;
  }
  override read(_t: unknown, _buf: UserBuf | unknown): never {
    return fail(EINVAL);
  }
  override write(_t: unknown, _buf: UserBuf | unknown): never {
    return fail(EINVAL);
  }
}

function rulesetAt(t: Task, fd: number): Rules {
  const f = t.files.get(fd);
  return f instanceof RulesetFile ? f.rules : fail(EBADFD);
}

const CREATE_VERSION = 1;
const CREATE_ERRATA = 2;
const RULE_PATH_BENEATH = 1;
const RULE_NET_PORT = 2;
// Nothing is logged here, so the flags about logging only need to be known.
const LOG_SUBDOMAINS_OFF = 4;
const RESTRICT_FLAGS = 7;

function createRuleset(t: Task, addr: number, size: number, flags: number): number {
  if (flags !== 0) {
    if (addr !== 0 || size !== 0) fail(EINVAL);
    return flags === CREATE_VERSION ? VERSION : flags === CREATE_ERRATA ? CORRECTIONS : fail(EINVAL);
  }
  if (addr === 0) fail(EFAULT);
  const r = readGrowing(t, addr, size, 8, 24, E2BIG);
  const [files, ports, scopes] = [r.big(), r.big(), r.big()];
  if (files & ~BigInt(FS_ALL) || ports & ~BigInt(NET_ALL) || scopes & ~BigInt(SCOPE_ALL)) fail(EINVAL);
  if (!files && !ports && !scopes) fail(ENOMSG);
  return t.files.install(new RulesetFile(t.kernel.filesystems, new Rules(Number(files), Number(ports), Number(scopes))), true);
}

function addRule(t: Task, fd: number, type: number, addr: number, flags: number): number {
  if (flags !== 0) fail(EINVAL);
  const rules = rulesetAt(t, fd);
  if (type === RULE_NET_PORT) {
    const rights = t.mem.readBig(addr);
    const port = t.mem.readBig(addr + 8);
    if (rights === 0n) fail(ENOMSG);
    if (rights & ~BigInt(rules.ports)) fail(EINVAL);
    if (port > 65535n) fail(EINVAL);
    rules.allowPort(Number(port), Number(rights));
    return 0;
  }
  if (type !== RULE_PATH_BENEATH) fail(EINVAL);
  const rights = t.mem.readBig(addr);
  const at = t.mem.readI32(addr + 8);
  if (rights === 0n) fail(ENOMSG);
  if (rights & ~BigInt(rules.files)) fail(EINVAL);
  const f = t.files.get(at, true);
  if (!f.path || f.inode.sb.internal) fail(EBADFD);
  if (!isDir(f.inode.mode) && Number(rights) & ~FILE_RIGHTS) fail(EINVAL);
  rules.allowFile(f.inode, Number(rights));
  return 0;
}

function restrict(t: Task, fd: number, flags: number): number {
  if (!t.noNewPrivs && !t.capable(CAP_SYS_ADMIN)) fail(EPERM);
  if (flags & ~RESTRICT_FLAGS) fail(EINVAL);
  if (fd === -1 && flags === LOG_SUBDOMAINS_OFF) return 0;
  const rules = rulesetAt(t, fd);
  const { domain } = t.cred;
  if (domain && domain.depth >= MAX_LAYERS) fail(E2BIG);
  // What is under construction may still change, the layer does not.
  t.cred = t.cred.with({ domain: new Domain(domain, rules.copy()) });
  return 0;
}

export const landlockCalls: Table = {
  landlock_create_ruleset: (t, attr, size, flags) => createRuleset(t, attr, size, flags >>> 0),
  landlock_add_rule: (t, fd, type, attr, flags) => addRule(t, fd | 0, type | 0, attr, flags >>> 0),
  landlock_restrict_self: (t, fd, flags) => restrict(t, fd | 0, flags >>> 0),
};
