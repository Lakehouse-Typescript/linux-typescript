/**
 * The mount tree, see mount(2), mount_namespaces(7) and the shared subtree
 * documentation.
 */
import type { UserNamespace } from '../kernel/cred.ts';
import { POLLERR, POLLPRI, WaitQueue } from '../kernel/wait.ts';
import { EBUSY, EINVAL, ELOOP, ENOENT, ENOSPC, ENOTDIR, fail } from '../kernel/errno.ts';
import type { ByteString } from '../lib/bytes.ts';
import { DentryNode } from './dentry.ts';
import { IdMapping, SeenOwner } from './owner.ts';
import { isDir } from './vfs.ts';
import type { Inode, Mount, Owner, Path, SuperBlock } from './vfs.ts';

// Flags of a single mount, with the values of mount(2).
export const MS_RDONLY = 1;
export const MS_NOSUID = 2;
export const MS_NODEV = 4;
export const MS_NOEXEC = 8;
export const MS_SYNCHRONOUS = 16;
export const MS_REMOUNT = 32;
export const MS_MANDLOCK = 64;
export const MS_DIRSYNC = 128;
export const MS_NOSYMFOLLOW = 256;
export const MS_NOATIME = 1024;
export const MS_NODIRATIME = 2048;
export const MS_BIND = 4096;
export const MS_MOVE = 8192;
export const MS_REC = 16384;
export const MS_SILENT = 32768;
export const MS_UNBINDABLE = 1 << 17;
export const MS_PRIVATE = 1 << 18;
export const MS_SLAVE = 1 << 19;
export const MS_SHARED = 1 << 20;
export const MS_RELATIME = 1 << 21;
export const MS_STRICTATIME = 1 << 24;
export const MS_LAZYTIME = 1 << 25;
/** Flags that live in the mount, not in the filesystem. */
export const MOUNT_FLAGS =
  MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_NOATIME | MS_NODIRATIME | MS_RELATIME | MS_NOSYMFOLLOW;

/** Mounts that pass mount and unmount events to each other. */
export class PeerGroup {
  readonly id: number;
  readonly members = new Set<MountNode>();
  /** Mounts that receive events from this group but send none. */
  readonly followers = new Set<MountNode>();
  constructor(id: number) {
    this.id = id;
  }
}

let nextMountId = 1;
let nextUniqueId = 0x100000001;
let nextGroupId = 1;

export class MountNode implements Mount {
  readonly id = nextMountId++;
  readonly uniqueId = nextUniqueId++;
  readonly sb: SuperBlock;
  readonly root: DentryNode;
  flags: number;
  parent: MountNode | null = null;
  mountpoint: DentryNode | null = null;
  /** What is mounted on which directory of this mount. */
  readonly children = new Map<DentryNode, MountNode>();
  namespace: MountNamespace | null = null;
  /** Set for shared mounts. */
  peers: PeerGroup | null = null;
  /** Set for mounts that follow a group. */
  master: PeerGroup | null = null;
  unbindable = false;
  /** What was mounted, as the caller of mount(2) wrote it. */
  source: ByteString;
  /** Came from a more privileged namespace: may not be unmounted or loosened on its own. */
  locked = false;
  lockedFlags = 0;
  /** Files open for writing through this mount. */
  writers = 0;
  /** umount2(MNT_EXPIRE) saw it unused. */
  expiring = false;
  /** Set for ID-mapped mounts, see mount_setattr(2). */
  ids: IdMapping | null = null;
  private pins = 0;
  private dead = false;

  constructor(sb: SuperBlock, root: DentryNode, flags: number) {
    this.sb = sb;
    this.root = root;
    this.flags = flags;
    this.source = sb.source;
    sb.mounts++;
    root.pin();
  }

  /** No programs from here. */
  get noExec(): boolean {
    return (this.flags & MS_NOEXEC) !== 0 || this.sb.noExec;
  }

  get readOnly(): boolean {
    return (this.flags & MS_RDONLY) !== 0 || this.sb.readOnly;
  }

  /** Owner and group of a file as seen through this mount. */
  ownerOf(inode: Inode): Owner {
    return this.ids ? new SeenOwner(this.ids, inode) : inode;
  }
  mapIds(ns: UserNamespace): void {
    this.ids = new IdMapping(ns, this.sb.userns);
  }
  /** What a file stores when its owner becomes `uid`. -1 if there is no such owner in the filesystem. */
  storedUid(uid: number): number {
    if (this.ids) return this.ids.storedUid(uid);
    return this.sb.userns && this.sb.userns.uidFromHost(uid) < 0 ? -1 : uid;
  }
  storedGid(gid: number): number {
    if (this.ids) return this.ids.storedGid(gid);
    return this.sb.userns && this.sb.userns.gidFromHost(gid) < 0 ? -1 : gid;
  }

  /** An open file or working directory uses this mount. */
  pin(): this {
    this.pins++;
    return this;
  }
  unpin(): void {
    this.pins--;
    this.maybeFree();
  }
  get busy(): boolean {
    return this.pins > 0;
  }

  /** The mount left the tree. Its filesystem goes away with the last user. */
  retire(): void {
    this.dead = true;
    this.maybeFree();
  }
  private maybeFree(): void {
    if (!this.dead || this.pins > 0) return;
    this.dead = false;
    this.sb.keeper?.mountGone(this);
    this.root.unpin();
    if (--this.sb.mounts > 0) return;
    if (this.sb.keeper) this.sb.keeper.unmounted(this.sb);
    else {
      this.sb.sync();
      this.sb.shutdown();
    }
  }

  setPeers(group: PeerGroup | null): void {
    if (this.peers === group) return;
    const old = this.peers;
    old?.members.delete(this);
    this.peers = group;
    group?.members.add(this);
    if (old && old.members.size === 0) {
      // The group is gone: its followers move up to whoever this group followed.
      for (const f of [...old.followers]) f.setMaster(this.master);
    }
  }
  setMaster(group: PeerGroup | null): void {
    this.master?.followers.delete(this);
    this.master = group;
    group?.followers.add(this);
  }

  share(): void {
    this.unbindable = false;
    if (!this.peers) this.setPeers(new PeerGroup(nextGroupId++));
  }
  makePrivate(): void {
    this.setPeers(null);
    this.setMaster(null);
    this.unbindable = false;
  }
  makeSlave(): void {
    const group = this.peers;
    if (!group) return;
    if (group.members.size === 1) {
      // Nobody to follow in the group itself. An existing master stays.
      this.setPeers(null);
      return;
    }
    this.setPeers(null);
    this.setMaster(group);
  }

  /** A second mount of the same tree part. Shared mounts get a new peer, slaves a new sibling. */
  clone(root = this.root): MountNode {
    const m = new MountNode(this.sb, root, this.flags);
    m.setPeers(this.peers);
    if (this.master) m.setMaster(this.master);
    m.lockedFlags = this.lockedFlags;
    m.locked = this.locked;
    m.ids = this.ids;
    m.source = this.source;
    return m;
  }

  /** Clone this mount and those below. `keep` can leave out subtrees. */
  cloneTree(root: DentryNode, keep: (m: MountNode) => boolean = () => true): MountNode {
    const copy = this.clone(root);
    for (const [at, child] of this.children) {
      if (!at.isBelow(root) || !keep(child)) continue;
      child.cloneTree(child.root, keep).placeOn(copy, at);
    }
    return copy;
  }

  /** Hook into the tree, without propagation. Something mounted there already moves on top of the new mount. */
  placeOn(parent: MountNode, at: DentryNode): void {
    this.parent = parent;
    this.mountpoint = at;
    parent.children.set(at, this);
    (at.covers ??= new Set()).add(this);
  }
  unhook(): void {
    if (!this.parent || !this.mountpoint) return;
    if (this.parent.children.get(this.mountpoint) === this) this.parent.children.delete(this.mountpoint);
    this.mountpoint.covers?.delete(this);
    this.parent = null;
    this.mountpoint = null;
  }

  *subtree(): Generator<MountNode> {
    yield this;
    for (const c of [...this.children.values()]) yield* c.subtree();
  }

  /** Everyone who hears about a mount or unmount below this one, without itself, masters before followers. */
  receivers(): MountNode[] {
    const out: MountNode[] = [];
    const seen = new Set<MountNode>([this]);
    const spread = (group: PeerGroup): void => {
      for (const m of group.members) {
        if (seen.has(m)) continue;
        seen.add(m);
        out.push(m);
      }
      for (const f of group.followers) {
        if (seen.has(f)) continue;
        seen.add(f);
        out.push(f);
        if (f.peers) spread(f.peers);
      }
    };
    if (this.peers) spread(this.peers);
    return out;
  }
}

/** One view of the file tree. */
export class MountNamespace {
  readonly inum: number;
  readonly userns: UserNamespace;
  root!: MountNode;
  users = 1;
  /** Woken when anything changes: poll on /proc/PID/mounts. */
  version = 0;
  readonly queue = new WaitQueue();
  /** /proc/sys/fs/mount-max */
  limit = 100000;
  /** Holds one tree of mounts that is not part of any file tree yet, see fsmount(2) and open_tree(2). */
  detached = false;
  /** Told about every mount that comes or goes, for fanotify(7). */
  onMount: ((m: MountNode, what: 'comes' | 'goes' | 'moves') => void) | null = null;
  /** All that are in use, by number. Not for those that hold a detached tree. */
  private registry: Map<number, MountNamespace> | null = null;

  constructor(inum: number, userns: UserNamespace) {
    this.inum = inum;
    this.userns = userns;
  }

  register(all: Map<number, MountNamespace>): this {
    this.registry = all;
    all.set(this.inum, this);
    return this;
  }

  changed(): void {
    this.version++;
    this.queue.wakeAll(POLLERR | POLLPRI);
  }

  setRoot(m: MountNode): void {
    this.root = m;
    for (const x of m.subtree()) x.namespace = this;
  }

  count(): number {
    let n = 0;
    for (const _ of this.root.subtree()) n++;
    return n;
  }

  /** Mounts in the order of /proc/self/mountinfo. */
  list(): MountNode[] {
    return [...this.root.subtree()].sort((a, b) => a.id - b.id);
  }

  /** A copy for CLONE_NEWNS. With another owner, the copy follows the original and its mounts are locked. */
  copy(inum: number, userns: UserNamespace, translate: (from: MountNode, to: MountNode) => void): MountNamespace {
    const ns = new MountNamespace(inum, userns);
    ns.limit = this.limit;
    const lessPrivileged = userns !== this.userns;
    const walk = (from: MountNode): MountNode => {
      const to = from.clone();
      if (lessPrivileged) {
        if (to.peers) to.makeSlave();
        to.locked = true;
        to.lockedFlags = to.flags & (MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_NOATIME | MS_NODIRATIME | MS_RELATIME);
      }
      translate(from, to);
      for (const [at, child] of from.children) walk(child).placeOn(to, at);
      return to;
    };
    ns.setRoot(walk(this.root));
    if (lessPrivileged) ns.root.locked = false;
    return this.registry ? ns.register(this.registry) : ns;
  }

  hold(): this {
    this.users++;
    return this;
  }
  drop(): void {
    if (--this.users > 0) return;
    this.registry?.delete(this.inum);
    for (const m of [...this.root.subtree()]) {
      m.setPeers(null);
      m.setMaster(null);
      m.unhook();
      m.namespace = null;
      m.retire();
    }
  }
}

/** Put a tree of new mounts on `at`, and copies of it wherever the mount below propagates to. */
export function attachMount(tree: MountNode, on: MountNode, at: DentryNode, moved = false): void {
  const ns = on.namespace;
  if (!ns) return fail(EINVAL);
  if (isDir(at.inode.mode) !== isDir(tree.root.inode.mode)) fail(ENOTDIR);
  if (at.gone) fail(ENOENT);
  const size = [...tree.subtree()].length;
  const targets = on.receivers().filter((m) => at.isBelow(m.root) && m.namespace);
  if (ns.count() + size * (1 + targets.filter((m) => m.namespace === ns).length) > ns.limit) fail(ENOSPC);

  // Below a shared mount everything becomes shared.
  if (on.peers) for (const m of tree.subtree()) m.share();

  // Copies for peers join the group of what they copy. Copies for followers follow it.
  const copies = new Map<PeerGroup | null, MountNode>([[on.peers, tree]]);
  for (const target of targets) {
    const have = target.peers ? copies.get(target.peers) : undefined;
    let copy: MountNode;
    if (have) {
      copy = have.cloneTree(have.root);
    } else {
      const source = (target.master && copies.get(target.master)) || tree;
      copy = source.cloneTree(source.root);
      for (const m of copy.subtree()) {
        m.makeSlave();
        if (target.peers) m.share();
      }
      if (target.peers) copies.set(target.peers, copy);
    }
    if (target.namespace!.userns !== ns.userns) for (const m of copy.subtree()) m.locked = true;
    hook(copy, target, at);
  }
  hook(tree, on, at, moved);
  ns.changed();
}

/** Mount `tree` on a directory. What was mounted there before ends up on top of it, out of sight of new lookups only if it was hidden before. */
function hook(tree: MountNode, on: MountNode, at: DentryNode, quiet = false): void {
  const before = on.children.get(at);
  if (before) {
    before.unhook();
    tree.placeOn(on, at);
    before.placeOn(tree, tree.root);
  } else {
    tree.placeOn(on, at);
  }
  for (const m of tree.subtree()) {
    m.namespace = on.namespace;
    if (!quiet) on.namespace?.onMount?.(m, 'comes');
  }
  on.namespace?.changed();
}

/**
 * What else goes when `gone`, a mount or a whole tree, is unmounted: the mounts
 * at the same places below mounts that hear about it. See "propagate_umount.txt"
 * in the kernel's documents, whose names for the rules are used here.
 */
function followers(gone: ReadonlySet<MountNode>): Set<MountNode> {
  const more = new Set<MountNode>();
  for (const m of gone) {
    for (const r of m.parent!.receivers()) {
      const c = r.children.get(m.mountpoint!);
      if (c && !gone.has(c)) more.add(c);
    }
  }
  const goes = (m: MountNode): boolean => gone.has(m) || more.has(m);
  const goesWhole = (m: MountNode): boolean => goes(m) && [...m.children.values()].every(goesWhole);
  const without = (keep: (m: MountNode) => boolean): void => {
    for (let before = -1; before !== more.size; ) {
      before = more.size;
      for (const m of more) if (keep(m)) more.delete(m);
    }
  };
  // Non-shifting: nothing may stay that is mounted strictly inside. What covers a mount comes down to its place.
  without((m) => [...m.children].some(([at, c]) => at !== m.root && !goesWhole(c)));
  // Non-revealing: a locked mount only goes together with its parent.
  without((m) => m.locked && !goes(m.parent!));
  return more;
}

/** Take a mount (with everything below) out of the tree, here and where it propagated to. */
export function detachMount(m: MountNode, lazy: boolean): void {
  if (!m.parent || !m.mountpoint) return fail(EINVAL);
  if (!lazy && (m.children.size > 0 || m.busy)) fail(EBUSY);
  const ns = m.namespace;
  const gone = new Set(m.subtree());
  const others = followers(gone);
  if (!lazy && [...others].some((c) => c.busy)) fail(EBUSY);
  const down: { m: MountNode; on: MountNode; at: DentryNode }[] = [];
  for (const c of others) {
    const above = c.children.get(c.root);
    if (!above || others.has(above) || gone.has(above)) continue;
    let bottom = c;
    while (others.has(bottom.parent!) || gone.has(bottom.parent!)) bottom = bottom.parent!;
    down.push({ m: above, on: bottom.parent!, at: bottom.mountpoint! });
    above.unhook();
  }
  takeOut([...gone].reverse());
  const depth = (x: MountNode): number => (x.parent ? 1 + depth(x.parent) : 0);
  takeOut([...others].map((c) => ({ c, d: depth(c) })).sort((a, b) => b.d - a.d).map(({ c }) => c));
  for (const { m: above, on, at } of down) above.placeOn(on, at);
  ns?.changed();
}

/**
 * The directory or file is gone. What other namespaces have mounted on it goes
 * as well: a mount does not protect a name from others, see mount_namespaces(7).
 */
export function detachMountsAt(at: DentryNode): void {
  for (const m of [...(at.covers ?? [])]) removeTree(m);
}

/** Take a tree of mounts apart. Also for trees that were never attached. */
export function removeTree(top: MountNode): void {
  // From the leaves up, so that nothing hangs in the air in between.
  takeOut([...top.subtree()].reverse());
}
function takeOut(mounts: MountNode[]): void {
  for (const m of mounts) {
    const ns = m.namespace;
    m.setPeers(null);
    m.setMaster(null);
    m.unhook();
    m.namespace = null;
    ns?.onMount?.(m, 'goes');
    m.retire();
    ns?.changed();
  }
}

/** mount --move: the same mount at another place. */
export function moveMount(m: MountNode, on: MountNode, at: DentryNode): void {
  const parent = m.parent;
  if (!parent || !m.namespace) return fail(EINVAL);
  if (parent.peers) fail(EINVAL);
  if (on.peers && [...m.subtree()].some((x) => x.unbindable)) fail(EINVAL);
  if (isDir(at.inode.mode) !== isDir(m.root.inode.mode)) fail(ENOTDIR);
  for (let up: MountNode | null = on; up; up = up.parent) if (up === m) fail(ELOOP);
  m.unhook();
  attachMount(m, on, at, true);
  m.namespace.onMount?.(m, 'moves');
}

/** Change how a mount propagates. `type` is one of MS_SHARED, MS_SLAVE, MS_PRIVATE, MS_UNBINDABLE. */
export function setPropagation(m: MountNode, type: number, recursive: boolean): void {
  for (const x of recursive ? [...m.subtree()] : [m]) {
    if (type === MS_SHARED) x.share();
    else if (type === MS_SLAVE) x.makeSlave();
    else {
      x.makePrivate();
      if (type === MS_UNBINDABLE) x.unbindable = true;
    }
  }
}

/** Owner of an open file, as seen through the mount it was opened on. */
export const ownerOfFile = (f: { inode: Inode; path: Path | null }): Owner => (f.path ? (f.path.mount as MountNode).ownerOf(f.inode) : f.inode);

/** A path that keeps its mount and name in use until it is released. */
export class PathRef implements Path {
  readonly mount: MountNode;
  readonly dentry: DentryNode;
  constructor(mount: MountNode, dentry: DentryNode) {
    this.mount = mount;
    this.dentry = dentry;
    mount.pin();
    dentry.pin();
  }
  copy(): PathRef {
    return new PathRef(this.mount, this.dentry);
  }
  release(): void {
    // The name first: releasing the mount may shut the filesystem down.
    this.dentry.unpin();
    this.mount.unpin();
  }
}
