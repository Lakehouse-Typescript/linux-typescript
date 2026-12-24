/**
 * One tree made of several: changes go to the upper directory, everything else
 * shows from the lower ones. See Documentation/filesystems/overlayfs.rst.
 */
import { CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_SYS_ADMIN } from '../../kernel/cred.ts';
import type { Cred } from '../../kernel/cred.ts';
import { EACCES, EBUSY, EINVAL, EIO, ELOOP, EOVERFLOW, EPERM, EROFS, Errno, ESTALE, fail } from '../../kernel/errno.ts';
import type { Kernel } from '../../kernel/kernel.ts';
import type { Task } from '../../kernel/task.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { fromBytes } from '../../lib/bytes.ts';
import { StructReader } from '../../lib/struct.ts';
import { convertAcl } from '../acl.ts';
import type { DentryNode } from '../dentry.ts';
import { MountNode } from '../mount.ts';
import { escapeName } from '../proc/format.ts';
import { isDir, isReg, S_IFDIR, S_IFREG, SuperBlock } from '../vfs.ts';
import type { FileSystemType, Inode, MountRequest, MountSettings, Owner, StatFs } from '../vfs.ts';
import { MAY_EXEC, MAY_WRITE, permittedFor } from '../walk.ts';
import { OverlayInode } from './inode.ts';
import {
  decodeId, encodeId, IMPURE, isWhiteoutDevice, METACOPY, OPAQUE, ORIGIN, pathIn, REDIRECT, sameBytes, UUID, WHITEOUT,
} from './layers.ts';
import type { Layer, Part } from './layers.ts';
import { decideOptions, OverlaySettings } from './options.ts';
import type { LayerSource, OverlayOptions } from './options.ts';
import { removeTree, Workshop } from './work.ts';

const NOTHING = new Uint8Array(0);
/** With `xino`, the number of a filesystem goes above the inode numbers in it. */
const XINO_STEP = 2 ** 44;
/** Overlays on overlays. */
const MAX_DEPTH = 2;

export class OverlayFs extends SuperBlock {
  declare readonly type: OverlayType;
  declare root: OverlayInode;
  readonly kernel: Kernel;
  readonly options: OverlayOptions;
  /** What happens in the layers happens with the rights of who mounted the overlay. */
  readonly cred: Cred;
  readonly upper: Layer | null = null;
  readonly lowers: readonly Layer[];
  /** Layers that only have content for files of others. */
  readonly data: readonly Layer[];
  work: Workshop | null = null;
  /** Prefix of the notes on files. */
  readonly prefix: ByteString;
  /** The mounter may read and write them. */
  private readonly hasNotes: boolean;
  /** Rights that hold for all files, whoever they belong to. */
  readonly mounterMayAll: boolean;
  readonly mounterMayTrust: boolean;
  /** Files by their handles, whatever the directories above them say. */
  private readonly mounterMayFind: boolean;
  /** Every file has its number from a layer, and st_dev is that of the overlay. */
  readonly ownNumbers: boolean;
  private readonly xino: boolean;
  /** Files in use, by their inodes in the layers. */
  private readonly known = new Map<Inode, OverlayInode>();
  private lastIno = 1;
  private readonly devs = new Map<SuperBlock, number>();
  private readonly shown: ByteString;
  /** Upper and work directory, registered as being in use. */
  private readonly taken: Inode[] = [];

  constructor(type: OverlayType, r: MountRequest, s: OverlaySettings) {
    super(type);
    const { kernel } = type;
    this.kernel = kernel;
    this.cred = (r.task as Task).cred;
    this.options = decideOptions(kernel, s, this.cred);
    this.storesWhiteouts = false;
    this.syncFlags = s.syncFlags;
    this.userns = this.cred.userns === kernel.initUserns ? null : this.cred.userns;
    this.prefix = this.options.userXattrs ? 'user.overlay.' : 'trusted.overlay.';
    this.mounterMayTrust = this.cred.capable(CAP_SYS_ADMIN, kernel.initUserns);
    this.mounterMayFind = this.cred.capable(CAP_DAC_READ_SEARCH, kernel.initUserns);
    this.hasNotes = this.options.userXattrs || this.mounterMayTrust;
    this.mounterMayAll = this.cred.capable(CAP_DAC_OVERRIDE, kernel.initUserns);
    try {
      this.check(s);
      // Before the numbers of the layers.
      this.dev = kernel.filesystems.newDev();
      const sources = [...(s.upper ? [s.upper] : []), ...s.lowers];
      const filesystems = [...new Set([...(s.upper ? [s.upper.path.mount.sb] : [null]), ...s.lowers.map((l) => l.path.mount.sb)])];
      const same = new Set(sources.map((l) => l.path.mount.sb)).size === 1;
      if (same && this.options.xino === 'on') this.note('"xino=on" is useless with all layers on same fs, ignore.');
      this.xino = !same && this.options.xino !== 'off';
      this.ownNumbers = same || this.xino;
      const layer = (l: LayerSource, index: number): Layer => {
        const from = l.path.mount;
        const mount = new MountNode(from.sb, l.path.dentry, from.flags);
        mount.ids = from.ids;
        if (!this.ownNumbers && !this.devs.has(from.sb)) this.devs.set(from.sb, kernel.filesystems.newDev());
        return { index, mount, root: l.path.dentry, fs: filesystems.indexOf(from.sb), dev: this.devs.get(from.sb) ?? 0 };
      };
      this.lowers = s.lowers.map((l, i) => layer(l, i + 1));
      this.data = s.data.map((l, i) => layer(l, i + 1 + s.lowers.length));
      if (s.upper) this.upper = layer(s.upper, 0);

      const top = sources[0]!.path.mount.sb;
      this.depth = Math.max(...[...sources, ...s.data].map((l) => l.path.mount.sb.depth)) + 1;
      this.blockSize = top.blockSize;
      this.maxFileSize = top.maxFileSize;
      this.birthTimes = top.birthTimes;
      this.statxAttributes = top.statxAttributes;
      this.nameMax = Math.min(...sources.map((l) => l.path.mount.sb.nameMax));
      this.readOnly = r.readOnly || s.readOnly || !this.upper;
      let uuid = '';
      if (this.upper) {
        this.prepareWork(s.work!);
        if (this.options.index) this.verifyIndex();
        uuid = this.findUuid();
      } else if (this.options.uuid === 'null') {
        uuid = 'null';
      }
      this.shown = this.describe(s, uuid);
      const parts = [...(this.upper ? [this.upper] : []), ...this.lowers].map((l) => ({ layer: l, dentry: l.root }));
      this.root = this.inodeFor(parts, null, '');
    } catch (e) {
      this.shutdown();
      if (this.dev !== 0) kernel.filesystems.freeDev(this.dev);
      throw e;
    }
  }

  private note(text: string): void {
    this.kernel.log(6, `overlayfs: ${text}`);
  }
  refuse(text: string, errno = EINVAL): never {
    this.kernel.log(3, `overlayfs: ${text}`);
    return fail(errno);
  }

  // -------------------------------------------------------------------------
  // Mounting
  // -------------------------------------------------------------------------

  /** Can these directories be layers of one tree? */
  private check(s: OverlaySettings): void {
    const { upper, work } = s;
    if ([upper, ...s.lowers, ...s.data].some((l) => l && l.path.mount.sb.depth >= MAX_DEPTH)) this.refuse('maximum fs stacking depth exceeded');
    const own: DentryNode[] = [];
    if (upper && work) {
      if (upper.path.mount !== work.path.mount) this.refuse('workdir and upperdir must reside under the same mount');
      const [u, w] = [upper.path.dentry, work.path.dentry];
      if (u.isBelow(w) || w.isBelow(u)) this.refuse('workdir and upperdir must be separate subtrees');
      if (upper.path.mount.readOnly) this.refuse('upperdir is on a read-only mount. Without it, several lower layers make a read-only overlay.');
      own.push(u, w);
    }
    const lowers = [...s.lowers, ...s.data].map((l) => l.path.dentry);
    const seen = new Set(own);
    for (const d of lowers) {
      if (seen.has(d)) this.refuse('conflicting lowerdir path', ELOOP);
      seen.add(d);
    }
    for (const d of lowers) for (let up = d.parent; up; up = up.parent) if (seen.has(up)) this.refuse('overlapping lowerdir path', ELOOP);
    for (const [name, d] of [['upperdir', own[0]], ['workdir', own[1]]] as const) {
      if (!d) continue;
      const used = this.type.inUse;
      if (used.has(d.inode)) {
        const text = `${name} is in-use as upperdir/workdir of another mount, `;
        if (this.options.index) this.refuse(`${text}mount with '-o index=off' to override exclusive upperdir protection.`, EBUSY);
        this.kernel.log(4, `overlayfs: ${text}accessing files from both mounts will result in undefined behavior.`);
      }
      used.set(d.inode, (used.get(d.inode) ?? 0) + 1);
      this.taken.push(d.inode);
    }
  }

  /** Start with an empty work directory. */
  private prepareWork(source: LayerSource): void {
    const { files } = this.kernel;
    const base = source.path.dentry;
    const mount = this.upper!.mount;
    const owner = { uid: mount.storedUid(this.cred.fsuid), gid: mount.storedGid(this.cred.fsgid) };
    const old = base.child('work');
    if (old && isDir(old.inode.mode) && old.child('incompat')?.child('volatile')) this.refuse("overlay with incompat feature 'volatile' cannot be mounted");
    try {
      this.demandWrite(base);
      if (owner.uid < 0 || owner.gid < 0) fail(EOVERFLOW);
      if (old) removeTree(files, old);
      const dir = files.addDirectory(base, 'work', S_IFDIR, owner);
      const index = this.options.index ? (base.child('index') ?? files.addDirectory(base, 'index', S_IFDIR, owner)) : null;
      this.work = new Workshop(files, dir, index, owner);
      if (this.options.fsync === 'volatile') {
        const mark = files.addDirectory(files.addDirectory(dir, 'incompat', S_IFDIR, owner), 'volatile', S_IFDIR, owner);
        files.addFile(mark, 'dirty', S_IFREG, owner);
      }
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      this.kernel.log(4, `overlayfs: failed to create directory ${source.name}/work (errno: ${e.errno}); mounting read-only`);
      this.readOnly = true;
    }
  }

  /** The index only makes sense with the lower layer that it was made for. */
  private verifyIndex(): void {
    const root = this.upper!.root.inode;
    const id = this.idOf(this.lowers[0]!.root.inode, false);
    const have = this.noteOf(root, ORIGIN);
    if (have === null) {
      if (id) this.setNote(root, ORIGIN, id);
    } else if (!id || !sameBytes(have, id)) {
      this.refuse('failed to verify upper root origin', ESTALE);
    }
  }

  /** The filesystem is known by a number that stays with the upper layer. Returns what to show about it. */
  private findUuid(): string {
    const mode = this.options.uuid;
    if (mode === 'null' || mode === 'off') return mode;
    const root = this.upper!.root.inode;
    const have = this.noteOf(root, UUID);
    if (have?.length === 16) {
      this.uuid = have.slice();
      return mode === 'on' ? 'on' : '';
    }
    // An upper layer from before there were such numbers keeps going without.
    if (mode === 'auto' && this.noteOf(root, IMPURE)) return 'null';
    const uuid = this.kernel.random(16);
    uuid[6] = (uuid[6]! & 0x0f) | 0x40;
    uuid[8] = (uuid[8]! & 0x3f) | 0x80;
    if (!this.setNote(root, UUID, uuid)) return 'null';
    this.uuid = uuid;
    return 'on';
  }

  private describe(s: OverlaySettings, uuid: string): ByteString {
    const o = this.options;
    let text = s.lowerText === null ? s.lowers.map((l) => `,lowerdir+=${l.name}`).join('') : `,lowerdir=${s.lowerText}`;
    if (s.lowerText === null) text += s.data.map((l) => `,datadir+=${l.name}`).join('');
    if (s.upper) text += `,upperdir=${s.upper.name},workdir=${s.work!.name}`;
    if (o.defaultPermissions) text += ',default_permissions';
    if (o.redirect !== 'nofollow' && !(o.redirect === 'followdata' && s.data.length > 0)) text += `,redirect_dir=${o.redirect}`;
    if (o.index) text += ',index=on';
    if (uuid !== '') text += `,uuid=${uuid}`;
    if (this.xino) text += `,xino=${o.xino}`;
    if (o.metacopy) text += ',metacopy=on';
    if (o.fsync !== 'auto') text += `,fsync=${o.fsync}`;
    if (o.userXattrs) text += ',userxattr';
    if (o.verity !== 'off') text += `,verity=${o.verity}`;
    return text;
  }
  override showOptions(): ByteString {
    return escapeName(this.shown);
  }

  // -------------------------------------------------------------------------
  // Rights and owners
  // -------------------------------------------------------------------------

  /** The place where new files are made. Without one nothing can change. */
  writable(): Workshop {
    return this.work ?? fail(EROFS);
  }
  /** May the mounter change this directory of the upper layer? */
  demandWrite(dir: DentryNode): void {
    const { mount } = this.upper!;
    if (mount.readOnly) fail(EROFS);
    if (!this.mounterMayAll && !permittedFor(this.cred, dir.inode, MAY_WRITE | MAY_EXEC, mount.ownerOf(dir.inode))) fail(EACCES);
  }
  mounterMay({ layer, dentry }: Part, mask: number): boolean {
    return this.mounterMayAll || permittedFor(this.cred, dentry.inode, mask, layer.mount.ownerOf(dentry.inode));
  }
  /** What the upper layer stores for an owner. */
  storedOwner(owner: Owner): Owner {
    const { mount } = this.upper!;
    const uid = mount.storedUid(owner.uid);
    const gid = mount.storedGid(owner.gid);
    // Everybody who owns something here has to exist in the namespace of the overlay.
    if (uid < 0 || gid < 0 || (this.userns && (this.userns.uidFromHost(owner.uid) < 0 || this.userns.gidFromHost(owner.gid) < 0))) fail(EOVERFLOW);
    return { uid, gid };
  }
  /** Access lists hold ids as well. */
  aclFrom(layer: Layer, value: Uint8Array): Uint8Array {
    const { ids } = layer.mount;
    return ids ? convertAcl(value, (id) => ids.seenUid(id), (id) => ids.seenGid(id)) : value;
  }
  aclForUpper(value: Uint8Array): Uint8Array {
    const { mount } = this.upper!;
    return mount.ids ? convertAcl(value, (id) => mount.storedUid(id), (id) => mount.storedGid(id)) : value;
  }

  // -------------------------------------------------------------------------
  // Notes on files of the layers
  // -------------------------------------------------------------------------

  /** The mounter may leave notes on directories. */
  get notesAllowed(): boolean {
    return this.hasNotes;
  }
  /** There can be files whose content is in another layer. */
  get splitsFiles(): boolean {
    return this.options.metacopy || this.data.length > 0;
  }
  private takesNotes(inode: Inode): boolean {
    return this.hasNotes && (!this.options.userXattrs || isReg(inode.mode) || isDir(inode.mode));
  }
  noteOf(inode: Inode, name: string): Uint8Array | null {
    if (!this.takesNotes(inode)) return null;
    try {
      return inode.getXattr(this.prefix + name);
    } catch (e) {
      if (e instanceof Errno) return null;
      throw e;
    }
  }
  /** False when the mounter may not do this. */
  setNote(inode: Inode, name: string, value: Uint8Array): boolean {
    if (!this.takesNotes(inode)) return false;
    inode.setXattr(this.prefix + name, value, 0);
    return true;
  }
  dropNote(inode: Inode, name: string): void {
    if (this.noteOf(inode, name)) inode.removeXattr(this.prefix + name);
  }

  isWhiteout(inode: Inode): boolean {
    return isWhiteoutDevice(inode) || (isReg(inode.mode) && inode.size === 0 && this.noteOf(inode, WHITEOUT) !== null);
  }

  idOf(inode: Inode, upper: boolean): Uint8Array | null {
    const id = this.mounterMayFind ? encodeId(inode, upper) : null;
    if (id && this.options.uuid === 'off') id.fill(0, 5, 21);
    return id;
  }
  /** The lower file that an upper one was copied from, if it still exists. */
  private originOf(inode: Inode): { layer: Layer; inode: Inode } | null {
    const note = this.noteOf(inode, ORIGIN);
    const id = note && decodeId(note);
    if (!id || id.upper) return null;
    const layer =
      this.options.uuid === 'off' && id.uuid.every((b) => b === 0)
        ? this.lowers[0]
        : this.lowers.find(({ mount }) => mount.sb.uuid && sameBytes(mount.sb.uuid, id.uuid));
    const found = layer?.mount.sb.fromHandle(id.handle);
    if (!found || (found.mode & 0o170000) !== (inode.mode & 0o170000)) return null;
    // Let go of it again if nobody else uses it.
    found.pin();
    found.unpin();
    return { layer: layer!, inode: found };
  }

  // -------------------------------------------------------------------------
  // Finding files
  // -------------------------------------------------------------------------

  /** Is there something called `name` in a stack of directories? */
  has(parts: readonly Part[], name: ByteString): boolean {
    for (const { dentry } of parts) {
      const d = dentry.child(name);
      if (d) return !this.isWhiteout(d.inode);
    }
    return false;
  }

  /**
   * What `name` means in a stack of directories: the directories that merge
   * under this name, or a single file. After a file without content of its own
   * comes the one that has it, if that can be found.
   */
  find(parts: readonly Part[], name: ByteString): Part[] {
    const out: Part[] = [];
    for (const [i, { layer, dentry }] of parts.entries()) {
      const d = dentry.child(name);
      if (!d) continue;
      if (this.isWhiteout(d.inode)) break;
      const part = { layer, dentry: d };
      if (!isDir(d.inode.mode)) {
        if (out.length > 0) break;
        out.push(part);
        if (isReg(d.inode.mode) && this.noteOf(d.inode, METACOPY)) {
          const content = this.contentOf(part, parts.slice(i + 1), name);
          if (content) out.push(content);
        }
        break;
      }
      out.push(part);
      if (this.noteOf(d.inode, OPAQUE)?.[0] === 0x79) break;
      const redirect = this.noteOf(d.inode, REDIRECT);
      if (!redirect) continue;
      if (this.options.redirect !== 'on' && this.options.redirect !== 'follow') {
        this.refuse(`refusing to follow redirect for (${pathIn(layer.root, d)})`, EPERM);
      }
      const below = this.follow(fromBytes(redirect), parts.slice(i + 1), layer);
      if (below.length > 0 && isDir(below[0]!.dentry.inode.mode)) out.push(...below);
      break;
    }
    return out;
  }

  /** The former name of something in `layer`: in the same directory, or a path from the top. */
  private follow(target: ByteString, siblings: readonly Part[], layer: Layer): Part[] {
    if (!target.startsWith('/')) return target.includes('/') ? fail(EINVAL) : this.find(siblings, target);
    let at: Part[] = this.lowers.filter((l) => l.index > layer.index).map((l) => ({ layer: l, dentry: l.root }));
    for (const name of target.split('/')) if (name !== '') at = this.find(at.filter((p) => isDir(p.dentry.inode.mode)), name);
    return at;
  }

  /** The file with the content of one that has none. Null when it should be in a layer for data and is not there. */
  private contentOf({ layer, dentry }: Part, siblings: readonly Part[], name: ByteString): Part | null {
    const { metacopy } = this.options;
    const note = this.noteOf(dentry.inode, REDIRECT);
    const redirect = note ? fromBytes(note) : null;
    if (metacopy) {
      const below = redirect === null ? this.find(siblings, name) : this.follow(redirect, siblings, layer);
      const file = below.at(-1);
      if (file && isReg(file.dentry.inode.mode) && !this.noteOf(file.dentry.inode, METACOPY)) return file;
    } else if (siblings.length > 0) {
      // Without the option only the lowest layer above those for data can refer to them.
      this.refuse(`refusing to follow metacopy origin for (${pathIn(layer.root, dentry)})`, EPERM);
    }
    if (this.data.length === 0 || !redirect?.startsWith('/')) {
      if (!metacopy) fail(EPERM);
      this.refuse(`metacopy with no lower data found - abort lookup (${pathIn(layer.root, dentry)})`, EIO);
    }
    for (const l of this.data) {
      let d: DentryNode | null = l.root;
      for (const n of redirect.split('/')) if (n !== '' && d) d = isDir(d.inode.mode) ? d.child(n) : null;
      if (d && isReg(d.inode.mode)) return { layer: l, dentry: d };
    }
    return null;
  }

  /** The inode for what `find` returned. */
  inodeFor(parts: Part[], dir: OverlayInode | null, name: ByteString): OverlayInode {
    const top = parts[0]!;
    const have = this.known.get(top.dentry.inode);
    if (have) {
      if (dir) have.seenAs(dir, name);
      return have;
    }
    const { inode } = top.dentry;
    const indexable = this.options.index && !isDir(inode.mode);
    if (indexable && top.layer !== this.upper && inode.nlink > 1) {
      // Another name of the same file may have been changed already.
      const upper = this.indexed(inode);
      if (upper) parts = [{ layer: this.upper!, dentry: upper }];
    }
    const made = new OverlayInode(this, parts, this.numberOf(parts, dir === null), dir, name);
    this.learn(parts[0]!.dentry.inode, made);
    if (dir && isDir(inode.mode) && top.layer === this.upper && parts.length > 1 && this.work && !this.noteOf(inode, ORIGIN)) {
      // From now on listing the directory above looks for the number as well.
      if (this.setNote(inode, ORIGIN, this.idOf(parts[1]!.dentry.inode, false) ?? NOTHING)) dir.markImpure();
    }
    if (indexable && parts[0]!.layer === this.upper) {
      const origin = this.originOf(parts[0]!.dentry.inode);
      if (origin && origin.inode.nlink > 1) this.learn(origin.inode, made);
    }
    return made;
  }
  /** Remember what stands for a file of a layer. Hard links in lower layers are separate files, unless there is an index. */
  learn(inode: Inode, as: OverlayInode): void {
    if (as.upper?.inode !== inode && !isDir(inode.mode) && inode.nlink !== 1 && !this.options.index) return;
    as.known.push(inode);
    if (as.pinned) this.known.set(inode, as);
  }
  enlist(as: OverlayInode): void {
    for (const inode of as.known) this.known.set(inode, as);
  }
  delist(as: OverlayInode): void {
    for (const inode of as.known) if (this.known.get(inode) === as) this.known.delete(inode);
  }

  indexName(lower: Inode): ByteString | null {
    const id = this.options.index ? this.idOf(lower, false) : null;
    return id && [...id].map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  private indexed(lower: Inode): DentryNode | null {
    const name = this.indexName(lower);
    return name === null ? null : (this.work?.index?.child(name) ?? null);
  }

  /** st_ino and st_dev. They stay the same when a file is copied up. */
  numberOf(parts: readonly Part[], isRoot = false): { ino: number; dev: number } {
    const top = parts[0]!;
    let { layer } = top;
    let { inode } = top.dentry;
    const directory = isDir(inode.mode);
    if (!isRoot && layer === this.upper) {
      const from = directory ? parts[1] && { layer: parts[1].layer, inode: parts[1].dentry.inode } : this.originOf(inode);
      if (from) ({ layer, inode } = from);
    }
    if (this.ownNumbers) return { ino: this.spaced(inode.ino, layer), dev: 0 };
    return directory ? { ino: ++this.lastIno, dev: 0 } : { ino: inode.ino, dev: layer.dev };
  }
  private spaced(ino: number, layer: Layer): number {
    return this.xino ? ino + layer.fs * XINO_STEP : ino;
  }
  /** The number that getdents(2) shows for an entry of a directory. */
  entryNumber(dir: OverlayInode, name: ByteString, part: Part, ino: number): number {
    if (!this.ownNumbers) return ino;
    const known = part.dentry.children?.get(name);
    const have = known && this.known.get(known.inode);
    if (have) return have.ino;
    if (part.layer === this.upper && this.noteOf(part.dentry.inode, IMPURE)) {
      try {
        const parts = this.find(dir.parts, name);
        if (parts.length > 0) return this.numberOf(parts).ino;
      } catch (e) {
        if (e instanceof Errno) this.kernel.log(4, `overlayfs: failed to look up (${name}) for ino (${-e.errno})`);
        throw e;
      }
    }
    return this.spaced(ino, part.layer);
  }

  // -------------------------------------------------------------------------
  // As a filesystem
  // -------------------------------------------------------------------------

  override release(inode: Inode): void {
    (inode as OverlayInode).letGo();
  }
  override statfs(): StatFs {
    const s = (this.upper ?? this.lowers[0]!).mount.sb.statfs();
    let { id } = s;
    if (this.uuid) {
      const r = new StructReader(this.uuid);
      const [a, b, c, d] = [r.u32(), r.u32(), r.u32(), r.u32()];
      id = [(a ^ c) >>> 0, (b ^ d) >>> 0];
    }
    return { ...s, type: 0x794c7630, id, nameMax: this.nameMax };
  }
  get syncs(): boolean {
    return this.options.fsync !== 'volatile';
  }
  override sync(): void {
    if (this.upper && this.syncs) this.kernel.filesystems.writeOut(this.upper.mount.sb);
  }
  override remount(readOnly: boolean): void {
    if (!readOnly && !this.work) fail(EROFS);
    this.readOnly = readOnly;
  }
  override shutdown(): void {
    this.work?.close();
    this.work = null;
    for (const inode of this.taken) {
      const n = this.type.inUse.get(inode)! - 1;
      if (n === 0) this.type.inUse.delete(inode);
      else this.type.inUse.set(inode, n);
    }
    this.taken.length = 0;
    for (const dev of this.devs.values()) this.kernel.filesystems.freeDev(dev);
    for (const l of [this.upper, ...(this.lowers ?? []), ...(this.data ?? [])]) l?.mount.retire();
  }
  damage(text: string): never {
    this.kernel.log(3, `overlayfs: ${text}`);
    return fail(EIO);
  }
}

export class OverlayType implements FileSystemType {
  readonly name = 'overlay';
  readonly nodev = true;
  readonly userMountable = true;
  readonly idMappable = true;
  readonly kernel: Kernel;
  /** Upper and work directories of all overlays, with the number of their users. */
  readonly inUse = new Map<Inode, number>();

  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }
  configure(complain: (text: string) => void): OverlaySettings {
    return new OverlaySettings(this.kernel, complain);
  }
  mount(r: MountRequest): OverlayFs {
    const settings = r.settings as MountSettings as OverlaySettings;
    try {
      return new OverlayFs(this, r, settings);
    } finally {
      settings.dispose();
    }
  }
}
