/** All filesystems of the machine: types, mounted instances, and what they share. */
import { PAGE_SIZE } from '../cpu/layout.ts';
import { reclaimAny, takeIdle } from '../kernel/cgroup-reclaim.ts';
import { CAP_SYS_ADMIN } from '../kernel/cred.ts';
import type { UserNamespace } from '../kernel/cred.ts';
import { EACCES, EBUSY, EINVAL, ENODEV, ENOENT, ENOTBLK, EPERM, Errno, fail } from '../kernel/errno.ts';
import { EpollFile } from '../kernel/epoll.ts';
import type { Kernel } from '../kernel/kernel.ts';
import type { Task } from '../kernel/task.ts';
import { fromBytes, toBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import type { AddressSpace } from '../mm/address-space.ts';
import { PROT_EXEC, PROT_READ } from '../mm/vma.ts';
import type { Pty } from '../tty/pty.ts';
import { FixedInode, HiddenFs } from './anon.ts';
import type { Disk } from './devices.ts';
import { DentryNode } from './dentry.ts';
import { ext4FileSystem } from './ext4/index.ts';
import { fuseControl } from './fuse/control.ts';
import { fuseFileSystem } from './fuse/filesystem.ts';
import { IN_ACCESS, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_MODIFY, IN_UNMOUNT } from './inotify.ts';
import { FileLocks } from './locks.ts';
import { MountNode, MS_NODEV, PathRef } from './mount.ts';
import { NsFs } from './nsfs.ts';
import { OverlayType } from './overlay/fs.ts';
import { PipeQuota } from './pipe.ts';
import { SecretFs } from './secret.ts';
import { RegularFile } from './regular.ts';
import { MemFs, memoryFile, TmpFsType } from './tmpfs.ts';
import type { MemInode } from './tmpfs.ts';
import { devMajor, devMinor, makeDev, O_ASYNC, O_PATH, O_RDWR, S_IFBLK, S_IFMT } from './vfs.ts';
import type { FileSystemType, Inode, Keeper, MountRequest, MountSettings, OpenFile, Path, SuperBlock } from './vfs.ts';
import { walk } from './walk.ts';

/** A program that runs files of a certain form, see the binfmt_misc documentation. */
export interface MiscFormat {
  name: string;
  enabled: boolean;
  /** Bytes to compare at `offset`, or null when files are told by their extension. */
  magic: Uint8Array | null;
  mask: Uint8Array | null;
  offset: number;
  extension: string;
  interpreter: string;
  flags: string;
}

export class FileSystems implements Keeper {
  private readonly kernel: Kernel;
  readonly types = new Map<string, FileSystemType>();
  readonly instances = new Set<SuperBlock>();
  /** The top name of each instance. All its mounts share the cached names below. */
  private readonly tops = new Map<SuperBlock, DentryNode>();
  /** Instances on a block device. The same device gives the same instance. */
  private readonly byDevice = new Map<Disk, SuperBlock>();
  /** All below are taken. */
  private lowestDev = 1;
  readonly locks: FileLocks;
  /** Taken device numbers of filesystems without a device. */
  private readonly devs = new Set<number>();
  /** Descriptions open right now. */
  openFiles = 0;
  /** Requests that io_setup(2) made room for: /proc/sys/fs/aio-nr */
  aioCount = 0;

  readonly pipeFs: HiddenFs;
  readonly pipes = new PipeQuota();
  readonly anonFs: HiddenFs;
  readonly nsFs: NsFs;
  readonly pidFs: HiddenFs;
  readonly secretFs: SecretFs;
  /** Shared by all files of `anonFs`. */
  readonly anonInode: Inode;
  /** Shared memory without a name. */
  readonly shmFs: MemFs;
  private vdsoPages: MemInode | null = null;

  readonly miscFormats: MiscFormat[] = [];
  miscEnabled = true;

  constructor(kernel: Kernel) {
    this.kernel = kernel;
    this.locks = new FileLocks(kernel);
    const hidden = (name: string, magic: number): HiddenFs => {
      const fs = new HiddenFs(name, this.newDev(), magic);
      fs.keeper = this;
      return fs;
    };
    this.pipeFs = hidden('pipefs', 0x50495045);
    this.anonFs = hidden('anon_inodefs', 0x09041934);
    this.anonFs.checksOwners = false;
    this.nsFs = new NsFs(kernel, this.newDev());
    this.nsFs.keeper = this;
    this.pidFs = hidden('pidfs', 0x50494446);
    this.pidFs.checksOwners = false;
    this.pidFs.rootSeenBy = () => '/';
    this.secretFs = new SecretFs(this.newDev());
    this.secretFs.keeper = this;
    this.anonInode = new FixedInode(this.anonFs, 0o600, kernel.realtime());
    this.anonInode.pin();
    this.shmFs = new MemFs(new TmpFsType(kernel), kernel, { mode: 0o1777 });
    this.shmFs.internal = true;
    this.shmFs.dev = this.newDev();
    this.shmFs.keeper = this;
    this.register(new TmpFsType(kernel));
    this.register(new TmpFsType(kernel, 'ramfs'));
    this.register(new OverlayType(kernel));
    this.register(fuseFileSystem('fuse'));
    this.register(fuseFileSystem('fuseblk'));
    this.register(fuseControl(kernel));
    for (const name of ['ext4', 'ext3', 'ext2'] as const) this.register(ext4FileSystem(kernel, name));
    kernel.phys.reclaim = () => this.reclaim();
    this.planWriteback();
  }

  register(type: FileSystemType): void {
    this.types.set(type.name, type);
  }
  /** Device number for a filesystem without a device. */
  newDev(): number {
    let n = this.lowestDev;
    while (this.devs.has(n)) n++;
    this.devs.add(n);
    this.lowestDev = n + 1;
    return makeDev(0, n);
  }
  freeDev(dev: number): void {
    const n = devMinor(dev);
    if (devMajor(dev) === 0 && this.devs.delete(n)) this.lowestDev = Math.min(this.lowestDev, n);
  }

  // -------------------------------------------------------------------------
  // Instances
  // -------------------------------------------------------------------------

  /** Take care of a new instance. */
  adopt(sb: SuperBlock): SuperBlock {
    if (this.instances.has(sb)) return sb;
    if (sb.dev === 0) sb.dev = this.newDev();
    sb.keeper = this;
    this.instances.add(sb);
    return sb;
  }
  top(sb: SuperBlock): DentryNode {
    let d = this.tops.get(sb);
    if (!d) this.tops.set(sb, (d = new DentryNode('/', null, sb.root)));
    return d;
  }
  mountOf(sb: SuperBlock, flags: number, t?: Task): MountNode {
    this.adopt(sb);
    let top = this.top(sb);
    if (t) for (const name of sb.rootFor(t).split('/')) if (name !== '') top = top.child(name) ?? fail(ENOENT);
    return new MountNode(sb, top, flags);
  }

  /** Make or find the instance that mount(2) asks for. `from` is the device when there is no path to it yet. */
  open(t: Task, typeName: string, source: ByteString | null, options: ByteString, readOnly: boolean, settings: MountSettings | null = null, from: Disk | null = null): SuperBlock {
    const [name, ...subtype] = typeName.split('.');
    const type = this.types.get(name!) ?? fail(ENODEV);
    // Programs that serve files may add a name of their own.
    if (subtype.length > 0) {
      if (!type.subtypes) fail(ENODEV);
      if (subtype.join('') === '') fail(EINVAL);
    }
    const { userns } = t.cred;
    if (userns !== this.kernel.initUserns && !type.userMountable) fail(EPERM);
    // Without storage it is only a name for the list of mounts.
    if (source === null) source = type.nodev ? '' : fail(EINVAL);
    let device: Disk | null = null;
    if (!settings && type.configure) {
      settings = type.configure((text) => this.kernel.log(3, `${type.name}: ${text}`));
      try {
        settings.parse(t, options);
      } catch (e) {
        settings.dispose();
        throw e;
      }
    }
    const request: MountRequest = {
      task: t,
      typeName,
      source,
      readOnly,
      options,
      settings,
      blockDevice: (path) => (device = from ?? this.blockDevice(t, path)),
    };
    if (!type.nodev) {
      const d = from ?? this.blockDevice(t, source);
      const known = this.byDevice.get(d);
      if (known) {
        if (known.type !== type || known.readOnly !== readOnly) fail(EBUSY);
        return known;
      }
      if (d.readOnly && !readOnly) fail(EACCES);
      if (d.claimed) fail(EBUSY);
      // Changes made through the device file have to be on the device.
      this.kernel.devices.syncBlockDevice(d, true);
    }
    const sb = type.mount(request);
    if (this.instances.has(sb)) return sb;
    if (sb.source === 'none') sb.source = source === '' ? 'none' : source;
    sb.userns = userns === this.kernel.initUserns ? null : userns;
    if (type.nodev && readOnly) sb.readOnly = true;
    if (device) {
      this.byDevice.set(device, sb);
      sb.dev = this.kernel.devices.numberOf(device);
      (device as Disk).users++;
      (device as Disk).claims++;
    }
    return this.adopt(sb);
  }

  blockDevice(t: Task, path: ByteString): Disk {
    const place = walk(t, path);
    const { inode } = place.dentry;
    if ((inode.mode & S_IFMT) !== S_IFBLK) fail(ENOTBLK);
    if (place.mount.flags & MS_NODEV) fail(EACCES);
    return this.kernel.devices.blockDevice(inode.rdev) ?? fail(ENODEV);
  }
  diskOf(sb: SuperBlock): Disk | null {
    for (const [d, s] of this.byDevice) if (s === sb) return d;
    return null;
  }

  /** Get rid of a name that disappeared without a system call. */
  dropName(sb: SuperBlock, ...path: ByteString[]): void {
    let d: DentryNode | undefined = this.tops.get(sb);
    for (const name of path) d = d?.children?.get(name);
    d?.forget();
  }

  // ---- Keeper

  /** Takes a closed file out of signal driven I/O. */
  onAsyncClosed: ((file: OpenFile) => void) | null = null;

  fileOpened(file: OpenFile): void {
    this.openFiles++;
    if (file.writable && file.path) (file.path.mount as MountNode).writers++;
  }
  fileClosed(file: OpenFile): void {
    this.openFiles--;
    if (file.writable && file.path) (file.path.mount as MountNode).writers--;
    EpollFile.fileClosed(file);
    if (file.flags & O_ASYNC) this.onAsyncClosed?.(file);
    if (file.flags & O_PATH) return;
    if (file.inode.attached.size > 0) this.locks.fileGone(file);
    if (this.kernel.files.notifier.total > 0 && file.path && !file.quiet) {
      this.kernel.files.notifier.event(file.path.dentry as DentryNode, file.writable ? IN_CLOSE_WRITE : IN_CLOSE_NOWRITE, file.path.mount as MountNode);
    }
  }
  unused(inode: Inode): void {
    // Files of the kernel itself come and go before there is anyone to watch.
    const notifier = this.kernel.files?.notifier;
    if (notifier && notifier.total > 0) notifier.unused(inode);
  }
  mountGone(mount: MountNode): void {
    this.kernel.files.notifier.marks.forget(mount, 'mount');
  }
  damaged(sb: SuperBlock, errno: number, inode: Inode | null): void {
    this.kernel.files.notifier.marks.failed(sb, errno, inode);
  }
  unmounted(sb: SuperBlock): void {
    this.writeOut(sb);
    const top = this.tops.get(sb);
    if (top) {
      const { notifier } = this.kernel.files;
      if (notifier.total > 0) {
        notifier.marks.forgetFilesystem(sb);
        const visit = (d: DentryNode): void => {
          notifier.lost(d.inode, IN_UNMOUNT);
          if (d.children) for (const c of d.children.values()) visit(c);
        };
        visit(top);
      }
      top.forget();
      this.tops.delete(sb);
    }
    sb.shutdown();
    this.instances.delete(sb);
    this.freeDev(sb.dev);
    for (const [d, s] of this.byDevice) {
      if (s !== sb) continue;
      this.byDevice.delete(d);
      d.claims--;
      this.kernel.devices.released(d);
    }
  }
  openCount(inode: Inode): number {
    return inode.opens;
  }

  /** Reads and writes, for those who watch. */
  touched(file: OpenFile, wrote: boolean): void {
    const { notifier } = this.kernel.files;
    if (notifier.total > 0 && file.path && !file.quiet) notifier.event(file.path.dentry as DentryNode, wrote ? IN_MODIFY : IN_ACCESS, file.path.mount as MountNode);
  }

  // -------------------------------------------------------------------------
  // Memory and storage
  // -------------------------------------------------------------------------

  /** Hand all changed pages of a filesystem to its storage. */
  writeOut(sb: SuperBlock): void {
    for (const c of [...this.kernel.phys.caches]) if (c.inode.sb === sb && c.dirtyCount > 0) c.writeOut();
    if (!sb.readOnly) sb.sync();
  }
  syncAll(): void {
    for (const sb of this.instances) this.writeOut(sb);
    this.kernel.devices.syncBlockDevices();
  }

  private planWriteback(): void {
    const { kernel } = this;
    const again = (): void => {
      const every = Math.max(100, kernel.settings.dirtyWritebackCentisecs) * 1e7;
      kernel.addTimer(kernel.now() + every, () => {
        for (const c of [...kernel.phys.caches]) {
          if (c.dirtyCount === 0) continue;
          try {
            c.writeOut();
          } catch (e) {
            if (!(e instanceof Errno)) throw e;
            kernel.log(3, `write-back of inode ${c.inode.ino} failed: error ${e.errno}`);
          }
        }
        for (const sb of this.instances) if (!sb.readOnly) sb.writeback();
        again();
      });
    };
    kernel.defer(again);
  }

  /** Frames ran out: give up what can be read again. */
  private reclaim(): boolean {
    const { kernel } = this;
    const { phys, cgroups } = kernel;
    const enough = 512;
    // With fewer than this we would be back in a moment.
    const few = 64;
    const cached = (wanted?: (frame: number) => boolean): number => {
      let n = 0;
      for (const c of [...phys.caches]) if (n < enough) n += c.shrink(enough - n, 0, Infinity, wanted);
      for (const v of [...phys.droppable]) if (n < enough) n += v.space.dropPages(v, enough - n, wanted);
      return n;
    };
    const written = (): number => (this.writeChanged() ? reclaimAny(cgroups, cached) : 0);
    let freed = reclaimAny(cgroups, cached);
    if (freed < few) freed += written();
    if (freed < few) freed += reclaimAny(cgroups, (wanted) => takeIdle(kernel, { most: enough, wanted }));
    // Changed pages that nobody maps any more.
    if (freed === 0) freed = written();
    return freed > 0;
  }
  /** Hand all changed pages to their filesystems. False when there were none. */
  private writeChanged(): boolean {
    let wrote = false;
    for (const c of [...this.kernel.phys.caches]) {
      if (c.dirtyCount === 0) continue;
      try {
        c.writeOut();
        wrote = true;
      } catch (e) {
        if (!(e instanceof Errno)) throw e;
      }
    }
    return wrote;
  }
  /** /proc/sys/vm/drop_caches */
  dropCaches(pages: boolean, names: boolean): void {
    if (pages) for (const c of [...this.kernel.phys.caches]) c.shrink(Infinity);
    if (names) for (const d of this.tops.values()) if (!(d.inode.sb instanceof MemFs)) d.prune();
  }

  // -------------------------------------------------------------------------
  // Small services
  // -------------------------------------------------------------------------

  /** Shared memory that only its mappings and descriptors keep alive. */
  sharedMemory(size: number, title: string, owner = { uid: 0, gid: 0 }): RegularFile {
    this.shmFs.claimPages(0);
    const file = new RegularFile(memoryFile(this.shmFs, size, 0o777, owner), null, O_RDWR);
    file.title = title;
    return file;
  }

  mapVdso(space: AddressSpace, at: number): void {
    const { vdso } = this.kernel;
    if (!this.vdsoPages) {
      const inode = memoryFile(this.shmFs, vdso.size, 0o444, { uid: 0, gid: 0 });
      inode.pin();
      const { image } = vdso;
      for (let i = 0; i * PAGE_SIZE < image.length; i++) {
        inode.pages!.phys.page(inode.pages!.fresh(i)).set(image.subarray(i * PAGE_SIZE, (i + 1) * PAGE_SIZE));
      }
      this.vdsoPages = inode;
    }
    space.map({ start: at, length: vdso.size, prot: PROT_READ | PROT_EXEC, pages: this.vdsoPages.pages, label: '[vdso]' });
  }

  miscFormat(head: Uint8Array, name: ByteString): MiscFormat | null {
    if (!this.miscEnabled) return null;
    for (const f of this.miscFormats) {
      if (!f.enabled) continue;
      if (f.magic === null) {
        const dot = name.lastIndexOf('.');
        if (dot >= 0 && name.slice(dot + 1) === f.extension) return f;
      } else if (f.magic.every((b, i) => ((head[f.offset + i] ?? 0) & (f.mask?.[i] ?? 0xff)) === (b & (f.mask?.[i] ?? 0xff)))) {
        return f;
      }
    }
    return null;
  }
  /** ":name:type:offset:magic:mask:interpreter:flags" */
  addMiscFormat(line: ByteString): void {
    const text = line.replace(/\n$/, '');
    const parts = text.slice(1).split(text[0] ?? ':');
    if (parts.length !== 7) fail(EINVAL);
    const [name, type, offset, magic, mask, interpreter, flags] = parts as [string, string, string, string, string, string, string];
    if (name === '' || name.includes('/') || this.miscFormats.some((f) => f.name === name) || interpreter === '') fail(EINVAL);
    const unescape = (s: string): Uint8Array => toBytes(s.replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16))));
    if (type !== 'M' && type !== 'E') fail(EINVAL);
    if (magic === '') fail(EINVAL);
    this.miscFormats.unshift({
      name,
      enabled: true,
      magic: type === 'M' ? unescape(magic) : null,
      mask: type === 'M' && mask !== '' ? unescape(mask) : null,
      offset: type === 'M' && offset !== '' ? parseInt(offset, 10) || 0 : 0,
      extension: type === 'E' ? magic : '',
      interpreter,
      flags,
    });
  }
  static describeMagic(f: MiscFormat): string {
    return f.magic ? [...f.magic].map((b) => b.toString(16).padStart(2, '0')).join('') : fromBytes(new Uint8Array());
  }

  private readonly hiddenMounts = new Map<SuperBlock, MountNode>();
  /** Mount number of files that are not in any tree, for /proc/PID/fdinfo. */
  hiddenMountId(file: OpenFile): number {
    return (this.placeOfFile(file).mount as MountNode).id;
  }
  /** The place of an open file, also of one that never had a name. Good until the next sleep. */
  placeOfFile(file: OpenFile): Path {
    if (file.path) return file.path;
    const { inode } = file;
    let mount = this.hiddenMounts.get(inode.sb);
    if (!mount) this.hiddenMounts.set(inode.sb, (mount = new MountNode(inode.sb, new DentryNode('/', null, inode.sb.root ?? inode), 0)));
    const dentry = new DentryNode(file.label || inode.readlink(), null, inode);
    dentry.forget();
    return { mount, dentry };
  }

  /** Where the program side of a pty is, given an open master. */
  placeOfPty(master: Path, pty: Pty): PathRef {
    let mount = master.mount as MountNode;
    if (mount.sb !== pty.fs) {
      // /dev/ptmx next to /dev/pts
      const pts = (master.dentry as DentryNode).parent?.child('pts');
      mount = (pts && mount.children.get(pts)) || fail(ENOENT);
      if (mount.sb !== pty.fs) fail(ENODEV);
    }
    return new PathRef(mount, this.top(pty.fs).child(String(pty.index)) ?? fail(EINVAL));
  }

  /** Capability needed for mounts and the like: over the owner of the mount namespace. */
  static mayMount(t: Task, owner: UserNamespace = t.ns.mount.userns): boolean {
    return t.capable(CAP_SYS_ADMIN, owner);
  }
}
