/** Device files: which driver is behind a device number, and the /dev that lists them. */
import { PAGE_SIZE } from '../cpu/layout.ts';
import type { TaskContext } from '../kernel/context.ts';
import { CAP_SYS_ADMIN, CAP_SYSLOG } from '../kernel/cred.ts';
import {
  EACCES, EAGAIN, EBADF, EBUSY, EEXIST, EINVAL, EIO, ENOSPC, ENOTTY, ENXIO, EPERM, EPIPE, ENODEV, ESPIPE, fail,
  RESTART_IF_ALLOWED,
} from '../kernel/errno.ts';
import { KernelBuf } from '../kernel/iobuf.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import type { Kernel, LogRecord } from '../kernel/kernel.ts';
import { ClockFile, HardwareClock } from '../kernel/rtc.ts';
import type { Task } from '../kernel/task.ts';
import { UserfaultDevice } from '../kernel/userfaultfd.ts';
import { POLLERR, POLLIN, POLLPRI, POLLRDNORM, WaitQueue } from '../kernel/wait.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import { cString, fromBytes, toBytes } from '../lib/bytes.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { openSlave, Pty, PtyMaster, DevPts, DevPtsType } from '../tty/pty.ts';
import type { Terminal } from '../tty/terminal.ts';
import { TerminalFile } from '../tty/terminal.ts';
import { HiddenFs, HiddenInode } from './anon.ts';
import { DiskUse } from '../kernel/cgroup.ts';
import type { BlockDevice } from './block.ts';
import type { DentryNode } from './dentry.ts';
import type { MountNode } from './mount.ts';
import { broadcastUevent } from '../net/netlink/uevent.ts';
import { NetStack } from '../net/stack.ts';
import { openTun } from '../net/tun.ts';
import { PageCache } from './pagecache.ts';
import { FuseDevice } from './fuse/connection.ts';
import { readPartitions } from './partitions.ts';
import type { PartitionEntry } from './partitions.ts';
import { checkSeek, readPages, writePages } from './regular.ts';
import { MemFs, MemInode } from './tmpfs.ts';
import {
  devMajor, devMinor, isDir, makeDev, O_CLOEXEC, O_DIRECT, O_EXCL, O_NOCTTY, OpenFile, S_IFBLK, S_IFCHR, S_IFMT, SEEK_CUR, SEEK_DATA, SEEK_END, SEEK_SET,
} from './vfs.ts';
import type { FileSystemType, Inode, Mappable, Path } from './vfs.ts';

export type OpenDevice = (t: Task, inode: Inode, path: Path, flags: number) => Maybe<OpenFile>;

/** What reads and writes of a simple device do. */
class MemoryDevice extends OpenFile {
  private readonly minor: number;
  private readonly kernel: Kernel;
  constructor(kernel: Kernel, inode: Inode, path: Path, flags: number, minor: number) {
    super(inode, path, flags);
    this.kernel = kernel;
    this.minor = minor;
  }
  override get seekable(): boolean {
    return true;
  }
  override get spliceable(): boolean {
    return this.minor !== 3;
  }
  override get takesSplices(): boolean {
    return this.minor !== 7;
  }
  override seek(): number {
    return (this.pos = 0);
  }
  override read(_task: TaskContext, buf: IoBuf): number {
    switch (this.minor) {
      case 3:
        return 0;
      case 5:
      case 7:
        return buf.putZeros(buf.left);
      default: {
        let done = 0;
        while (buf.left > 0) {
          const part = this.kernel.random(Math.min(buf.left, 65536));
          const got = buf.put(part);
          done += got;
          if (got < part.length) break;
        }
        return done;
      }
    }
  }
  override write(_task: TaskContext, buf: IoBuf): number {
    if (this.minor === 7) return fail(ENOSPC);
    const n = buf.left;
    // Random devices mix the input in, which adds nothing to a generator that is good already.
    buf.skip(n);
    return n;
  }
  override mappable(): Mappable {
    return this.minor === 5 ? { pages: null } : fail(ENODEV);
  }
  override get pollable(): boolean {
    return this.minor === 8;
  }
  override announces(): boolean {
    return this.minor === 8 || this.minor === 9;
  }
  override poll(task: TaskContext): number {
    return this.minor === 8 ? POLLIN | POLLRDNORM : super.poll(task);
  }
  override ioctl(task: TaskContext, request: number, arg: number): number {
    if (this.minor !== 8 && this.minor !== 9) return fail(ENOTTY);
    switch (request >>> 0) {
      case 0x80045200: // RNDGETENTCNT
        task.mem.writeU32(arg, 256);
        return 0;
      case 0x40045201: // RNDADDTOENTCNT
      case 0x40085203: // RNDADDENTROPY
      case 0x5204: // RNDZAPENTCNT
      case 0x5206: // RNDCLEARPOOL
      case 0x5207: // RNDRESEEDCRNG
        return task.capable(CAP_SYS_ADMIN) ? 0 : fail(EPERM);
      default:
        return fail(EINVAL);
    }
  }
}

/** /dev/kmsg: every read gives one record of the kernel log. */
class LogDevice extends OpenFile {
  private readonly kernel: Kernel;
  private next: number;
  constructor(kernel: Kernel, inode: Inode, path: Path, flags: number) {
    super(inode, path, flags);
    this.kernel = kernel;
    this.next = kernel.logRecords[0]?.sequence ?? 0;
  }
  private take(): LogRecord | null {
    const { logRecords } = this.kernel;
    const first = logRecords[0]?.sequence ?? 0;
    if (this.next < first) {
      this.next = first;
      fail(EPIPE);
    }
    return logRecords[this.next - first] ?? null;
  }
  private give(r: LogRecord, buf: IoBuf): number {
    const line = toBytes(`${r.priority},${r.sequence},${r.time},-;${r.text}\n`);
    if (buf.left < line.length) fail(EINVAL);
    this.next = r.sequence + 1;
    return buf.put(line);
  }
  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    const r = this.take();
    if (r) return this.give(r, buf);
    if (nonBlocking || this.nonBlocking) return fail(EAGAIN);
    const self = this;
    return (function* (): Blocking<number> {
      for (;;) {
        const got = self.take();
        if (got) return self.give(got, buf);
        if ((yield* task.sleep(self.kernel.logQueue)) === 'signal') return -RESTART_IF_ALLOWED;
      }
    })();
  }
  override write(_task: TaskContext, buf: IoBuf): number {
    const n = buf.left;
    let text = fromBytes(buf.takeAll()).replace(/\n$/, '');
    const m = /^<(\d+)>/.exec(text);
    const priority = m ? Number(m[1]) : 12;
    if (m) text = text.slice(m[0].length);
    this.kernel.log(priority & 7, text, Math.max(1, priority >>> 3));
    return n;
  }
  override get seekable(): boolean {
    return true;
  }
  override seek(_t: TaskContext, offset: number, whence: number): number {
    if (offset !== 0) fail(ESPIPE);
    const { logRecords } = this.kernel;
    if (whence === SEEK_SET) this.next = logRecords[0]?.sequence ?? 0;
    else if (whence === SEEK_END) this.next = (logRecords[logRecords.length - 1]?.sequence ?? -1) + 1;
    // What `dmesg -c` has not shown yet.
    else if (whence === SEEK_DATA) this.next = Math.max(this.kernel.logCleared, logRecords[0]?.sequence ?? 0);
    else fail(EINVAL);
    return 0;
  }
  override poll(): number {
    const { logRecords } = this.kernel;
    const last = logRecords[logRecords.length - 1]?.sequence ?? -1;
    const lost = this.next < (logRecords[0]?.sequence ?? 0);
    return (this.next <= last ? POLLIN | POLLRDNORM : 0) | (lost ? POLLERR | POLLPRI : 0);
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.kernel.logQueue];
  }
}

/** Content of a block device as one big file. */
class BlockInode extends HiddenInode {
  readonly device: Disk;
  constructor(fs: HiddenFs, kernel: Kernel, device: Disk) {
    super(fs, S_IFBLK | 0o600, 0n);
    this.device = device;
    this.size = device.size;
    this.pages = new PageCache(kernel.phys, this);
  }
  override readPage(index: number, dst: Uint8Array): void {
    const at = index * PAGE_SIZE;
    const n = Math.min(PAGE_SIZE, this.device.size - at);
    if (n < PAGE_SIZE) dst.fill(0);
    if (n > 0) this.device.read(at, n === PAGE_SIZE ? dst : dst.subarray(0, n));
  }
  override writePage(index: number, src: Uint8Array): void {
    const at = index * PAGE_SIZE;
    this.device.write(at, src.subarray(0, Math.min(PAGE_SIZE, this.device.size - at)));
  }
  override prepareWrite(offset: number, length: number): void {
    if (this.device.readOnly) fail(EPERM);
    if (offset + length > this.device.size) fail(ENOSPC);
  }
}

class BlockFile extends OpenFile {
  private readonly exclusive: boolean;
  private readonly content: BlockInode;
  private readonly devices: Devices;
  constructor(devices: Devices, inode: Inode, path: Path, flags: number, content: BlockInode) {
    super(inode, path, flags & ~O_EXCL);
    this.devices = devices;
    this.content = content;
    content.device.users++;
    this.exclusive = (flags & O_EXCL) !== 0;
    if (this.exclusive) content.device.claims++;
  }
  protected override release(): void {
    if (this.exclusive) this.content.device.claims--;
    this.devices.released(this.content.device);
  }
  override get direct(): boolean {
    return true;
  }
  override get seekable(): boolean {
    return true;
  }
  override read(_t: TaskContext, buf: IoBuf, at: number): number {
    this.content.size = this.content.device.size;
    return readPages(this.content, buf, at);
  }
  override write(_t: TaskContext, buf: IoBuf, at: number): number {
    const { device } = this.content;
    if (device.readOnly) fail(EPERM);
    if (buf.left === 0) return 0;
    if (at >= device.size) fail(ENOSPC);
    const room = device.size - at;
    if (buf.left > room) return writePages(this.content, new KernelBuf(buf.takeAll(room)), at);
    return writePages(this.content, buf, at);
  }
  override seek(_t: TaskContext, offset: number, whence: number): number {
    const base = whence === SEEK_SET ? 0 : whence === SEEK_CUR ? this.pos : whence === SEEK_END ? this.content.device.size : fail(EINVAL);
    return (this.pos = checkSeek(base + offset, this.content.device.size));
  }
  override mappable(): Mappable {
    return { pages: this.content.pages };
  }
  override get pollable(): boolean {
    return false;
  }
  override sync(): void {
    this.content.pages!.writeOut();
    this.content.device.flush();
  }
  override ioctl(task: TaskContext, request: number, arg: number): Maybe<number> {
    const t = task as Task;
    const { mem } = t;
    const { device } = this.content;
    switch (request >>> 0) {
      case 0x1260: // BLKGETSIZE
        mem.writeU64(arg, Math.floor(device.size / 512));
        return 0;
      case 0x80081272: // BLKGETSIZE64
        mem.writeU64(arg, device.size);
        return 0;
      case 0x1268: // BLKSSZGET
      case 0x127b: // BLKPBSZGET
      case 0x1278: // BLKIOMIN
        mem.writeU32(arg, device.sectorSize);
        return 0;
      case 0x80081270: // BLKBSZGET
        mem.writeU32(arg, device.blockSize);
        return 0;
      case 0x40081271: { // BLKBSZSET
        if (!t.capable(CAP_SYS_ADMIN)) fail(EACCES);
        const n = mem.readU32(arg);
        if (n < device.sectorSize || n > PAGE_SIZE || n & (n - 1)) fail(EINVAL);
        device.blockSize = n;
        return 0;
      }
      case 0x1279: // BLKIOOPT
      case 0x127a: // BLKALIGNOFF
      case 0x127c: // BLKDISCARDZEROES
        mem.writeU32(arg, 0);
        return 0;
      case 0x127e: // BLKROTATIONAL
        mem.writeU16(arg, 0);
        return 0;
      case 0x1263: // BLKRAGET
      case 0x1264:
        mem.writeU64(arg, device.readAhead);
        return 0;
      case 0x1262: // BLKRASET
        if (!t.capable(CAP_SYS_ADMIN)) fail(EACCES);
        // Kept in pages, so odd numbers of sectors are cut.
        device.readAhead = arg - (arg % (PAGE_SIZE / 512));
        return 0;
      case 0x1267: // BLKSECTGET
        mem.writeU16(arg, 2560);
        return 0;
      case 0x125d: // BLKROSET
        if (!t.capable(CAP_SYS_ADMIN)) fail(EACCES);
        device.locked = mem.readU32(arg) !== 0;
        return 0;
      case 0x125e: // BLKROGET
        mem.writeU32(arg, device.readOnly ? 1 : 0);
        return 0;
      case 0x1261: // BLKFLSBUF
        if (!t.capable(CAP_SYS_ADMIN)) fail(EACCES);
        this.content.pages!.writeOut();
        this.content.pages!.shrink(Infinity);
        return 0;
      case 0x125f: // BLKRRPART
        if (!t.capable(CAP_SYS_ADMIN)) fail(EACCES);
        if (device.whole || !device.partitioned) fail(EINVAL);
        if (device.claims > Number(this.exclusive) || [...device.parts.values()].some((p) => p.users > 0)) fail(EBUSY);
        this.sync();
        this.devices.scanPartitions(device);
        return 0;
      case 0x1269: { // BLKPG
        if (!t.capable(CAP_SYS_ADMIN)) fail(EACCES);
        const r = new StructReader(mem.read(arg, 24));
        const op = r.i32();
        const p = new StructReader(mem.read(r.at(16).u64(), 20));
        this.devices.changePartition(device, op, { start: p.u64(), length: p.u64(), number: p.i32() });
        return 0;
      }
      case 0x1277: // BLKDISCARD
      case 0x127f: { // BLKZEROOUT
        if (!this.writable) fail(EBADF);
        const start = mem.readU64(arg);
        const length = mem.readU64(arg + 8);
        if (start % 512 || length % 512 || start + length > device.size) fail(EINVAL);
        this.content.pages!.writeOut();
        this.content.pages!.drop();
        if (request === 0x1277 && device.discard) device.discard(start, length);
        else {
          const zeros = new Uint8Array(65536);
          for (let done = 0; done < length; done += zeros.length) device.write(start + done, zeros.subarray(0, Math.min(zeros.length, length - done)));
        }
        return 0;
      }
      default: {
        const { inner } = device.whole ?? device;
        return inner instanceof LoopDisk ? this.devices.loopIoctl(t, inner, request >>> 0, arg, this) : fail(ENOTTY);
      }
    }
  }
}

const LO_FLAGS_READ_ONLY = 1;
const LO_FLAGS_AUTOCLEAR = 4;
const LO_FLAGS_PARTSCAN = 8;
const LO_FLAGS_DIRECT_IO = 16;

/** A file used as a disk, see loop(4). */
export class LoopDisk implements BlockDevice {
  readonly index: number;
  readonly name: string;
  file: OpenFile | null = null;
  offset = 0;
  sizeLimit = 0;
  flags = 0;
  title = '';
  private sector = 512;
  constructor(index: number) {
    this.index = index;
    this.name = `loop${index}`;
  }
  get size(): number {
    if (!this.file) return 0;
    const all = Math.max(0, this.file.inode.size - this.offset);
    const n = this.sizeLimit > 0 ? Math.min(all, this.sizeLimit) : all;
    return n - (n % 512);
  }
  get sectorSize(): number {
    return this.sector;
  }
  set sectorSize(n: number) {
    this.sector = n;
  }
  get readOnly(): boolean {
    return (this.flags & LO_FLAGS_READ_ONLY) !== 0;
  }
  read(offset: number, dst: Uint8Array): void {
    const inode = this.file?.inode ?? fail(EIO);
    const n = readPages(inode, new KernelBuf(dst), offset + this.offset);
    if (n < dst.length) dst.fill(0, n);
  }
  write(offset: number, src: Uint8Array): void {
    const inode = this.file?.inode ?? fail(EIO);
    writePages(inode, new KernelBuf(src), offset + this.offset);
    inode.markDirty();
  }
  flush(): void {
    this.file?.sync(true);
  }
  discard(offset: number, length: number): void {
    const inode = this.file?.inode ?? fail(EIO);
    const zeros = new Uint8Array(Math.min(length, 65536));
    for (let done = 0; done < length; done += zeros.length) {
      writePages(inode, new KernelBuf(zeros.subarray(0, Math.min(zeros.length, length - done))), offset + this.offset + done);
    }
  }
  clear(): void {
    this.file?.drop();
    this.file = null;
    this.offset = this.sizeLimit = this.flags = 0;
    this.title = '';
    this.sector = 512;
  }
}

/** A range of a disk. Its name comes after that of the disk, with a 'p' where a digit is before. */
class Partition implements BlockDevice {
  readonly name: string;
  readonly number: number;
  readonly start: number;
  size: number;
  private readonly disk: Disk;
  readonly discard?: (offset: number, length: number) => void;
  constructor(disk: Disk, entry: PartitionEntry) {
    this.disk = disk;
    this.number = entry.number;
    this.start = entry.start;
    this.size = entry.length;
    this.name = `${disk.name}${/\d$/.test(disk.name) ? 'p' : ''}${entry.number}`;
    if (disk.discard) this.discard = (offset, length) => disk.discard!(this.start + offset, length);
  }
  get sectorSize(): number {
    return this.disk.sectorSize;
  }
  get readOnly(): boolean {
    return this.disk.readOnly;
  }
  read(offset: number, dst: Uint8Array): void {
    this.disk.read(this.start + offset, dst);
  }
  write(offset: number, src: Uint8Array): void {
    this.disk.write(this.start + offset, src);
  }
  flush(): void {
    this.disk.flush();
  }
}

/** A disk that has a number. What goes in and out is counted, also for the control group that asked for it. */
export class Disk implements BlockDevice {
  readonly dev: number;
  readonly inner: BlockDevice;
  readonly content: BlockInode;
  readonly use = new DiskUse();
  /** Open files and mounted filesystems. */
  users = 0;
  /** How many of them opened it with O_EXCL. */
  claims = 0;
  /** Sectors, see blockdev(8) --setra. */
  readAhead = 256;
  blockSize = PAGE_SIZE;
  /** Read-only by wish, see blockdev(8) --setro. */
  locked = false;
  /** Partitions by number. */
  readonly parts = new Map<number, Disk>();
  /** The disk that this is a partition of. */
  readonly whole: Disk | null;
  readonly discard?: (offset: number, length: number) => void;
  private readonly kernel: Kernel;

  constructor(kernel: Kernel, fs: HiddenFs, dev: number, inner: BlockDevice, whole: Disk | null = null) {
    this.kernel = kernel;
    this.whole = whole;
    this.dev = dev;
    this.inner = inner;
    this.content = new BlockInode(fs, kernel, this);
    this.content.pin();
    if (inner.discard) {
      this.discard = (offset, length) => {
        this.count('d', length);
        this.timed('d', () => inner.discard!(offset, length));
      };
    }
  }
  get name(): string {
    return this.inner.name;
  }
  get size(): number {
    return this.inner.size;
  }
  get sectorSize(): number {
    return this.inner.sectorSize;
  }
  get readOnly(): boolean {
    return this.locked || this.inner.readOnly;
  }
  /** Someone wants it, the disk around it, or a part of it for themselves. */
  get claimed(): boolean {
    return this.claims > 0 || (this.whole !== null && this.whole.claims > 0) || [...this.parts.values()].some((p) => p.claims > 0);
  }
  get partitioned(): boolean {
    return !(this.inner instanceof LoopDisk) || (this.inner.flags & LO_FLAGS_PARTSCAN) !== 0;
  }
  /** Number and first byte of a partition. */
  get place(): { number: number; start: number } | null {
    return this.inner instanceof Partition ? this.inner : null;
  }
  /** Below /sys/devices/virtual/block. */
  get sysPath(): string {
    const name = this.name.replace(/\//g, '!');
    return this.whole ? `${this.whole.sysPath}/${name}` : name;
  }
  /** What uevents say about it. */
  get description(): Record<string, string | number> {
    const { place } = this;
    return {
      MAJOR: devMajor(this.dev), MINOR: devMinor(this.dev), DEVNAME: this.name, DEVTYPE: place ? 'partition' : 'disk', ...(place && { PARTN: place.number }),
    };
  }
  setSize(bytes: number): void {
    if (this.inner instanceof Partition) this.inner.size = bytes;
    this.content.size = bytes;
  }
  private timed(kind: 'r' | 'w' | 'd', work: () => void): void {
    const begin = this.kernel.now();
    try {
      work();
    } finally {
      this.use.spent[kind] += this.kernel.now() - begin;
    }
  }
  private count(kind: 'r' | 'w' | 'd', bytes: number): void {
    this.use.add(kind, bytes);
    // The disk counts it as well.
    if (this.whole) return;
    const { cgroups, scheduler } = this.kernel;
    const task = scheduler.current;
    if (kind === 'r' && task) task.io.readBytes += bytes;
    (task?.cgroup ?? cgroups.root).transfer(this.dev, kind, bytes);
  }
  read(offset: number, dst: Uint8Array): void {
    this.count('r', dst.length);
    this.timed('r', () => this.inner.read(offset, dst));
  }
  write(offset: number, src: Uint8Array): void {
    this.count('w', src.length);
    this.timed('w', () => this.inner.write(offset, src));
  }
  flush(): void {
    this.timed('w', () => this.inner.flush());
  }
}

class DevTmpFsType implements FileSystemType {
  readonly name = 'devtmpfs';
  readonly nodev = true;
  readonly userMountable = false;
  instance: MemFs | null = null;
  mount(): MemFs {
    return this.instance ?? fail(ENODEV);
  }
}

export class Devices {
  private readonly kernel: Kernel;
  private readonly chars = new Map<number, { name: string; open: OpenDevice; minors: Map<number, OpenDevice> }>();
  private readonly disks = new Map<number, Disk>();
  private readonly blockFs: HiddenFs;
  /** The filesystem behind /dev. */
  readonly tree: MemFs;
  console: Terminal | null = null;
  readonly clock: HardwareClock;
  readonly loops: LoopDisk[] = [];
  /** Rights that drivers gave to their nodes. */
  readonly modes = new WeakMap<MemInode, number>();
  /** Names for /proc/devices and /proc/misc. */
  readonly misc = new Map<number, string>();
  /** /proc/sys/kernel/pty/nr and max */
  ptyCount = 0;
  ptyLimit = 4096;
  private lastDisk = 0;

  constructor(kernel: Kernel) {
    this.kernel = kernel;
    this.clock = new HardwareClock(kernel);
    const type = new DevTmpFsType();
    this.tree = new MemFs(type, kernel, { mode: 0o755 });
    this.tree.source = 'devtmpfs';
    type.instance = this.tree;
    const { filesystems } = kernel;
    filesystems.register(type);
    filesystems.adopt(this.tree);
    filesystems.register(new DevPtsType(kernel));
    this.blockFs = new HiddenFs('bdev', filesystems.newDev(), 0x62646576);

    const mem = (minor: number): OpenDevice => (_t, inode, path, flags) => new MemoryDevice(kernel, inode, path, flags, minor);
    this.addChar('mem', 1, 3, 'null', 0o666, mem(3));
    this.addChar('mem', 1, 5, 'zero', 0o666, mem(5));
    this.addChar('mem', 1, 7, 'full', 0o666, mem(7));
    this.addChar('mem', 1, 8, 'random', 0o666, mem(8));
    this.addChar('mem', 1, 9, 'urandom', 0o666, mem(9));
    this.addChar('mem', 1, 11, 'kmsg', 0o644, (t, inode, path, flags) => {
      if ((flags & 3) !== 1 && kernel.settings.dmesgRestrict && !t.capable(CAP_SYSLOG)) fail(EPERM);
      return new LogDevice(kernel, inode, path, flags);
    });
    this.addChar('/dev/tty', 5, 0, 'tty', 0o666, (t, inode, path, flags) => {
      const terminal = t.process.terminal ?? fail(ENXIO);
      return new TerminalFile(inode, path, flags & ~O_NOCTTY, terminal);
    });
    this.addChar('/dev/console', 5, 1, 'console', 0o600, (t, inode, path, flags) => this.openConsole(t, inode, path, flags, false));
    this.addChar('/dev/ptmx', 5, 2, 'ptmx', 0o666, (t, inode, path, flags) => this.openMaster(t, inode, path, flags));
    this.addChar('ttyS', 4, 64, 'ttyS0', 0o620, (t, inode, path, flags) => this.openConsole(t, inode, path, flags, true));
    this.addChar('pts', 136, null, null, 0, (t, inode, path, flags) => {
      const fs = inode.sb;
      const pty = fs instanceof DevPts ? fs.ptys.get(devMinor(inode.rdev)) : undefined;
      return openSlave(t, pty ?? fail(EIO), path, flags);
    });
    this.addChar('rtc', 254, 0, 'rtc0', 0o600, (_t, inode, path, flags) => new ClockFile(this.clock, inode, path, flags));
    this.addMisc('net/tun', 200, 0o666, (t, inode, path, flags) => openTun(t, inode, path, flags));
    this.addMisc('fuse', 229, 0o666, (t, inode, path, flags) => new FuseDevice(t, inode, path, flags));
    this.addMisc('userfaultfd', 257, 0o600, (_t, inode, path, flags) => new UserfaultDevice(inode, path, flags));
    this.addMisc('loop-control', 237, 0o660, (_t, inode, path, flags) => new LoopControl(this, inode, path, flags));
    for (let i = 0; i < 8; i++) this.addLoop(i);
  }

  // ---- setting up

  /** minor null means that the driver handles all minors itself. `node` is the path below /dev, or null for none. */
  addChar(name: string, major: number, minor: number | null, node: string | null, mode: number, open: OpenDevice): void {
    let c = this.chars.get(major);
    if (!c) this.chars.set(major, (c = { name, open: () => fail(ENXIO), minors: new Map() }));
    if (minor === null) c.open = open;
    else c.minors.set(minor, open);
    if (node !== null) this.node(node, S_IFCHR | mode, makeDev(major, minor ?? 0));
  }
  /** Devices of major 10 are listed in /proc/misc. */
  addMisc(node: string, minor: number, mode: number, open: OpenDevice): void {
    this.misc.set(minor, node.split('/').pop()!);
    this.addChar('misc', 10, minor, node, mode, open);
  }
  node(path: string, mode: number, rdev: number): MemInode {
    const parts = path.split('/');
    const last = parts.pop()!;
    let dir = this.tree.root;
    for (const p of parts) dir = (dir.lookup(p) as MemInode | null) ?? (dir.mkdir(p, 0o755, { uid: 0, gid: 0 }) as MemInode);
    const inode = dir.create(last, mode, { uid: 0, gid: 0 }, rdev) as MemInode;
    this.modes.set(inode, mode & 0o777);
    return inode;
  }
  addDisk(device: BlockDevice, dev = makeDev(254, 16 * this.lastDisk++)): number {
    const disk = new Disk(this.kernel, this.blockFs, dev, device);
    this.disks.set(dev, disk);
    this.node(device.name, S_IFBLK | 0o660, dev);
    if (disk.partitioned) this.scanPartitions(disk);
    return dev;
  }

  // ---- partitions

  private addPartition(disk: Disk, entry: PartitionEntry): void {
    // Virtual disks keep 15 numbers for their partitions, all others share one range.
    let dev = devMajor(disk.dev) === 254 && entry.number < 16 ? disk.dev + entry.number : 0;
    for (let i = 0; dev === 0; i++) if (!this.disks.has(makeDev(259, i))) dev = makeDev(259, i);
    const part = new Disk(this.kernel, this.blockFs, dev, new Partition(disk, entry), disk);
    disk.parts.set(entry.number, part);
    this.disks.set(dev, part);
    this.node(part.name, S_IFBLK | 0o660, dev);
    this.announce(part, 'add');
  }
  private dropPartition(disk: Disk, number: number): void {
    const part = disk.parts.get(number)!;
    this.syncBlockDevice(part, true);
    disk.parts.delete(number);
    this.disks.delete(part.dev);
    const dir = this.tree.root;
    const node = dir.lookup(part.name);
    if (node?.rdev === part.dev) {
      dir.unlink(part.name, node);
      this.kernel.filesystems.dropName(this.tree, part.name);
    }
    this.announce(part, 'remove');
  }
  private announce(disk: Disk, action: 'add' | 'remove' | 'change'): void {
    broadcastUevent(NetStack.of(this.kernel), action, `/devices/virtual/block/${disk.sysPath}`, 'block', disk.description);
  }
  /** Read the table again. */
  scanPartitions(disk: Disk): void {
    for (const number of [...disk.parts.keys()]) this.dropPartition(disk, number);
    if (disk.size === 0) return;
    this.syncBlockDevice(disk, false);
    for (const entry of readPartitions(disk)) this.addPartition(disk, entry);
  }
  /** The requests of ioctl BLKPG: 1 adds, 2 removes, 3 gives a new length. */
  changePartition(disk: Disk, op: number, entry: PartitionEntry): void {
    const { start, length, number } = entry;
    if (disk.whole || op < 1 || op > 3 || number <= 0) fail(EINVAL);
    const old = disk.parts.get(number);
    if (op === 2) {
      if (!old) fail(ENXIO);
      if (old!.users > 0) fail(EBUSY);
      return this.dropPartition(disk, number);
    }
    const unit = disk.sectorSize;
    if (length <= 0 || start < 0 || start % unit || length % unit || start + length > disk.size) fail(EINVAL);
    const others = [...disk.parts.values()].filter((p) => p !== old);
    const overlaps = others.some((p) => start < p.place!.start + p.size && p.place!.start < start + length);
    if (op === 1) {
      if (old || overlaps) fail(EBUSY);
      return this.addPartition(disk, entry);
    }
    if (!old) return fail(ENXIO);
    if (old.place!.start !== start) fail(EINVAL);
    if (overlaps) fail(EBUSY);
    old.setSize(length);
  }
  addLoop(index: number): LoopDisk {
    const loop = new LoopDisk(index);
    this.loops[index] = loop;
    this.addDisk(loop, makeDev(7, index));
    return loop;
  }

  // ---- looking around

  blockDevice(dev: number): Disk | undefined {
    return this.disks.get(dev);
  }
  numberOf(device: BlockDevice): number {
    for (const d of this.disks.values()) if (d === device || d.inner === device) return d.dev;
    return 0;
  }
  /** Each disk is followed by its partitions. */
  *allDisks(): Generator<Disk> {
    for (const d of this.disks.values()) {
      if (d.whole) continue;
      yield d;
      yield* [...d.parts.values()].sort((a, b) => a.place!.number - b.place!.number);
    }
  }
  /** For /proc/devices. */
  get charNames(): [number, string][] {
    const out: [number, string][] = [];
    for (const [major, c] of this.chars) out.push([major, c.name]);
    return [...out, [5, '/dev/tty'] as [number, string]].filter(([m, n], i, all) => all.findIndex(([a, b]) => a === m && b === n) === i).sort((a, b) => a[0] - b[0]);
  }
  get blockNames(): [number, string][] {
    const out: [number, string][] = [];
    if (this.loops.length > 0) out.push([7, 'loop']);
    out.push([254, 'virtblk'], [259, 'blkext']);
    return out;
  }
  /** Bring writes that went through a device file to the device, and forget what was read. */
  syncBlockDevice(device: BlockDevice, drop: boolean): void {
    for (const d of this.disks.values()) {
      if (d !== device && d.inner !== device) continue;
      d.content.pages!.writeOut();
      if (drop) d.content.pages!.drop();
    }
  }
  syncBlockDevices(): void {
    for (const d of this.disks.values()) {
      if (d.content.pages!.dirtyCount > 0) {
        d.content.pages!.writeOut();
        d.flush();
      }
    }
  }

  // ---- opening

  open(t: Task, inode: Inode, path: Path, flags: number): Maybe<OpenFile> {
    const major = devMajor(inode.rdev);
    if ((inode.mode & S_IFMT) === S_IFBLK) {
      const disk = this.disks.get(inode.rdev) ?? fail(ENXIO);
      if (flags & O_EXCL && disk.claimed) fail(EBUSY);
      if (disk.content.pages!.dirtyCount === 0) disk.content.pages!.drop();
      return new BlockFile(this, inode, path, flags, disk.content);
    }
    const c = this.chars.get(major) ?? fail(ENXIO);
    return (c.minors.get(devMinor(inode.rdev)) ?? c.open)(t, inode, path, flags);
  }

  private openConsole(t: Task, inode: Inode, path: Path, flags: number, mayControl: boolean): OpenFile {
    const terminal = this.console ?? fail(ENODEV);
    const f = new TerminalFile(inode, path, flags & ~(O_NOCTTY | O_CLOEXEC), terminal, !mayControl);
    // What was typed before somebody listened.
    terminal.input(new Uint8Array());
    const p = t.process;
    if (mayControl && !(flags & O_NOCTTY) && p.session === p.pid && !p.terminal && !terminal.session) terminal.attach(p);
    return f;
  }

  /** Every open of ptmx makes a new pair, in the devpts that belongs to this ptmx. */
  private openMaster(t: Task, inode: Inode, path: Path, flags: number): OpenFile {
    let fs = inode.sb;
    if (!(fs instanceof DevPts)) {
      const mount = path.mount as MountNode;
      const pts = (path.dentry as DentryNode).parent?.child('pts');
      const over = pts && isDir(pts.inode.mode) ? mount.children.get(pts) : undefined;
      fs = over?.sb instanceof DevPts ? over.sb : fail(ENODEV);
    }
    const pty: Pty = (fs as DevPts).open(t);
    const master = new PtyMaster(this.kernel, inode, path, flags & ~(O_NOCTTY | O_CLOEXEC), pty);
    // All terminals share this name, so what goes on there means nothing to those who watch it.
    master.quiet = true;
    return master;
  }

  /** One user less. A loop device that was told to may go now. */
  released(disk: Disk): void {
    if (--disk.users > 0) return;
    disk.blockSize = PAGE_SIZE;
    const loop = disk.inner;
    if (loop instanceof LoopDisk && loop.file && loop.flags & LO_FLAGS_AUTOCLEAR) this.unbind(loop);
  }

  // ---- loop devices

  private unbind(loop: LoopDisk): void {
    this.syncBlockDevice(loop, true);
    loop.clear();
    this.capacityChanged(loop);
  }
  freeLoop(): number {
    const i = this.loops.findIndex((l) => l && !l.file);
    if (i >= 0) return i;
    return this.addLoop(this.loops.length).index;
  }
  private capacityChanged(loop: LoopDisk): void {
    if (loop.offset % loop.sectorSize !== 0) loop.flags &= ~LO_FLAGS_DIRECT_IO;
    this.syncBlockDevice(loop, true);
    const node = this.disks.get(makeDev(7, loop.index));
    if (!node) return;
    node.content.size = loop.size;
    if (node.partitioned || !loop.file) this.scanPartitions(node);
    this.announce(node, 'change');
  }
  private bind(t: Task, loop: LoopDisk, fd: number, via: OpenFile): void {
    if (loop.file) fail(EBUSY);
    const f = t.files.get(fd);
    if (!f.inode.pages || f.inode.sb.remote) fail(EINVAL);
    loop.file = f.hold();
    if (!f.writable || !via.writable) loop.flags |= LO_FLAGS_READ_ONLY;
    if (f.flags & O_DIRECT) loop.flags |= LO_FLAGS_DIRECT_IO;
    loop.title = f.path ? (f.path.dentry.name as string) : '';
    this.capacityChanged(loop);
  }
  /** Only autoclear can be taken back. */
  private setFlags(loop: LoopDisk, flags: number): void {
    loop.flags = (loop.flags & ~LO_FLAGS_AUTOCLEAR) | (flags & (LO_FLAGS_AUTOCLEAR | LO_FLAGS_PARTSCAN));
  }
  private setInfo(loop: LoopDisk, r: StructReader): void {
    loop.offset = r.at(24).u64();
    loop.sizeLimit = r.u64();
    this.setFlags(loop, r.at(52).u32());
    loop.title = cString(r.at(56).raw(64));
    this.capacityChanged(loop);
  }
  private info(loop: LoopDisk): Uint8Array {
    const { inode } = loop.file ?? fail(ENXIO);
    return new StructWriter(232).u64(inode.sb.dev).u64(inode.ino).u64(inode.rdev).u64(loop.offset).u64(loop.sizeLimit)
      .u32(loop.index).u32(0).u32(0).u32(loop.flags).str(loop.title.slice(0, 63), 64).bytes;
  }
  loopIoctl(t: Task, loop: LoopDisk, request: number, arg: number, via: OpenFile): number {
    const { mem } = t;
    const bound = (): void => {
      if (!loop.file) fail(ENXIO);
    };
    switch (request) {
      case 0x4c00: // LOOP_SET_FD
        this.bind(t, loop, arg | 0, via);
        return 0;
      case 0x4c0a: { // LOOP_CONFIGURE
        const r = new StructReader(mem.read(arg, 304));
        const fd = r.i32();
        const blockSize = r.u32();
        if (blockSize && (blockSize < 512 || blockSize > PAGE_SIZE || blockSize & (blockSize - 1))) fail(EINVAL);
        this.bind(t, loop, fd, via);
        if (new StructReader(mem.read(arg + 8, 232)).at(52).u32() & LO_FLAGS_READ_ONLY) loop.flags |= LO_FLAGS_READ_ONLY;
        this.setInfo(loop, new StructReader(mem.read(arg + 8, 232)));
        if (blockSize) loop.sectorSize = blockSize;
        return 0;
      }
      case 0x4c01: // LOOP_CLR_FD
        bound();
        // While others use it, it goes with the last of them.
        if (this.disks.get(makeDev(7, loop.index))!.users > 1) loop.flags |= LO_FLAGS_AUTOCLEAR;
        else this.unbind(loop);
        return 0;
      case 0x4c04: // LOOP_SET_STATUS64
        bound();
        this.setInfo(loop, new StructReader(mem.read(arg, 232)));
        return 0;
      case 0x4c05: // LOOP_GET_STATUS64
        mem.write(arg, this.info(loop));
        return 0;
      case 0x4c02: { // LOOP_SET_STATUS
        bound();
        const r = new StructReader(mem.read(arg, 160));
        loop.offset = r.at(20).i32();
        this.setFlags(loop, r.at(32).u32());
        loop.title = cString(r.at(36).raw(64));
        this.capacityChanged(loop);
        return 0;
      }
      case 0x4c03: { // LOOP_GET_STATUS
        const { inode } = loop.file ?? fail(ENXIO);
        const w = new StructWriter(160).u32(loop.index).u32(inode.sb.dev).u64(inode.ino).u32(inode.rdev);
        w.u32(loop.offset).u32(0).u32(0).u32(loop.flags).str(loop.title.slice(0, 63), 64);
        mem.write(arg, w.bytes);
        return 0;
      }
      case 0x4c06: { // LOOP_CHANGE_FD
        bound();
        if (!loop.readOnly) fail(EINVAL);
        const f = t.files.get(arg | 0);
        if (!f.inode.pages || f.inode.sb.remote || f.inode.size !== loop.file!.inode.size) fail(EINVAL);
        this.syncBlockDevice(loop, true);
        loop.file!.drop();
        loop.file = f.hold();
        return 0;
      }
      case 0x4c07: // LOOP_SET_CAPACITY
        bound();
        this.capacityChanged(loop);
        return 0;
      case 0x4c08: // LOOP_SET_DIRECT_IO
        bound();
        if (arg !== 0 && loop.offset % loop.sectorSize !== 0) fail(EINVAL);
        // Pages of the file stay in the cache either way.
        loop.flags = arg !== 0 ? loop.flags | LO_FLAGS_DIRECT_IO : loop.flags & ~LO_FLAGS_DIRECT_IO;
        return 0;
      case 0x4c09: // LOOP_SET_BLOCK_SIZE
        bound();
        if (arg < 512 || arg > PAGE_SIZE || arg & (arg - 1)) fail(EINVAL);
        this.syncBlockDevice(loop, true);
        loop.sectorSize = arg;
        return 0;
      default:
        return fail(ENOTTY);
    }
  }
}

class LoopControl extends OpenFile {
  private readonly devices: Devices;
  constructor(devices: Devices, inode: Inode, path: Path, flags: number) {
    super(inode, path, flags);
    this.devices = devices;
  }
  override get pollable(): boolean {
    return false;
  }
  override ioctl(_t: TaskContext, request: number, arg: number): number {
    const { loops } = this.devices;
    switch (request) {
      case 0x4c80: { // LOOP_CTL_ADD
        const index = arg < 0 ? loops.length : arg;
        if (loops[index]) fail(EEXIST);
        return this.devices.addLoop(index).index;
      }
      case 0x4c81: // LOOP_CTL_REMOVE
        if (!loops[arg]) fail(ENODEV);
        if (loops[arg]!.file) fail(EBUSY);
        return arg;
      case 0x4c82: // LOOP_CTL_GET_FREE
        return this.devices.freeLoop();
      default:
        return fail(ENOTTY);
    }
  }
}

