/** /dev/net/tun: devices whose other end is a program. See ip-tuntap(8) and Documentation/networking/tuntap. */
import { O_RDWR, OpenFile } from '../fs/vfs.ts';
import type { Inode, Path } from '../fs/vfs.ts';
import type { TaskContext } from '../kernel/context.ts';
import { CAP_NET_ADMIN } from '../kernel/cred.ts';
import { EADDRNOTAVAIL, EAGAIN, EBADFD, EBUSY, EEXIST, EINVAL, EIO, ENOTTY, EPERM, fail, RESTART_IF_ALLOWED } from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import { POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, WaitQueue } from '../kernel/wait.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import { cString } from '../lib/bytes.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { get16 } from './checksum.ts';
import { ARPHRD_ETHER, ARPHRD_NONE, ETH_P_IP, ETH_P_IPV6, IFF_BROADCAST, IFF_MULTICAST, IFF_NOARP, IFF_POINTOPOINT } from './constants.ts';
import { ETH_HEADER, leaveHost, NetDevice, OPER_DOWN, OPER_UNKNOWN, OPER_UP, randomMac } from './device.ts';
import { namespaceFile } from './ioctl.ts';
import type { NetNamespace } from './namespace.ts';
import { Packet } from './packet.ts';

const IFF_TUN = 0x0001;
const IFF_TAP = 0x0002;
const IFF_MULTI_QUEUE = 0x0100;
const IFF_ATTACH_QUEUE = 0x0200;
const IFF_DETACH_QUEUE = 0x0400;
const IFF_PERSIST = 0x0800;
const IFF_NO_PI = 0x1000;
const IFF_VNET_HDR = 0x4000;
const IFF_TUN_EXCL = 0x8000;
/** Everything that TUNGETFEATURES lists. */
const FEATURES = 0x7173;

// The numbers of the generic layout of ioctl(2), which riscv64 uses.
const TUNSETNOCSUM = 0x400454c8;
const TUNSETDEBUG = 0x400454c9;
const TUNSETIFF = 0x400454ca;
const TUNSETPERSIST = 0x400454cb;
const TUNSETOWNER = 0x400454cc;
const TUNSETLINK = 0x400454cd;
const TUNSETGROUP = 0x400454ce;
const TUNGETFEATURES = 0x800454cf;
const TUNSETOFFLOAD = 0x400454d0;
const TUNGETIFF = 0x800454d2;
const TUNGETSNDBUF = 0x800454d3;
const TUNSETSNDBUF = 0x400454d4;
const TUNGETVNETHDRSZ = 0x800454d7;
const TUNSETVNETHDRSZ = 0x400454d8;
const TUNSETQUEUE = 0x400454d9;
const TUNSETIFINDEX = 0x400454da;
const TUNSETVNETLE = 0x400454dc;
const TUNSETCARRIER = 0x400454e2;
const TUNGETDEVNETNS = 0x54e3;
const SIOCGIFHWADDR = 0x8927;
const SIOCSIFHWADDR = 0x8924;

const IFREQ = 40;
const PI_STRIPPED = 1;
/** The header of virtio_net, which some programs want in front of each packet. */
const VNET_HEADER = 10;
const VNET_NEEDS_CSUM = 1;
const VNET_GSO_UDP_L4 = 5;
const VNET_GSO_ECN = 0x80;
/** Longest packet a program can write. */
const LONGEST = 65535 + ETH_HEADER + 64;

export class TunDevice extends NetDevice {
  readonly tap: boolean;
  /** IFF_* of the mode. */
  mode: number;
  persistent = false;
  ownerUid = -1;
  ownerGid = -1;
  readonly queues: TunFile[] = [];
  readonly idle = new Set<TunFile>();
  private plugged = true;

  constructor(ns: NetNamespace, name: string, mode: number) {
    super(ns, name);
    this.tap = (mode & IFF_TAP) !== 0;
    this.mode = mode;
    if (this.tap) {
      this.flags = IFF_BROADCAST | IFF_MULTICAST;
      this.type = ARPHRD_ETHER;
      this.address = randomMac(ns);
      this.addressOrigin = 1;
      this.maxMtu = 65521;
    } else {
      this.flags = IFF_POINTOPOINT | IFF_MULTICAST | IFF_NOARP;
      this.type = ARPHRD_NONE;
      this.address = this.broadcast = new Uint8Array(0);
      this.queueLength = 500;
    }
  }
  override get kind(): string {
    return 'tun';
  }
  override get framed(): boolean {
    return this.tap;
  }
  override get carrier(): boolean {
    return this.plugged && this.queues.length > 0;
  }
  override get keepsCarrier(): boolean {
    return true;
  }
  override get operState(): number {
    if (!this.running) return OPER_DOWN;
    return this.carrierChanges > 0 ? OPER_UP : OPER_UNKNOWN;
  }
  setCarrier(on: boolean): void {
    if (on === this.plugged) return;
    this.plugged = on;
    this.carrierChanged();
  }
  plug(f: TunFile): void {
    this.idle.delete(f);
    this.queues.push(f);
    if (this.queues.length === 1 && this.index !== 0) this.carrierChanged();
  }
  unplug(f: TunFile, keep: boolean): void {
    const i = this.queues.indexOf(f);
    if (i >= 0) this.queues.splice(i, 1);
    if (keep) this.idle.add(f);
    else this.idle.delete(f);
    if (this.queues.length > 0) return;
    if (!keep && !this.persistent && this.idle.size === 0) this.ns.removeDevice(this);
    else if (i >= 0) this.carrierChanged();
  }
  protected override transmit(p: Packet): void {
    const { queues } = this;
    const q = queues.length > 1 ? queues[flowNumber(p) % queues.length]! : queues[0];
    if (!q) {
      this.stats.txDropped++;
      return;
    }
    leaveHost(p);
    p.putTag();
    if (!q.enqueue(p)) this.stats.txDropped++;
  }
  /** What counts as sent is what a program has read. */
  protected override countSent(): void {}
  wasRead(p: Packet): void {
    super.countSent(p);
  }
  override removed(): void {
    for (const f of [...this.queues, ...this.idle]) f.lost();
    this.queues.length = 0;
    this.idle.clear();
  }
}

/** Keeps the packets of one connection in one queue. */
function flowNumber(p: Packet): number {
  let h = 0;
  for (let i = p.net + 12; i < Math.min(p.end, p.net + 24); i++) h = (h * 31 + p.buf[i]!) >>> 0;
  return h;
}

export class TunFile extends OpenFile {
  private readonly ns: NetNamespace;
  private dev: TunDevice | null = null;
  private readonly waiting: Packet[] = [];
  private readonly arrived = new WaitQueue();
  private readonly queueList = [this.arrived];
  private wantedIndex = 0;
  private vnetSize = VNET_HEADER;
  private sendBuffer = 0x7fffffff;

  constructor(task: TaskContext, inode: Inode, path: Path | null, flags: number) {
    super(inode, path, flags);
    this.ns = task.netns.hold();
  }
  private device(): TunDevice {
    return this.dev ?? fail(EBADFD);
  }

  // ---- attaching

  private attach(task: TaskContext, addr: number): void {
    if (this.dev) fail(EEXIST);
    const r = new StructReader(task.mem.read(addr, IFREQ));
    const name = cString(r.bytes.subarray(0, 16));
    const flags = r.at(16).u16();
    const kind = flags & (IFF_TUN | IFF_TAP);
    if (kind === 0) fail(EINVAL);
    const mode = (kind & IFF_TUN ? IFF_TUN : IFF_TAP) | (flags & (IFF_NO_PI | IFF_VNET_HDR | IFF_MULTI_QUEUE));
    const { ns } = this;
    let dev: NetDevice | undefined = name === '' ? undefined : ns.byName(name);
    if (dev) {
      if (flags & IFF_TUN_EXCL) fail(EBUSY);
      if (!(dev instanceof TunDevice) || ((dev.mode ^ mode) & (IFF_TUN | IFF_TAP | IFF_MULTI_QUEUE)) !== 0) fail(EINVAL);
      this.mayUse(task, dev);
      if (dev.queues.length > 0 && !(dev.mode & IFF_MULTI_QUEUE)) fail(EBUSY);
      dev.mode = mode;
      this.dev = dev;
      dev.plug(this);
    } else {
      if (!task.capable(CAP_NET_ADMIN, ns.owner)) fail(EPERM);
      const made = new TunDevice(ns, name || (kind & IFF_TUN ? 'tun%d' : 'tap%d'), mode);
      made.plug(this);
      ns.addDevice(made, this.wantedIndex);
      this.dev = dev = made;
    }
    // What comes after the flags is not ours.
    task.mem.write(addr, ifreq(dev.name, flags & ~IFF_TUN_EXCL).subarray(0, 18));
  }
  private mayUse(task: TaskContext, dev: TunDevice): void {
    const { cred } = task;
    const wrongUser = dev.ownerUid >= 0 && cred.euid !== dev.ownerUid;
    const wrongGroup = dev.ownerGid >= 0 && cred.egid !== dev.ownerGid && !cred.groups.includes(dev.ownerGid);
    if ((wrongUser || wrongGroup) && !task.capable(CAP_NET_ADMIN, this.ns.owner)) fail(EPERM);
  }
  /** The device is gone. */
  lost(): void {
    this.dev = null;
    this.waiting.length = 0;
    this.arrived.wakeAll(POLLERR);
  }

  // ---- packets

  enqueue(p: Packet): boolean {
    if (this.waiting.length >= this.dev!.queueLength) return false;
    this.waiting.push(p);
    this.arrived.wake(POLLIN | POLLRDNORM);
    return true;
  }
  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    this.device();
    if (this.waiting.length > 0) return this.give(buf);
    if (nonBlocking || this.nonBlocking) return -EAGAIN;
    return this.wait(task, buf);
  }
  private *wait(task: TaskContext, buf: IoBuf): Blocking<number> {
    for (;;) {
      this.device();
      if (this.waiting.length > 0) return this.give(buf);
      if ((yield* task.sleep(this.arrived, {})) === 'signal') return -RESTART_IF_ALLOWED;
    }
  }
  private give(buf: IoBuf): number {
    const dev = this.device();
    const p = this.waiting.shift()!;
    const head = new StructWriter((dev.mode & IFF_NO_PI ? 0 : 4) + (dev.mode & IFF_VNET_HDR ? this.vnetSize : 0));
    if (buf.left < head.bytes.length) return -EINVAL;
    const size = p.length;
    dev.wasRead(p);
    if (!(dev.mode & IFF_NO_PI)) {
      head.u16(buf.left < head.bytes.length + size ? PI_STRIPPED : 0);
      head.bytes[2] = p.protocol >> 8;
      head.bytes[3] = p.protocol & 255;
    }
    let done = head.bytes.length > 0 ? buf.put(head.bytes) : 0;
    done += buf.put(p.buf.subarray(p.off, Math.min(p.end, p.off + buf.left)));
    if (p.tail !== null && buf.left > 0) done += buf.put(p.tail.subarray(0, buf.left));
    return done;
  }

  override write(_task: TaskContext, buf: IoBuf): number {
    const dev = this.device();
    const total = buf.left;
    if (total > LONGEST + this.vnetSize) return -EINVAL;
    const b = buf.takeAll();
    let at = 0;
    let protocol = 0;
    if (!(dev.mode & IFF_NO_PI)) {
      if (b.length < 4) return -EINVAL;
      protocol = get16(b, 2);
      at = 4;
    }
    const virtio = at;
    if (dev.mode & IFF_VNET_HDR) {
      if (b.length < at + this.vnetSize) return -EINVAL;
      at += this.vnetSize;
    }
    if (dev.tap ? b.length - at < ETH_HEADER : dev.mode & IFF_NO_PI && b.length === at) return -EINVAL;
    if (!dev.tap && dev.mode & IFF_NO_PI) {
      const version = b[at]! >> 4;
      if (version !== 4 && version !== 6) {
        dev.stats.rxDropped++;
        return -EINVAL;
      }
      protocol = version === 4 ? ETH_P_IP : ETH_P_IPV6;
    }
    if (!dev.up) return -EIO;
    const p = new Packet(b, at);
    p.protocol = protocol;
    if (dev.mode & IFF_VNET_HDR) this.readVirtio(p, b, virtio);
    if (p.length > 0) dev.receive(p);
    return total;
  }
  /** Work that the program left to us: a checksum, or cutting a big segment to size. */
  private readVirtio(p: Packet, b: Uint8Array, at: number): void {
    const dv = new DataView(b.buffer, b.byteOffset + at);
    if (!(b[at]! & VNET_NEEDS_CSUM)) return;
    p.unsummed = true;
    const type = b[at + 1]! & ~VNET_GSO_ECN;
    if (type === 0) return;
    p.segmentSize = dv.getUint16(4, true);
    p.run = type === VNET_GSO_UDP_L4;
  }

  override poll(): number {
    const { dev } = this;
    if (!dev) return POLLERR;
    let events = this.waiting.length > 0 ? POLLIN | POLLRDNORM : 0;
    if (dev.up) events |= POLLOUT | POLLWRNORM;
    return events;
  }
  override announces(): boolean {
    return true;
  }
  override pollQueues(): readonly WaitQueue[] {
    return this.queueList;
  }

  // ---- settings

  override ioctl(task: TaskContext, request: number, arg: number): number {
    const { mem } = task;
    switch (request >>> 0) {
      case TUNSETIFF:
        this.attach(task, arg);
        return 0;
      case TUNGETFEATURES:
        mem.writeU32(arg, FEATURES);
        return 0;
      case TUNSETIFINDEX: {
        if (this.dev) fail(EPERM);
        const index = mem.readI32(arg);
        if (index < 0) fail(EINVAL);
        this.wantedIndex = index;
        return 0;
      }
      case TUNSETQUEUE: return this.setQueue(task, mem.readU16(arg + 16));
    }
    const dev = this.device();
    switch (request >>> 0) {
      case TUNGETIFF:
        mem.write(arg, ifreq(dev.name, dev.mode | (dev.persistent ? IFF_PERSIST : 0) | IFF_NO_PI));
        return 0;
      case TUNSETNOCSUM:
      case TUNSETDEBUG:
      case TUNSETOFFLOAD:
      case TUNSETVNETLE:
        return 0;
      case TUNSETPERSIST:
        dev.persistent = arg !== 0;
        return 0;
      case TUNSETOWNER:
        dev.ownerUid = this.identity(task.cred.userns.uidToHost(arg));
        return 0;
      case TUNSETGROUP:
        dev.ownerGid = this.identity(task.cred.userns.gidToHost(arg));
        return 0;
      case TUNSETLINK:
        if (dev.up) fail(EBUSY);
        dev.type = arg;
        return 0;
      case TUNGETSNDBUF:
        mem.writeU32(arg, this.sendBuffer);
        return 0;
      case TUNSETSNDBUF: {
        const n = mem.readI32(arg);
        if (n <= 0) fail(EINVAL);
        this.sendBuffer = n;
        return 0;
      }
      case TUNGETVNETHDRSZ:
        mem.writeU32(arg, this.vnetSize);
        return 0;
      case TUNSETVNETHDRSZ: {
        const n = mem.readI32(arg);
        if (n < VNET_HEADER) fail(EINVAL);
        this.vnetSize = n;
        return 0;
      }
      case TUNSETCARRIER:
        dev.setCarrier(mem.readI32(arg) !== 0);
        return 0;
      case SIOCGIFHWADDR: {
        const w = new StructWriter(IFREQ).str(dev.name, 16).u16(dev.type).raw(dev.address);
        mem.write(arg, w.bytes);
        return 0;
      }
      case SIOCSIFHWADDR: {
        const b = mem.read(arg, IFREQ);
        if (new StructReader(b).at(16).u16() !== dev.type) fail(EINVAL);
        if (b[18]! & 1 || b.subarray(18, 24).every((x) => x === 0)) fail(EADDRNOTAVAIL);
        dev.setAddress(b.slice(18, 24));
        dev.ns.deviceEdited(dev, 'address');
        return 0;
      }
      case TUNGETDEVNETNS:
        return namespaceFile(task, dev.ns);
      default: return fail(ENOTTY);
    }
  }
  private identity(id: number): number {
    return id < 0 ? fail(EINVAL) : id;
  }
  private setQueue(task: TaskContext, flags: number): number {
    const dev = this.device();
    if (!(dev.mode & IFF_MULTI_QUEUE)) fail(EINVAL);
    if (flags & IFF_ATTACH_QUEUE) {
      if (!dev.idle.has(this)) fail(EINVAL);
      this.mayUse(task, dev);
      dev.plug(this);
    } else if (flags & IFF_DETACH_QUEUE) {
      if (!dev.queues.includes(this)) fail(EINVAL);
      dev.unplug(this, true);
    } else fail(EINVAL);
    return 0;
  }
  override fdInfo(): string {
    return `iff:\t${this.dev?.name ?? '(null)'}\n`;
  }
  protected override release(): void {
    const { dev } = this;
    this.dev = null;
    dev?.unplug(this, false);
    this.ns.drop();
  }
}

function ifreq(name: string, flags: number): Uint8Array {
  return new StructWriter(IFREQ).str(name, 16).u16(flags).bytes;
}

/** Opens /dev/net/tun, character device 10:200. */
export function openTun(task: TaskContext, inode: Inode, path: Path | null, flags = O_RDWR): OpenFile {
  return new TunFile(task, inode, path, flags);
}

