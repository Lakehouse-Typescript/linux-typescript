/** /sys: devices, network interfaces and switches, see sysfs(5). Each network namespace sees its own interfaces. */
import { CAP_NET_ADMIN } from '../kernel/cred.ts';
import { devicePath, deviceVariables, repeatUevent } from '../net/netlink/uevent.ts';
import type { UeventSubject } from '../net/netlink/uevent.ts';
import { NetStack } from '../net/stack.ts';
import { EINVAL, EPERM, fail } from '../kernel/errno.ts';
import type { Kernel } from '../kernel/kernel.ts';
import type { Task } from '../kernel/task.ts';
import { decodeText, encodeText } from '../lib/bytes.ts';
import { LAST_SECOND } from '../kernel/rtc.ts';
import type { ByteString } from '../lib/bytes.ts';
import type { NetDevice } from '../net/device.ts';
import type { NetNamespace } from '../net/namespace.ts';
import { DELEGATED } from './cgroupfs.ts';
import { LoopDisk } from './devices.ts';
import type { Disk } from './devices.ts';
import { pathString } from './walk.ts';
import type { Place } from './walk.ts';
import type { MemInode } from './tmpfs.ts';
import { devMajor, devMinor, dirType, S_IFCHR, S_IFDIR, S_IFMT } from './vfs.ts';
import type { DirEmit, FileSystemType, Inode, MountRequest, SuperBlock } from './vfs.ts';
import { LinkInode, parseNumber, POSITIONS, readOnly, TextInode, VirtualDir, VirtualFs, writeOnly } from './virtual.ts';

type Value = string | number;
type Attribute = Value | (() => Value) | [(() => Value) | null, (t: Task, text: string) => void];

/** Files with one value each. */
function attributes(dir: VirtualDir, list: Record<string, Attribute>): VirtualDir {
  for (const [name, a] of Object.entries(list)) {
    const get = Array.isArray(a) ? a[0] : typeof a === 'function' ? a : (): Value => a;
    const set = Array.isArray(a) ? a[1] : undefined;
    const spec = {
      positions: POSITIONS,
      ...(get ? { read: () => {
        const v = String(get());
        return v === '' || v.endsWith('\n') ? v : `${v}\n`;
      } } : { open: writeOnly }),
      ...(set ? { write: (t: Task, text: string) => set(t, text.replace(/\n$/, '')) } : { open: readOnly }),
    };
    dir.add(name, new TextInode(dir.sb, (get ? 0o444 : 0) | (set ? 0o200 : 0), spec)).size = 4096;
  }
  return dir;
}

/** A directory that shows a list which changes: devices that come and go. */
class ListDir<K extends object> extends VirtualDir {
  private readonly list: () => Iterable<[ByteString, K]>;
  private readonly make: (name: ByteString, key: K) => Inode;
  private readonly known = new WeakMap<K, { name: ByteString; inode: Inode }>();

  constructor(sb: VirtualFs, list: () => Iterable<[ByteString, K]>, make: (name: ByteString, key: K) => Inode) {
    super(sb, 0o755);
    this.list = list;
    this.make = make;
  }
  private entry(name: ByteString, key: K): Inode {
    let e = this.known.get(key);
    if (e?.name !== name) this.known.set(key, (e = { name, inode: this.make(name, key) }));
    return e!.inode;
  }
  override lookup(name: ByteString): Inode | null {
    for (const [n, k] of this.list()) if (n === name) return this.entry(n, k);
    return super.lookup(name);
  }
  override iterate(cookie: number, emit: DirEmit): void {
    let at = 2;
    for (const [name, inode] of [...this.names, ...[...this.list()].map(([n, k]) => [n, this.entry(n, k)] as const)]) {
      if (at >= cookie && !emit(name, inode.ino, dirType(inode.mode), at + 1)) return;
      at++;
    }
  }
}

interface CharNode {
  path: string;
  name: string;
  rdev: number;
  mode: number;
  subsystem: string;
}
/** Classes of character devices by major number. */
const SUBSYSTEMS = new Map([[1, 'mem'], [10, 'misc'], [254, 'rtc']]);
/** IF_OPER_*, see RFC 2863. */
const OPER_STATES = ['unknown', 'notpresent', 'down', 'lowerlayerdown', 'testing', 'dormant', 'up'];
const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join(':');
const devText = (rdev: number): string => `${devMajor(rdev)}:${devMinor(rdev)}`;

export class SysFs extends VirtualFs {
  override readonly polling = 'unread';
  override readonly takesXattrs = true;
  readonly net: NetNamespace;
  private readonly chars = new Map<MemInode, CharNode>();

  constructor(type: FileSystemType, kernel: Kernel, net: NetNamespace) {
    super(type, kernel, 0x62656572);
    this.net = net;
    const root = new VirtualDir(this);
    root.mode = S_IFDIR | 0o555;
    this.root = root;
    this.devices(root);
    this.fill(root);
  }

  override revalidate(dir: Inode, name: ByteString, inode: Inode): boolean {
    return dir instanceof ListDir ? dir.lookup(name) === inode : true;
  }
  private link(target: string): LinkInode {
    return new LinkInode(this, () => target);
  }
  private sub(dir: VirtualDir, ...path: string[]): VirtualDir {
    for (const name of path) dir = (dir.lookup(name) as VirtualDir | null) ?? dir.add(name, new VirtualDir(this, 0o755));
    return dir;
  }

  /** Tells what events about something say, and sends them again. */
  private uevent(subject: UeventSubject, readable = true): Attribute {
    const text = (): string => Object.entries(subject.more ?? {}).map(([k, v]) => `${k}=${v}\n`).join('');
    return [readable ? text : null, (_t, asked) => repeatUevent(NetStack.of(this.kernel), subject, asked)];
  }

  // ---- devices

  /** Partitions are only listed below their disk, but classes and numbers know them too. */
  private disks(all = false): [string, Disk][] {
    return [...this.kernel.devices.allDisks()].filter((d) => all || !d.whole).map((d) => [d.name.replace(/\//g, '!'), d]);
  }
  /** Character devices are what /dev has. */
  private *charNodes(): Generator<CharNode> {
    const visit = function* (dir: MemInode, prefix: string): Generator<[string, MemInode]> {
      const names: [string, MemInode][] = [];
      dir.iterate(2, (name) => {
        const inode = dir.lookup(name) as MemInode;
        names.push([prefix + name, inode]);
        return true;
      });
      for (const [path, inode] of names) {
        if ((inode.mode & S_IFMT) === S_IFDIR) yield* visit(inode, `${path}/`);
        else if ((inode.mode & S_IFMT) === S_IFCHR) yield [path, inode];
      }
    };
    for (const [path, inode] of visit(this.kernel.devices.tree.root as MemInode, '')) {
      let c = this.chars.get(inode);
      if (!c) {
        const major = devMajor(inode.rdev);
        const subsystem = SUBSYSTEMS.get(major) ?? 'tty';
        this.chars.set(inode, (c = { path, name: path.split('/').pop()!, rdev: inode.rdev, mode: this.kernel.devices.modes.get(inode) ?? 0o600, subsystem }));
      }
      yield c;
    }
  }
  private charDir(c: CharNode): VirtualDir {
    const dir = attributes(new VirtualDir(this, 0o755), {
      dev: devText(c.rdev),
      uevent: this.uevent({
        path: `/devices/virtual/${c.subsystem}/${c.name}`, subsystem: c.subsystem,
        more: { MAJOR: devMajor(c.rdev), MINOR: devMinor(c.rdev), DEVNAME: c.path, ...(c.mode !== 0o600 && { DEVMODE: `0${c.mode.toString(8)}` }) },
      }),
    });
    // Where messages of the kernel go, which is also where to put a login.
    if (c.name === 'console') attributes(dir, { active: 'ttyS0' });
    if (c.subsystem === 'rtc') this.clockFiles(dir);
    dir.add('subsystem', this.link(`../../../../class/${c.subsystem}`));
    return dir;
  }

  /** See Documentation/ABI/testing/sysfs-class-rtc. */
  private clockFiles(dir: VirtualDir): void {
    const { clock } = this.kernel.devices;
    const now = (): string => new Date(clock.seconds * 1000).toISOString();
    attributes(dir, {
      date: () => now().split('T')[0]!, hctosys: 1, name: 'outside', range: `[0,${LAST_SECOND}]`, since_epoch: () => clock.seconds, time: () => now().split('T')[1]!.slice(0, 8),
      max_user_freq: [() => clock.maxUserFrequency, (_t, text) => void (clock.maxUserFrequency = parseNumber(text, { min: 1, max: 4095 }))],
    });
  }
  /** What a loop device shows only while a file is attached. */
  private loopDir(device: LoopDisk): VirtualDir {
    return attributes(new VirtualDir(this, 0o755), {
      autoclear: () => Number((device.flags & 4) !== 0),
      backing_file: () => {
        const f = device.file ?? fail(EINVAL);
        return f.path ? (pathString(f.path as Place, this.caller.fs.root) ?? '') : f.label;
      },
      dio: () => Number((device.flags & 16) !== 0), offset: () => device.offset, partscan: () => Number((device.flags & 8) !== 0),
      sizelimit: () => device.sizeLimit,
    });
  }
  private diskDir(d: Disk): VirtualDir {
    const { dev, inner, use, place } = d;
    const inside = (): [string, LoopDisk | Disk][] => [
      ...(inner instanceof LoopDisk && inner.file ? [['loop', inner] as [string, LoopDisk]] : []), ...[...d.parts.values()].map((p) => [p.name, p] as [string, Disk]),
    ];
    const dir = attributes(new ListDir(this, inside, (_n, x) => (x instanceof LoopDisk ? this.loopDir(x) : this.diskDir(x))), {
      alignment_offset: 0, dev: devText(dev), discard_alignment: 0, inflight: '       0        0', ro: () => Number(d.readOnly), size: () => Math.floor(d.size / 512),
      stat: () => use.blockStat.map((n) => String(n).padStart(8)).join(' '),
      uevent: this.uevent({ path: `/devices/virtual/block/${d.sysPath}`, subsystem: 'block', get more() { return d.description; } }),
    });
    this.sub(dir, 'holders');
    if (place) {
      dir.add('subsystem', this.link('../../../../../class/block'));
      return attributes(dir, { partition: place.number, start: place.start / 512 });
    }
    this.sub(dir, 'slaves');
    attributes(dir, { capability: 0, ext_range: 256, hidden: 0, partscan: () => Number(d.partitioned), range: devMajor(dev) === 254 ? 16 : 1, removable: 0 });
    attributes(this.sub(dir, 'queue'), {
      add_random: 0, chunk_sectors: 0, dax: 0, discard_granularity: () => (d.discard ? 4096 : 0), discard_max_bytes: () => (d.discard ? 4294966784 : 0),
      discard_max_hw_bytes: () => (d.discard ? 4294966784 : 0), discard_zeroes_data: 0, dma_alignment: 511, fua: 0, hw_sector_size: () => d.sectorSize,
      io_poll: 0, iostats: 1, logical_block_size: () => d.sectorSize, max_hw_sectors_kb: 1280, max_sectors_kb: 1280, max_segment_size: 65536, max_segments: 128,
      minimum_io_size: () => d.sectorSize, nomerges: 0, nr_requests: 128, nr_zones: 0, optimal_io_size: 0, physical_block_size: () => d.sectorSize,
      read_ahead_kb: () => d.readAhead / 2, rotational: 0, rq_affinity: 1, scheduler: '[none]', stable_writes: 0, write_cache: 'write back', write_same_max_bytes: 0,
      write_zeroes_max_bytes: 0, zoned: 'none',
    });
    dir.add('subsystem', this.link('../../../../class/block'));
    return dir;
  }

  private interfaceDir(d: NetDevice): VirtualDir {
    const dir = new VirtualDir(this, 0o755);
    const admin = (t: Task): void => {
      if (!t.capable(CAP_NET_ADMIN, d.ns.owner)) fail(EPERM);
    };
    const set = (get: () => Value, max: number, put: (n: number) => void): Attribute => [get, (t, text) => {
      admin(t);
      put(parseNumber(text, { min: 0, max }));
      d.ns.deviceChanged(d);
    }];
    attributes(dir, {
      addr_assign_type: () => d.addressOrigin, addr_len: () => d.address.length, address: () => hex(d.address), broadcast: () => hex(d.broadcast),
      carrier: () => (d.up ? Number(d.carrier) : fail(EINVAL)), carrier_changes: () => d.carrierChanges, carrier_down_count: () => d.carrierChanges - d.carrierUps,
      carrier_up_count: () => d.carrierUps, dev_id: '0x0', dev_port: 0, dormant: 0, duplex: () => (d.kind === 'veth' ? 'full' : fail(EINVAL)),
      flags: () => `0x${(d.shownFlags & 0xffff & ~0x40).toString(16)}`, gro_flush_timeout: [() => 0, () => {}],
      ifalias: [() => (d.alias === '' ? '' : `${encodeText(d.alias)}`), (t, text) => {
        admin(t);
        d.alias = decodeText(text);
        d.ns.deviceChanged(d);
      }],
      ifindex: () => d.index, iflink: () => d.link?.index ?? d.index, link_mode: () => d.linkMode,
      mtu: set(() => d.mtu, 0x7fffffff, (n) => d.setMtu(n)), name_assign_type: 2, netdev_group: set(() => d.group, 0xffffffff, (n) => (d.group = n)),
      operstate: () => (d.kind === '' && d.name === 'lo' ? 'unknown' : OPER_STATES[d.operState]!), proto_down: 0, speed: () => (d.kind === 'veth' ? 10000 : fail(EINVAL)),
      testing: 0, threaded: 0, tx_queue_len: set(() => d.queueLength, 0x7fffffff, (n) => (d.queueLength = n)), type: () => d.type,
      uevent: this.uevent({ get path() { return devicePath(d.name); }, subsystem: 'net', get more() { return deviceVariables(d); }, only: d.ns }),
    });
    const s = d.stats;
    const zero = [
      'rx_compressed', 'rx_crc_errors', 'rx_fifo_errors', 'rx_frame_errors', 'rx_length_errors', 'rx_missed_errors', 'rx_nohandler', 'rx_over_errors',
      'tx_aborted_errors', 'tx_carrier_errors', 'tx_compressed', 'tx_fifo_errors', 'tx_heartbeat_errors', 'tx_window_errors',
    ];
    attributes(this.sub(dir, 'statistics'), {
      collisions: () => s.collisions, multicast: () => s.rxMulticast, rx_bytes: () => s.rxBytes, rx_dropped: () => s.rxDropped, rx_errors: () => s.rxErrors,
      rx_packets: () => s.rxPackets, tx_bytes: () => s.txBytes, tx_dropped: () => s.txDropped, tx_errors: () => s.txErrors, tx_packets: () => s.txPackets,
      ...Object.fromEntries(zero.map((n) => [n, 0])),
    });
    for (let i = 0; i < d.rxQueues; i++) attributes(this.sub(dir, 'queues', `rx-${i}`), { rps_cpus: 0, rps_flow_cnt: 0 });
    for (let i = 0; i < d.txQueues; i++) attributes(this.sub(dir, 'queues', `tx-${i}`), { tx_timeout: 0, xps_cpus: 0 });
    dir.add('subsystem', this.link('../../../../class/net'));
    if (d.kind === 'bridge') this.sub(dir, 'bridge');
    return dir;
  }

  private devices(root: VirtualDir): void {
    const virtual = this.sub(root, 'devices', 'virtual');
    const classes = this.sub(root, 'class');
    const numbers = this.sub(root, 'dev');
    const disks = (): [string, Disk][] => this.disks();
    virtual.add('block', new ListDir(this, disks, (_n, d) => this.diskDir(d)));
    root.add('block', new ListDir(this, disks, (name) => this.link(`../devices/virtual/block/${name}`)));
    classes.add('block', new ListDir(this, () => this.disks(true), (_n, d) => this.link(`../../devices/virtual/block/${d.sysPath}`)));
    numbers.add('block', new ListDir(this, () => this.disks(true).map(([, d]) => [devText(d.dev), d]), (_n, d) => this.link(`../../devices/virtual/block/${d.sysPath}`)));
    for (const s of ['mem', 'misc', 'rtc', 'tty']) {
      const some = (): [string, CharNode][] => [...this.charNodes()].filter((c) => c.subsystem === s).map((c) => [c.name, c]);
      virtual.add(s, new ListDir(this, some, (_n, c) => this.charDir(c)));
      classes.add(s, new ListDir(this, some, (name) => this.link(`../../devices/virtual/${s}/${name}`)));
    }
    numbers.add('char', new ListDir(this, () => [...this.charNodes()].map((c) => [devText(c.rdev), c]), (_n, c) => this.link(`../../devices/virtual/${c.subsystem}/${c.name}`)));
    const interfaces = (): [string, NetDevice][] => [...this.net.devices.values()].map((d) => [d.name, d]);
    virtual.add('net', new ListDir(this, interfaces, (_n, d) => this.interfaceDir(d)));
    classes.add('net', new ListDir(this, interfaces, (name) => this.link(`../../devices/virtual/net/${name}`)));

    const system = this.sub(root, 'devices', 'system');
    const cpus = attributes(this.sub(system, 'cpu'), { isolated: '\n', kernel_max: 0, offline: '\n', online: 0, possible: 0, present: 0, uevent: [() => '', () => {}] });
    attributes(this.sub(cpus, 'cpu0'), { uevent: this.uevent({ path: '/devices/system/cpu/cpu0', subsystem: 'cpu' }) });
    attributes(this.sub(cpus, 'cpu0', 'topology'), {
      cluster_cpus: 1, cluster_cpus_list: 0, cluster_id: -1, core_cpus: 1, core_cpus_list: 0, core_id: 0, core_siblings: 1, core_siblings_list: 0,
      package_cpus: 1, package_cpus_list: 0, physical_package_id: 0, thread_siblings: 1, thread_siblings_list: 0,
    });
    cpus.dir('cpu0').add('subsystem', this.link('../../../../bus/cpu'));
    const { phys } = this.kernel;
    attributes(this.sub(system, 'node'), { has_cpu: 0, has_memory: 0, has_normal_memory: 0, online: 0, possible: 0 });
    const kib = (n: number): string => `${String(n * 4).padStart(8)} kB`;
    attributes(this.sub(system, 'node', 'node0'), {
      cpulist: 0, cpumap: 1, distance: 10,
      meminfo: () => `Node 0 MemTotal:       ${kib(phys.total)}\nNode 0 MemFree:        ${kib(phys.free)}\nNode 0 MemUsed:        ${kib(phys.total - phys.free)}\n`,
    });
    attributes(this.sub(system, 'clocksource', 'clocksource0'), { available_clocksource: 'riscv_clocksource', current_clocksource: [() => 'riscv_clocksource', () => {}], uevent: this.uevent({ path: '/devices/system/clocksource/clocksource0', subsystem: 'clocksource' }) });
    for (const bus of ['cpu', 'clocksource']) attributes(this.sub(root, 'bus', bus), { uevent: this.uevent({ path: `/bus/${bus}`, subsystem: 'bus' }, false) });
    this.sub(root, 'bus', 'clocksource', 'devices').add('clocksource0', this.link('../../../devices/system/clocksource/clocksource0'));
    this.sub(root, 'bus', 'cpu', 'devices').add('cpu0', this.link('../../../devices/system/cpu/cpu0'));
  }

  private fill(root: VirtualDir): void {
    this.sub(root, 'firmware');
    this.sub(root, 'module');
    this.sub(root, 'power');
    this.sub(root, 'fs', 'cgroup');
    this.sub(root, 'fs', 'bpf');
    this.sub(root, 'fs', 'fuse', 'connections');
    const ext4 = this.sub(root, 'fs', 'ext4');
    attributes(this.sub(ext4, 'features'), { lazy_itable_init: 'supported', metadata_csum_seed: 'supported' });
    attributes(this.sub(root, 'kernel'), {
      address_bits: 64, cpu_byteorder: 'little', fscaps: 1, notes: '', profiling: 0, rcu_expedited: 0, rcu_normal: 0,
      uevent_seqnum: () => NetStack.of(this.kernel).ueventNumber,
    });
    attributes(this.sub(root, 'kernel', 'cgroup'), { delegate: DELEGATED.join('\n'), features: 'nsdelegate\nfavordynmods\nmemory_localevents\nmemory_recursiveprot\n' });
    attributes(this.sub(root, 'kernel', 'mm', 'transparent_hugepage'), { enabled: 'always madvise [never]', defrag: 'always defer defer+madvise madvise [never]', shmem_enabled: 'always within_size advise [never] deny force', hpage_pmd_size: 2097152 });
    attributes(this.sub(root, 'kernel', 'mm', 'swap'), { vma_ra_enabled: 'true' });
    this.sub(root, 'kernel', 'security');
  }
}

export class SysFsType implements FileSystemType {
  readonly name = 'sysfs';
  readonly nodev = true;
  readonly userMountable = true;
  private readonly kernel: Kernel;
  private readonly instances = new WeakMap<NetNamespace, SysFs>();
  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }
  mount(request: MountRequest): SuperBlock {
    const { net } = (request.task as Task).ns;
    let sb = this.instances.get(net);
    if (!sb) this.instances.set(net, (sb = new SysFs(this, this.kernel, net)));
    return sb;
  }
}
