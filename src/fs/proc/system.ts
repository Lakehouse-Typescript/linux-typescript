/** The files directly in /proc, see proc(5). */
import { configFile } from './config.ts';
import { CAP_SYSLOG } from '../../kernel/cred.ts';
import { EPERM, fail } from '../../kernel/errno.ts';
import type { IoBuf } from '../../kernel/iobuf.ts';
import type { Kernel } from '../../kernel/kernel.ts';
import { clockReport } from '../../kernel/rtc.ts';
import { RELEASE, takeRecords, VERSION } from '../../kernel/sys/system.ts';
import type { Task } from '../../kernel/task.ts';
import { POLLIN, POLLRDNORM } from '../../kernel/wait.ts';
import type { Maybe, WaitQueue } from '../../kernel/wait.ts';
import { awaitPressure, PRESSURE, pressureReady } from '../pressure.ts';
import { devMajor, devMinor, isReg, OpenFile } from '../vfs.ts';
import type { Path } from '../vfs.ts';
import { readyToRead, TextInode, VirtualInode } from '../virtual.ts';
import type { TextSpec, VirtualDir } from '../virtual.ts';
import { escapeName, kiloLine, ticks } from './format.ts';
import { frameFiles } from './frames.ts';
import type { ProcFs } from './index.ts';
import { describeFile } from './pid.ts';

const EXTENSIONS = 'rv64imafdc_zicntr_zicond_zicsr_zifencei_zihpm_zaamo_zalrsc_zca_zcd_zba_zbb_zbs';

/** Pages by what they are used for. */
export function memoryUse(kernel: Kernel): Record<'cached' | 'shared' | 'dirty' | 'anon' | 'mapped' | 'tables' | 'locked', number> {
  const use = { cached: 0, shared: 0, dirty: 0, anon: 0, mapped: 0, tables: 0, locked: 0 };
  for (const c of kernel.phys.caches) {
    use.cached += c.count;
    if (c.permanent) use.shared += c.count;
    else use.dirty += c.dirtyCount;
  }
  for (const space of kernel.processes.spaces()) {
    use.anon += space.rssAnon;
    use.mapped += space.rssFile + space.rssShared;
    use.tables += space.tableBytes / 4096;
    use.locked += space.lockedPages;
  }
  return use;
}

function meminfo(kernel: Kernel): string {
  const { total, free, swap } = kernel.phys;
  const use = memoryUse(kernel);
  const inFiles = use.cached - use.shared;
  const rows: [string, number][] = [
    ['MemTotal', total], ['MemFree', free], ['MemAvailable', free + inFiles - use.dirty], ['Buffers', 0], ['Cached', use.cached], ['SwapCached', 0],
    ['Active', inFiles], ['Inactive', use.anon + use.shared], ['Active(anon)', 0], ['Inactive(anon)', use.anon + use.shared], ['Active(file)', inFiles],
    ['Inactive(file)', 0], ['Unevictable', use.locked], ['Mlocked', use.locked], ['SwapTotal', swap.total], ['SwapFree', swap.free], ['Dirty', use.dirty], ['Writeback', 0],
    ['AnonPages', use.anon], ['Mapped', use.mapped], ['Shmem', use.shared], ['KReclaimable', 0], ['Slab', 0], ['SReclaimable', 0], ['SUnreclaim', 0],
    ['KernelStack', 0], ['PageTables', use.tables], ['SecPageTables', 0], ['NFS_Unstable', 0], ['Bounce', 0], ['WritebackTmp', 0],
    ['CommitLimit', kernel.commitLimit], ['Committed_AS', kernel.committed], ['VmallocTotal', 2 ** 24], ['VmallocUsed', 0], ['VmallocChunk', 0], ['Percpu', 0],
    ['AnonHugePages', 0], ['ShmemHugePages', 0], ['ShmemPmdMapped', 0], ['FileHugePages', 0], ['FilePmdMapped', 0],
  ];
  const plain = ['HugePages_Total', 'HugePages_Free', 'HugePages_Rsvd', 'HugePages_Surp'].map((n) => `${n}:${'0'.padStart(24 - n.length - 1)}\n`).join('');
  return (
    rows.map(([name, pages]) => kiloLine(name, Math.floor(pages * 4), 24 - name.length - 1)).join('') +
    plain + kiloLine('Hugepagesize', 2048, 11) + kiloLine('Hugetlb', 0, 16)
  );
}

function stat(kernel: Kernel): string {
  const { userTime, systemTime, idleTime, ioWaitTime, scheduler, processes } = kernel;
  const row = `${ticks(userTime)} 0 ${ticks(systemTime)} ${ticks(idleTime)} ${ticks(ioWaitTime)} 0 0 0 0 0\n`;
  const boot = Number(kernel.realtime() / 1000000000n) - Math.floor(kernel.now() / 1e9);
  let blocked = 0;
  for (const p of processes.all()) for (const t of p.tasks) if (t.state === 'blocked') blocked++;
  return (
    `cpu  ${row}cpu0 ${row}intr 0\nctxt ${scheduler.switches}\nbtime ${boot}\nprocesses ${processes.forks}\n` +
    `procs_running ${Math.max(1, scheduler.runnable)}\nprocs_blocked ${blocked}\nsoftirq 0 0 0 0 0 0 0 0 0 0 0\n`
  );
}

function vmstat(kernel: Kernel): string {
  const use = memoryUse(kernel);
  const { swap } = kernel.phys;
  let minor = 0;
  let major = 0;
  for (const p of kernel.processes.all()) {
    const u = p.usage();
    minor += u.minorFaults;
    major += u.majorFaults;
  }
  const rows: Record<string, number> = {
    nr_free_pages: kernel.phys.free, nr_inactive_anon: use.anon, nr_active_anon: 0, nr_inactive_file: 0, nr_active_file: use.cached - use.shared, nr_unevictable: use.locked,
    nr_mlock: use.locked, nr_anon_pages: use.anon, nr_mapped: use.mapped, nr_file_pages: use.cached, nr_dirty: use.dirty, nr_writeback: 0, nr_shmem: use.shared,
    nr_page_table_pages: use.tables, nr_dirtied: 0, nr_written: 0, pgpgin: 0, pgpgout: 0, pswpin: swap.pagesIn, pswpout: swap.pagesOut, pgfault: minor + major, pgmajfault: major,
    pgsteal_kswapd: 0, pgsteal_direct: 0, pgscan_kswapd: 0, pgscan_direct: 0, oom_kill: 0, swap_ra: 0, swap_ra_hit: 0,
  };
  return Object.entries(rows).map(([n, v]) => `${n} ${Math.floor(v)}\n`).join('');
}

function swaps(kernel: Kernel, reader: Task): string {
  // Numbers with less than eight digits take two stops to the next column.
  const column = (n: number): string => `${n}\t${n < 1e7 ? '\t' : ''}`;
  let out = 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n';
  for (const a of kernel.phys.swap.areas) {
    if (!a) continue;
    const type = isReg(a.file.inode.mode) ? 'file\t' : 'partition';
    out += `${escapeName(describeFile(a.file, reader.fs.root)).padEnd(39)} ${type}\t${column(a.size * 4)}${column(a.used * 4)}${a.priority}\n`;
  }
  return out;
}

/** /proc/kmsg takes the records away that it gives. */
class KmsgFile extends OpenFile {
  private readonly kernel: Kernel;
  constructor(kernel: Kernel, inode: VirtualInode, path: Path, flags: number) {
    super(inode, path, flags);
    this.kernel = kernel;
  }
  override read(t: unknown, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    return takeRecords(t as Task, this.kernel, buf, nonBlocking || this.nonBlocking);
  }
  override poll(): number {
    return this.kernel.logRecords.some((r) => r.sequence >= this.kernel.logTaken) ? POLLIN | POLLRDNORM : 0;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.kernel.logQueue];
  }
}
class KmsgInode extends VirtualInode {
  override open(t: unknown, path: Path, flags: number): OpenFile {
    if (!(t as Task).capable(CAP_SYSLOG)) fail(EPERM);
    return new KmsgFile(this.sb.kernel, this, path, flags);
  }
}

function sysrq(kernel: Kernel, text: string): void {
  switch (text[0]) {
    case 'b':
      return kernel.powerOff('restart');
    case 'o':
      return kernel.powerOff('off');
    case 's':
      return kernel.filesystems.syncAll();
    case 'f':
      return kernel.processes.outOfMemory(kernel.currentTask()!);
    default:
      return;
  }
}

const two = (n: number): string => (n / 1e9).toFixed(2);

export function fillRoot(fs: ProcFs, root: VirtualDir): void {
  const { kernel } = fs;
  const { filesystems, devices } = kernel;
  const file = (name: string, read: (t: Task) => string | Uint8Array, mode = 0o444, more: Partial<TextSpec> = {}, at = root): void =>
    void at.add(name, new TextInode(fs, mode, { read, ...more }));
  const empty = (name: string, mode = 0o444): void => file(name, () => '', mode, { spliceable: name !== 'kallsyms' });

  file('buddyinfo', () => {
    // One zone, in blocks as large as possible.
    const orders = Array.from({ length: 11 }, (_, i) => (i === 10 ? Math.floor(kernel.phys.free / 1024) : (kernel.phys.free >>> i) & 1));
    return `Node 0, zone    DMA32 ${orders.map((n) => String(n).padStart(6)).join(' ')} \n`;
  });
  file('cgroups', () => '#subsys_name\thierarchy\tnum_cgroups\tenabled\n' + kernel.cgroups.controllers.map((n) => `${n}\t0\t${kernel.cgroups.count}\t1\n`).join(''));
  file('cmdline', () => 'console=ttyS0\n');
  file('consoles', () => 'ttyS0                -W- (EC  p a)    4:64\n');
  file('cpuinfo', () => `processor\t: 0\nhart\t\t: 0\nisa\t\t: ${EXTENSIONS}\nmmu\t\t: sv39\nmvendorid\t: 0x0\nmarchid\t\t: 0x0\nmimpid\t\t: 0x0\nhart isa\t: ${EXTENSIONS}\n\n`);
  file('devices', () =>
    `Character devices:\n${devices.charNames.map(([n, name]) => `${String(n).padStart(3)} ${name}\n`).join('')}\nBlock devices:\n${[...devices.blockNames].map(([n, name]) => `${String(n).padStart(3)} ${name}\n`).join('')}`);
  file('diskstats', () =>
    [...devices.allDisks()].map((d) => `${String(devMajor(d.dev)).padStart(4)} ${String(devMinor(d.dev)).padStart(7)} ${d.name} ${d.use.blockStat.join(' ')}\n`).join(''));
  file('execdomains', () => '0-0\tLinux           \t[kernel]\n');
  file('filesystems', () => [...filesystems.types.values()].map((f) => `${f.nodev ? 'nodev' : ''}\t${f.name}\n`).join(''));
  file('interrupts', () => '           CPU0       \n');
  empty('iomem', 0o400);
  empty('ioports', 0o400);
  empty('kallsyms');
  root.add('kmsg', new KmsgInode(fs, 0o100400));
  root.add('config.gz', new TextInode(fs, 0o444, { read: configFile, positions: Infinity, spliceable: false })).size = configFile().length;
  for (const [name, inode] of frameFiles(fs)) root.add(name, inode);
  file('keys', (t) => kernel.keys.list(t));
  file('key-users', (t) => kernel.keys.listUsers(t));
  file('loadavg', (t) => {
    const { load, scheduler, processes } = kernel;
    return `${load.map((n) => n.toFixed(2)).join(' ')} ${Math.min(processes.threads, Math.max(1, scheduler.runnable))}/${processes.threads} ${t.pidRef.ns.last}\n`;
  });
  file('locks', () => filesystems.locks.table(fs.ns));
  file('meminfo', () => meminfo(kernel));
  file('misc', () => [...devices.misc].map(([n, name]) => `${String(n).padStart(3)} ${name}\n`).join(''));
  empty('modules');
  file('partitions', () =>
    'major minor  #blocks  name\n\n' +
    [...devices.allDisks()].filter((d) => d.size > 0).map((d) =>
      `${String(devMajor(d.dev)).padStart(4)} ${String(devMinor(d.dev)).padStart(8)} ${String(d.size / 1024).padStart(10)} ${d.name}\n`).join(''));
  file('softirqs', () => '                    CPU0       \n');
  file('stat', () => stat(kernel));
  const { changes } = kernel.phys.swap;
  file('swaps', (t) => swaps(kernel, t), 0o444, { watch: { queue: changes.queue, version: () => changes.version }, ready: readyToRead, spliceable: false });
  root.add('sysrq-trigger', new TextInode(fs, 0o200, { write: (_t, v) => sysrq(kernel, v) }));
  file('uptime', (t) => `${two(kernel.now() + t.ns.time.boottime)} ${two(kernel.idleTime)}\n`);
  file('version', () => `Linux version ${RELEASE} (linux-typescript) ${VERSION}\n`);
  file('vmallocinfo', () => '', 0o400);
  file('vmstat', () => vmstat(kernel));
  file('zoneinfo', () => {
    const { total, free } = kernel.phys;
    const low = Math.floor(total / 128);
    return `Node 0, zone    DMA32\n  pages free     ${free}\n        boost    0\n        min      ${low}\n        low      ${Math.floor(low * 1.25)}\n        high     ${Math.floor(low * 1.5)}\n        spanned  ${total}\n        present  ${total}\n        managed  ${total}\n`;
  });

  const pressure = root.dir('pressure');
  for (const kind of ['cpu', 'io', 'memory']) {
    file(kind, () => PRESSURE, 0o666, { write: (t, text, _at, f) => awaitPressure(t, text, f), ready: pressureReady, spliceable: false }, pressure);
  }
  const tty = root.dir('tty');
  file('drivers', () =>
    '/dev/tty             /dev/tty        5       0 system:/dev/tty\n/dev/console         /dev/console    5       1 system:console\n' +
    '/dev/ptmx            /dev/ptmx       5       2 system\nserial               /dev/ttyS       4 64 serial\n' +
    'pty_slave            /dev/pts      136 0-1048575 pty:slave\npty_master           /dev/ptm      128 0-1048575 pty:master\n', 0o444, {}, tty);
  file('ldiscs', () => 'n_tty       0\n', 0o444, {}, tty);
  tty.dir('driver');
  tty.dir('ldisc');
  for (const name of ['bus', 'fs', 'irq']) root.dir(name);
  file('rtc', () => clockReport(devices.clock), 0o444, {}, root.dir('driver'));
}
