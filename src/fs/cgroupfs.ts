/** The files of control groups, see cgroups(7) and the "Control Group v2" document of the kernel. */
import { CONTROLLERS } from '../kernel/cgroup.ts';
import type { Cgroup, Controller, DiskLimits, EventCounts } from '../kernel/cgroup.ts';
import type { TaskContext } from '../kernel/context.ts';
import type { Cred } from '../kernel/cred.ts';
import { EACCES, EAGAIN, EEXIST, EINVAL, ENODATA, ENODEV, ENOENT, EOPNOTSUPP, EPERM, ERANGE, ESRCH, fail } from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import type { Kinds } from '../kernel/cgroup-reclaim.ts';
import type { Kernel } from '../kernel/kernel.ts';
import { niceWeight } from '../kernel/scheduler.ts';
import type { Task } from '../kernel/task.ts';
import { POLLERR, POLLPRI } from '../kernel/wait.ts';
import type { Maybe, WaitQueue } from '../kernel/wait.ts';
import type { ByteString } from '../lib/bytes.ts';
import { IN_MODIFY } from './inotify.ts';
import { awaitPressure, PRESSURE, pressureReady } from './pressure.ts';
import { devMajor, devMinor, dirType, makeDev, S_IFDIR, S_IFREG } from './vfs.ts';
import type { DirEmit, FileSystemType, Inode, MountRequest, OpenFile, Owner, Path, SuperBlock } from './vfs.ts';
import { MAY_WRITE, permittedFor } from './walk.ts';
import { ALWAYS_READY, POSITIONS, TextFile, VirtualFs, VirtualInode } from './virtual.ts';
import type { TextSpec } from './virtual.ts';

const PAGE = 4096;
/** Files that a namespace may write in its own root when "nsdelegate" is on. */
export const DELEGATED = ['cgroup.procs', 'cgroup.threads', 'cgroup.subtree_control', 'memory.oom.group', 'memory.reclaim'];
const OPTIONS = ['nsdelegate', 'favordynmods', 'memory_localevents', 'memory_recursiveprot', 'memory_hugetlb_accounting', 'pids_localevents'];
const XATTR_LIMIT = 128 * 1024;

interface Spec {
  mode?: number;
  /** Not in the root group. */
  belowRoot?: boolean;
  read?(g: Cgroup, t: Task, file: CgroupFile): string;
  write?(g: Cgroup, text: string, t: Task, file: CgroupFile): Maybe<void>;
  watch?(g: Cgroup): EventCounts;
  ready?(file: TextFile): number;
}

// ---- values

const us = (ns: number): number => Math.floor(ns / 1000);
const showMax = (n: number): string => `${n === Infinity ? 'max' : n}\n`;
function count(text: string, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  const s = text.trim();
  if (!/^[+-]?(0x[0-9a-f]+|\d+)$/i.test(s)) fail(EINVAL);
  const n = s.startsWith('-') ? -Number(s.slice(1)) : Number(s);
  return n < min || n > max ? fail(ERANGE) : n;
}
const countOrMax = (text: string): number => (text.trim() === 'max' ? Infinity : count(text));
const flag = (text: string): boolean => {
  const n = count(text);
  return n > 1 ? fail(ERANGE) : n === 1;
};
/** "4096", "64K", "1G" or "max", in pages. */
function pagesOf(text: string): number {
  const s = text.trim();
  if (s === 'max') return Infinity;
  if (s === '') return 0;
  const m = /^(\d+)([kmgtpe]?)$/i.exec(s) ?? fail(EINVAL);
  const bytes = Number(m[1]) * 1024 ** ' kmgtpe'.indexOf(m[2]!.toLowerCase() || ' ');
  return Math.floor(bytes / PAGE);
}
const showPages = (n: number): string => showMax(n === Infinity ? n : n * PAGE);

/** There is one CPU and one memory node, both have the number 0. */
function onlyZero(text: string): string {
  const s = text.trim();
  if (s === '') return '';
  return /^0+(-0+)?(,0+(-0+)?)*$/.test(s) ? '0' : fail(/^[\d,\s-]+$/.test(s) ? ENODEV : EINVAL);
}

// ---- moving threads

function findThread(t: Task, text: string): Task {
  const id = count(text);
  if (id === 0) return t;
  return t.pidRef.ns.numbers.get(id)?.task ?? fail(ESRCH);
}
function visible(g: Cgroup, t: Task): boolean {
  return g.isBelow(t.ns.cgroup.root);
}
function commonAncestor(a: Cgroup, b: Cgroup): Cgroup {
  let g = a;
  while (!b.isBelow(g)) g = g.parent!;
  return g;
}

const memoryLimit = (key: 'min' | 'low' | 'high' | 'max' | 'swapMax' | 'swapHigh'): Spec => ({
  belowRoot: true,
  read: (g) => showPages(g.limits[key]),
  write: (g, text, t) => {
    g.limits[key] = pagesOf(text);
    if (key !== 'max' && key !== 'high') return;
    if (g.pages > g.limits[key]) g.shrink(g.pages - g.limits[key]);
    // Whoever is in the group pays for it the next time it runs.
    if (g.pages > g.limits[key]) {
      for (const x of [...g.below()].flatMap((c) => [...c.tasks])) if (x !== t || g.isBelow(x.cgroup)) x.burdened = x.attention = true;
    }
  },
});
/** The most there ever was, or since the last write to the same open file. */
const peak = (now: 'pages' | 'swapPages', most: 'pagesPeak' | 'swapPeak'): Spec => ({
  belowRoot: true,
  read: (g, _t, file) => `${(g.peakReaders[now].has(file) ? file.peak : g[most]) * PAGE}\n`,
  write: (g, _text, _t, file) => {
    file.peak = g[now];
    g.peakReaders[now].add(file);
  },
});
const events = (which: 'memoryEvents' | 'pidEvents', local: boolean): Spec => ({
  belowRoot: true,
  read: (g) => String(local ? g[which].local : g[which].all),
  watch: (g) => (local ? g[which].local : g[which].all),
});
const pressure: Spec = { read: () => PRESSURE, write: (_g, text, t, file) => awaitPressure(t, text, file), ready: pressureReady };

function memoryStat(g: Cgroup): string {
  const { kernel } = g.tree;
  const { phys } = kernel;
  let file = 0;
  let shmem = 0;
  let dirty = 0;
  let mapped = 0;
  for (const cache of phys.caches) {
    if (![...cache.payers.keys()].some((p) => g.tree.payerOf(p).isBelow(g))) continue;
    for (const i of cache.indexes()) {
      const frame = cache.peek(i)!;
      const payer = phys.payers[frame]!;
      if (payer === 0 || !g.tree.payerOf(payer).isBelow(g)) continue;
      file++;
      if (cache.permanent) shmem++;
      if (cache.isDirty(i)) dirty++;
      if (phys.uses[frame]! > 1) mapped++;
    }
  }
  const anon = Math.max(0, g.pages - file);
  const rows: [string, number][] = [
    ['anon', anon], ['file', file], ['kernel', 0], ['kernel_stack', 0], ['pagetables', 0], ['sec_pagetables', 0], ['percpu', 0], ['sock', 0], ['vmalloc', 0],
    ['shmem', shmem], ['zswap', 0], ['zswapped', 0], ['file_mapped', mapped], ['file_dirty', dirty], ['file_writeback', 0], ['swapcached', 0], ['anon_thp', 0],
    ['file_thp', 0], ['shmem_thp', 0], ['inactive_anon', anon + shmem], ['active_anon', 0], ['inactive_file', 0], ['active_file', file - shmem], ['unevictable', 0],
    ['slab_reclaimable', 0], ['slab_unreclaimable', 0], ['slab', 0],
  ];
  const plain = ['workingset_refault_anon', 'workingset_refault_file', 'workingset_activate_anon', 'workingset_activate_file', 'workingset_restore_anon', 'workingset_restore_file', 'workingset_nodereclaim',
    'pgscan', 'pgsteal', 'pgfault', 'pgmajfault', 'pgrefill', 'pgactivate', 'pgdeactivate', 'pglazyfree', 'pglazyfreed', 'thp_fault_alloc', 'thp_collapse_alloc'];
  return rows.map(([n, v]) => `${n} ${v * PAGE}\n`).join('') + `pswpin ${g.swapIns}\npswpout ${g.swapOuts}\n` + plain.map((n) => `${n} 0\n`).join('');
}

const CORE: Record<string, Spec> = {
  'cgroup.type': {
    belowRoot: true,
    read: (g) => `${g.type}\n`,
    write: (g, text) => (text.trim() === 'threaded' ? g.makeThreaded() : fail(EINVAL)),
  },
  'cgroup.procs': {
    read: (g, t) => (g.threaded ? fail(EOPNOTSUPP) : [...g.processes()].map((p) => `${p.pid.in(t.pidRef.ns)}\n`).join('')),
    write: (g, text, t, file) => {
      const who = findThread(t, text);
      file.fs.checkMove(t, file.opener, who.cgroup, g);
      g.checkEntry();
      g.moveIn([...who.process.tasks]);
    },
  },
  'cgroup.threads': {
    read: (g, t) => [...g.tasks].filter((x) => !x.exited).map((x) => `${x.pidRef.in(t.pidRef.ns)}\n`).join(''),
    write: (g, text, t, file) => {
      const who = findThread(t, text);
      file.fs.checkMove(t, file.opener, who.cgroup, g);
      if (g.isInvalid || who.cgroup.domain !== g.domain) fail(EOPNOTSUPP);
      g.checkEntry();
      g.moveIn([who]);
    },
  },
  'cgroup.controllers': { read: (g) => listing(g.controllers) },
  'cgroup.subtree_control': { read: (g) => listing(CONTROLLERS.filter((c) => g.passes.has(c))), write: (g, text) => g.control(text) },
  'cgroup.events': {
    belowRoot: true,
    read: (g) => `populated ${g.population > 0 ? 1 : 0}\nfrozen ${g.frozen ? 1 : 0}\n`,
    watch: (g) => g.state,
  },
  'cgroup.max.descendants': { read: (g) => showMax(g.maxDescendants), write: (g, text) => void (g.maxDescendants = countOrMax(text)) },
  'cgroup.max.depth': { read: (g) => showMax(g.maxDepth), write: (g, text) => void (g.maxDepth = countOrMax(text)) },
  'cgroup.stat': {
    read: (g) => {
      const all = [...g.below()];
      const using = (c: Controller): number => all.filter((x) => x.has(c)).length;
      return `nr_descendants ${g.descendants}\n${CONTROLLERS.map((c) => `nr_subsys_${c} ${using(c)}\n`).join('')}nr_dying_descendants 0\n${CONTROLLERS.map((c) => `nr_dying_subsys_${c} 0\n`).join('')}`;
    },
  },
  'cgroup.stat.local': { belowRoot: true, read: (g) => `frozen_usec ${us(g.frozenTime)}\n` },
  'cgroup.freeze': { belowRoot: true, read: (g) => `${g.frozenHere ? 1 : 0}\n`, write: (g, text) => g.freeze(flag(text)) },
  'cgroup.kill': { belowRoot: true, mode: 0o200, write: (g, text) => (count(text) === 1 ? g.kill() : fail(ERANGE)) },
  'cgroup.pressure': { read: (g) => `${g.pressure ? 1 : 0}\n`, write: (g, text) => void (g.pressure = flag(text)) },
  'cpu.pressure': pressure,
  'io.pressure': pressure,
  'memory.pressure': pressure,
  'cpu.stat': {
    read: (g) =>
      `usage_usec ${us(g.userTime) + us(g.systemTime)}\nuser_usec ${us(g.userTime)}\nsystem_usec ${us(g.systemTime)}\nnice_usec 0\n` +
      (g.has('cpu') ? `nr_periods ${g.periods}\nnr_throttled ${g.throttledPeriods}\nthrottled_usec ${us(g.throttledTime)}\nnr_bursts ${g.bursts}\nburst_usec ${us(g.burstTime)}\n` : ''),
  },
  'cpu.stat.local': { read: (g) => (g.has('cpu') ? `throttled_usec ${us(g.throttledTime)}\n` : '') },
};
const listing = (names: readonly string[]): string => (names.length === 0 ? '' : `${names.join(' ')}\n`);

/** The nice value whose weight comes closest, and back. */
const weightOfNice = (nice: number): number => Math.max(1, Math.round((niceWeight(nice) * 100) / 1024));
function niceOfWeight(weight: number): number {
  let best = 0;
  for (let n = -20; n < 20; n++) if (Math.abs(weightOfNice(n) - weight) < Math.abs(weightOfNice(best) - weight)) best = n;
  return best;
}
/** "12.34" percent or "max". */
function percent(text: string): string {
  const s = text.trim();
  if (s === 'max') return s;
  if (!/^\d+(\.\d{1,2})?$/.test(s)) fail(EINVAL);
  return Number(s) > 100 ? fail(ERANGE) : Number(s).toFixed(2);
}

function parseDevice(t: Task, text: string): number {
  const m = /^(\d+):(\d+)$/.exec(text) ?? fail(EINVAL);
  const dev = makeDev(Number(m[1]), Number(m[2]));
  return t.kernel.devices.blockDevice(dev) ? dev : fail(ENODEV);
}
const DISK_KEYS = ['rbps', 'wbps', 'riops', 'wiops'] as const;

const CONTROLLED: Record<Controller, Record<string, Spec>> = {
  cpu: {
    'cpu.weight': {
      belowRoot: true,
      read: (g) => `${g.limits.idle ? 0 : g.limits.weight}\n`,
      write: (g, text) => {
        const n = count(text, 1, 10000);
        if (g.limits.idle) fail(EINVAL);
        g.setWeight(() => (g.limits.weight = n));
      },
    },
    'cpu.weight.nice': {
      belowRoot: true,
      read: (g) => `${niceOfWeight(g.limits.weight)}\n`,
      write: (g, text) => {
        const n = count(text, -20, 19);
        g.setWeight(() => (g.limits.weight = weightOfNice(n)));
      },
    },
    'cpu.max': {
      belowRoot: true,
      read: (g) => `${g.limits.quota === Infinity ? 'max' : us(g.limits.quota)} ${us(g.limits.period)}\n`,
      write: (g, text) => {
        const words = text.trim().split(/\s+/);
        if (words.length > 2) fail(EINVAL);
        const quota = words[0] === 'max' ? Infinity : count(words[0]!) * 1000;
        const period = words[1] === undefined ? g.limits.period : count(words[1]) * 1000;
        if (quota < 1e6 || period < 1e6 || period > 1e9) fail(EINVAL);
        g.setQuota(quota, period);
      },
    },
    'cpu.max.burst': {
      belowRoot: true,
      read: (g) => `${us(g.limits.burst)}\n`,
      write: (g, text) => {
        const n = count(text) * 1000;
        if (n > g.limits.quota) fail(EINVAL);
        g.limits.burst = n;
      },
    },
    'cpu.idle': {
      belowRoot: true,
      read: (g) => `${g.limits.idle ? 1 : 0}\n`,
      write: (g, text) => {
        const on = flag(text);
        g.setWeight(() => {
          g.limits.idle = on;
          g.limits.weight = 100;
        });
      },
    },
    'cpu.uclamp.min': { belowRoot: true, read: (g) => `${g.limits.clampMin}\n`, write: (g, text) => void (g.limits.clampMin = percent(text)) },
    'cpu.uclamp.max': { belowRoot: true, read: (g) => `${g.limits.clampMax}\n`, write: (g, text) => void (g.limits.clampMax = percent(text)) },
  },
  memory: {
    'memory.current': { belowRoot: true, read: (g) => `${g.pages * PAGE}\n` },
    'memory.peak': peak('pages', 'pagesPeak'),
    'memory.min': memoryLimit('min'),
    'memory.low': memoryLimit('low'),
    'memory.high': memoryLimit('high'),
    'memory.max': memoryLimit('max'),
    'memory.reclaim': {
      mode: 0o200,
      write: (g, text) => {
        const words = text.trim().split(/\s+/);
        const n = pagesOf(words[0] ?? '');
        let only: Kinds;
        for (const w of words.slice(1)) {
          const swappiness = /^swappiness=(\d+|max)$/.exec(w)?.[1] ?? fail(EINVAL);
          if (Number(swappiness) > 200) fail(EINVAL);
          only = swappiness === 'max' ? 'swapped' : Number(swappiness) === 0 ? 'dropped' : undefined;
        }
        if (g.shrink(n, only) < n) fail(EAGAIN);
      },
    },
    'memory.oom.group': { belowRoot: true, read: (g) => `${g.limits.oomGroup ? 1 : 0}\n`, write: (g, text) => void (g.limits.oomGroup = flag(text)) },
    'memory.events': events('memoryEvents', false),
    'memory.events.local': events('memoryEvents', true),
    'memory.stat': { read: memoryStat },
    'memory.swap.current': { belowRoot: true, read: (g) => `${g.swapPages * PAGE}\n` },
    'memory.swap.peak': peak('swapPages', 'swapPeak'),
    'memory.swap.high': memoryLimit('swapHigh'),
    'memory.swap.max': memoryLimit('swapMax'),
    'memory.swap.events': { belowRoot: true, read: (g) => String(g.swapEvents), watch: (g) => g.swapEvents },
  },
  pids: {
    'pids.max': { belowRoot: true, read: (g) => showMax(g.limits.pids), write: (g, text) => void (g.limits.pids = countOrMax(text)) },
    'pids.current': { belowRoot: true, read: (g) => `${g.population}\n` },
    'pids.peak': { belowRoot: true, read: (g) => `${g.populationPeak}\n` },
    'pids.events': events('pidEvents', false),
    'pids.events.local': events('pidEvents', true),
  },
  cpuset: {
    'cpuset.cpus': { belowRoot: true, read: (g) => `${g.limits.cpus}\n`, write: (g, text) => void (g.limits.cpus = onlyZero(text)) },
    'cpuset.cpus.effective': { read: () => '0\n' },
    'cpuset.cpus.exclusive': { belowRoot: true, read: () => '\n', write: (_g, text) => void onlyZero(text) },
    'cpuset.cpus.exclusive.effective': { belowRoot: true, read: () => '\n' },
    'cpuset.cpus.partition': {
      belowRoot: true,
      read: (g) => `${g.limits.partition === 'member' ? 'member' : `${g.limits.partition} invalid (Parent is left without CPU)`}\n`,
      write: (g, text) => {
        const s = text.trim();
        if (!['member', 'root', 'isolated'].includes(s)) fail(EINVAL);
        g.limits.partition = s;
      },
    },
    'cpuset.mems': { belowRoot: true, read: (g) => `${g.limits.mems}\n`, write: (g, text) => void (g.limits.mems = onlyZero(text)) },
    'cpuset.mems.effective': { read: () => '0\n' },
  },
  io: {
    'io.stat': {
      read: (g) => [...g.diskUse].map(([dev, u]) => `${devMajor(dev)}:${devMinor(dev)} rbytes=${u.rbytes} wbytes=${u.wbytes} rios=${u.rios} wios=${u.wios} dbytes=${u.dbytes} dios=${u.dios}\n`).join(''),
    },
    'io.max': {
      belowRoot: true,
      read: (g) => [...g.limits.disks].map(([dev, l]) => `${devMajor(dev)}:${devMinor(dev)} ${DISK_KEYS.map((k) => `${k}=${l[k] === Infinity ? 'max' : l[k]}`).join(' ')}\n`).join(''),
      write: (g, text, t) => {
        const [device, ...pairs] = text.trim().split(/\s+/);
        const dev = parseDevice(t, device ?? '');
        const next: DiskLimits = { ...(g.limits.disks.get(dev) ?? { rbps: Infinity, wbps: Infinity, riops: Infinity, wiops: Infinity }) };
        for (const p of pairs) {
          const [key, value = ''] = p.split('=') as [keyof DiskLimits, string?];
          if (!DISK_KEYS.includes(key)) fail(EINVAL);
          next[key] = countOrMax(value) || fail(ERANGE);
        }
        if (DISK_KEYS.every((k) => next[k] === Infinity)) g.limits.disks.delete(dev);
        else g.limits.disks.set(dev, next);
      },
    },
    'io.weight': {
      belowRoot: true,
      read: (g) => `default ${g.limits.ioWeight}\n`,
      write: (g, text, t) => {
        const words = text.trim().split(/\s+/);
        if (words.length === 2 && words[0] !== 'default') {
          parseDevice(t, words[0]!);
          if (words[1] !== 'default') count(words[1]!, 1, 10000);
          return;
        }
        g.limits.ioWeight = count(words.at(-1)!, 1, 10000);
      },
    },
  },
};

// ---- files and directories

class CgroupFile extends TextFile {
  readonly fs: CgroupFs;
  /** Who opened it decides what may be moved, no matter who writes later. */
  readonly opener: Cred;
  /** Since the last write to a file like memory.peak. */
  peak = 0;
  private readonly group: Cgroup;
  constructor(inode: CgroupFileInode, path: Path, flags: number) {
    const { group, spec } = inode;
    const { read, write } = spec;
    const text: TextSpec = {
      positions: POSITIONS,
      ...(read ? { read: (t: Task) => read(group, t, this) } : {}),
      ...(write ? { write: (t: Task, s: ByteString) => {
        if (group.removed) fail(ENODEV);
        if (inode.sb.nsDelegate && group === t.ns.cgroup.root && group.parent && !DELEGATED.includes(inode.name)) fail(EPERM);
        return write(group, s, t, this);
      } } : {}),
      ...(spec.ready ? { ready: spec.ready } : {}),
      ...(spec.watch ? { watch: { queue: spec.watch(group).queue, version: () => spec.watch!(group).version } } : {}),
    };
    super(inode, path, flags, text);
    this.fs = inode.sb;
    this.opener = this.fs.caller.cred;
    this.group = group;
  }
  protected override release(): void {
    for (const readers of Object.values(this.group.peakReaders)) readers.delete(this);
    super.release();
  }
  override read(task: TaskContext, buf: IoBuf, at: number): number {
    return this.group.removed ? fail(ENODEV) : super.read(task, buf, at);
  }
  override poll(): number {
    return this.group.removed ? ALWAYS_READY | POLLERR | POLLPRI : super.poll();
  }
  override pollQueues(): readonly WaitQueue[] {
    return [...super.pollQueues(), this.group.removal];
  }
  override write(task: TaskContext, buf: IoBuf, at: number): Maybe<number> {
    return buf.left === 0 ? 0 : super.write(task, buf, at);
  }
}

class CgroupFileInode extends VirtualInode {
  declare readonly sb: CgroupFs;
  readonly group: Cgroup;
  readonly name: string;
  readonly spec: Spec;
  constructor(sb: CgroupFs, group: Cgroup, name: string, spec: Spec, owner: Owner) {
    super(sb, S_IFREG | (spec.mode ?? (spec.write ? 0o644 : 0o444)));
    this.group = group;
    this.name = name;
    this.spec = spec;
    this.uid = owner.uid;
    this.gid = owner.gid;
    if (spec.watch) spec.watch(group).onChange = () => sb.kernel.files.notifier.inodeEvent(this, IN_MODIFY);
  }
  override open(_task: TaskContext, path: Path, flags: number): OpenFile {
    return new CgroupFile(this, path, flags);
  }
}

export class CgroupDir extends VirtualInode {
  declare readonly sb: CgroupFs;
  readonly group: Cgroup;
  private readonly made = new Map<string, CgroupFileInode>();
  private readonly xattrs = new Map<ByteString, Uint8Array>();

  constructor(sb: CgroupFs, group: Cgroup, owner: Owner) {
    super(sb, S_IFDIR | (group.parent ? 0o755 : 0o555), group.id);
    this.group = group;
    this.uid = owner.uid;
    this.gid = owner.gid;
    this.nlink = 2;
  }
  private *specs(): Generator<[string, Spec]> {
    const { group } = this;
    if (group.removed) return;
    const fits = ([, s]: [string, Spec]): boolean => group.parent !== null || !s.belowRoot;
    yield* Object.entries(CORE).filter(fits);
    for (const c of CONTROLLERS) if (group.parent === null || group.has(c)) yield* Object.entries(CONTROLLED[c]).filter(fits);
  }
  /** The file object stays the same, so that its owner and mode do. */
  private file(name: string, spec: Spec): CgroupFileInode {
    let f = this.made.get(name);
    if (!f) this.made.set(name, (f = new CgroupFileInode(this.sb, this.group, name, spec, this)));
    return f;
  }
  override lookup(name: ByteString): Inode | null {
    const child = this.group.children.get(name);
    if (child) return this.sb.dirOf(child, this);
    for (const [n, spec] of this.specs()) if (n === name) return this.file(n, spec);
    return null;
  }
  override iterate(cookie: number, emit: DirEmit): void {
    let at = 2;
    const all: [string, () => Inode][] = [
      ...[...this.specs()].map(([n, s]): [string, () => Inode] => [n, () => this.file(n, s)]),
      ...[...this.group.children].map(([n, g]): [string, () => Inode] => [n, () => this.sb.dirOf(g, this)]),
    ];
    for (const [name, get] of all) {
      if (at >= cookie) {
        const inode = get();
        if (!emit(name, inode.ino, dirType(inode.mode), at + 1)) return;
      }
      at++;
    }
  }
  override mkdir(name: ByteString, mode: number, owner: Owner): Inode {
    if (name.includes('\n')) fail(EINVAL);
    const dir = this.sb.dirOf(this.group.mkdir(name), owner);
    dir.mode = S_IFDIR | (mode & 0o7777);
    this.nlink++;
    return dir;
  }
  override rmdir(name: ByteString): void {
    this.group.rmdir(name);
    this.nlink--;
  }
  override getXattr(name: ByteString): Uint8Array {
    return this.xattrs.get(name) ?? super.getXattr(name);
  }
  override setXattr(name: ByteString, value: Uint8Array, flags: number): void {
    const have = this.xattrs.has(name);
    if (!/^(trusted|user|security)\./.test(name)) fail(EOPNOTSUPP);
    if (flags === 1 && have) fail(EEXIST);
    if (flags === 2 && !have) fail(ENODATA);
    if (value.length > XATTR_LIMIT) fail(EINVAL);
    this.xattrs.set(name, value.slice());
  }
  override removeXattr(name: ByteString): void {
    if (!this.xattrs.delete(name)) fail(ENODATA);
  }
  override listXattr(): ByteString[] {
    return [...this.xattrs.keys()];
  }
}

export class CgroupFs extends VirtualFs {
  override readonly polling = 'unread';
  override readonly takesXattrs = true;
  private readonly dirs = new WeakMap<Cgroup, CgroupDir>();
  private lastFile = 2 ** 32;
  constructor(type: FileSystemType, kernel: Kernel) {
    super(type, kernel, 0x63677270);
    this.root = this.dirOf(kernel.cgroups.root, { uid: 0, gid: 0 });
  }
  /** Directories have the number of their group, files come after those. */
  override nextIno(): number {
    return ++this.lastFile;
  }
  dirOf(g: Cgroup, owner: Owner): CgroupDir {
    let d = this.dirs.get(g);
    if (!d) this.dirs.set(g, (d = new CgroupDir(this, g, owner)));
    return d;
  }
  override revalidate(dir: Inode, name: ByteString, inode: Inode): boolean {
    return dir.lookup(name) === inode;
  }
  override findInode(ino: number): Inode | null {
    for (const g of this.kernel.cgroups.root.below()) if (g.id === ino) return this.dirOf(g, g.parent ? this.dirOf(g.parent, this.root) : this.root);
    return null;
  }
  get nsDelegate(): boolean {
    return this.kernel.cgroups.options.has('nsdelegate');
  }
  /** Mounted inside a cgroup namespace, the tree begins at the namespace's root. */
  override rootFor(task: TaskContext): ByteString {
    return (task as Task).ns.cgroup.root.path();
  }
  override rootSeenBy(task: TaskContext, root: Inode): ByteString | null {
    return root instanceof CgroupDir ? root.group.path((task as Task).ns.cgroup.root) : null;
  }
  /** Who may move threads from one group to another, see "Delegation Containment". */
  checkMove(t: Task, who: Cred, from: Cgroup, to: Cgroup): void {
    if (from === to) return;
    if (this.nsDelegate && !(visible(from, t) && visible(to, t))) fail(ENOENT);
    const top = this.dirOf(commonAncestor(from, to), this.root).lookup('cgroup.procs')!;
    if (!permittedFor(who, top, MAY_WRITE)) fail(EACCES);
  }
  override remount(readOnly: boolean, options: ByteString): void {
    super.remount(readOnly, options);
    this.setOptions(options, this.caller);
  }
  setOptions(text: ByteString, t: Task | null): void {
    const list = text.split(',').filter((o) => o !== '');
    for (const o of list) if (!OPTIONS.includes(o)) fail(EINVAL);
    if (t && t.ns.cgroup.root.parent) return;
    if (list.length > 0) this.kernel.cgroups.options = new Set(list);
  }
  override showOptions(): ByteString {
    return OPTIONS.filter((o) => this.kernel.cgroups.options.has(o)).map((o) => `,${o}`).join('');
  }
}

export class CgroupFsType implements FileSystemType {
  readonly name = 'cgroup2';
  readonly nodev = true;
  readonly userMountable = true;
  private readonly fs: CgroupFs;
  constructor(kernel: Kernel) {
    this.fs = new CgroupFs(this, kernel);
    kernel.cgroups.groupOf = (file) => (file.inode instanceof CgroupDir ? file.inode.group : null);
    kernel.cgroups.mayMove = (t, from, file) => {
      const { group } = file.inode as CgroupDir;
      if (!permittedFor(t.cred, this.fs.dirOf(group, this.fs.root).lookup('cgroup.procs')!, MAY_WRITE)) fail(EACCES);
      this.fs.checkMove(t, t.cred, from, group);
    };
  }
  mount(request: MountRequest): SuperBlock {
    this.fs.setOptions(request.options, request.task as Task);
    return this.fs;
  }
}
