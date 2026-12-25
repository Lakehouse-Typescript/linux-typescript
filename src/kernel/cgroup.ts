/**
 * Control groups, version 2, see cgroups(7) and the "Control Group v2" document
 * of the kernel: the tree, who is in it, and what each group may use. The files
 * are in fs/cgroupfs.ts.
 *
 * Whoever uses CPU time, memory or disks does it on behalf of its group and all
 * groups above. A group that went over a limit is dealt with just before one of
 * its threads returns to user mode, see `settle`.
 */
import type { Attachments } from './bpf/cgroup.ts';
import type { OpenFile } from '../fs/vfs.ts';
import { reclaim } from './cgroup-reclaim.ts';
import type { Kinds } from './cgroup-reclaim.ts';
import type { UserNamespace } from './cred.ts';
import { EAGAIN, EBADF, EBUSY, EINVAL, ENODEV, ENOENT, EOPNOTSUPP, fail } from './errno.ts';
import type { Kernel } from './kernel.ts';
import type { Process, Task } from './task.ts';
import type { Timer } from './services.ts';
import { Changes, WaitQueue } from './wait.ts';
import type { Blocking } from './wait.ts';

export const CONTROLLERS = ['cpuset', 'cpu', 'io', 'memory', 'pids'] as const;
export type Controller = (typeof CONTROLLERS)[number];
/** These can tell the threads of a process apart. */
const THREADED: readonly Controller[] = ['cpuset', 'cpu', 'pids'];
const isDomain = (c: Controller): boolean => !THREADED.includes(c);

/** What a nice value of 0 weighs in the scheduler, and also a group of weight 100. */
const NICE_0 = 1024;
const IDLE_WEIGHT = 3;

/** Counters that poll(2) and inotify(7) can watch. */
export class EventCounts extends Changes {
  readonly counts: Record<string, number>;
  /** Set by the file that shows them. */
  onChange: (() => void) | null = null;
  constructor(names: readonly string[]) {
    super();
    this.counts = Object.fromEntries(names.map((n) => [n, 0]));
  }
  add(name: string): void {
    this.counts[name]!++;
    this.happened();
  }
  override happened(): void {
    super.happened();
    this.onChange?.();
  }
  override toString(): string {
    return Object.entries(this.counts).map(([k, v]) => `${k} ${v}\n`).join('');
  }
}
/** Events count for the group itself and for all above it. */
export class EventPair {
  readonly all: EventCounts;
  readonly local: EventCounts;
  constructor(names: readonly string[]) {
    this.all = new EventCounts(names);
    this.local = new EventCounts(names);
  }
}

/** Bytes and number of reads, writes and discards. */
export class DiskUse {
  rbytes = 0;
  wbytes = 0;
  rios = 0;
  wios = 0;
  dbytes = 0;
  dios = 0;
  /** Nanoseconds spent on each kind of request. */
  readonly spent = { r: 0, w: 0, d: 0 };
  add(kind: 'r' | 'w' | 'd', bytes: number): void {
    this[`${kind}bytes`] += bytes;
    this[`${kind}ios`]++;
  }
  /** The 17 numbers of /proc/diskstats and /sys/block/NAME/stat. */
  get blockStat(): number[] {
    const { r, w, d } = this.spent;
    const ms = (ns: number): number => Math.ceil(ns / 1e6);
    // One request at a time, so the device was busy for as long as the requests took.
    return [this.rios, 0, this.rbytes / 512, ms(r), this.wios, 0, this.wbytes / 512, ms(w), 0, ms(r + w + d), ms(r + w + d), this.dios, 0, this.dbytes / 512, ms(d), 0, 0];
  }
}
export type DiskLimits = Record<'rbps' | 'wbps' | 'riops' | 'wiops', number>;

/** Limits that only exist while the group's parent has the controller switched on. */
class Limits {
  // cpu
  weight = 100;
  idle = false;
  quota = Infinity;
  /** Nanoseconds, like all times here. */
  period = 100e6;
  burst = 0;
  clampMin = '0.00';
  clampMax = 'max';
  // memory, in pages
  min = 0;
  low = 0;
  high = Infinity;
  max = Infinity;
  swapMax = Infinity;
  swapHigh = Infinity;
  oomGroup = false;
  // pids
  pids = Infinity;
  // cpuset
  cpus = '';
  mems = '';
  partition = 'member';
  // io
  ioWeight = 100;
  readonly disks = new Map<number, DiskLimits>();
}

export class Cgroup {
  readonly tree: CgroupTree;
  readonly parent: Cgroup | null;
  readonly name: string;
  readonly id: number;
  readonly children = new Map<string, Cgroup>();
  readonly tasks = new Set<Task>();
  /** Controllers that children get, from cgroup.subtree_control. */
  readonly passes = new Set<Controller>();
  threaded = false;
  removed = false;
  /** Woken when it is removed, for those who watch its files. */
  readonly removal = new WaitQueue();
  /** BPF programs that decide for the threads here. */
  programs: Attachments | null = null;
  /** Open sockets that were made here or below. They keep the programs of a removed group. */
  private sockets = 0;
  maxDescendants = Infinity;
  maxDepth = Infinity;
  pressure = true;
  limits = new Limits();
  /** `populated` and `frozen` */
  readonly state = new EventCounts([]);

  /** Live threads here and below. */
  population = 0;
  populationPeak = 0;
  readonly pidEvents = new EventPair(['max']);

  /** Nanoseconds of CPU time, here and below. */
  userTime = 0;
  systemTime = 0;
  /** Bandwidth limit: what was used in the current period, and when that began. */
  private spent = 0;
  private periodStart = 0;
  private refill: Timer | null = null;
  throttled = false;
  private throttledAt = 0;
  periods = 0;
  throttledPeriods = 0;
  throttledTime = 0;
  bursts = 0;
  burstTime = 0;
  /** Weight of everything that is ready to run directly in this group, and how many that are. */
  load = 0;
  active = 0;

  /** Threads that would run if the group were not frozen or out of CPU time. */
  readonly parked = new Set<Task>();
  frozenHere = false;
  private frozenAt = 0;
  private frozenBefore = 0;

  /** Frames in use, here and below. */
  pages = 0;
  pagesPeak = 0;
  /** Frames of files that it pays for itself. */
  cachedPages = 0;
  /** Pages in swap, and how many ever went there and came back. */
  swapPages = 0;
  swapPeak = 0;
  swapOuts = 0;
  swapIns = 0;
  /** Open files that started to look for a peak of their own. */
  readonly peakReaders = { pages: new Set<{ peak: number }>(), swapPages: new Set<{ peak: number }>() };
  readonly swapEvents = new EventCounts(['high', 'max', 'fail']);
  readonly memoryEvents = new EventPair(['low', 'high', 'max', 'oom', 'oom_kill', 'oom_group_kill', 'sock_throttled']);

  readonly diskUse = new Map<number, DiskUse>();
  /** Per device, the time at which the group has paid for its transfers. */
  private readonly diskDue = new Map<number, number>();

  constructor(tree: CgroupTree, parent: Cgroup | null, name: string) {
    this.tree = tree;
    this.parent = parent;
    this.name = name;
    this.id = tree.enroll(this);
  }

  // ---- shape of the tree

  *below(): Generator<Cgroup> {
    yield this;
    for (const c of this.children.values()) yield* c.below();
  }
  get depth(): number {
    return this.parent ? this.parent.depth + 1 : 0;
  }
  get descendants(): number {
    let n = -1;
    for (const _ of this.below()) n++;
    return n;
  }
  isBelow(other: Cgroup): boolean {
    for (let at: Cgroup | null = this; at; at = at.parent) if (at === other) return true;
    return false;
  }
  /** Path as seen from `root`, see cgroup_namespaces(7). */
  path(root: Cgroup = this.tree.root): string {
    if (this === root) return '/';
    if (this.isBelow(root)) {
      const names: string[] = [];
      for (let at: Cgroup = this; at !== root; at = at.parent!) names.unshift(at.name);
      return `/${names.join('/')}`;
    }
    let up = root;
    let dots = '';
    while (!this.isBelow(up)) {
      up = up.parent!;
      dots += '/..';
    }
    const rest = this.path(up);
    return rest === '/' ? dots : dots + rest;
  }

  mkdir(name: string): Cgroup {
    if (this.removed) fail(ENOENT);
    for (let at: Cgroup | null = this, depth = 1; at; at = at.parent, depth++) {
      if (at.descendants >= at.maxDescendants || depth > at.maxDepth) fail(EAGAIN);
    }
    const c = new Cgroup(this.tree, this, name);
    this.children.set(name, c);
    return c;
  }
  rmdir(name: string): void {
    const c = this.children.get(name) ?? fail(ENOENT);
    if (c.children.size > 0 || c.population > 0) fail(EBUSY);
    c.removed = true;
    c.removal.wakeAll();
    this.children.delete(name);
    c.refill?.cancel();
    // What it still pays for is the parent's business now, whose numbers include it anyway.
    this.tree.withdraw(c, this);
    c.countSockets(0);
  }
  /** A socket stays with the group it was made in, also when that is removed. */
  countSockets(change: number): void {
    for (let at: Cgroup | null = this; at; at = at.parent) {
      at.sockets += change;
      if (at.removed && at.sockets === 0) at.programs?.clear();
    }
  }

  // ---- controllers and threaded mode

  /** Controllers that limit this group. */
  get controllers(): Controller[] {
    const all = this.parent ? CONTROLLERS.filter((c) => this.parent!.passes.has(c)) : [...CONTROLLERS];
    return this.threaded ? all.filter((c) => !isDomain(c)) : all;
  }
  has(c: Controller): boolean {
    return this.parent !== null && this.parent.passes.has(c);
  }
  /** The top of a subtree in threaded mode. */
  get isThreadRoot(): boolean {
    if (this.threaded) return false;
    if ([...this.children.values()].some((c) => c.threaded)) return true;
    return this.parent !== null && this.tasks.size > 0 && [...this.passes].some((c) => !isDomain(c));
  }
  /** A plain group below a threaded one is of no use until it becomes threaded as well. */
  get isInvalid(): boolean {
    const { parent } = this;
    return !this.threaded && parent !== null && (parent.threaded || parent.isInvalid || (parent.parent !== null && parent.isThreadRoot));
  }
  get type(): string {
    return this.threaded ? 'threaded' : this.isInvalid ? 'domain invalid' : this.isThreadRoot ? 'domain threaded' : 'domain';
  }
  /** Where the resources of its processes are accounted. */
  get domain(): Cgroup {
    return this.threaded ? this.parent!.domain : this;
  }

  makeThreaded(): void {
    if (this.threaded) return;
    const parent = this.parent!;
    if (parent.isInvalid) fail(EOPNOTSUPP);
    if ([...this.passes].some(isDomain)) fail(EOPNOTSUPP);
    if ([...this.children.values()].some((c) => !c.threaded && c.population > 0)) fail(EOPNOTSUPP);
    if (!parent.threaded && parent.parent) {
      if ([...parent.passes].some(isDomain)) fail(EOPNOTSUPP);
      if ([...parent.children.values()].some((c) => c !== this && !c.threaded && c.population > 0)) fail(EOPNOTSUPP);
    }
    this.threaded = true;
  }

  /** "+cpu -memory": all or nothing. */
  control(text: string): void {
    const wanted = new Map<Controller, boolean>();
    for (const word of text.trim().split(/\s+/).filter((w) => w !== '')) {
      const name = word.slice(1) as Controller;
      if (!/^[+-]/.test(word) || !CONTROLLERS.includes(name)) fail(EINVAL);
      wanted.set(name, word[0] === '+');
    }
    const changes = [...wanted].filter(([c, on]) => this.passes.has(c) !== on);
    if (changes.length === 0) return;
    if (this.isInvalid) fail(EOPNOTSUPP);
    for (const [c, on] of changes) {
      if (on && !this.controllers.includes(c)) fail(ENOENT);
      if (!on && [...this.children.values()].some((g) => g.passes.has(c))) fail(EBUSY);
      if (!on || !isDomain(c) || this.parent === null) continue;
      // Only leaves hold processes when a resource is divided further.
      if (this.tasks.size > 0) fail(EBUSY);
      if ([...this.children.values()].some((g) => g.threaded)) fail(EOPNOTSUPP);
    }
    const { scheduler } = this.tree.kernel;
    const members = changes.some(([c]) => c === 'cpu') ? [...this.below()].flatMap((g) => [...g.tasks]).filter((t) => scheduler.uncount(t)) : [];
    for (const [c, on] of changes) {
      if (on) this.passes.add(c);
      else {
        this.passes.delete(c);
        for (const g of this.children.values()) g.forget(c);
      }
    }
    for (const t of members) scheduler.count(t);
  }
  /** Limits do not survive that the controller is switched off. */
  private forget(c: Controller): void {
    const fresh = new Limits();
    const l = this.limits;
    if (c === 'cpu') {
      Object.assign(l, { weight: fresh.weight, idle: false, quota: Infinity, period: fresh.period, burst: 0, clampMin: fresh.clampMin, clampMax: fresh.clampMax });
      this.unthrottle();
    } else if (c === 'memory') Object.assign(l, { min: 0, low: 0, high: Infinity, max: Infinity, swapMax: Infinity, swapHigh: Infinity, oomGroup: false });
    else if (c === 'pids') l.pids = Infinity;
    else if (c === 'cpuset') Object.assign(l, { cpus: '', mems: '', partition: 'member' });
    else {
      l.ioWeight = 100;
      l.disks.clear();
    }
  }

  // ---- members

  add(t: Task): void {
    this.tasks.add(t);
    t.cgroup = this;
    for (let g: Cgroup | null = this; g; g = g.parent) {
      g.populationPeak = Math.max(g.populationPeak, ++g.population);
      if (g.population === 1) g.state.happened();
    }
    if (t === this.tree.kernel.scheduler.current) this.tree.kernel.phys.payer = this.payer;
  }
  remove(t: Task): void {
    if (!this.tasks.delete(t)) return;
    for (let g: Cgroup | null = this; g; g = g.parent) if (--g.population === 0) g.state.happened();
  }
  /** May a thread, or a whole process, move here? */
  checkEntry(): void {
    if (this.removed) fail(ENODEV);
    if (this.isInvalid) fail(EOPNOTSUPP);
    if (this.parent && [...this.passes].some(isDomain)) fail(EBUSY);
  }
  moveIn(list: Iterable<Task>): void {
    const { scheduler } = this.tree.kernel;
    for (const t of list) {
      const from = t.cgroup;
      if (from === this || t.exited) continue;
      const counted = scheduler.uncount(t);
      from.remove(t);
      this.add(t);
      if (counted) scheduler.count(t);
      if (from.parked.delete(t)) scheduler.unpark(t);
      else if (this.stops(t)) scheduler.preempt = true;
    }
  }

  /** fork(2) and clone(2) ask before they make a new thread. */
  admit(): void {
    for (let g: Cgroup = this; g.parent; g = g.parent) {
      if (g.population < g.limits.pids) continue;
      g.pidEvents.local.add('max');
      for (let up: Cgroup = g; up.parent; up = up.parent) up.pidEvents.all.add('max');
      fail(EAGAIN);
    }
  }

  /** Processes with their first thread, or any thread, here. In a thread root also those from below. */
  *processes(): Generator<Process> {
    const seen = new Set<Process>();
    const groups = this.isThreadRoot ? [...this.below()].filter((g) => g === this || g.threaded) : [this];
    for (const g of groups) {
      for (const t of g.tasks) {
        if (t.exited || seen.has(t.process)) continue;
        seen.add(t.process);
        yield t.process;
      }
    }
  }
  kill(): void {
    if (this.threaded) fail(EOPNOTSUPP);
    const victims = new Set([...this.below()].flatMap((g) => [...g.tasks]).map((t) => t.process));
    for (const p of victims) this.tree.killProcess(p);
  }

  // ---- stopping everybody

  /** Frozen itself or by a group above. */
  get frozen(): boolean {
    for (let g: Cgroup | null = this; g; g = g.parent) if (g.frozenHere) return true;
    return false;
  }
  freeze(on: boolean): void {
    if (this.frozenHere === on) return;
    const before = [...this.below()].map((g) => [g, g.frozen] as const);
    this.frozenHere = on;
    const now = this.tree.kernel.now();
    for (const [g, was] of before) {
      if (g.frozen === was) continue;
      if (was) {
        g.frozenBefore += now - g.frozenAt;
        g.release();
      } else g.frozenAt = now;
      g.state.happened();
    }
    // The threads stop when they would go on next, and nothing runs in between.
    this.tree.kernel.scheduler.preempt = true;
  }
  get frozenTime(): number {
    return this.frozenBefore + (this.frozen ? this.tree.kernel.now() - this.frozenAt : 0);
  }
  /** Is this thread, which is ready, kept from running? */
  stops(t: Task): boolean {
    if (this.parent === null || t.dying) return false;
    for (let g: Cgroup | null = this; g; g = g.parent) if (g.frozenHere || g.throttled) return true;
    return false;
  }
  /** Let the threads try again. They get parked once more if there is another reason. */
  private release(): void {
    for (const t of [...this.parked]) {
      this.parked.delete(t);
      this.tree.kernel.scheduler.unpark(t);
    }
  }

  // ---- CPU time

  /** Weight among its siblings. */
  get cpuWeight(): number {
    return this.limits.idle ? IDLE_WEIGHT : (this.limits.weight * NICE_0) / 100;
  }
  setWeight(change: () => void): void {
    const before = this.cpuWeight;
    change();
    const { parent } = this;
    if (this.active > 0 && parent) parent.level.load += this.cpuWeight - before;
  }
  /** The nearest group that the cpu controller sees as one: threads of groups without it compete one level up. */
  get level(): Cgroup {
    let g: Cgroup = this;
    while (g.parent && !g.parent.passes.has('cpu')) g = g.parent;
    return g;
  }
  /** Something with this weight became ready to run, or stopped to be. */
  ready(weight: number, on: boolean): void {
    if (on) {
      this.load += weight;
      if (this.active++ > 0 || !this.parent) return;
    } else {
      this.load -= weight;
      if (--this.active > 0 || !this.parent) return;
      this.load = 0;
    }
    this.parent.level.ready(this.cpuWeight, on);
  }
  /** Part of what one thread directly in this group would get, that the group's competition leaves it. */
  get share(): number {
    let part = 1;
    for (let g = this.level; g.parent; g = g.parent.level) if (g.load > 0) part *= g.cpuWeight / g.load;
    return part;
  }

  /** One of its threads used the CPU. */
  spend(ns: number, user: boolean): void {
    for (let g: Cgroup | null = this; g; g = g.parent) {
      if (user) g.userTime += ns;
      else g.systemTime += ns;
      if (g.limits.quota !== Infinity) g.consume(ns);
    }
  }
  setQuota(quota: number, period: number): void {
    this.limits.quota = quota;
    this.limits.period = period;
    this.spent = 0;
    this.periodStart = this.tree.kernel.now();
    this.unthrottle();
  }
  private consume(ns: number): void {
    const { quota, period, burst } = this.limits;
    const now = this.tree.kernel.now();
    if (now >= this.periodStart + period) this.nextPeriod(now);
    this.spent += ns;
    if (this.throttled || this.spent < quota + burst) return;
    this.throttled = true;
    this.throttledAt = now;
    this.throttledPeriods++;
    this.tree.kernel.scheduler.preempt = true;
    this.planRefill();
  }
  private nextPeriod(now: number): void {
    const { quota, period, burst } = this.limits;
    const passed = Math.floor((now - this.periodStart) / period);
    this.periods++;
    if (burst > 0 && this.spent > quota) {
      this.bursts++;
      this.burstTime += Math.min(this.spent - quota, burst);
    }
    // More than allowed is paid back, less is only saved up to the burst.
    this.spent = Math.max(-burst, this.spent - passed * quota);
    if (burst === 0) this.spent = Math.max(0, this.spent);
    this.periodStart += passed * period;
  }
  private planRefill(): void {
    this.refill?.cancel();
    this.refill = this.tree.kernel.clock.add(this.periodStart + this.limits.period, () => {
      this.refill = null;
      this.nextPeriod(this.tree.kernel.now());
      if (this.spent >= this.limits.quota) this.planRefill();
      else this.unthrottle();
    });
  }
  private unthrottle(): void {
    this.refill?.cancel();
    this.refill = null;
    if (!this.throttled) return;
    this.throttled = false;
    this.throttledTime += this.tree.kernel.now() - this.throttledAt;
    for (const g of this.below()) g.release();
  }

  // ---- memory

  /** Number that the frames it pays for are marked with. */
  get payer(): number {
    return this.parent ? this.id : 0;
  }
  /** One frame more or less. */
  chargePage(n: number): void {
    let over = false;
    for (let g: Cgroup | null = this; g; g = g.parent) {
      g.pages += n;
      if (n < 0) continue;
      if (g.pages > g.pagesPeak) g.pagesPeak = g.pages;
      for (const r of g.peakReaders.pages) r.peak = Math.max(r.peak, g.pages);
      if (g.pages > g.limits.max || g.pages > g.limits.high) over = true;
    }
    if (over) this.tree.burden();
  }
  /** One page in swap more or less. */
  chargeSwap(n: number): void {
    let over = false;
    for (let g: Cgroup | null = this; g; g = g.parent) {
      g.swapPages += n;
      if (n < 0) continue;
      g.swapOuts += n;
      if (g.swapPages > g.swapPeak) g.swapPeak = g.swapPages;
      for (const r of g.peakReaders.swapPages) r.peak = Math.max(r.peak, g.swapPages);
      if (g.swapPages > g.limits.swapHigh) over = true;
    }
    if (over) this.tree.burden();
  }
  /** The group whose memory.swap.max leaves no room for one more page. */
  private get swapFull(): Cgroup | null {
    for (let g: Cgroup | null = this; g; g = g.parent) if (g.swapPages >= g.limits.swapMax) return g;
    return null;
  }
  get hasSwap(): boolean {
    return this.tree.kernel.phys.swap.open && !this.swapFull;
  }
  /** Whether one more page may go to swap. */
  mayStore(): boolean {
    const full = this.swapFull;
    full?.swapEvents.add('max');
    full?.swapEvents.add('fail');
    return !full;
  }
  memoryEvent(name: string): void {
    this.memoryEvents.local.add(name);
    for (let g: Cgroup = this; g.parent; g = g.parent) g.memoryEvents.all.add(name);
  }
  /** Give memory back. Returns the number of frames. */
  shrink(pages: number, only?: Kinds): number {
    return reclaim(this, pages, only);
  }
  /** Over memory.max: make room, or end a process. */
  private *enforceMax(t: Task): Blocking<void> {
    const { kernel } = this.tree;
    for (let round = 0; this.pages > this.limits.max && !t.dying; round++) {
      if (round === 0) this.memoryEvent('max');
      const excess = this.pages - this.limits.max;
      // A little extra, so that this does not come up again with the next page.
      if (this.shrink(excess + Math.min(64, this.limits.max >>> 4)) >= excess) return;
      const members = new Set([...this.below()].flatMap((g) => [...g.tasks]).map((x) => x.process));
      if ([...members].some((p) => p.leader.dying)) {
        // Someone is on the way out already.
        if (round > 200) return;
        yield* t.sleep([], { uninterruptible: true, deadline: kernel.now() + 2e6 });
        continue;
      }
      this.memoryEvent('oom');
      const victim = kernel.processes.pickVictim([...members]);
      if (!victim) return;
      let whole: Cgroup | null = null;
      for (let g: Cgroup = victim.leader.cgroup; g.parent && g.isBelow(this); g = g.parent) if (g.limits.oomGroup) whole = g;
      kernel.log(3, `Memory cgroup out of memory: Killed process ${victim.pid.global} (${victim.leader.comm}) in ${this.path()}`);
      if (whole) {
        whole.memoryEvent('oom_group_kill');
        for (const p of new Set([...whole.below()].flatMap((g) => [...g.tasks]).map((x) => x.process))) if (p.oomScoreAdj !== -1000) this.tree.killProcess(p, true);
      } else this.tree.killProcess(victim, true);
    }
  }

  // ---- disks

  private limited(dev: number, kind: 'rbps' | 'wbps' | 'riops' | 'wiops'): number {
    return this.limits.disks.get(dev)?.[kind] ?? Infinity;
  }
  transfer(dev: number, kind: 'r' | 'w' | 'd', bytes: number): void {
    const now = this.tree.kernel.now();
    for (let g: Cgroup | null = this; g; g = g.parent) {
      let use = g.diskUse.get(dev);
      if (!use) g.diskUse.set(dev, (use = new DiskUse()));
      use.add(kind, bytes);
      if (kind === 'd' || g.limits.disks.size === 0) continue;
      const cost = Math.max(bytes / g.limited(dev, `${kind}bps`), 1 / g.limited(dev, `${kind}iops`)) * 1e9;
      if (cost === 0) continue;
      g.diskDue.set(dev, Math.max(g.diskDue.get(dev) ?? 0, now) + cost);
      this.tree.burden();
    }
  }

  /** The further a group is above its limit, the longer everybody in it has to wait. */
  private *wait(t: Task, pages: number, limit: number): Blocking<void> {
    const left = pages - limit;
    if (left > 0) yield* t.sleep([], { deadline: this.tree.kernel.now() + Math.min(2e9, 1e6 + (left / Math.max(1, limit)) * 2e9) });
  }
  /** Bring the groups of `t` back within their limits. The thread waits meanwhile. */
  *settle(t: Task): Blocking<void> {
    const { kernel } = this.tree;
    for (let g: Cgroup = this; g.parent; g = g.parent) {
      if (g.pages > g.limits.max) yield* g.enforceMax(t);
      if (g.pages > g.limits.high) {
        g.memoryEvent('high');
        g.shrink(g.pages - g.limits.high + 32);
        yield* g.wait(t, g.pages, g.limits.high);
      }
      if (g.swapPages > g.limits.swapHigh) {
        g.swapEvents.add('high');
        yield* g.wait(t, g.swapPages, g.limits.swapHigh);
      }
      for (const due of g.diskDue.values()) {
        // Short bursts are fine.
        if (due - kernel.now() > 10e6) yield* t.sleep([], { deadline: due });
      }
    }
  }
}

export class CgroupTree {
  readonly kernel: Kernel;
  /** Groups by number. Frames of a removed group are found under its parent. */
  private readonly numbered: Cgroup[] = [];
  readonly root: Cgroup;
  readonly controllers = CONTROLLERS;
  /** Mount options, which count for the whole system. */
  options = new Set<string>();

  constructor(kernel: Kernel) {
    this.kernel = kernel;
    this.root = new Cgroup(this, null, '');
    kernel.phys.onCharge = (payer, n) => this.numbered[payer]!.chargePage(n);
    kernel.phys.onCached = (payer, n) => void (this.numbered[payer]!.cachedPages += n);
    kernel.phys.swap.accounts = {
      admit: (payer) => this.numbered[payer]!.mayStore(),
      refused: (payer) => this.numbered[payer]!.swapEvents.add('fail'),
      charge: (payer, n) => this.numbered[payer]!.chargeSwap(n),
      returned: (payer) => {
        for (let g: Cgroup | null = this.numbered[payer]!; g; g = g.parent) g.swapIns++;
      },
    };
  }
  /** Groups that exist. */
  get count(): number {
    return this.root.descendants + 1;
  }
  enroll(g: Cgroup): number {
    // Number 1 is the root, 0 means nobody.
    if (this.numbered.length === 0) this.numbered.push(g);
    return this.numbered.push(g) - 1;
  }
  withdraw(g: Cgroup, heir: Cgroup): void {
    this.numbered.forEach((x, i) => {
      if (x === g) this.numbered[i] = heir;
    });
    heir.cachedPages += g.cachedPages;
  }
  payerOf(id: number): Cgroup {
    return this.numbered[id]!;
  }
  /** What stat(2) shows for the directory of the group that pays. */
  inodeOf(payer: number): number {
    return payer === 0 ? 0 : this.numbered[payer]!.id;
  }
  /** The thread that runs now has to call `settle` before it goes on. */
  burden(): void {
    const t = this.kernel.scheduler.current;
    if (!t || t.burdened) return;
    t.burdened = t.attention = true;
    this.kernel.interruptUser();
  }
  killProcess(p: Process, outOfMemory = false): void {
    if (p.zombie || p.exiting) return;
    if (outOfMemory) p.leader.cgroup.memoryEvent('oom_kill');
    this.kernel.signals.killNow(p);
  }

  /** Finds the group behind an open directory of the cgroup filesystem. */
  groupOf: (file: OpenFile) => Cgroup | null = () => null;
  /** Checks that `t` may move threads there, see "Delegation Containment". */
  mayMove: (t: Task, from: Cgroup, file: OpenFile) => void = () => {};
  /** clone3(CLONE_INTO_CGROUP) */
  target(t: Task, file: OpenFile): Cgroup {
    const g = this.groupOf(file) ?? fail(EBADF);
    this.mayMove(t, t.cgroup, file);
    g.checkEntry();
    return g;
  }
}

/** See cgroup_namespaces(7). */
export class CgroupNamespace {
  readonly inum: number;
  readonly userns: UserNamespace;
  readonly root: Cgroup;
  constructor(inum: number, userns: UserNamespace, root: Cgroup) {
    this.inum = inum;
    this.userns = userns;
    this.root = root;
  }
}
