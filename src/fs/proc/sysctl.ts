/** /proc/sys, see proc(5) and the documentation of the sysctl directories. */
import { CAP_CHECKPOINT_RESTORE, CAP_NET_ADMIN, CAP_SYS_ADMIN } from '../../kernel/cred.ts';
import { EACCES, EINVAL, EPERM, fail } from '../../kernel/errno.ts';
import type { Settings } from '../../kernel/settings.ts';
import { releaseFor, VERSION } from '../../kernel/sys/system.ts';
import type { Task } from '../../kernel/task.ts';
import { POLLIN, POLLRDNORM } from '../../kernel/wait.ts';
import type { Maybe } from '../../kernel/wait.ts';
import { fromBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { NetNamespace } from '../../net/namespace.ts';
import { netSysctls } from '../../net/sysctl.ts';
import type { NetSysctl } from '../../net/sysctl.ts';
import { dirType } from '../vfs.ts';
import type { DirEmit, Inode } from '../vfs.ts';
import { ALWAYS_READY, beforeZero, FIXED_MODE, FIXED_OWNER, parseNumber, takeNumbers, TextInode, VirtualDir } from '../virtual.ts';
import type { TextSpec } from '../virtual.ts';
import type { ProcFs } from './index.ts';

export interface Sysctl extends TextSpec {
  mode?: number;
  /** Words, even when they look like a number. */
  words?: boolean;
}

const NUMBERS = /^-?\d+(\s+-?\d+)*\s*$/;

/** Numbers count only at the start of the file. Words continue the old ones, unless that would leave a gap. */
function strict(spec: Sysctl, settings: Settings): Sysctl {
  const { read, write } = spec;
  if (!read || !write) return spec;
  return {
    ...spec,
    write: (t, text, at, file) => {
      if (text === '') return;
      if (at === 0 || settings.sysctlWritesStrict < 1) return write(t, text, at, file);
      const made = read(t);
      const old = (typeof made === 'string' ? made : fromBytes(made)).replace(/\n$/, '');
      if ((!spec.words && NUMBERS.test(old)) || at > old.length) return;
      return write(t, old.slice(0, at) + text, 0, file);
    },
  };
}

type NumberField<T> = { [K in keyof T]: T[K] extends number ? K : never }[keyof T];

/** At least one number. */
function some(text: string, most: number): { values: bigint[]; used: number } {
  const taken = takeNumbers(text, most);
  return taken.error || taken.values.length === 0 ? fail(EINVAL) : taken;
}
/** The first line of what was written. */
const line = (text: string): string => beforeZero(text).replace(/\n.*$/s, '');

/** One number that somebody keeps. */
function number(get: (t: Task) => number, set: ((v: number, t: Task) => void) | null, min = 0, max = 0x7fffffff): Sysctl {
  return {
    read: (t) => `${get(t)}\n`,
    write: set
      ? (t, text) => {
          const { values, used } = some(text, 1);
          const n = Number(values[0]);
          if (n < min || n > max) fail(EINVAL);
          set(n, t);
          return used;
        }
      : undefined,
    mode: set ? 0o644 : 0o444,
  };
}
/** One number of up to 64 bits. */
const large = (get: (t: Task) => bigint, set: (v: bigint, t: Task) => void, bits: 63 | 64): Sysctl => ({
  read: (t) => `${get(t)}\n`,
  write: (t, text) => {
    const { values, used } = some(text, 1);
    if (values[0]! < 0n || values[0]! >> BigInt(bits)) fail(EINVAL);
    set(values[0]!, t);
    return used;
  },
});
const fixed = (value: string | number): Sysctl => ({ read: () => `${value}\n`, mode: 0o444 });
/** Kept for programs that look at it. Changes nothing here. */
function kept(initial: string | number): Sysctl {
  let value = String(initial);
  const numeric = NUMBERS.test(value);
  return {
    words: !numeric,
    read: () => `${value}\n`,
    write: (_t, text) => {
      if (!numeric) return void (value = line(text));
      const old = value.split('\t');
      const { values, used } = some(text, old.length);
      value = old.map((v, i) => values[i] ?? v).join('\t');
      return used;
    },
  };
}
const list = (get: (t: Task) => number[], set: (v: number[], t: Task) => void): Sysctl => ({
  read: (t) => `${get(t).join('\t')}\n`,
  write: (t, text) => {
    const next = [...get(t)];
    // Those before a mistake count.
    const { values, used, error } = takeNumbers(text, next.length);
    values.forEach((v, i) => (next[i] = Number(v)));
    if (values.length > 0) set(next, t);
    return error || values.length === 0 ? fail(EINVAL) : used;
  },
});
const admin = (t: Task): void => {
  if (!t.capable(CAP_SYS_ADMIN)) fail(EPERM);
};

const SECCOMP_ACTIONS = 'kill_process kill_thread trap errno user_notif trace log allow';

function uuid(bytes: Uint8Array): string {
  const b = Uint8Array.from(bytes);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('').replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');
}

function table(fs: ProcFs): Record<string, Sysctl> {
  const { kernel } = fs;
  const s = kernel.settings;
  const { pipes } = kernel.filesystems;
  const setting = (name: NumberField<Settings>, min = 0, max = 0x7fffffff): Sysctl => number(() => s[name], (v) => void (s[name] = v), min, max);
  const flag = (name: 'protectedSymlinks' | 'protectedHardlinks'): Sysctl => number(() => (s[name] ? 1 : 0), (v) => void (s[name] = v !== 0), 0, 1);
  /** For the few that only a privileged process may tighten or loosen. */
  const guarded = (inner: Sysctl): Sysctl => ({ ...inner, write: (t, text, at, file) => (admin(t), inner.write!(t, text, at, file)) });
  const uts = (name: 'hostname' | 'domainname'): Sysctl => ({
    words: true,
    read: (t) => `${t.ns.uts[name]}\n`,
    write: (t, text) => {
      if (!t.capable(CAP_SYS_ADMIN, t.ns.uts.userns)) fail(EPERM);
      t.ns.uts[name] = line(text).slice(0, 64);
      kernel.renamed[name].happened();
    },
    watch: { queue: kernel.renamed[name].queue, version: () => kernel.renamed[name].version },
    ready: (_file, changed) => (changed ? POLLIN | POLLRDNORM : ALWAYS_READY),
  });
  const ipc = (name: 'shmMni' | 'shmRmidForced' | 'msgMax' | 'msgMnb' | 'msgMni' | 'mqQueuesMax' | 'mqMsgMax' | 'mqMsgSizeMax' | 'mqMsgDefault' | 'mqMsgSizeDefault', min = 0, max = 0x7fffffff): Sysctl =>
    number((t) => t.ns.ipc[name], (v, t) => void (t.ns.ipc[name] = v), min, max);
  const nextId = (table: 'msgs' | 'sems' | 'shm'): Sysctl => number((t) => t.ns.ipc[table].next, (v, t) => void (t.ns.ipc[table].next = v), 0);
  const bootId = uuid(kernel.random(16));
  let logged = SECCOMP_ACTIONS.replace(' allow', '');

  const out: Record<string, Sysctl> = {
    'kernel/acct': list(() => s.acct, (v) => void (s.acct = v)),
    'kernel/arch': fixed('riscv64'),
    'kernel/cap_last_cap': fixed(40),
    'kernel/cad_pid': { ...kept(1), mode: 0o600 },
    'kernel/core_modes': fixed('file\npipe'),
    'kernel/core_pattern': { words: true, read: () => `${s.corePattern}\n`, write: (_t, v) => void (s.corePattern = line(v).slice(0, 127)) },
    'kernel/core_pipe_limit': setting('corePipeLimit', 0, 0x7fffffff),
    'kernel/core_uses_pid': setting('coreUsesPid', 0, 1),
    'kernel/ctrl-alt-del': kept(0),
    'kernel/dmesg_restrict': guarded(setting('dmesgRestrict', 0, 1)),
    'kernel/domainname': uts('domainname'),
    'kernel/hostname': uts('hostname'),
    'kernel/hung_task_timeout_secs': kept(120),
    'kernel/io_uring_disabled': setting('ioUringDisabled', 0, 2),
    'kernel/io_uring_group': setting('ioUringGroup', -1, 0x7fffffff),
    'kernel/keys/gc_delay': setting('keysGcDelay'),
    'kernel/keys/maxbytes': setting('keysMaxBytes'),
    'kernel/keys/maxkeys': setting('keysMax'),
    'kernel/keys/persistent_keyring_expiry': setting('keysPersistentExpiry'),
    'kernel/keys/root_maxbytes': setting('keysRootMaxBytes'),
    'kernel/keys/root_maxkeys': setting('keysRootMax'),
    'kernel/kptr_restrict': guarded(setting('kptrRestrict', 0, 2)),
    'kernel/msgmax': ipc('msgMax'),
    'kernel/msgmnb': ipc('msgMnb'),
    'kernel/msgmni': ipc('msgMni', 0, 32768),
    'kernel/msg_next_id': nextId('msgs'),
    'kernel/ngroups_max': fixed(65536),
    'kernel/ns_last_pid': {
      read: (t) => `${t.pidRef.ns.last}\n`,
      write: (t, v) => {
        const { ns } = t.pidRef;
        if (!t.capable(CAP_SYS_ADMIN, ns.userns) && !t.capable(CAP_CHECKPOINT_RESTORE, ns.userns)) fail(EPERM);
        ns.last = parseNumber(v, { min: 0, max: ns.max });
      },
      mode: 0o666,
    },
    'kernel/numa_balancing': kept(0),
    'kernel/osrelease': { read: (t) => `${releaseFor(t)}\n`, mode: 0o444 },
    'kernel/ostype': fixed('Linux'),
    'kernel/overflowgid': kept(65534),
    'kernel/overflowuid': kept(65534),
    'kernel/panic': setting('panic', -0x80000000),
    'kernel/panic_on_oops': setting('panicOnOops', 0, 1),
    'kernel/panic_on_warn': kept(0),
    'kernel/perf_event_max_sample_rate': kept(100000),
    'kernel/perf_event_mlock_kb': kept(516),
    'kernel/perf_event_paranoid': setting('perfEventParanoid', -1, 4),
    'kernel/pid_max': number((t) => t.pidRef.ns.max, (v, t) => void (t.pidRef.ns.max = v), 301, 4194304),
    'kernel/poweroff_cmd': kept('/sbin/poweroff'),
    'kernel/print-fatal-signals': kept(0),
    'kernel/printk': list(() => s.printk, (v, t) => (admin(t), void (s.printk = v))),
    'kernel/printk_delay': kept(0),
    'kernel/printk_devkmsg': kept('ratelimit'),
    'kernel/printk_ratelimit': kept(5),
    'kernel/printk_ratelimit_burst': kept(10),
    'kernel/pty/max': number(() => kernel.devices.ptyLimit, (v) => void (kernel.devices.ptyLimit = v)),
    'kernel/pty/nr': number(() => kernel.devices.ptyCount, null),
    'kernel/pty/reserve': kept(1024),
    'kernel/random/boot_id': fixed(bootId),
    'kernel/random/entropy_avail': fixed(256),
    'kernel/random/poolsize': fixed(256),
    'kernel/random/urandom_min_reseed_secs': kept(60),
    'kernel/random/uuid': { read: () => `${uuid(kernel.random(16))}\n`, mode: 0o444 },
    'kernel/random/write_wakeup_threshold': kept(256),
    'kernel/randomize_va_space': setting('randomizeVaSpace', 0, 2),
    'kernel/sched_autogroup_enabled': kept(0),
    'kernel/sched_cfs_bandwidth_slice_us': kept(5000),
    'kernel/sched_child_runs_first': kept(0),
    'kernel/sched_deadline_period_max_us': kept(4194304),
    'kernel/sched_deadline_period_min_us': kept(100),
    'kernel/sched_rr_timeslice_ms': number(() => s.schedRrTimeslice, (v) => void (s.schedRrTimeslice = v <= 0 ? 100 : v), -0x80000000),
    'kernel/sched_rt_period_us': number(() => s.schedRtPeriod, (v) => (v < s.schedRtRuntime ? fail(EINVAL) : void (s.schedRtPeriod = v)), 1),
    'kernel/sched_rt_runtime_us': number(() => s.schedRtRuntime, (v) => (v > s.schedRtPeriod ? fail(EINVAL) : void (s.schedRtRuntime = v)), -1),
    'kernel/seccomp/actions_avail': fixed(SECCOMP_ACTIONS),
    'kernel/seccomp/actions_logged': {
      read: () => `${logged}\n`,
      write: (t, v) => {
        admin(t);
        const words = v.trim().split(/\s+/).filter((w) => w !== '');
        if (words.some((w) => w === 'allow' || !SECCOMP_ACTIONS.split(' ').includes(w))) fail(EINVAL);
        logged = SECCOMP_ACTIONS.split(' ').filter((w) => words.includes(w)).join(' ');
      },
    },
    'kernel/sem': list((t) => t.ns.ipc.sem, (v, t) => void (v[3]! > 32768 ? fail(EINVAL) : (t.ns.ipc.sem = v))),
    'kernel/sem_next_id': nextId('sems'),
    'kernel/shm_next_id': nextId('shm'),
    'kernel/shm_rmid_forced': ipc('shmRmidForced', 0, 1),
    'kernel/shmall': large((t) => t.ns.ipc.shmAll, (v, t) => void (t.ns.ipc.shmAll = v), 64),
    'kernel/shmmax': large((t) => t.ns.ipc.shmMax, (v, t) => void (t.ns.ipc.shmMax = v), 64),
    'kernel/shmmni': ipc('shmMni', 0, 32768),
    'kernel/softlockup_panic': kept(0),
    'kernel/sysctl_writes_strict': setting('sysctlWritesStrict', -1, 1),
    'kernel/sysrq': kept(1),
    'kernel/tainted': kept(0),
    'kernel/threads-max': setting('threadsMax', 20, 2 ** 29),
    'kernel/timer_migration': kept(1),
    'kernel/unprivileged_bpf_disabled': {
      read: () => `${s.unprivilegedBpfDisabled}\n`,
      write: (t, v) => {
        admin(t);
        const n = Number(v.trim());
        if (![0, 1, 2].includes(n)) fail(EINVAL);
        if (s.unprivilegedBpfDisabled === 1 && n !== 1) fail(EPERM);
        s.unprivilegedBpfDisabled = n;
      },
    },
    'kernel/unprivileged_userns_clone': setting('unprivilegedUsernsClone', 0, 1),
    'kernel/version': fixed(VERSION),
    'kernel/yama/ptrace_scope': guarded(number(() => s.ptraceScope, (v) => void (s.ptraceScope === 3 && v !== 3 ? fail(EINVAL) : (s.ptraceScope = v)), 0, 3)),

    'fs/aio-max-nr': setting('aioMaxNr'),
    'fs/aio-nr': number(() => kernel.filesystems.aioCount, null),
    'fs/dentry-state': fixed('0\t0\t45\t0\t0\t0'),
    'fs/dir-notify-enable': kept(1),
    'fs/epoll/max_user_watches': kept(Math.floor((kernel.phys.total * 4096) / 25 / 160)),
    'fs/file-max': large(() => s.fileMax, (v) => void (s.fileMax = v), 63),
    'fs/file-nr': { read: () => `${kernel.filesystems.openFiles}\t0\t${s.fileMax}\n`, mode: 0o444 },
    'fs/inode-nr': fixed('0\t0'),
    'fs/inode-state': fixed('0\t0\t0\t0\t0\t0\t0'),
    'fs/fanotify/max_queued_events': setting('fanotifyQueuedEvents'),
    'fs/fanotify/max_user_groups': setting('fanotifyUserGroups'),
    'fs/fanotify/max_user_marks': setting('fanotifyUserMarks'),
    'fs/inotify/max_queued_events': setting('maxQueuedEvents'),
    'fs/inotify/max_user_instances': setting('maxUserInstances'),
    'fs/inotify/max_user_watches': setting('maxUserWatches'),
    'fs/lease-break-time': setting('leaseBreakTime'),
    'fs/leases-enable': kept(1),
    'fs/mount-max': number((t) => t.ns.mount.limit, (v, t) => void (t.ns.mount.limit = v), 1),
    'fs/mqueue/msg_default': ipc('mqMsgDefault', 1, 65536),
    'fs/mqueue/msg_max': ipc('mqMsgMax', 1, 65536),
    'fs/mqueue/msgsize_default': ipc('mqMsgSizeDefault', 128, 16777216),
    'fs/mqueue/msgsize_max': ipc('mqMsgSizeMax', 128, 16777216),
    'fs/mqueue/queues_max': ipc('mqQueuesMax'),
    'fs/nr_open': setting('nrOpen', 64, 1073741816),
    'fs/overflowgid': kept(65534),
    'fs/overflowuid': kept(65534),
    'fs/pipe-max-size': {
      read: () => `${pipes.maxSize}\n`,
      write: (_t, v) => void (pipes.maxSize = Math.max(4096, 2 ** Math.ceil(Math.log2(parseNumber(v, { min: 1, max: 2 ** 31 }))))),
    },
    'fs/pipe-user-pages-hard': number(() => pipes.hard, (v) => void (pipes.hard = v)),
    'fs/pipe-user-pages-soft': number(() => pipes.soft, (v) => void (pipes.soft = v)),
    'fs/protected_fifos': setting('protectedFifos', 0, 2),
    'fs/protected_hardlinks': flag('protectedHardlinks'),
    'fs/protected_regular': setting('protectedRegular', 0, 2),
    'fs/protected_symlinks': flag('protectedSymlinks'),
    'fs/suid_dumpable': setting('suidDumpable', 0, 2),

    'user/max_user_namespaces': setting('maxUserNamespaces'),

    'vm/admin_reserve_kbytes': kept(8192),
    'vm/compact_memory': { write: (_t, v) => void parseNumber(v, { min: 1, max: 1 }), mode: 0o200 },
    'vm/dirty_background_bytes': kept(0),
    'vm/dirty_background_ratio': kept(10),
    'vm/dirty_bytes': kept(0),
    'vm/dirty_expire_centisecs': setting('dirtyExpireCentisecs'),
    'vm/dirty_ratio': kept(20),
    'vm/dirty_writeback_centisecs': setting('dirtyWritebackCentisecs'),
    'vm/drop_caches': {
      write: (_t, v) => {
        const what = parseNumber(v, { min: 1, max: 4 });
        if (what & 3) kernel.filesystems.dropCaches((what & 1) !== 0, (what & 2) !== 0);
      },
      mode: 0o200,
    },
    'vm/laptop_mode': kept(0),
    'vm/legacy_va_layout': kept(0),
    'vm/max_map_count': setting('maxMapCount'),
    'vm/memfd_noexec': number((t) => t.pidRef.ns.memfdNoexec, (v, t) => void (v < t.pidRef.ns.memfdNoexec ? fail(EINVAL) : (t.pidRef.ns.memfdNoexec = v)), 0, 2),
    'vm/min_free_kbytes': kept(4096),
    'vm/mmap_min_addr': guarded(setting('mmapMinAddr')),
    'vm/mmap_rnd_bits': { ...kept(18), mode: 0o600 },
    'vm/nr_hugepages': fixed(0),
    'vm/nr_overcommit_hugepages': fixed(0),
    'vm/oom_dump_tasks': kept(1),
    'vm/oom_kill_allocating_task': kept(0),
    'vm/overcommit_kbytes': number(() => s.overcommitKbytes, (v) => void ((s.overcommitKbytes = v), v > 0 && (s.overcommitRatio = 0))),
    'vm/overcommit_memory': setting('overcommitMemory', 0, 2),
    'vm/overcommit_ratio': number(() => s.overcommitRatio, (v) => void ((s.overcommitRatio = v), (s.overcommitKbytes = 0))),
    'vm/page-cluster': kept(3),
    'vm/panic_on_oom': kept(0),
    'vm/stat_interval': kept(1),
    'vm/swappiness': setting('swappiness', 0, 200),
    'vm/unprivileged_userfaultfd': setting('unprivilegedUserfaultfd', 0, 1),
    'vm/user_reserve_kbytes': kept(Math.min(131072, Math.floor((kernel.phys.total * 4) / 32))),
    'vm/vfs_cache_pressure': kept(100),
    'vm/zone_reclaim_mode': kept(0),
  };
  for (const kind of ['cgroup', 'ipc', 'mnt', 'net', 'pid', 'time', 'uts']) out[`user/max_${kind}_namespaces`] = kept(kernel.settings.maxUserNamespaces);
  out['user/max_fanotify_groups'] = setting('fanotifyUserGroups');
  out['user/max_fanotify_marks'] = setting('fanotifyUserMarks');
  out['user/max_inotify_instances'] = setting('maxUserInstances');
  out['user/max_inotify_watches'] = setting('maxUserWatches');
  return out;
}

/** Only the owner bits count for the root user of the machine: these files know no other privileges. */
class SysctlInode extends TextInode {
  constructor(fs: ProcFs, mode: number, spec: Sysctl) {
    super(fs, mode, { ...strict(spec, fs.kernel.settings), positions: Infinity });
    this.fixed = FIXED_MODE | FIXED_OWNER;
  }
  override permission(task: unknown, mask: number): boolean | null {
    const { cred } = task as Task;
    if (cred.fsuid === this.uid) return (((this.mode >>> 6) & 7) & mask) === mask ? true : fail(EACCES);
    return null;
  }
}

/** Those of the network belong to the root user of the network namespace. */
class NetSysctlInode extends TextInode {
  private readonly ns: NetNamespace;
  constructor(fs: ProcFs, ns: NetNamespace, s: NetSysctl) {
    super(fs, s.mode ?? (s.set ? 0o644 : 0o444), { ...strict({ read: () => `${s.get()}\n`, write: s.set ? (_t, text): Maybe<void | number> => s.set!(text) : undefined }, fs.kernel.settings), positions: Infinity });
    this.ns = ns;
    this.fixed = FIXED_MODE | FIXED_OWNER;
  }
  override permission(task: unknown, mask: number): boolean | null {
    if (!(task as Task).cred.capable(CAP_NET_ADMIN, this.ns.owner)) return null;
    return (((this.mode >>> 6) & 7) & mask) === mask;
  }
}

/** /proc/sys/net shows the namespace of whoever looks. */
export class NetSysctlDir extends VirtualDir {
  private readonly fs: ProcFs;
  private readonly prefix: string;
  constructor(fs: ProcFs, prefix: string) {
    super(fs, 0o555);
    this.fs = fs;
    this.prefix = prefix;
    this.fixed = FIXED_MODE | FIXED_OWNER;
  }
  private get view(): NetView {
    return this.fs.netView(this.fs.caller.ns.net);
  }
  override lookup(name: ByteString): Inode | null {
    return this.view.at(`${this.prefix}${name}`);
  }
  override iterate(cookie: number, emit: DirEmit): void {
    const names = this.view.names(this.prefix);
    for (let i = Math.max(0, cookie - 2); i < names.length; i++) {
      const inode = this.lookup(names[i]!);
      if (inode && !emit(names[i]!, inode.ino, dirType(inode.mode), i + 3)) return;
    }
  }
}
/** The settings of one network namespace as inodes. */
export class NetView {
  private readonly fs: ProcFs;
  private readonly ns: NetNamespace;
  private readonly made = new Map<string, { file: NetSysctl | undefined; inode: Inode }>();
  constructor(fs: ProcFs, ns: NetNamespace) {
    this.fs = fs;
    this.ns = ns;
  }
  names(prefix: string): string[] {
    const out = new Set<string>();
    for (const s of netSysctls(this.ns)) if (s.path.startsWith(prefix)) out.add(s.path.slice(prefix.length).split('/')[0]!);
    return [...out].sort();
  }
  at(path: string): Inode | null {
    const all = netSysctls(this.ns);
    const file = all.find((s) => s.path === path);
    const isDir = !file && all.some((s) => s.path.startsWith(`${path}/`));
    if (!file && !isDir) return null;
    const have = this.made.get(path);
    // A new device may have the name of an old one.
    if (have && have.file === file) return have.inode;
    const inode = file ? new NetSysctlInode(this.fs, this.ns, file) : new NetSysctlDir(this.fs, `${path}/`);
    this.made.set(path, { file, inode });
    return inode;
  }
}

export function sysctlTree(fs: ProcFs): VirtualDir {
  const top = new VirtualDir(fs);
  top.fixed = FIXED_MODE | FIXED_OWNER;
  const all = table(fs);
  for (const path of Object.keys(all).sort()) {
    const spec = all[path]!;
    const parts = path.split('/');
    const name = parts.pop()!;
    let dir = top;
    for (const p of parts) dir = dir.dir(p);
    dir.add(name, new SysctlInode(fs, spec.mode ?? 0o644, spec));
  }
  top.dir('fs').add('binfmt_misc', new VirtualDir(fs));
  top.dir('debug');
  top.dir('dev');
  top.dir('abi');
  top.add('net', new NetSysctlDir(fs, 'net/'));
  return top;
}
