/** The machine as a whole: uname(2), sysinfo(2), reboot(2), limits, the kernel log, random numbers. */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { fromBytes, toBytes } from '../../lib/bytes.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { CAP_SYS_ADMIN, CAP_SYS_BOOT, CAP_SYS_MODULE, CAP_SYS_PACCT, CAP_SYS_RESOURCE, CAP_SYS_TTY_CONFIG, CAP_SYSLOG } from '../cred.ts';
import type { TaskContext } from '../context.ts';
import { EAGAIN, EINVAL, ENOENT, ENOEXEC, ENOSYS, EPERM, ESRCH, fail, RESTART_IF_ALLOWED } from '../errno.ts';
import { UserBuf } from '../iobuf.ts';
import type { IoBuf } from '../iobuf.ts';
import type { Kernel, LogRecord } from '../kernel.ts';
import { RLIMIT_COUNT, RLIMIT_CPU, RLIMIT_NOFILE } from '../limits.ts';
import type { Limit } from '../limits.ts';
import type { Task } from '../task.ts';
import { ProcessTimers } from '../timers.ts';
import type { Blocking } from '../wait.ts';
import { pathArg } from './common.ts';
import type { Table } from './common.ts';
import { usageBytes } from './process.ts';

export const RELEASE = '6.18.0';
export const VERSION = '#1 linux-typescript';
export const MACHINE = 'riscv64';
const UNAME26 = 0x0020000;

export function releaseFor(t: Task): string {
  if (!(t.personality & UNAME26)) return RELEASE;
  // Programs from the time of 2.6 get a number they can read, see personality(2).
  return `2.6.${60 + Number(RELEASE.split('.')[1])}`;
}

function setName(t: Task, addr: number, length: number, which: 'hostname' | 'domainname'): number {
  const { uts } = t.ns;
  if (!t.capable(CAP_SYS_ADMIN, uts.userns)) fail(EPERM);
  if (length < 0 || length > 64) fail(EINVAL);
  uts[which] = fromBytes(t.mem.read(addr, length)).replace(/\0.*$/s, '');
  t.kernel.renamed[which].happened();
  return 0;
}

function sysinfo(t: Task, out: number): number {
  const { kernel } = t;
  const { phys } = kernel;
  const w = new StructWriter(112).u64(Math.ceil((kernel.now() + t.ns.time.boottime) / 1e9));
  for (const l of kernel.load) w.u64(Math.round(l * 65536));
  w.u64(phys.total * PAGE_SIZE).u64(phys.free * PAGE_SIZE).u64(kernel.filesystems.shmFs.usedPages * PAGE_SIZE).u64(0);
  w.u64(phys.swap.total * PAGE_SIZE).u64(phys.swap.free * PAGE_SIZE);
  w.u16(Math.min(65535, kernel.processes.threads)).u16(0).u32(0).u64(0).u64(0).u32(1);
  t.mem.write(out, w.bytes);
  return 0;
}

// ---- limits

const INFINITE = (1n << 64n) - 1n;
const encodeLimit = (l: Limit): Uint8Array => {
  const word = (n: number): bigint => (n === Infinity ? INFINITE : BigInt(n));
  return new StructWriter(16).u64(word(l.soft)).u64(word(l.hard)).bytes;
};
function decodeLimit(raw: Uint8Array): Limit {
  const r = new StructReader(raw);
  const word = (): number => {
    const n = r.big();
    return n === INFINITE ? Infinity : Number(n);
  };
  return { soft: word(), hard: word() };
}
function prlimit(t: Task, target: Task, resource: number, next: number, old: number): number {
  if (resource < 0 || resource >= RLIMIT_COUNT) fail(EINVAL);
  const change = next === 0 ? null : decodeLimit(t.mem.read(next, 16));
  const limits = target.process.limits;
  const before = { ...limits[resource]! };
  if (change) {
    if (change.soft > change.hard) fail(EINVAL);
    if (resource === RLIMIT_NOFILE && change.hard > Math.min(t.kernel.settings.nrOpen, target.process.workload?.limits.openFiles ?? Infinity)) fail(EPERM);
    if (change.hard > before.hard && !t.capable(CAP_SYS_RESOURCE)) fail(EPERM);
    limits[resource] = change;
    if (resource === RLIMIT_CPU) ProcessTimers.of(target.process).watchCpuLimit();
  }
  if (old !== 0) t.mem.write(old, encodeLimit(before));
  return 0;
}

// ---- the kernel log

export const formatRecord = (r: LogRecord): Uint8Array =>
  toBytes(`<${r.priority}>[${Math.floor(r.time / 1e6).toString().padStart(5)}.${String(r.time % 1e6).padStart(6, '0')}] ${r.text}\n`);

/** Records that nobody took so far, as /proc/kmsg and syslog(2) give them. */
export function* takeRecords(t: TaskContext, kernel: Kernel, buf: IoBuf, nonBlocking = false): Blocking<number> {
  const records = kernel.logRecords;
  while (!records.some((r) => r.sequence >= kernel.logTaken)) {
    if (nonBlocking) return -EAGAIN;
    if ((yield* t.sleep(kernel.logQueue)) === 'signal') return -RESTART_IF_ALLOWED;
  }
  let done = 0;
  for (const r of records) {
    if (r.sequence < kernel.logTaken) continue;
    const text = formatRecord(r);
    if (text.length > buf.left) break;
    done += buf.put(text);
    kernel.logTaken = r.sequence + 1;
  }
  return done;
}

function* syslog(t: Task, type: number, addr: number, length: number): Blocking<number> {
  const { kernel } = t;
  const mayRead = (type === 3 || type === 10) && kernel.settings.dmesgRestrict === 0;
  if (type < 0 || type > 10) return -EINVAL;
  if (!mayRead && !t.capable(CAP_SYSLOG)) return -EPERM;
  const records = kernel.logRecords;
  switch (type) {
    case 0:
    case 1:
      return 0;
    case 2: {
      if (addr === 0 || length < 0) return -EINVAL;
      if (length === 0) return 0;
      return yield* takeRecords(t, kernel, UserBuf.of(t.mem, addr, length));
    }
    case 3:
    case 4: {
      if (addr === 0 || length < 0) return -EINVAL;
      const buf = UserBuf.of(t.mem, addr, length);
      // The newest lines that fit.
      const lines = records.filter((r) => r.sequence >= kernel.logCleared).map(formatRecord);
      let first = lines.length;
      let size = 0;
      while (first > 0 && size + lines[first - 1]!.length <= length) size += lines[--first]!.length;
      for (const l of lines.slice(first)) buf.put(l);
      if (type === 4) kernel.logCleared = kernel.logRecords.length > 0 ? records[records.length - 1]!.sequence + 1 : kernel.logCleared;
      return size;
    }
    case 5:
      kernel.logCleared = records.length > 0 ? records[records.length - 1]!.sequence + 1 : kernel.logCleared;
      return 0;
    case 6:
    case 7:
      return 0;
    case 8:
      if (length < 1 || length > 8) return -EINVAL;
      kernel.settings.printk[0] = length;
      return 0;
    case 9:
      return records.reduce((n, r) => (r.sequence >= kernel.logTaken ? n + formatRecord(r).length : n), 0);
    default:
      return 1 << 18;
  }
}

// ---- reboot

function* reboot(t: Task, magic: number, magic2: number, cmd: number, arg: number): Blocking<number> {
  if (magic >>> 0 !== 0xfee1dead || ![0x28121969, 0x05121996, 0x16041998, 0x20112000].includes(magic2 >>> 0)) return -EINVAL;
  const ns = t.pidRef.ns;
  if (!t.capable(CAP_SYS_BOOT, ns.userns)) return -EPERM;
  const { kernel } = t;
  const kinds: Record<number, string> = { 0x01234567: 'restart', 0xcdef0123: 'halt', 0x4321fedc: 'off', 0xa1b2c3d4: 'restart' };
  cmd >>>= 0;
  if (ns.parent) {
    // In a pid namespace this ends the init process with a signal that tells the parent why.
    const kind = kinds[cmd];
    if (!kind || !ns.init) return -EINVAL;
    kernel.signals.sendToProcess(ns.init, { signo: 9, code: 0x80 }, true);
    ns.init.exitStatus = kind === 'restart' ? 1 : 2;
    while (!t.dying) yield* t.sleep([]);
    return 0;
  }
  if (cmd === 0 || cmd === 0x89abcdef) return 0; // Ctrl-Alt-Del off and on
  const kind = kinds[cmd];
  if (!kind) return -EINVAL;
  if (cmd === 0xa1b2c3d4) kernel.log(5, `reboot: Restarting system with command '${t.mem.readString(arg, 256)}'`);
  else kernel.log(5, kind === 'restart' ? 'reboot: Restarting system' : kind === 'off' ? 'reboot: Power down' : 'reboot: System halted');
  kernel.filesystems.syncAll();
  kernel.powerOff(kind);
  yield* t.park('stopped', t.process.continueQueue, () => false);
  return 0;
}

// ---- riscv

const probes = new Map<bigint, bigint>([
  [0n, 0n], [1n, 0n], [2n, 0n], // vendor, architecture, implementation
  [3n, 1n], // the base every program expects
  [4n, 0b111011n | (1n << 35n)], // F and D, C, Zba, Zbb, Zbs, Zicond
  [5n, 3n], [9n, 3n], // misaligned access is fast
  [7n, (1n << 38n) - 1n], // highest address
  [8n, 10_000_000n], // time CSR
]);

function hwprobe(t: Task, pairs: number, count: number, size: number, cpus: number, flags: number): number {
  if (flags & ~1) fail(EINVAL);
  const which = (flags & 1) !== 0;
  let all = true;
  if (which || size !== 0 || cpus !== 0) {
    if (size === 0 || cpus === 0) fail(EINVAL);
    const mask = t.mem.read(cpus, size < 0 ? 128 : Math.min(size, 128));
    const empty = mask.every((b) => b === 0);
    if (!which && !(mask[0]! & 1)) fail(EINVAL);
    if (which && !empty && !(mask[0]! & 1)) all = false;
  }
  for (let i = 0; i < (count < 0 ? Infinity : count); i++) {
    const at = pairs + i * 16;
    const key = BigInt.asIntN(64, t.mem.readBig(at));
    const known = probes.get(key);
    if (known === undefined) {
      t.mem.writeU64(at, (1n << 64n) - 1n);
      t.mem.writeU64(at + 8, 0);
      if (which) all = false;
    } else if (which) {
      const wanted = t.mem.readBig(at + 8);
      const bits = key === 3n || key === 4n;
      if (bits ? (known & wanted) !== wanted : known !== wanted) all = false;
    } else {
      t.mem.writeU64(at + 8, known);
    }
  }
  if (which) {
    const out = new Uint8Array(size);
    if (all) out[0] = 1;
    t.mem.write(cpus, out);
  }
  return 0;
}

const refuse = (cap: number) => (t: Task): number => (t.capable(cap) ? fail(ENOSYS) : fail(EPERM));

export const systemCalls: Table = {
  uname: (t, out) => {
    const { uts } = t.ns;
    const w = new StructWriter(390);
    for (const s of ['Linux', uts.hostname, releaseFor(t), VERSION, MACHINE, uts.domainname]) w.str(s, 65);
    t.mem.write(out, w.bytes);
    return 0;
  },
  sethostname: (t, addr, length) => setName(t, addr, length | 0, 'hostname'),
  setdomainname: (t, addr, length) => setName(t, addr, length | 0, 'domainname'),
  sysinfo: (t, out) => sysinfo(t, out),
  getrandom: (t, addr, length, flags) => {
    if (flags & ~7 || (flags & 6) === 6) fail(EINVAL);
    const buf = UserBuf.of(t.mem, addr, Math.min(length, 0x7fffffff));
    let done = 0;
    while (buf.left > 0) {
      const n = buf.put(t.kernel.random(Math.min(buf.left, 65536)));
      done += n;
      if (n === 0 || t.interrupted) break;
    }
    return done;
  },
  getrlimit: (t, resource, out) => (out === 0 ? fail(14) : prlimit(t, t, resource | 0, 0, out)),
  setrlimit: (t, resource, next) => (next === 0 ? fail(14) : prlimit(t, t, resource | 0, next, 0)),
  prlimit64: (t, pid, resource, next, old) => {
    const target = pid === 0 ? t : (t.pidRef.ns.numbers.get(pid | 0)?.task ?? fail(ESRCH));
    if (target.process !== t.process) {
      const a = t.cred;
      const b = target.cred;
      const same = a.uid === b.euid && a.uid === b.suid && a.uid === b.uid && a.gid === b.egid && a.gid === b.sgid && a.gid === b.gid;
      if (!same && !a.capable(CAP_SYS_RESOURCE, b.userns)) fail(EPERM);
    }
    return prlimit(t, target, resource | 0, next, old);
  },
  getrusage: (t, who, out) => {
    who |= 0;
    const p = t.process;
    if (who !== 0 && who !== -1 && who !== 1) fail(EINVAL);
    const u = who === 0 ? p.usage() : who === 1 ? { ...t.usage } : { ...p.childUsage };
    if (who >= 0) {
      const running = t.kernel.runningTime(t);
      u.stime += running;
      const space = t.space!;
      u.minorFaults += space.minorFaults;
      u.majorFaults += space.majorFaults;
      u.maxRss = Math.max(u.maxRss, space.peakRss * 4);
    }
    t.mem.write(out, usageBytes(u));
    return 0;
  },
  times: (t, out) => {
    const ticks = (ns: number): number => Math.floor(ns / 1e7);
    if (out !== 0) {
      const u = t.process.usage();
      const c = t.process.childUsage;
      t.mem.write(out, new StructWriter(32).u64(ticks(u.utime)).u64(ticks(u.stime)).u64(ticks(c.utime)).u64(ticks(c.stime)).bytes);
    }
    return ticks(t.kernel.now());
  },
  syslog: (t, type, addr, length) => syslog(t, type | 0, addr, length | 0),
  reboot: (t, a, b, cmd, arg) => reboot(t, a, b, cmd, arg),
  vhangup: (t) => {
    if (!t.capable(CAP_SYS_TTY_CONFIG)) fail(EPERM);
    t.process.terminal?.hangUp();
    return 0;
  },
  riscv_hwprobe: (t, pairs, count, size, cpus, flags) => hwprobe(t, pairs, count, size, cpus, flags),
  riscv_flush_icache: (t, _start, _end, flags) => {
    if (flags & ~1) fail(EINVAL);
    t.kernel.cpu.syncInstructionCache();
    return 0;
  },

  acct: (t, path) => {
    if (!t.capable(CAP_SYS_PACCT)) fail(EPERM);
    if (path !== 0) return t.kernel.accounting.start(t, pathArg(t, path));
    t.kernel.accounting.stop(t, t.pidRef.ns);
    return 0;
  },
  init_module: (t) => (t.capable(CAP_SYS_MODULE) ? fail(ENOEXEC) : fail(EPERM)),
  finit_module: (t) => (t.capable(CAP_SYS_MODULE) ? fail(ENOEXEC) : fail(EPERM)),
  delete_module: (t, name) => {
    if (!t.capable(CAP_SYS_MODULE)) fail(EPERM);
    t.mem.readString(name, 56);
    return fail(ENOENT);
  },
  quotactl: refuse(CAP_SYS_ADMIN),
};

