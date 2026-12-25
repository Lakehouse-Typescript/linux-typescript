/** struct taskstats: what a thread or a process used, see Documentation/accounting/taskstats-struct.rst. */
import { PAGE_SIZE } from '../cpu/layout.ts';
import { StructWriter } from '../lib/struct.ts';
import type { UserNamespace } from './cred.ts';
import type { PidNamespace } from './pid.ts';
import { addUsage, noUsage } from './task.ts';
import type { Process, Task, Usage } from './task.ts';

export const TASKSTATS_VERSION = 16;
export const TASKSTATS_SIZE = 560;

// ac_flag
const FORKED = 1;
const PRIVILEGED = 2;
const DUMPED = 8;
const KILLED = 16;
const LAST = 32;

/** What is known about a thread on its way out. */
export interface Ending {
  status: number;
  killed: boolean;
  last: boolean;
}

const micro = (ns: number): number => Math.round(ns / 1000);
/** The I/O counters are given in whole KiB, and those of calls the same way. */
const whole = (n: number): number => Math.floor(n / 1024) * 1024;

/** How often it got the CPU. */
export const timesRun = (t: Task): number => t.usage.voluntary + t.usage.involuntary + (t.kernel.scheduler.current === t ? 1 : 0);

function putDelays(w: StructWriter, runs: number, u: Usage): void {
  const busy = Math.round(u.utime + u.stime);
  w.at(16).u64(runs).u64(Math.round(u.waited)).at(64).u64(busy).u64(busy);
}

export function threadStats(t: Task, ns: PidNamespace, users: UserNamespace, end: Ending | null): Uint8Array {
  const { kernel, process: p, usage: u, io, space } = t;
  const now = kernel.now();
  const current: Usage = { ...u, stime: u.stime + kernel.runningTime(t) };
  const user = micro(current.utime);
  const system = micro(current.stime);
  const begin = Number(kernel.realtime() / 1_000_000_000n) - Math.floor((now - t.startTime) / 1e9);
  const flags = (t === p.leader && !p.execed ? FORKED : 0) | (t.usedPrivilege ? PRIVILEGED : 0) | (end && end.status & 0x80 ? DUMPED : 0)
    | (end?.killed ? KILLED : 0) | (end?.last ? LAST : 0);
  const w = new StructWriter(TASKSTATS_SIZE);
  w.u16(TASKSTATS_VERSION).skip(2).u32(end?.status ?? 0).u8(flags).u8(t.nice & 0xff);
  putDelays(w, timesRun(t), current);
  w.at(80).str(t.comm, 32).u8(t.policy).at(120).u32(users.showUid(t.cred.uid)).u32(users.showGid(t.cred.gid));
  w.u32(t.pidRef.in(ns)).u32(p.parent?.pid.in(ns) ?? 0).u32(begin).align(8);
  w.u64(micro(now - t.startTime)).u64(user).u64(system).u64(space?.minorFaults ?? 0).u64(space?.majorFaults ?? 0);
  // Memory times processor time, in MiB and microseconds.
  const pages = (n: number): number => Math.round((n * PAGE_SIZE) / 2 ** 20 * (user + system));
  w.u64(pages(space?.rss ?? 0)).u64(pages(space?.totalPages ?? 0));
  w.u64(((space ? Math.max(space.peakRss, space.rss) : 0) * PAGE_SIZE) / 1024).u64(((space ? Math.max(space.peakSize, space.totalPages) : 0) * PAGE_SIZE) / 1024);
  for (const n of [io.readChars, io.writeChars, io.readCalls, io.writeCalls, io.readBytes, io.writeBytes, io.cancelledWriteBytes]) w.u64(whole(n));
  w.u64(u.voluntary).u64(u.involuntary).u64(user).u64(system).u64(Math.round(current.utime + current.stime)).skip(32).u64(begin).skip(16);
  w.u32(p.pid.in(ns)).align(8).u64(micro(now - p.startTime));
  if (space?.exe) w.u64(space.exe.inode.sb.dev).u64(space.exe.inode.ino);
  return w.bytes;
}

/** A process gets the sums of its threads, those that are gone included. */
export function processStats(p: Process): Uint8Array {
  const { kernel } = p;
  const now = kernel.now();
  const sum = noUsage();
  addUsage(sum, p.pastUsage);
  let { lived, runs } = p.past;
  for (const t of p.tasks) {
    addUsage(sum, t.usage);
    sum.stime += kernel.runningTime(t);
    lived += now - t.startTime;
    runs += timesRun(t);
  }
  const w = new StructWriter(TASKSTATS_SIZE);
  w.u16(TASKSTATS_VERSION);
  putDelays(w, runs, sum);
  w.at(144).u64(micro(lived)).u64(micro(sum.utime)).u64(micro(sum.stime));
  w.at(272).u64(sum.voluntary).u64(sum.involuntary).at(304).u64(Math.round(sum.utime + sum.stime));
  return w.bytes;
}
