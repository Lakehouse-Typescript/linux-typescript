import { PAGE_SIZE } from '../cpu/layout.ts';
import { EAGAIN, fail } from './errno.ts';
import { RLIMIT_NOFILE } from './limits.ts';
import type { Process } from './task.ts';

export interface WorkloadLimits {
  /** Simultaneous processes, including the original program. */
  processes?: number;
  /** Descriptor limit per process, including the standard streams. */
  openFiles?: number;
  /** Aggregate scheduled CPU time, checked at accounting boundaries. */
  cpuTimeMs?: number;
  /** Terminate after a counted write takes the workload above this many bytes. */
  writtenBytes?: number;
}

export interface ResourceUsage {
  elapsedMs: number;
  userCpuMs: number;
  systemCpuMs: number;
  /** Largest resident set of an individual process, in bytes. */
  peakMemoryBytes: number;
  bytesRead: number;
  bytesWritten: number;
  limitReached?: 'cpuTimeMs' | 'writtenBytes';
}

/** A program and its descendants, including children that change process group. */
export class Workload {
  readonly limits: WorkloadLimits;
  private readonly members = new Set<Process>();
  private readonly start: number;
  private user = 0;
  private system = 0;
  private read = 0;
  private written = 0;
  private peak = 0;
  private exceeded?: ResourceUsage['limitReached'];

  constructor(first: Process, limits: WorkloadLimits) {
    this.limits = limits;
    this.start = first.startTime;
    if (limits.openFiles !== undefined) first.limits[RLIMIT_NOFILE] = { soft: limits.openFiles, hard: limits.openFiles };
    this.add(first);
  }

  admit(): void {
    if (this.exceeded || this.members.size >= (this.limits.processes ?? Infinity)) fail(EAGAIN);
  }
  add(p: Process): void {
    this.members.add(p);
    p.workload = this;
  }
  remove(p: Process): void {
    this.peak = Math.max(this.peak, p.pastUsage.maxRss * 1024);
    this.members.delete(p);
  }
  private stop(reason: 'cpuTimeMs' | 'writtenBytes'): void {
    if (this.exceeded) return;
    this.exceeded = reason;
    for (const p of this.members) p.kernel.signals.killNow(p);
  }
  charge(ns: number, user: boolean): void {
    if (user) this.user += ns;
    else this.system += ns;
    if (this.user + this.system >= (this.limits.cpuTimeMs ?? Infinity) * 1e6) this.stop('cpuTimeMs');
  }
  transfer(n: number, write: boolean): void {
    if (write) {
      this.written += n;
      if (this.written > (this.limits.writtenBytes ?? Infinity)) this.stop('writtenBytes');
    } else this.read += n;
  }
  usage(now: number): ResourceUsage {
    let peak = this.peak;
    for (const p of this.members) peak = Math.max(peak, (p.leader.space?.peakRss ?? 0) * PAGE_SIZE);
    return {
      elapsedMs: (now - this.start) / 1e6, userCpuMs: this.user / 1e6, systemCpuMs: this.system / 1e6,
      peakMemoryBytes: peak, bytesRead: this.read, bytesWritten: this.written,
      ...(this.exceeded && { limitReached: this.exceeded }),
    };
  }
}
