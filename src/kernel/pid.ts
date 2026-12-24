import { EAGAIN, EEXIST, EINVAL, ENOMEM, fail } from './errno.ts';
import type { UserNamespace } from './cred.ts';
import type { Process, Task } from './task.ts';
import { WaitQueue } from './wait.ts';

/** See pid_namespaces(7). Every process has a number here and in all ancestors. */
export class PidNamespace {
  readonly parent: PidNamespace | null;
  readonly level: number;
  readonly inum: number;
  readonly userns: UserNamespace;
  readonly numbers = new Map<number, Pid>();
  /** The process with number 1. Gets the orphans. */
  init: Process | null = null;
  /** /proc/sys/kernel/pid_max */
  max = 32768;
  /** /proc/sys/kernel/ns_last_pid */
  last = 0;
  /** /proc/sys/vm/memfd_noexec */
  memfdNoexec = 0;
  /** Its init died, nothing new may start here. */
  dead = false;

  constructor(parent: PidNamespace | null, inum: number, userns: UserNamespace) {
    this.parent = parent;
    this.level = parent ? parent.level + 1 : 0;
    this.inum = inum;
    this.userns = userns;
    if (parent) {
      this.max = parent.max;
      this.memfdNoexec = parent.memfdNoexec;
    }
  }

  allocate(wanted = 0): number {
    if (wanted > 0) {
      if (wanted >= this.max) fail(EINVAL);
      if (wanted !== 1 && !this.init) fail(EINVAL);
      if (this.numbers.has(wanted)) fail(EEXIST);
      return wanted;
    }
    // Low numbers are not used again after the first round, daemons expect that.
    for (let i = 0; i < this.max; i++) {
      let n = this.last + 1;
      if (n >= this.max) n = 300;
      this.last = n;
      if (!this.numbers.has(n)) return n;
    }
    return fail(EAGAIN);
  }

  isAncestorOf(ns: PidNamespace): boolean {
    for (let at: PidNamespace | null = ns; at; at = at.parent) if (at === this) return true;
    return false;
  }
}

/** The identity of a thread, process, process group or session. Outlives the process while anybody refers to it. */
export class Pid {
  /** One number per namespace level, the last one belongs to the innermost namespace. */
  readonly numbers: readonly { ns: PidNamespace; nr: number }[];
  task: Task | null = null;
  /** Set when the thread leads a process. */
  process: Process | null = null;
  readonly group = new Set<Process>();
  readonly session = new Set<Process>();
  /** Woken when the process exits: poll on a pidfd. */
  readonly exitQueue = new WaitQueue();
  /** Kept for PIDFD_GET_INFO after the process is gone. */
  ended: { status: number; cgroup: number } | null = null;

  constructor(ns: PidNamespace, wanted: readonly number[] = []) {
    const numbers: { ns: PidNamespace; nr: number }[] = [];
    if (ns.dead) fail(ENOMEM);
    try {
      let i = 0;
      for (let at: PidNamespace | null = ns; at; at = at.parent) {
        const nr = at.allocate(wanted[i++]);
        at.numbers.set(nr, this);
        numbers.unshift({ ns: at, nr });
      }
    } catch (e) {
      for (const { ns: at, nr } of numbers) at.numbers.delete(nr);
      throw e;
    }
    this.numbers = numbers;
  }

  get ns(): PidNamespace {
    return this.numbers[this.numbers.length - 1]!.ns;
  }
  /** Number in the initial namespace. */
  get global(): number {
    return this.numbers[0]!.nr;
  }
  /** Number inside its own namespace. */
  get own(): number {
    return this.numbers[this.numbers.length - 1]!.nr;
  }
  /** Number as seen from `ns`, 0 when it is not visible there. */
  in(ns: PidNamespace): number {
    const n = this.numbers[ns.level];
    return n?.ns === ns ? n.nr : 0;
  }

  /** Free the numbers once no process, group or session uses them. */
  releaseIfUnused(): void {
    if (this.task || this.process || this.group.size > 0 || this.session.size > 0) return;
    for (const { ns, nr } of this.numbers) if (ns.numbers.get(nr) === this) ns.numbers.delete(nr);
  }
}
