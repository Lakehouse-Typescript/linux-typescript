import type { TaskContext } from './context.ts';
import type { PhysMem } from '../mm/phys.ts';

export interface Timer {
  /** Point of the monotonic clock in nanoseconds. */
  readonly deadline: number;
  cancel(): void;
}

/**
 * What every subsystem may ask of the kernel. All of it is synchronous and runs
 * on the one kernel thread.
 */
export interface KernelServices {
  readonly phys: PhysMem;
  /** The thread whose system call is running, if any. Filesystems ask who may use reserved space. */
  currentTask?(): TaskContext | null;
  /** Nanoseconds since boot, never goes back. Exact for more than 100 days. */
  now(): number;
  /** Nanoseconds since 1970. */
  realtime(): bigint;
  /** Run `fn` once, not before `deadline` (monotonic nanoseconds). */
  addTimer(deadline: number, fn: () => void): Timer;
  /** Run `fn` soon, before the next program instruction, but not inside the caller. */
  defer(fn: () => void): void;
  /**
   * Bring an event of the outside world (a socket of the host, a key press)
   * into the kernel. Safe to call from any host callback. Starts the kernel if
   * it was idle.
   */
  post(fn: () => void): void;
  /** Cryptographically strong random bytes. */
  random(length: number): Uint8Array;
  log(level: number, message: string): void;
}

export const LOG_ERR = 3;
export const LOG_WARNING = 4;
export const LOG_INFO = 6;
export const LOG_DEBUG = 7;
