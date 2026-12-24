import type { TaskContext } from './context.ts';
import type { SyscallName } from './nr.ts';
import type { Maybe } from './wait.ts';

/**
 * Handles one system call. Arguments arrive as signed 64-bit values converted to
 * numbers: exact below 2**53, so cut an `int` with `| 0` and an `unsigned` with
 * `>>> 0` before use. Returns the result, returns a negative error number, or
 * fails with `fail(errno)`.
 *
 * A call that was interrupted by a signal returns -RESTART_IF_ALLOWED or
 * -EINTR, see signal(7) for which call does what.
 */
export type SyscallHandler<T extends TaskContext = TaskContext> = (
  task: T,
  a0: number,
  a1: number,
  a2: number,
  a3: number,
  a4: number,
  a5: number,
) => Maybe<number>;

export type SyscallTable<T extends TaskContext = TaskContext> = Partial<Record<SyscallName, SyscallHandler<T>>>;
