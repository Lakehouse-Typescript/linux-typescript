/**
 * Programs that emulate another system want to see its system calls themselves:
 * prctl(PR_SET_SYSCALL_USER_DISPATCH) turns those from chosen code into SIGSYS.
 * See Documentation/admin-guide/syscall-user-dispatch.rst.
 */
import { TASK_SIZE } from '../cpu/layout.ts';
import { EFAULT, EINVAL, Errno, fail } from './errno.ts';
import { NR } from './nr.ts';
import { AUDIT_ARCH_RISCV64, SeccompState } from './seccomp.ts';
import { SIGSEGV, SIGSYS, SYS_USER_DISPATCH } from './signals.ts';
import type { Task } from './task.ts';

const [OFF, ALL_BUT_RANGE, ONLY_RANGE] = [0, 1, 2];
/** What the program writes into its selector. */
const [ALLOW, BLOCK] = [0, 1];

export interface UserDispatch {
  mode: number;
  offset: number;
  length: number;
  /** Address of the switch, 0 for one that is always on. */
  selector: number;
}

const unsigned = (n: number): number => (n < 0 ? n + 2 ** 64 : n);

export function setUserDispatch(t: Task, mode: number, from: number, size: number, selector: number): number {
  const [offset, length] = [unsigned(from), unsigned(size)];
  if (mode === OFF) {
    if (offset || length || selector) fail(EINVAL);
    t.userDispatch = null;
    return 0;
  }
  if (mode !== ALL_BUT_RANGE && mode !== ONLY_RANGE) fail(EINVAL);
  if ((length === 0 && (offset !== 0 || mode === ONLY_RANGE)) || offset + length >= 2 ** 64) fail(EINVAL);
  if (selector < 0 || selector >= TASK_SIZE) fail(EFAULT);
  t.userDispatch = { mode, offset, length, selector };
  return 0;
}

/** Does the program handle this call itself? Then it is not made. */
export function redirect(t: Task, nr: number): boolean {
  const { mode, offset, length, selector } = t.userDispatch!;
  const inside = t.pc >= offset && t.pc < offset + length;
  if (inside === (mode === ALL_BUT_RANGE)) return false;
  // The way out of a signal handler stays open.
  const ownCode = t.pc - t.space!.vdso;
  if (nr === NR.rt_sigreturn && ownCode > 0 && ownCode <= t.kernel.vdso.size) return false;
  if (selector !== 0) {
    let choice: number;
    try {
      choice = t.mem.read(selector, 1)[0]!;
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      t.routine = SeccompState.kill(t, SIGSEGV, true);
      return true;
    }
    if (choice === ALLOW) return false;
    if (choice !== BLOCK) {
      t.routine = SeccompState.kill(t, SIGSYS, true);
      return true;
    }
  }
  t.forceSignal({ signo: SIGSYS, code: SYS_USER_DISPATCH, errno: 0, addr: t.pcBig, syscall: nr, arch: AUDIT_ARCH_RISCV64 });
  return true;
}
