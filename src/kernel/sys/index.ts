/** Puts all system calls into the kernel's table. */
import { socketSyscalls } from '../../net/syscalls.ts';
import { aioCalls } from '../aio.ts';
import { keyCalls } from '../keys.ts';
import { landlockCalls } from '../landlock.ts';
import { mqCalls } from '../ipc/mqueue.ts';
import type { Kernel } from '../kernel.ts';
import { securityCalls } from '../security.ts';
import { NR } from '../nr.ts';
import type { SyscallName } from '../nr.ts';
import { attributeCalls } from './attributes.ts';
import { bpfCalls } from './bpf.ts';
import type { Table } from './common.ts';
import { fanotifyCalls } from './fanotify.ts';
import { fdCalls } from './fd.ts';
import { futexCalls } from './futex.ts';
import { idCalls } from './ids.ts';
import { ipcCalls } from './ipc.ts';
import { memoryCalls } from './memory.ts';
import { mountCalls } from './mount.ts';
import { pathCalls } from './path.ts';
import { processCalls } from './process.ts';
import { rwCalls } from './rw.ts';
import { schedCalls } from './sched.ts';
import { signalCalls } from './signal.ts';
import { statmountCalls } from './statmount.ts';
import { swapCalls } from './swap.ts';
import { uringCalls } from '../uring/calls.ts';
import { systemCalls } from './system.ts';
import { timeCalls } from './time.ts';

export function installSyscalls(kernel: Kernel): void {
  const tables: Table[] = [
    rwCalls, fdCalls, fanotifyCalls, pathCalls, memoryCalls, processCalls, idCalls, attributeCalls, signalCalls, timeCalls, schedCalls, systemCalls, futexCalls, mountCalls, ipcCalls, mqCalls, aioCalls, keyCalls, landlockCalls, securityCalls,
    statmountCalls, bpfCalls, swapCalls, uringCalls,
    socketSyscalls as Table,
  ];
  for (const table of tables) {
    for (const [name, handler] of Object.entries(table)) {
      const nr = NR[name as SyscallName];
      if (kernel.syscalls[nr]) throw new Error(`two handlers for ${name}`);
      kernel.syscalls[nr] = handler;
    }
  }
}
