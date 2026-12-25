/**
 * Files that tell how much time programs lose while they wait for the
 * processor, memory or disks, see "PSI - Pressure Stall Information" in the
 * documentation of the kernel. One processor and storage that answers at once
 * leave nothing to report.
 */
import { CAP_SYS_RESOURCE } from '../kernel/cred.ts';
import { EBUSY, EINVAL, fail } from '../kernel/errno.ts';
import type { Task } from '../kernel/task.ts';
import { POLLERR, POLLPRI } from '../kernel/wait.ts';
import { ALWAYS_READY } from './virtual.ts';
import type { TextFile } from './virtual.ts';

export const PRESSURE = 'some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n';

/** "some 150000 1000000": tell me when 150 ms were lost within a second. Every open file has room for one such wish. */
export function awaitPressure(t: Task, text: string, file: TextFile): void {
  const m = /^(some|full)\s+(\d+)\s+(\d+)\s*\0?$/.exec(text.trim()) ?? fail(EINVAL);
  const lost = Number(m[2]);
  const window = Number(m[3]);
  if (window < 500000 || window > 10e6 || lost === 0 || lost > window) fail(EINVAL);
  if (window % 2e6 !== 0 && !t.capable(CAP_SYS_RESOURCE)) fail(EINVAL);
  if (file.armed) fail(EBUSY);
  file.armed = true;
}
/** Without a wish there is always news. */
export const pressureReady = (file: TextFile): number => (file.armed ? ALWAYS_READY : ALWAYS_READY | POLLERR | POLLPRI);
