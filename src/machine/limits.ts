/** What a machine can be, in Node and on a page alike. */
import { LinuxError } from '../error.ts';

export function checkMachine(hostname: string, memory: number, maxCodeBytes?: number): void {
  if (maxCodeBytes !== undefined && (!Number.isSafeInteger(maxCodeBytes) || maxCodeBytes < 0)) throw new LinuxError('EINVAL', 'jit.maxCodeBytes must be a nonnegative integer');
  if (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/.test(hostname)) throw new LinuxError('EINVAL', `"${hostname}" is no name for a machine`);
  if (!(memory >= 4 && memory <= 4096)) throw new LinuxError('EINVAL', `a machine has between 4 and 4096 MB of memory, not ${memory}`);
}
