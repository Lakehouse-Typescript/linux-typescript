/** The objects of System V IPC and POSIX message queues, see ipc_namespaces(7). */
import type { UserNamespace } from '../cred.ts';

export class IpcNamespace {
  readonly inum: number;
  readonly userns: UserNamespace;
  constructor(inum: number, userns: UserNamespace) {
    this.inum = inum;
    this.userns = userns;
  }
}
