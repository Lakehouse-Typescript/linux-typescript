/** The objects of System V IPC and POSIX message queues, see ipc_namespaces(7). */
import type { UserNamespace } from '../cred.ts';

export class IpcNamespace {
  readonly inum: number;
  readonly userns: UserNamespace;
  /** Limits, see "/proc interfaces" in shmget(2), msgget(2), semget(2) and mq_overview(7). */
  shmMax = 2 ** 64 - 2 ** 24;
  shmAll = 2 ** 64 - 2 ** 24;
  shmMni = 4096;
  shmRmidForced = 0;
  msgMax = 8192;
  msgMnb = 16384;
  msgMni = 32000;
  /** SEMMSL, SEMMNS, SEMOPM, SEMMNI */
  sem: number[] = [32000, 1024000000, 500, 32000];
  mqQueuesMax = 256;
  mqMsgMax = 10;
  mqMsgSizeMax = 8192;
  mqMsgDefault = 10;
  mqMsgSizeDefault = 8192;
  constructor(inum: number, userns: UserNamespace) {
    this.inum = inum;
    this.userns = userns;
  }
}
