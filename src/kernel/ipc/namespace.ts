/** The objects of System V IPC and POSIX message queues, see ipc_namespaces(7). */
import type { SuperBlock } from '../../fs/vfs.ts';
import type { UserNamespace } from '../cred.ts';
import type { MsgQueue } from './msg.ts';
import type { SemSet } from './sem.ts';
import type { Segment } from './shm.ts';
import { IpcTable } from './table.ts';

export class IpcNamespace {
  readonly inum: number;
  readonly userns: UserNamespace;
  /** Limits, see "/proc interfaces" in shmget(2), msgget(2), semget(2) and mq_overview(7). */
  shmMax = 2n ** 64n - 2n ** 24n - 1n;
  shmAll = 2n ** 64n - 2n ** 24n - 1n;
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
  readonly shm = new IpcTable<Segment>();
  readonly sems = new IpcTable<SemSet>();
  /** Semaphores in all sets together. */
  semCount = 0;
  readonly msgs = new IpcTable<MsgQueue>();
  /** The filesystem with the POSIX message queues, made when it is needed. */
  queues: SuperBlock | null = null;
  /** Without users: a mounted queue filesystem may still show what is left. */
  get ended(): boolean {
    return this.users <= 0;
  }
  private users = 1;
  constructor(inum: number, userns: UserNamespace) {
    this.inum = inum;
    this.userns = userns;
  }
  hold(): this {
    this.users++;
    return this;
  }
  /** Nobody can reach the objects any more once the last user is gone. */
  drop(): void {
    if (--this.users > 0) return;
    for (const s of this.shm.all()) s.condemn();
  }
}
