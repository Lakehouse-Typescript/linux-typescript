/** System V IPC calls, see sysvipc(7). */
import { msgctl, msgget, msgrcv, msgsnd } from '../ipc/msg.ts';
import { semctl, semget, semop } from '../ipc/sem.ts';
import { shmat, shmctl, shmdt, shmget } from '../ipc/shm.ts';
import type { Table } from './common.ts';

/** Signed value of a register that holds a C int. */
const int = (v: number): number => (v % 2 ** 32) | 0;

export const ipcCalls: Table = {
  shmget: (t, key, size, flags) => shmget(t, int(key), size, int(flags)),
  shmat: (t, id, addr, flags) => shmat(t, int(id), addr, int(flags)),
  shmdt: (t, addr) => shmdt(t, addr),
  shmctl: (t, id, cmd, buf) => shmctl(t, int(id), int(cmd), buf),
  semget: (t, key, count, flags) => semget(t, int(key), int(count), int(flags)),
  semop: (t, id, ops, count) => semop(t, int(id), ops, count, 0),
  semtimedop: (t, id, ops, count, timeout) => semop(t, int(id), ops, count, timeout),
  semctl: (t, id, num, cmd, arg) => semctl(t, int(id), int(num), int(cmd), arg),
  msgget: (t, key, flags) => msgget(t, int(key), int(flags)),
  msgsnd: (t, id, at, size, flags) => msgsnd(t, int(id), at, size, int(flags)),
  // The signed long selector can distinguish adjacent types above 2**53.
  msgrcv: (t, id, at, size, _type, flags) => msgrcv(t, int(id), at, size, BigInt.asIntN(64, t.argBig(3)), int(flags)),
  msgctl: (t, id, cmd, buf) => msgctl(t, int(id), int(cmd), buf),
};
