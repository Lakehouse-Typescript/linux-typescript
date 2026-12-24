import { msgTable } from '../../kernel/ipc/msg.ts';
import { semTable } from '../../kernel/ipc/sem.ts';
import { shmTable } from '../../kernel/ipc/shm.ts';
import type { Task } from '../../kernel/task.ts';

/** /proc/sysvipc */
export const sysvFiles: Record<string, (t: Task) => string> = { shm: shmTable, sem: semTable, msg: msgTable };
