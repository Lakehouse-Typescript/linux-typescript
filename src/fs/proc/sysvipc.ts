import type { Task } from '../../kernel/task.ts';

/** /proc/sysvipc */
export const sysvFiles: Record<string, (t: Task) => string> = {
  shm: () => '       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n',
  sem: () => '       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n',
  msg: () => '       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n',
};
