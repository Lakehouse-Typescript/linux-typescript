/** Resource limits, see getrlimit(2). */
export const RLIMIT_CPU = 0;
export const RLIMIT_FSIZE = 1;
export const RLIMIT_DATA = 2;
export const RLIMIT_STACK = 3;
export const RLIMIT_CORE = 4;
export const RLIMIT_RSS = 5;
export const RLIMIT_NPROC = 6;
export const RLIMIT_NOFILE = 7;
export const RLIMIT_MEMLOCK = 8;
export const RLIMIT_AS = 9;
export const RLIMIT_LOCKS = 10;
export const RLIMIT_SIGPENDING = 11;
export const RLIMIT_MSGQUEUE = 12;
export const RLIMIT_NICE = 13;
export const RLIMIT_RTPRIO = 14;
export const RLIMIT_RTTIME = 15;
export const RLIMIT_COUNT = 16;

/** Infinity stands for RLIM_INFINITY. */
export interface Limit {
  soft: number;
  hard: number;
}

export function defaultLimits(): Limit[] {
  const same = (n: number): Limit => ({ soft: n, hard: n });
  const l: Limit[] = [];
  for (let i = 0; i < RLIMIT_COUNT; i++) l[i] = same(Infinity);
  l[RLIMIT_STACK] = { soft: 8 << 20, hard: Infinity };
  l[RLIMIT_CORE] = { soft: 0, hard: Infinity };
  l[RLIMIT_NPROC] = same(4096);
  l[RLIMIT_NOFILE] = { soft: 1024, hard: 4096 };
  l[RLIMIT_MEMLOCK] = same(8 << 20);
  l[RLIMIT_SIGPENDING] = same(4096);
  l[RLIMIT_MSGQUEUE] = same(819200);
  l[RLIMIT_NICE] = same(0);
  l[RLIMIT_RTPRIO] = same(0);
  return l;
}
