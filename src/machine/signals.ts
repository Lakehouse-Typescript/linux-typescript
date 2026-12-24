/** Names of signals, see signal(7). */
const NAMES = [
  'HUP', 'INT', 'QUIT', 'ILL', 'TRAP', 'ABRT', 'BUS', 'FPE', 'KILL', 'USR1', 'SEGV', 'USR2', 'PIPE', 'ALRM', 'TERM', 'STKFLT', 'CHLD', 'CONT', 'STOP',
  'TSTP', 'TTIN', 'TTOU', 'URG', 'XCPU', 'XFSZ', 'VTALRM', 'PROF', 'WINCH', 'IO', 'PWR', 'SYS',
];

/** The number for "SIGTERM", "TERM", "15", 15 or "SIGRTMIN+3". 0 when there is no such signal. */
export function signalNumber(signal: string | number): number {
  const text = String(signal).toUpperCase().replace(/^SIG/, '');
  if (/^\d+$/.test(text)) return Number(text) >= 1 && Number(text) <= 64 ? Number(text) : 0;
  // The C library keeps the first two real-time signals for itself.
  const rt = /^RTMIN(?:\+(\d+))?$/.exec(text);
  if (rt) return Math.min(64, 34 + Number(rt[1] ?? 0));
  return NAMES.indexOf(text) + 1;
}
export const signalName = (n: number): string => (NAMES[n - 1] ? `SIG${NAMES[n - 1]}` : `SIG${n}`);
