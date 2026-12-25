/**
 * The generic family TASKSTATS: what threads and processes used, on request and
 * when they end. See Documentation/accounting/taskstats.rst.
 */
import { EINVAL, ERANGE, ESRCH } from '../../kernel/errno.ts';
import type { Kernel } from '../../kernel/kernel.ts';
import type { Process, Task } from '../../kernel/task.ts';
import { processStats, threadStats } from '../../kernel/taskstats.ts';
import type { Ending } from '../../kernel/taskstats.ts';
import { refuse, Writer } from './attributes.ts';
import { ADMIN, DO, HAS_POLICY } from './family.ts';
import type { Family, GenericRequest } from './family.ts';
import { encode } from './socket.ts';
import type { NetlinkSocket, Reply } from './socket.ts';

const [GET, NEW, GET_CGROUP] = [1, 2, 4];
const ASK = { PID: 1, TGID: 2, REGISTER: 3, DEREGISTER: 4 } as const;
const [PID, TGID, STATS, OF_THREAD, OF_PROCESS] = [1, 2, 3, 4, 5];
const PROCESSORS = 1;

/** Sockets that hear about every thread that ends. */
const listeners = new WeakMap<Kernel, Set<NetlinkSocket>>();
let sent = 0;

/**
 * Does a list like "0-3,7" name our processor? "all" and "N", the last one, are
 * words for it, and "0-9:1/2" takes one of each two, see the kernel parameters
 * document.
 */
export function namesProcessor(list: string): boolean {
  let found = false;
  const number = (s: string): number => (s === 'N' ? PROCESSORS - 1 : /^\d+$/.test(s) ? Number(s) : refuse(EINVAL));
  for (const part of list.split(/[\s,]+/)) {
    if (part === '') continue;
    const [, first, last, used, group] = /^([^-:]+)(?:-([^:]+)(?::([^/]+)\/(.+))?)?$/.exec(part === 'all' ? '0-N' : part) ?? refuse(EINVAL);
    const from = number(first!);
    const to = last === undefined ? from : number(last);
    if (from > to || (group !== undefined && (number(used!) > number(group) || number(group) === 0))) refuse(EINVAL);
    if (to >= PROCESSORS) refuse(ERANGE);
    found ||= from === 0 && (used === undefined || number(used) > 0);
  }
  return found;
}

function putThread(w: Writer, number: number, stats: Uint8Array): void {
  w.nest(OF_THREAD, () => w.u32(PID, number).bytes(STATS, stats));
}
function putProcess(w: Writer, number: number, p: Process): void {
  w.nest(OF_PROCESS, () => w.u32(TGID, number).bytes(STATS, processStats(p)));
}
const start = (): Writer => new Writer().b(NEW).b(1).h(0);

function threadEnds(kernel: Kernel, t: Task, end: Ending): void {
  const w = start();
  putThread(w, t.tid, threadStats(t, kernel.initPidns, kernel.initUserns, end));
  if (end.last && t.process.threaded) putProcess(w, t.pid, t.process);
  const message = encode({ type: taskstats.id, body: w.finish() }, sent++, 0);
  for (const s of listeners.get(kernel) ?? []) s.hear(message, 0, 0);
}

function listen(sock: NetlinkSocket, kernel: Kernel, on: boolean): void {
  let all = listeners.get(kernel);
  if (!all) listeners.set(kernel, (all = new Set()));
  if (on) all.add(sock);
  else all.delete(sock);
  kernel.processes.onStats = all.size > 0 ? (t, end) => threadEnds(kernel, t, end) : null;
}

function request(r: GenericRequest): Reply[] | void {
  const task = r.task as Task;
  const { kernel, pidRef: { ns } } = task;
  const { attributes: a } = r;
  if (r.command === GET_CGROUP) {
    // This is only about the first version of control groups, which does not exist here.
    const fd = (a.get(1) ?? refuse(EINVAL)).u32;
    return task.files.peek(fd) ? refuse(EINVAL) : undefined;
  }
  for (const [kind, on] of [[ASK.REGISTER, true], [ASK.DEREGISTER, false]] as const) {
    const list = a.get(kind);
    if (!list) continue;
    if (ns.parent || task.cred.userns.parent) refuse(EINVAL);
    if (namesProcessor(list.text)) listen(r.sock, kernel, on);
    return;
  }
  const w = start();
  const thread = a.get(ASK.PID);
  const process = a.get(ASK.TGID);
  const asked = thread ?? process ?? refuse(EINVAL);
  const t = ns.numbers.get(asked.u32)?.task ?? refuse(ESRCH);
  if (thread) putThread(w, thread.u32, threadStats(t, ns, task.cred.userns, null));
  else putProcess(w, asked.u32, t.process);
  return [{ type: taskstats.id, body: w.finish() }];
}

export const taskstats: Family = {
  id: 29, name: 'TASKSTATS', version: 1, attributes: 0,
  commands: { [GET]: ADMIN | DO | HAS_POLICY, [GET_CGROUP]: DO | HAS_POLICY },
  groups: {},
  request,
  closed: (sock) => listen(sock, sock.ns.kernel as Kernel, false),
};
