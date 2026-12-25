/**
 * Programs of control groups that judge the packets of sockets. Running
 * programs is tested elsewhere, here a function takes the place of each.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ARRIVING, Attachments, LEAVING } from '../../src/kernel/bpf/cgroup.ts';
import type { SocketFacts } from '../../src/kernel/bpf/group-packets.ts';
import type { Bpf, Program as BpfProgram } from '../../src/kernel/bpf/programs.ts';
import { Cgroup } from '../../src/kernel/cgroup.ts';
import type { CgroupTree } from '../../src/kernel/cgroup.ts';
import { AF_INET, AF_INET6, IP_RECVERR, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM, SOL_IP } from '../../src/net/constants.ts';
import { inet, nameOf, World } from './support/program.ts';
import type { Program } from './support/program.ts';

const PASS = 1;
const REFUSE = 0;
const LOSE = 2;
const FULL = 3;
const PORT = 700;
const HERE = inet('127.0.0.1', PORT);

type Judge = (ip: Uint8Array, socket: SocketFacts) => number;

/** A world with one group that has programs. */
class Watched {
  readonly world = new World();
  readonly top = new Cgroup({ enroll: () => 1, withdraw() {} } as unknown as CgroupTree, null, '');
  readonly group = this.top.mkdir('watched');
  readonly other = this.top.mkdir('other');
  /** What programs saw, in short. */
  readonly seen: string[] = [];
  readonly bpf: Bpf;

  constructor() {
    this.bpf = {
      attached: new Set(),
      run: (program: { judge: Judge }, { packet, socket }: { packet: { bytes: Uint8Array; network: number }; socket: SocketFacts }) =>
        program.judge(packet.bytes.subarray(packet.network), socket),
    } as unknown as Bpf;
    Object.assign(this.world.kernel, { bpf: this.bpf });
  }
  attach(place: number, judge: Judge, group = this.group): void {
    const name = place === LEAVING ? 'out' : 'in';
    const program = {
      hold: () => program,
      drop() {},
      judge: (ip: Uint8Array, s: SocketFacts) => {
        this.seen.push(`${name} ${ip[0]! >> 4 === 4 ? ip[9] : ip[6]} ${s.localPort === PORT ? 'server' : 'client'} ${s.remotePort === 0 ? 'open' : 'connected'}`);
        return judge(ip, s);
      },
    } as unknown as BpfProgram;
    Attachments.of(this.bpf, group).attach(place, program, null, 0, null, { relative: null, given: false }, 0n);
  }
  program(group: Cgroup | null = this.group): Program {
    const p = this.world.program();
    Object.assign(p.task, { cgroup: group });
    return p;
  }
  /** What programs saw since the last time. */
  news(): string[] {
    return this.seen.splice(0);
  }
}

const server = (p: Program): number => {
  const fd = p.socket(AF_INET, SOCK_DGRAM);
  p.bind(fd, HERE);
  p.nonBlocking(fd);
  return fd;
};

test('leaving packets are refused, lost, or pass', () => {
  const w = new Watched();
  const p = w.program();
  let answer = PASS;
  w.attach(LEAVING, () => answer);
  const b = server(p);
  const a = p.socket(AF_INET, SOCK_DGRAM);
  const outcomes = [PASS, FULL, REFUSE, LOSE].map((v) => {
    answer = v;
    return [nameOf(p.send(a, 'x', 0, HERE)), p.recv(b)];
  });
  assert.deepEqual(outcomes, [[1, 'x'], [1, 'x'], ['EPERM', 'EAGAIN'], [1, 'EAGAIN']]);
  // Who wants to know hears of a loss.
  p.setsockopt(a, SOL_IP, IP_RECVERR, 1);
  assert.equal(nameOf(p.send(a, 'x', 0, HERE)), 'ENOBUFS');
  assert.deepEqual(new Set(w.news()), new Set(['out 17 client open']));

  const raw = p.socket(AF_INET, SOCK_RAW, 200);
  answer = REFUSE;
  assert.equal(nameOf(p.send(raw, 'x', 0, HERE)), 'EPERM');
  assert.deepEqual(w.news(), ['out 200 client open']);
});

test('arriving packets are dropped without a word', () => {
  const w = new Watched();
  const p = w.program();
  let answer = REFUSE;
  w.attach(ARRIVING, () => answer);
  const b = server(p);
  const a = p.socket(AF_INET, SOCK_DGRAM);
  assert.equal(p.connect(a, HERE), 0);
  assert.equal(p.send(a, 'one'), 3);
  w.world.settle();
  answer = PASS;
  assert.equal(p.send(a, 'two'), 3);
  assert.equal(p.recv(b), 'two');
  assert.equal(p.recv(b), 'EAGAIN');
  assert.deepEqual(w.news(), ['in 17 server open', 'in 17 server open']);
});

test('a socket belongs to the group where it was made', () => {
  const w = new Watched();
  w.attach(LEAVING, () => REFUSE);
  const p = w.program(w.other);
  const early = p.socket(AF_INET, SOCK_DGRAM);
  Object.assign(p.task, { cgroup: w.group });
  const late = p.socket(AF_INET, SOCK_DGRAM);
  assert.equal(p.send(early, 'x', 0, HERE), 1);
  assert.equal(nameOf(p.send(late, 'x', 0, HERE)), 'EPERM');
  Object.assign(p.task, { cgroup: w.other });
  assert.equal(nameOf(p.send(late, 'x', 0, HERE)), 'EPERM');
});

test('the programs of a removed group stay until its last socket is closed', () => {
  const w = new Watched();
  w.attach(LEAVING, () => REFUSE);
  const inner = w.group.mkdir('inner');
  const p = w.program();
  const [outer1, outer2] = [p.socket(AF_INET, SOCK_DGRAM), p.socket(AF_INET, SOCK_DGRAM)];
  Object.assign(p.task, { cgroup: inner });
  const last = p.socket(AF_INET, SOCK_DGRAM);
  Object.assign(p.task, { cgroup: w.other });
  const judged = (fd: number): boolean => nameOf(p.send(fd, 'x', 0, HERE)) === 'EPERM';
  w.group.rmdir('inner');
  w.top.rmdir('watched');
  assert.deepEqual([outer1, outer2, last].map(judged), [true, true, true]);
  p.close(outer1);
  p.close(outer2);
  assert.ok(judged(last));
  assert.equal(w.bpf.attached.size, 1);
  p.close(last);
  assert.equal(w.bpf.attached.size, 0);
  // Without sockets they go at once.
  w.attach(LEAVING, () => REFUSE, w.top.mkdir('empty'));
  w.top.rmdir('empty');
  assert.equal(w.bpf.attached.size, 0);
});

test('an accepted socket belongs to the group of the listener', () => {
  const w = new Watched();
  const p = w.program();
  const out: string[] = [];
  w.attach(LEAVING, (_ip, s) => {
    out.push(`${[...s.local].join('.')} ${s.localPort} ${s.remotePort === 0 ? 'nobody' : 'somebody'}`);
    return PASS;
  });
  const l = p.listen(HERE);
  const q = w.program(w.other);
  const c = q.socket(AF_INET, SOCK_STREAM);
  assert.equal(q.connect(c, HERE), 0);
  // The handshake is the work of the listener, and says so.
  assert.deepEqual(new Set(out.splice(0)), new Set(['127.0.0.1 700 nobody']));
  // The one who accepts may be somewhere else.
  Object.assign(p.task, { cgroup: w.other });
  const a = p.call('accept', l, 0, 0);
  assert.equal(p.send(a, 'hello'), 5);
  assert.equal(q.recv(c), 'hello');
  assert.deepEqual(new Set(out), new Set(['0.0.0.0.0.0.0.0.0.0.255.255.127.0.0.1 700 somebody']));
});

test('a connection attempt that nobody answers ends after its time', () => {
  const w = new Watched();
  w.attach(ARRIVING, (_ip, s) => (s.localPort === PORT ? REFUSE : PASS));
  const p = w.program();
  p.listen(HERE);
  const c = p.socket(AF_INET, SOCK_STREAM);
  assert.equal(nameOf(p.connect(c, HERE)), 'ETIMEDOUT');
  const tries = w.news();
  assert.ok(tries.length > 3);
  assert.deepEqual(new Set(tries), new Set(['in 6 server open']));
});

test('IPv6 is judged as well', () => {
  const w = new Watched();
  const p = w.program();
  let answer = PASS;
  w.attach(LEAVING, () => answer);
  const to = inet('::1', PORT);
  const a = p.socket(AF_INET6, SOCK_DGRAM);
  assert.equal(p.send(a, 'x', 0, to), 1);
  answer = REFUSE;
  assert.equal(nameOf(p.send(a, 'x', 0, to)), 'EPERM');
  assert.deepEqual(w.news(), ['out 17 client open', 'out 17 client open']);
});
