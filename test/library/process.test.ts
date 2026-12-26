import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { emptyConfig } from '../../src/image/config.ts';
import { LinuxMachine } from '../../src/linux.ts';
import type { Backend, FileBackend, FileEntry, StartEvents, StartSpec } from '../../src/machine/backend.ts';
import { RemoteMachine, serveMachine } from '../../src/machine/remote.ts';

/** Drive the events in a known order without needing an image or a timer in the guest. */
function program() {
  const signals: number[] = [];
  const credits: number[] = [];
  let events: StartEvents;
  const backend: Backend & { store(): void } = {
    config: emptyConfig(),
    init: null, onEnd: null, onConsole() {},
    files: { list: async (_path: string): Promise<FileEntry[]> => [] } as FileBackend,
    async forward() { throw new Error('unexpected forward'); },
    typeOnConsole() {}, resizeConsole() {}, store() {}, async shutdown() {},
    start(_spec: StartSpec, e: StartEvents) {
      events = e;
      return {
        signal: (n: number) => signals.push(n),
        more: (_stream: number, n: number) => credits.push(n),
        write() {}, end() {}, resize() {},
      };
    },
  };
  return { backend, signals, credits, get events() { return events; } };
}

function worker(t: TestContext) {
  const guest = program();
  const { port1, port2 } = new MessageChannel();
  t.after(() => { port1.close(); port2.close(); });
  serveMachine(port2, guest.backend);
  const remote = new RemoteMachine(port1, guest.backend.config, null, () => {});
  return { guest, linux: new LinuxMachine(remote, {}) };
}

test('a worker keeps inherited pipes alive after done and releases the program at EOF', { timeout: 5000 }, async (t) => {
  const { guest, linux } = worker(t);
  const p = linux.spawn('parent');
  await linux.files.list('/'); // All earlier messages have reached the worker.
  const e = guest.events;
  e.started(1, 0, '');
  e.closed(0);
  e.exited(0);
  e.settled();
  await p.done;
  e.output(1, Uint8Array.of(65));
  e.closed(1);
  assert.equal(await new Response(p.stdout).text(), 'A');
  await linux.files.list('/');
  assert.deepEqual(guest.credits, [1]);
  e.output(2, Uint8Array.of(66));
  e.closed(2);
  assert.equal(await new Response(p.stderr).text(), 'B');
  p.kill();
  await linux.files.list('/');
  assert.deepEqual(guest.signals, []);
});

test('a worker releases a terminal when it settles without a separate stderr close', { timeout: 5000 }, async (t) => {
  const { guest, linux } = worker(t);
  const p = linux.spawn('shell', { tty: true });
  await linux.files.list('/');
  const e = guest.events;
  e.started(1, 0, '');
  e.closed(0);
  e.closed(1);
  e.exited(0);
  e.settled();
  await p.done;
  p.kill();
  await linux.files.list('/');
  assert.deepEqual(guest.signals, []);
});

test('shutdown ends a writer when only inherited stdin is still open', { timeout: 5000 }, async () => {
  const guest = program();
  const p = new LinuxMachine(guest.backend, {}).spawn('parent');
  const writer = p.stdin.getWriter();
  const e = guest.events;
  e.started(1, 0, '');
  e.closed(1);
  e.closed(2);
  e.exited(0);
  e.settled();
  await p.done;
  guest.backend.onEnd!({ reason: 'shutdown', exitCode: 0, message: '' });
  await assert.rejects(writer.closed, { code: 'SHUT_DOWN' });
});

test('exec stops collecting at the output limit and drains in-flight chunks only once', async () => {
  const guest = program();
  const input = new ReadableStream<string>();
  const result = new LinuxMachine(guest.backend, {}).exec('writer', { input, maxOutput: 4 });
  const e = guest.events;
  e.started(1, 0, '');
  e.output(1, new Uint8Array(4));
  e.output(2, new Uint8Array(4));
  assert.deepEqual(guest.signals, []);
  for (let i = 0; i < 64; i++) e.output(1, new Uint8Array(4096));
  e.exited(9);
  e.settled();
  await assert.rejects(result, { code: 'OUTPUT_LIMIT' });
  assert.deepEqual(guest.signals, [9]);
  assert.equal(guest.credits.reduce((n, size) => n + size, 0), 8 + 64 * 4096);
  assert.equal(input.locked, false);
});

test('exec releases input when the reader closes and ignores output after the result', async () => {
  const guest = program();
  let cancelled = 0;
  const input = new ReadableStream<string>({ cancel() { cancelled++; } });
  const result = new LinuxMachine(guest.backend, {}).exec('parent', { input, maxOutput: 1 });
  const e = guest.events;
  e.started(1, 0, '');
  e.closed(0);
  assert.equal(cancelled, 1);
  assert.equal(input.locked, false);
  e.output(1, Uint8Array.of(65));
  e.exited(0);
  e.settled();
  assert.equal((await result).stdout, 'A');
  e.output(1, Uint8Array.of(66));
  assert.deepEqual(guest.signals, []);
  assert.deepEqual(guest.credits, [1, 1]);
  assert.equal(cancelled, 1);
});
