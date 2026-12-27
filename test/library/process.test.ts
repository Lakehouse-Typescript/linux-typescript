import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { LinuxError } from '../../src/error.ts';
import { collect, RunningProcess, WINDOW } from '../../src/process.ts';
import { emptyConfig } from '../../src/image/config.ts';
import { LinuxMachine } from '../../src/linux.ts';
import type { Backend, End, FileBackend, FileEntry, Started, StartEvents, StartSpec } from '../../src/machine/backend.ts';
import { RemoteMachine, serveMachine } from '../../src/machine/remote.ts';

/** Drive the events in a known order without needing an image or a timer in the guest. */
function program() {
  const completion = Promise.withResolvers<End>();
  const signals: number[] = [];
  const credits: number[] = [];
  let events: StartEvents;
  const backend: Backend & { store(): void } = {
    config: emptyConfig(),
    init: null, ended: completion.promise, onConsole() {},
    async snapshot() { throw new Error('unexpected snapshot'); },
    async stats() { throw new Error('unexpected stats'); },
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
  return { backend, end: completion.resolve, signals, credits, get events() { return events; } };
}

function machine(backend: Backend) {
  return new LinuxMachine(backend, {}, () => { throw new Error('unexpected snapshot'); });
}

function worker(t: TestContext) {
  const guest = program();
  const { port1, port2 } = new MessageChannel();
  t.after(() => { port1.close(); port2.close(); });
  serveMachine(port2, guest.backend);
  const remote = new RemoteMachine(port1, guest.backend.config, null, () => {});
  return { guest, linux: machine(remote) };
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
  const p = machine(guest.backend).spawn('parent');
  const writer = p.stdin.getWriter();
  const e = guest.events;
  e.started(1, 0, '');
  e.closed(1);
  e.closed(2);
  e.exited(0);
  e.settled();
  await p.done;
  guest.end({ reason: 'shutdown', exitCode: 0, message: '' });
  await assert.rejects(writer.closed, { code: 'SHUT_DOWN' });
});

test('exec stops collecting at the output limit and drains in-flight chunks only once', async () => {
  const guest = program();
  const input = new ReadableStream<string>();
  const result = machine(guest.backend).exec('writer', { input, maxOutput: 4 });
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
  const result = machine(guest.backend).exec('parent', { input, maxOutput: 1 });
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

const spec: StartSpec = { argv: ['cat'], cwd: '/', env: {}, user: '', terminal: null, window: WINDOW };

test('queued output keeps chunk order and returns the unread credit once on cancel', async () => {
  const guest = program();
  const p = new RunningProcess(guest.backend, spec, () => {});
  const reader = p.stdout.getReader();
  const e = guest.events;
  e.started(1, 0, '');
  for (let i = 0; i < 2048; i++) e.output(1, Uint8Array.of(i, i >> 8));
  assert.equal(guest.credits.length, 0);
  for (let i = 0; i < 1025; i++) {
    const { value } = await reader.read();
    assert.deepEqual(value, Uint8Array.of(i, i >> 8));
  }
  assert.deepEqual(guest.credits.splice(0), Array(1025).fill(2));
  e.output(1, Uint8Array.of(42));
  await reader.cancel();
  assert.deepEqual(guest.credits, [1023 * 2 + 1]);
  e.output(1, Uint8Array.of(1, 2, 3));
  e.closed(1);
  assert.deepEqual(guest.credits, [1023 * 2 + 1, 3]);
  assert.equal((await reader.read()).done, true);
});

function controlled() {
  let events!: StartEvents;
  let pending = 0, peak = 0, kills = 0, credit = 0;
  const sent: Uint8Array[] = [];
  const backend = {
    start(_spec: StartSpec, e: StartEvents): Started {
      events = e;
      return {
        write(b) {
          sent.push(b);
          pending += b.length;
          peak = Math.max(peak, pending);
        },
        end() {}, resize() {},
        signal() { kills++; },
        more(_, n) { credit += n; },
      };
    },
  } as Backend;
  return {
    backend, sent,
    get events() { return events; },
    get peak() { return peak; },
    get kills() { return kills; },
    get credit() { return credit; },
    async drain() {
      while (pending) {
        const n = Math.min(pending, 65533);
        pending -= n;
        events.taken(n);
        await Promise.resolve();
      }
    },
  };
}

test('one input window across writes and partial acknowledgements', async () => {
  for (const size of [WINDOW - 1, WINDOW, WINDOW + 1, 16 * WINDOW]) {
    const c = controlled();
    const p = new RunningProcess(c.backend, spec, () => {});
    const w = p.stdin.getWriter();
    await w.write('abc');
    const data = Buffer.alloc(size + 7).subarray(7);
    for (let i = 0; i < size; i++) data[i] = i * 71;
    const writing = w.write(data);
    await Promise.resolve();
    await c.drain();
    await writing;
    assert.equal(c.peak, WINDOW);
    const expected = Buffer.concat([Buffer.from('abc'), data]);
    data.fill(0);
    assert.deepEqual(Buffer.concat(c.sent), expected);
    await w.close();
  }
});

test('a blocked transfer stops on close, abort, timeout or shutdown', async () => {
  for (const why of ['close', 'abort', 'timeout', 'shutdown']) {
    const c = controlled();
    const controller = new AbortController();
    let stop!: () => void;
    const input = new ReadableStream<Uint8Array>({ start(stream) { stream.enqueue(new Uint8Array(3 * WINDOW)); } });
    const result = collect(c.backend, spec, { input, signal: controller.signal, timeout: why === 'timeout' ? 10 : undefined }, (d) => {
      stop = () => d.fail(new LinuxError('SHUT_DOWN', 'off'));
      return () => {};
    });
    await Promise.resolve();
    assert.equal(c.peak, WINDOW);
    if (why === 'close') {
      c.events.closed(0);
      c.events.exited(0);
      c.events.settled();
      await result;
    } else {
      if (why === 'abort') controller.abort();
      if (why === 'shutdown') stop();
      await assert.rejects(result, why === 'abort' ? { name: 'AbortError' } : { code: why === 'timeout' ? 'ETIMEDOUT' : 'SHUT_DOWN' });
    }
    await c.drain();
    assert.equal(input.locked, false);
    assert.equal(c.sent.length, 1);
    assert.equal(c.kills, Number(why === 'abort' || why === 'timeout'));
  }
});

test('output limits apply per stream and late events only return credit', async () => {
  const c = controlled();
  let cleanups = 0;
  const result = collect(c.backend, spec, { maxOutput: 2 }, () => () => { cleanups++; });
  c.events.output(1, Uint8Array.of(1, 2));
  c.events.output(2, Uint8Array.of(3, 4));
  assert.equal(c.kills, 0);
  c.events.output(2, Uint8Array.of(5));
  c.events.output(1, Uint8Array.of(6));
  c.events.settled();
  await assert.rejects(result, { code: 'OUTPUT_LIMIT' });
  assert.equal(c.kills, 1);
  assert.equal(cleanups, 1);
  assert.equal(c.credit, 6);
});

test('aborting a writer wakes a write awaiting credit', async () => {
  const c = controlled();
  const p = new RunningProcess(c.backend, spec, () => {});
  const writer = p.stdin.getWriter();
  const writing = writer.write(new Uint8Array(WINDOW * 2));
  await Promise.resolve();
  assert.equal(c.peak, WINDOW);
  await writer.abort();
  await writing;
  await c.drain();
  assert.equal(c.sent.length, 1);
});

test('cleanup releases a pending reader even while producer cancellation is still running', async () => {
  const c = controlled();
  const cancel = Promise.withResolvers<void>();
  const input = new ReadableStream<Uint8Array>({ cancel: () => cancel.promise });
  const result = collect(c.backend, spec, { input }, () => () => {});
  assert.equal(input.locked, true);
  c.events.closed(0);
  assert.equal(input.locked, false);
  c.events.exited(0);
  c.events.settled();
  await result;
  cancel.resolve();
});
