/** Programs in a machine, as streams and promises. */
import type { ExecOptions, ExecResult, ExitStatus, LinuxProcess, TerminalSize } from './api.ts';
import { kernelError, LinuxError } from './error.ts';
import { Queue } from './lib/queue.ts';
import type { Backend, Started, StartEvents, StartSpec } from './machine/backend.ts';
import { signalName, signalNumber } from './machine/signals.ts';
import type { WinSize } from './tty/termios.ts';

const encoder = new TextEncoder();
/** The machine may use these bytes after the caller reuses its buffer. */
export const ownedBytes = (data: string | Uint8Array): Uint8Array<ArrayBuffer> => (typeof data === 'string' ? encoder.encode(data) : new Uint8Array(data));
export const windowSize = (s: TerminalSize): WinSize => ({ rows: s.rows, cols: s.columns, xpixel: 0, ypixel: 0 });
/** Bytes that may be on the way in each direction. */
export const WINDOW = 1 << 20;
const MAX_OUTPUT = 64 * 2 ** 20;

function exitStatus(status: number, usage?: ExitStatus['usage']): ExitStatus {
  const signal = status & 0x7f;
  const result = signal ? { exitCode: 128 + signal, signal: signalName(signal) } : { exitCode: (status >> 8) & 0xff, signal: null };
  return usage ? { ...result, usage } : result;
}

function startError(errno: number, what: string): LinuxError {
  const e = kernelError(errno, what);
  return e.code === 'EINVAL' && what.startsWith('user ') ? new LinuxError('EINVAL', `there is no ${what} in the machine`) : e;
}

/** Nobody has to listen to these, so a failure must not count as one that was missed. */
function quiet<T>(): PromiseWithResolvers<T> {
  const p = Promise.withResolvers<T>();
  p.promise.catch(() => {});
  return p;
}

/** Something that ends when the machine does. */
export interface Dependent {
  fail(e: LinuxError): void;
}

/** What goes into a program. Waits when that is slower than whoever writes. */
class Input {
  open = true;
  private onWay = 0;
  private wake: (() => void) | null = null;
  private readonly program: () => Started;

  constructor(program: () => Started) {
    this.program = program;
  }
  /** Resolves when there is room for more. */
  async write(data: Uint8Array | string, snapshot = false): Promise<void> {
    // Direct exec input belongs to the caller again as soon as exec returns.
    // A stream writer can reuse its chunk once this write resolves.
    const owned = snapshot || typeof data === 'string';
    const bytes = owned ? ownedBytes(data) : data;
    for (let at = 0; this.open && at < bytes.length; ) {
      const size = Math.min(WINDOW - this.onWay, bytes.length - at);
      const part = size === bytes.length ? bytes : bytes.subarray(at, at + size);
      this.onWay += size;
      at += size;
      this.program().write(owned ? part : new Uint8Array(part));
      while (this.open && this.onWay >= WINDOW) await new Promise<void>((done) => (this.wake = done));
      this.wake = null;
    }
  }
  end(): void {
    if (!this.open) return;
    this.close();
    this.program().end();
  }
  taken(n: number): void {
    this.onWay -= n;
    this.wake?.();
  }
  /** Nobody reads it any more. */
  close(): void {
    this.open = false;
    this.wake?.();
  }
}

/** Output that waits until somebody reads it. */
class Output {
  readonly stream: ReadableStream<Uint8Array>;
  private readonly chunks = new Queue<Uint8Array>();
  private readonly more: (n: number) => void;
  private controller: ReadableStreamDefaultController<Uint8Array> | null = null;
  private reader: (() => void) | null = null;
  private ended = false;
  private ignored = false;

  constructor(more: (n: number) => void) {
    this.more = more;
    this.stream = new ReadableStream<Uint8Array>(
      {
        start: (c) => void (this.controller = c),
        pull: async () => {
          if (this.chunks.length === 0 && !this.ended) await new Promise<void>((done) => (this.reader = done));
          this.reader = null;
          const next = this.chunks.shift();
          if (next) {
            this.controller!.enqueue(next);
            this.more(next.length);
          } else if (!this.ignored) this.controller!.close();
        },
        cancel: () => {
          this.ignored = true;
          // A single credit lets a worker resume without one message per discarded chunk.
          let unread = 0;
          for (const c of this.chunks) unread += c.length;
          this.chunks.clear();
          if (unread) this.more(unread);
          this.reader?.();
        },
      },
      { highWaterMark: 0 },
    );
  }
  push(bytes: Uint8Array): void {
    if (this.ignored) return this.more(bytes.length);
    this.chunks.push(bytes);
    this.reader?.();
  }
  end(): void {
    this.ended = true;
    this.reader?.();
  }
}

export class RunningProcess implements LinuxProcess, Dependent {
  readonly stdin: WritableStream<Uint8Array | string>;
  private readonly started = quiet<number>();
  private readonly ended = quiet<ExitStatus>();
  private readonly drained = quiet<ExitStatus>();
  /** A child can keep a stream open after the program itself has settled. */
  private left = 4;
  private program: Started | null;
  private readonly input = new Input(() => this.program!);
  private readonly outputs = [1 as const, 2 as const].map((n) => new Output((bytes) => this.program?.more(n, bytes)));
  private inputControl: WritableStreamDefaultController | null = null;
  private readonly onGone: () => void;

  constructor(backend: Backend, spec: StartSpec, onGone: (p: Dependent) => void) {
    this.onGone = () => onGone(this);
    const events: StartEvents = {
      started: (pid, errno, what) => {
        if (errno === 0) this.started.resolve(pid);
        else this.fail(startError(errno, what));
      },
      output: (n, bytes) => this.outputs[n - 1]!.push(bytes),
      closed: (n) => {
        if (n > 0) {
          this.outputs[n - 1]!.end();
          return this.less();
        }
        this.input.close();
        // The stream keeps its error. Create it outside the kernel stack so
        // retaining stdin after shutdown also lets the guest memory go.
        queueMicrotask(() => this.inputControl?.error(new LinuxError('EPIPE', 'the program does not read its input any more')));
        this.less();
      },
      taken: (n) => this.input.taken(n),
      exited: (status, usage) => {
        this.ended.resolve(exitStatus(status, usage));
      },
      settled: () => {
        this.drained.resolve(this.ended.promise);
        this.less();
      },
    };
    this.stdin = new WritableStream<Uint8Array | string>({
      start: (c) => {
        this.inputControl = c;
        // Abort can arrive while the underlying write waits for credit.
        c.signal.addEventListener('abort', () => {
          this.input.end();
        }, { once: true });
      },
      write: (data) => this.input.write(data),
      close: () => this.input.end(),
      abort: () => this.input.end(),
    });
    this.program = backend.start(spec, events);
    if (!spec.terminal) return;
    this.outputs[1]!.end();
    this.less();
  }
  private less(): void {
    if (--this.left !== 0) return;
    this.program = null;
    this.onGone();
  }
  get pid(): Promise<number> {
    return this.started.promise;
  }
  get exit(): Promise<ExitStatus> {
    return this.ended.promise;
  }
  get done(): Promise<ExitStatus> {
    return this.drained.promise;
  }
  get stdout(): ReadableStream<Uint8Array> {
    return this.outputs[0]!.stream;
  }
  get stderr(): ReadableStream<Uint8Array> {
    return this.outputs[1]!.stream;
  }

  fail(e: LinuxError): void {
    this.program = null;
    this.onGone();
    this.started.reject(e);
    this.ended.reject(e);
    this.drained.resolve(this.ended.promise);
    this.input.close();
    this.inputControl?.error(e);
    for (const o of this.outputs) o.end();
  }
  kill(signal: string | number = 'SIGTERM'): void {
    const n = signalNumber(signal);
    if (n === 0) throw new LinuxError('EINVAL', `there is no signal ${signal}`);
    this.program?.signal(n);
  }
  resize(size: TerminalSize): void {
    this.program?.resize(windowSize(size));
  }
}

function join(parts: Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0]!;
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** Run a program to its end and collect what it writes. */
export function collect(backend: Backend, spec: StartSpec, options: ExecOptions & { encoding?: 'bytes' }, register: (d: Dependent) => () => void): Promise<ExecResult<string | Uint8Array>> {
  const { input, timeout, signal, maxOutput = MAX_OUTPUT, encoding } = options;
  const { promise, resolve, reject } = Promise.withResolvers<ExecResult<string | Uint8Array>>();
  if (signal?.aborted) {
    reject(signal.reason);
    return promise;
  }
  const parts: [Uint8Array[], Uint8Array[]] = [[], []];
  const lengths = [0, 0];
  let status: ExitStatus | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const feed = new Input(() => program);
  let source: ReadableStreamDefaultReader<Uint8Array | string> | null = null;

  let finished = false;
  const closeInput = (): void => {
    feed.close();
    if (!source) return;
    const reader = source;
    source = null;
    // Cancellation settles pending reads. The producer may take longer to clean up.
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  };
  const done = (): void => {
    finished = true;
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
    unregister();
    // A background child can still be waiting for EOF on an inherited pipe.
    feed.end();
    closeInput();
  };
  const fail = (reason: unknown, kill = false): void => {
    if (finished) return;
    done();
    parts[0].length = parts[1].length = 0;
    if (kill) program.signal(9);
    reject(reason);
  };
  const giveUp = (reason: unknown): void => fail(reason, true);
  const onAbort = (): void => giveUp(signal!.reason);
  const program = backend.start(spec, {
    started: (_pid, errno, what) => {
      if (errno !== 0) fail(startError(errno, what));
    },
    output: (n, bytes) => {
      // Continue draining inherited pipes without keeping output after exec has finished.
      program.more(n, bytes.length);
      if (finished) return;
      lengths[n - 1]! += bytes.length;
      if (lengths[n - 1]! > maxOutput) return giveUp(new LinuxError('OUTPUT_LIMIT', `${spec.argv[0]} wrote more than ${maxOutput} bytes`));
      parts[n - 1]!.push(bytes);
    },
    closed: (n) => {
      if (n === 0) closeInput();
    },
    taken: (n) => feed.taken(n),
    exited: (s, usage) => (status = exitStatus(s, usage)),
    settled: () => {
      if (finished) return;
      done();
      const [out, err] = parts.map(join) as [Uint8Array, Uint8Array];
      parts[0].length = parts[1].length = 0;
      if (encoding === 'bytes') return resolve({ ...status!, stdout: out, stderr: err });
      const text = new TextDecoder();
      resolve({ ...status!, stdout: text.decode(out), stderr: text.decode(err) });
    },
  });
  const unregister = register({ fail });
  if (timeout !== undefined) timer = setTimeout(() => giveUp(new LinuxError('ETIMEDOUT', `${spec.argv[0]} was still running after ${timeout} ms`)), timeout);
  signal?.addEventListener('abort', onAbort);

  const send = async (): Promise<void> => {
    if (input instanceof ReadableStream) {
      const reader = input.getReader();
      source = reader;
      while (feed.open) {
        const { done: last, value } = await reader.read();
        if (last || !feed.open) break;
        await feed.write(value);
      }
      if (source) {
        source = null;
        reader.releaseLock();
      }
    } else if (input !== undefined) await feed.write(input, true);
    feed.end();
  };
  send().catch(giveUp);
  return promise;
}
