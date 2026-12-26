/** Programs in a machine, as streams and promises. */
import type { ExecOptions, ExecResult, ExitStatus, LinuxProcess, TerminalSize } from './api.ts';
import { kernelError, LinuxError } from './error.ts';
import type { Backend, Started, StartEvents, StartSpec } from './machine/backend.ts';
import { signalName, signalNumber } from './machine/signals.ts';
import type { WinSize } from './tty/termios.ts';

const encoder = new TextEncoder();
export const bytesOf = (data: string | Uint8Array): Uint8Array => (typeof data === 'string' ? encoder.encode(data) : data);
export const windowSize = (s: TerminalSize): WinSize => ({ rows: s.rows, cols: s.columns, xpixel: 0, ypixel: 0 });
/** Bytes that may be on the way in each direction. */
export const WINDOW = 1 << 20;
const MAX_OUTPUT = 64 * 2 ** 20;

function exitStatus(status: number): ExitStatus {
  const signal = status & 0x7f;
  return signal ? { exitCode: 128 + signal, signal: signalName(signal) } : { exitCode: (status >> 8) & 0xff, signal: null };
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
  async write(bytes: Uint8Array): Promise<void> {
    if (!this.open || bytes.length === 0) return;
    this.onWay += bytes.length;
    this.program().write(bytes.slice());
    while (this.open && this.onWay >= WINDOW) await new Promise<void>((done) => (this.wake = done));
  }
  end(): void {
    if (this.open) this.program().end();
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
  private readonly chunks: Uint8Array[] = [];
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
          for (const c of this.chunks.splice(0)) this.more(c.length);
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
  /** Keep shutdown handling until the result and all three streams are finished. */
  private left = 4;
  private readonly program: Started;
  private readonly input = new Input(() => this.program);
  private readonly outputs = [1 as const, 2 as const].map((n) => new Output((bytes) => this.program.more(n, bytes)));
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
        this.inputControl?.error(new LinuxError('EPIPE', 'the program does not read its input any more'));
        this.less();
      },
      taken: (n) => this.input.taken(n),
      exited: (status) => this.ended.resolve(exitStatus(status)),
      settled: () => {
        this.drained.resolve(this.ended.promise);
        this.less();
      },
    };
    this.stdin = new WritableStream<Uint8Array | string>({
      start: (c) => void (this.inputControl = c),
      write: (data) => this.input.write(bytesOf(data)),
      close: () => this.input.end(),
      abort: () => this.input.end(),
    });
    this.program = backend.start(spec, events);
    if (!spec.terminal) return;
    this.outputs[1]!.end();
    this.less();
  }
  private less(): void {
    if (--this.left === 0) this.onGone();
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
    this.program.signal(n);
  }
  resize(size: TerminalSize): void {
    this.program.resize(windowSize(size));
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
  let parts: [Uint8Array[], Uint8Array[]] | null = [[], []];
  const lengths = [0, 0];
  let status: ExitStatus | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const feed = new Input(() => program);
  let source: ReadableStreamDefaultReader<Uint8Array | string> | null = null;

  const closeInput = (): void => {
    feed.close();
    if (!source) return;
    const reader = source;
    source = null;
    reader.cancel().catch(() => {});
    reader.releaseLock();
  };
  const done = (): boolean => {
    if (!parts) return false;
    parts = null;
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
    unregister();
    closeInput();
    return true;
  };
  const giveUp = (reason: unknown): void => {
    if (!done()) return;
    program.signal(9);
    reject(reason);
  };
  const onAbort = (): void => giveUp(signal!.reason);
  const program = backend.start(spec, {
    started: (_pid, errno, what) => {
      if (errno === 0 || !done()) return;
      reject(startError(errno, what));
    },
    output: (n, bytes) => {
      // Continue draining inherited pipes without keeping output after exec has finished.
      program.more(n, bytes.length);
      if (!parts) return;
      lengths[n - 1]! += bytes.length;
      if (lengths[n - 1]! > maxOutput) return giveUp(new LinuxError('OUTPUT_LIMIT', `${spec.argv[0]} wrote more than ${maxOutput} bytes`));
      parts[n - 1]!.push(bytes);
    },
    closed: (n) => {
      if (n === 0) closeInput();
    },
    taken: (n) => feed.taken(n),
    exited: (s) => (status = exitStatus(s)),
    settled: () => {
      const collected = parts;
      if (!collected) return;
      done();
      const [out, err] = collected.map(join) as [Uint8Array, Uint8Array];
      const text = new TextDecoder();
      resolve(encoding === 'bytes' ? { ...status!, stdout: out, stderr: err } : { ...status!, stdout: text.decode(out), stderr: text.decode(err) });
    },
  });
  const unregister = register({
    fail: (e) => {
      if (done()) reject(e);
    },
  });
  if (timeout !== undefined) timer = setTimeout(() => giveUp(new LinuxError('ETIMEDOUT', `${spec.argv[0]} was still running after ${timeout} ms`)), timeout);
  signal?.addEventListener('abort', onAbort);

  const send = async (): Promise<void> => {
    if (input instanceof ReadableStream) {
      source = input.getReader();
      while (feed.open) {
        const { done: last, value } = await source.read();
        if (last || !feed.open) break;
        await feed.write(bytesOf(value));
      }
    } else if (input !== undefined) await feed.write(bytesOf(input));
    feed.end();
  };
  send().catch(giveUp);
  return promise;
}
