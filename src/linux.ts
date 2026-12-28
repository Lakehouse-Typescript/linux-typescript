/** Puts the interface of the library on top of a machine, wherever that runs. */
import type { BootOptions, FileReadOptions, FileWriteOptions, End, ExecOptions, ExecResult, Forward, ForwardOptions, Linux, LinuxConsole, LinuxFiles, LinuxProcess, MachineSnapshot, SpawnOptions } from './api.ts';
import { LinuxError } from './error.ts';
import type { ImageConfig } from './image/config.ts';
import type { Backend, FileBackend, StartSpec } from './machine/backend.ts';
import { collect, ownedBytes, RunningProcess, WINDOW, windowSize } from './process.ts';
import type { Dependent } from './process.ts';

/** Text on the console that is kept while nobody reads it. */
const CONSOLE_KEEPS = 1 << 20;

function checkRange(offset: number, length: number): void {
  if (!Number.isSafeInteger(offset) || offset < 0 || (length !== Infinity && (!Number.isSafeInteger(length) || length < 0))) {
    throw new LinuxError('EINVAL', 'expected a nonnegative byte offset and length');
  }
}

class Files implements LinuxFiles {
  private readonly b: FileBackend;
  private readonly stopped: AbortSignal;
  constructor(backend: FileBackend, stopped: AbortSignal) {
    this.b = backend;
    this.stopped = stopped;
  }
  createReadStream(path: string, { offset = 0, length = Infinity, chunkSize = 256 << 10, signal: cancel }: FileReadOptions = {}): ReadableStream<Uint8Array> {
    checkRange(offset, length);
    if (!Number.isSafeInteger(chunkSize) || chunkSize <= 0 || chunkSize > 16 << 20) {
      throw new LinuxError('EINVAL', 'expected a chunk size from 1 byte to 16 MiB');
    }
    const b = this.b;
    const signal = AbortSignal.any(cancel ? [this.stopped, cancel] : [this.stopped]);
    let opening: Promise<number> | undefined;
    let closed = false;
    const close = async (): Promise<void> => {
      if (closed) return;
      closed = true;
      signal.removeEventListener('abort', abort);
      if (opening && !this.stopped.aborted) await b.closeStream(await opening, false);
    };
    let controller: ReadableStreamDefaultController<Uint8Array>;
    const abort = (): void => {
      controller.error(signal.reason);
      void close().catch(() => {});
    };
    return new ReadableStream({
      start(c) {
        controller = c;
        if (signal.aborted) abort();
        else signal.addEventListener('abort', abort, { once: true });
      },
      async pull(c) {
        try {
          const id = await (opening ??= b.openStream(path, offset, null));
          if (closed) return;
          const bytes = length ? await b.readChunk(id, Math.min(length, chunkSize)) : null;
          if (closed) return;
          if (bytes?.length) {
            length -= bytes.length;
            c.enqueue(bytes);
            if (length) return;
          }
          await close();
          c.close();
        } catch (e) {
          await close().catch(() => {});
          throw e;
        }
      },
      cancel: close,
    }, { highWaterMark: 0 });
  }
  createWriteStream(path: string, { signal: cancel, ...options }: FileWriteOptions = {}): WritableStream<Uint8Array> {
    if (options.append && options.atomic) throw new LinuxError('EINVAL', 'choose append or atomic replacement');
    const b = this.b;
    const signal = AbortSignal.any(cancel ? [this.stopped, cancel] : [this.stopped]);
    let id: number | undefined;
    let controller: WritableStreamDefaultController;
    const finish = async (commit: boolean): Promise<void> => {
      signal.removeEventListener('abort', abort);
      const handle = id;
      id = undefined;
      if (handle !== undefined && !this.stopped.aborted) await b.closeStream(handle, commit);
    };
    const abort = (): void => {
      controller.error(signal.reason);
      void finish(false).catch(() => {});
    };
    return new WritableStream({
      async start(c) {
        controller = c;
        signal.throwIfAborted();
        id = await b.openStream(path, 0, options);
        if (signal.aborted) abort();
        else signal.addEventListener('abort', abort, { once: true });
      },
      async write(bytes) {
        try {
          if (!(bytes instanceof Uint8Array)) throw new TypeError('expected a Uint8Array');
          for (let at = 0; at < bytes.length; at += WINDOW) {
            signal.throwIfAborted();
            const part = bytes.subarray(at, at + WINDOW);
            await b.writeChunk(id!, part);
            signal.throwIfAborted();
          }
        } catch (e) {
          await finish(false).catch(() => {});
          throw e;
        }
      },
      close: () => finish(true),
      abort: () => finish(false),
    });
  }
  async read(path: string, { offset = 0, length = Infinity } = {}): Promise<Uint8Array> {
    checkRange(offset, length);
    return this.b.read(path, offset, length);
  }
  async readText(path: string): Promise<string> {
    return new TextDecoder().decode(await this.read(path));
  }
  write(path: string, data: string | Uint8Array, options = {}): Promise<void> {
    return this.b.write(path, ownedBytes(data), { ...options });
  }
  async exists(path: string): Promise<boolean> {
    try {
      await this.b.stat(path, true);
      return true;
    } catch (e) {
      if (e instanceof LinuxError && (e.code === 'ENOENT' || e.code === 'ENOTDIR')) return false;
      throw e;
    }
  }
  stat(path: string) {
    return this.b.stat(path, true);
  }
  lstat(path: string) {
    return this.b.stat(path, false);
  }
  list(path: string) {
    return this.b.list(path);
  }
  mkdir(path: string, { mode = 0o755 } = {}): Promise<void> {
    return this.b.mkdir(path, mode);
  }
  remove(path: string, { recursive = false } = {}): Promise<void> {
    return this.b.remove(path, recursive);
  }
  rename(from: string, to: string): Promise<void> {
    return this.b.rename(from, to);
  }
  symlink(target: string, path: string): Promise<void> {
    return this.b.symlink(target, path);
  }
  readlink(path: string): Promise<string> {
    return this.b.readlink(path);
  }
  chmod(path: string, mode: number): Promise<void> {
    return this.b.chmod(path, mode);
  }
  chown(path: string, uid: number, gid: number): Promise<void> {
    return this.b.chown(path, uid, gid);
  }
  unpack(archive: Uint8Array, path: string): Promise<number> {
    return this.b.unpack(ownedBytes(archive), path);
  }
  pack(path: string): Promise<Uint8Array> {
    return this.b.pack(path);
  }
}

function makeConsole(backend: Backend): LinuxConsole {
  let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
  const output = new ReadableStream<Uint8Array>({
    start: (c) => void (controller = c),
    cancel: () => void (controller = null),
  }, { highWaterMark: CONSOLE_KEEPS, size: (b) => b.length });
  void backend.ended.then(() => controller?.close());
  // What nobody reads is lost, as on a real terminal.
  backend.onConsole = (bytes) => {
    if (controller && (controller.desiredSize ?? 0) > 0) controller.enqueue(bytes);
  };
  return {
    output,
    write: (data) => backend.typeOnConsole(ownedBytes(data)),
    resize: (size) => backend.resizeConsole(windowSize(size)),
  };
}

function environment(list: string[]): Record<string, string> {
  return Object.fromEntries(list.map((e) => [e.split('=', 1)[0]!, e.slice(e.indexOf('=') + 1)]));
}

type Template = Pick<MachineSnapshot, 'size' | 'clone'>;

export class LinuxMachine implements Linux {
  readonly files: LinuxFiles;
  readonly console: LinuxConsole;
  readonly ended: Promise<End>;
  private readonly backend: Backend;
  private readonly template: (bytes: Uint8Array) => Template;
  private readonly env: Record<string, string>;
  /** What fails when the machine stops. */
  private readonly running = new Set<Dependent>();

  constructor(backend: Backend, options: Pick<BootOptions, 'env' | 'hostname'>, template: (bytes: Uint8Array) => Template) {
    this.template = template;
    this.backend = backend;
    this.env = { ...environment(backend.config.env), HOSTNAME: options.hostname ?? 'linux-ts', ...options.env };
    const stopped = new AbortController();
    this.files = new Files(backend.files, stopped.signal);
    this.console = makeConsole(backend);
    this.ended = backend.ended.then((end) => {
      const e = new LinuxError('SHUT_DOWN', end.reason === 'panic' ? `the machine stopped after an error: ${end.message}` : 'the machine was switched off');
      stopped.abort(e);
      for (const p of this.running) p.fail(e);
      return end;
    });
  }
  get config(): ImageConfig {
    return this.backend.config;
  }
  get init(): string[] | null {
    return this.backend.init;
  }

  async snapshot(): Promise<MachineSnapshot> {
    const { size, clone } = this.template(await this.backend.snapshot());
    return {
      size, clone,
      async cloneMany(options) {
        const results = await Promise.allSettled(options.map((o) => clone(o)));
        const machines = results.flatMap((r) => r.status === 'fulfilled' ? [r.value] : []);
        const failure = results.find((r) => r.status === 'rejected');
        if (failure) {
          await Promise.allSettled(machines.map((m) => m.shutdown({ timeout: 0 })));
          throw failure.reason;
        }
        return machines;
      },
    };
  }
  stats() {
    return this.backend.stats();
  }

  private specOf(command: string | readonly string[] | undefined, options: SpawnOptions): StartSpec {
    const { config } = this;
    const argv = command === undefined ? [...config.entrypoint, ...config.command] : typeof command === 'string' ? ['/bin/sh', '-c', command] : [...command];
    if (argv.length === 0) throw new LinuxError('EINVAL', command === undefined ? 'the image does not say which program to run' : 'there is no program to run');
    const limits = options.limits && { ...options.limits };
    if (limits) {
      for (const [key, value] of Object.entries(limits)) {
        const min = key === 'openFiles' ? 3 : key === 'writtenBytes' ? 0 : 1;
        if (value !== undefined && (!Number.isSafeInteger(value) || value < min)) throw new LinuxError('EINVAL', `limits.${key} must be an integer of at least ${min}`);
      }
    }
    const size = options.tty === true ? { columns: 80, rows: 24 } : options.tty || null;
    return {
      argv, limits, env: { ...this.env, ...options.env }, cwd: options.cwd ?? config.workingDir, user: options.user ?? config.user,
      terminal: size && windowSize(size), window: WINDOW,
    };
  }

  spawn(command?: string | readonly string[], options: SpawnOptions = {}): LinuxProcess {
    const p = new RunningProcess(this.backend, this.specOf(command, options), (d) => this.running.delete(d));
    this.running.add(p);
    return p;
  }
  exec(command: string | readonly string[], options: ExecOptions & { encoding: 'bytes' }): Promise<ExecResult<Uint8Array>>;
  exec(command: string | readonly string[], options?: ExecOptions): Promise<ExecResult>;
  async exec(command: string | readonly string[], options: ExecOptions & { encoding?: 'bytes' } = {}): Promise<ExecResult | ExecResult<Uint8Array>> {
    const result = await collect(this.backend, this.specOf(command, options), options, (d) => {
      this.running.add(d);
      return () => this.running.delete(d);
    });
    return result as ExecResult | ExecResult<Uint8Array>;
  }

  async forward({ guest, host = guest, address = '127.0.0.1', protocol = 'tcp' }: ForwardOptions): Promise<Forward> {
    return this.backend.forward({ address, host, guest, protocol });
  }
  shutdown({ timeout = 2000 } = {}): Promise<void> {
    return this.backend.shutdown(timeout);
  }
  [Symbol.asyncDispose](): Promise<void> {
    return this.shutdown();
  }
}
