/** Puts the interface of the library on top of a machine, wherever that runs. */
import type { BootOptions, End, ExecOptions, ExecResult, Forward, ForwardOptions, Linux, LinuxConsole, LinuxFiles, LinuxProcess, SpawnOptions } from './api.ts';
import { LinuxError } from './error.ts';
import type { ImageConfig } from './image/config.ts';
import type { Backend, FileBackend, StartSpec } from './machine/backend.ts';
import { bytesOf, collect, RunningProcess, WINDOW, windowSize } from './process.ts';
import type { Dependent } from './process.ts';

/** Text on the console that is kept while nobody reads it. */
const CONSOLE_KEEPS = 1 << 20;

class Files implements LinuxFiles {
  private readonly b: FileBackend;
  constructor(backend: FileBackend) {
    this.b = backend;
  }
  read(path: string, { offset = 0, length = Infinity } = {}): Promise<Uint8Array> {
    return this.b.read(path, offset, length);
  }
  async readText(path: string): Promise<string> {
    return new TextDecoder().decode(await this.read(path));
  }
  write(path: string, data: string | Uint8Array, options = {}): Promise<void> {
    return this.b.write(path, bytesOf(data), options);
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
    return this.b.unpack(archive, path);
  }
  pack(path: string): Promise<Uint8Array> {
    return this.b.pack(path);
  }
}

function makeConsole(backend: Backend): LinuxConsole {
  let controller: ReadableStreamDefaultController<Uint8Array>;
  const output = new ReadableStream<Uint8Array>({ start: (c) => void (controller = c) }, { highWaterMark: CONSOLE_KEEPS, size: (b) => b.length });
  // What nobody reads is lost, as on a real terminal.
  backend.onConsole = (bytes) => {
    if ((controller.desiredSize ?? 0) > 0) controller.enqueue(bytes);
  };
  return {
    output,
    write: (data) => backend.typeOnConsole(bytesOf(data)),
    resize: (size) => backend.resizeConsole(windowSize(size)),
  };
}

function environment(list: string[]): Record<string, string> {
  return Object.fromEntries(list.map((e) => [e.split('=', 1)[0]!, e.slice(e.indexOf('=') + 1)]));
}

export class LinuxMachine implements Linux {
  readonly files: LinuxFiles;
  readonly console: LinuxConsole;
  readonly ended: Promise<End>;
  private readonly backend: Backend;
  private readonly env: Record<string, string>;
  /** What fails when the machine stops. */
  private readonly running = new Set<Dependent>();

  constructor(backend: Backend, options: Pick<BootOptions, 'env' | 'hostname'>) {
    this.backend = backend;
    this.env = { ...environment(backend.config.env), HOSTNAME: options.hostname ?? 'linux-ts', ...options.env };
    this.files = new Files(backend.files);
    this.console = makeConsole(backend);
    this.ended = new Promise((resolve) => {
      backend.onEnd = (end) => {
        const e = new LinuxError('SHUT_DOWN', end.reason === 'panic' ? `the machine stopped after an error: ${end.message}` : 'the machine was switched off');
        for (const p of [...this.running]) p.fail(e);
        resolve(end);
      };
    });
  }
  get config(): ImageConfig {
    return this.backend.config;
  }
  get init(): string[] | null {
    return this.backend.init;
  }

  private specOf(command: string | string[] | undefined, options: SpawnOptions): StartSpec {
    const { config } = this;
    const argv = command === undefined ? [...config.entrypoint, ...config.command] : typeof command === 'string' ? ['/bin/sh', '-c', command] : command;
    if (argv.length === 0) throw new LinuxError('EINVAL', command === undefined ? 'the image does not say which program to run' : 'there is no program to run');
    const size = options.tty === true ? { columns: 80, rows: 24 } : options.tty || null;
    return {
      argv, env: { ...this.env, ...options.env }, cwd: options.cwd ?? config.workingDir, user: options.user ?? config.user,
      terminal: size && windowSize(size), window: WINDOW,
    };
  }

  spawn(command?: string | string[], options: SpawnOptions = {}): LinuxProcess {
    const p = new RunningProcess(this.backend, this.specOf(command, options), (d) => this.running.delete(d));
    this.running.add(p);
    return p;
  }
  exec(command: string | string[], options?: ExecOptions): Promise<ExecResult>;
  exec(command: string | string[], options: ExecOptions & { encoding: 'bytes' }): Promise<ExecResult<Uint8Array>>;
  async exec(command: string | string[], options: ExecOptions & { encoding?: 'bytes' } = {}): Promise<ExecResult | ExecResult<Uint8Array>> {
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
