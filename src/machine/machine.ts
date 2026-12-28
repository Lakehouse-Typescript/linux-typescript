/** A complete machine: kernel, root disk, network and the programs that its owner starts. */
import { MemoryFile, SparseDisk } from '../fs/sparse-disk.ts';
import { copyDisk } from '../image/convert.ts';
import { PAGE_SIZE } from '../cpu/layout.ts';
import { findInit, mountRoot } from './root.ts';
import type { BlockDevice } from '../fs/block.ts';
import { HostFs, hostFsType } from '../fs/hostfs.ts';
import type { HostFolder } from '../fs/hostfs.ts';
import { attachMount, MS_NODEV, MS_NOSUID, MS_RDONLY, MS_RELATIME } from '../fs/mount.ts';
import { isDir, isLink, O_CREAT, O_WRONLY } from '../fs/vfs.ts';
import type { OpenFile, SuperBlock } from '../fs/vfs.ts';
import { walk } from '../fs/walk.ts';
import { kernelError, LinuxError } from '../error.ts';
import { readConfig } from '../image/build.ts';
import { emptyConfig } from '../image/config.ts';
import type { ImageConfig } from '../image/config.ts';
import { createKernel, startInit } from '../kernel/boot.ts';
import type { InitOptions } from '../kernel/boot.ts';
import { ENXIO, Errno, fail } from '../kernel/errno.ts';
import type { Host, Kernel } from '../kernel/kernel.ts';
import { makeDirectories, readWhole, writeWhole } from '../kernel/outside.ts';
import type { Task } from '../kernel/task.ts';
import type { Blocking } from '../kernel/wait.ts';
import { decodeText, encodeText, fromBytes, toBytes } from '../lib/bytes.ts';
import { Gateway } from '../net/gateway.ts';
import type { HostNetwork } from '../net/gateway/host.ts';
import type { WinSize } from '../tty/termios.ts';
import type { Backend, End, EndReason, ForwardRequest, MachineStats, Started, StartEvents, StartSpec } from './backend.ts';
import { MachineFiles } from './files.ts';
import { signalNumber } from './signals.ts';

export interface Share {
  /** Directory in the machine where it appears. */
  guest: string;
  folder: HostFolder;
  /** Files of this user of the host belong to root. */
  owner: { uid: number; gid: number };
}

export interface MachineOptions {
  host: Host;
  /** Has the root filesystem, on the whole disk or in one of its partitions. */
  disk: BlockDevice & { close?(): void };
  /** The changes are needed later, so the disk is left in order. */
  keep: boolean;
  memoryMB: number;
  hostname: string;
  /** Null for a machine without a network. */
  network: HostNetwork | null;
  /** The machine may connect to services on the computer that it runs on, as 10.0.2.2. */
  loopback: boolean;
  shares: Share[];
  /** A program that wants to be process 1. Without it, process 1 only waits. "auto" looks for an init system. */
  init: string[] | 'auto' | null | ((config: ImageConfig) => string[] | 'auto' | null);
  env: Record<string, string>;
  interpretOnly?: boolean;
  maxCodeBytes?: number;
  reuseModules?: boolean;
  /** Called with true when somebody waits for the machine, and with false when nobody does any more. */
  busy?: (busy: boolean) => void;
}

const exitCodeOf = (status: number): number => (status & 0x7f ? 128 + (status & 0x7f) : (status >> 8) & 0xff);

export class Machine implements Backend {
  // Closed public handles can outlive the machine and all its guest memory.
  private active: Kernel | null;
  get kernel(): Kernel {
    if (!this.active) throw this.offError();
    return this.active;
  }
  readonly files: MachineFiles;
  config: ImageConfig = emptyConfig();
  init: string[] | null = null;
  private readonly completion = Promise.withResolvers<End>();
  readonly ended = this.completion.promise;
  private consoleEar: ((bytes: Uint8Array) => void) | null = null;
  /** What came on the console before anybody listened. */
  private early: Uint8Array[] = [];
  private readonly options: MachineOptions;
  private root: SuperBlock | null = null;
  private gateway: Gateway | null = null;
  private end: End | null = null;
  private stopping: Promise<void> | null = null;
  private diskError: End['diskError'];
  /** Those who wait for something that will not come once the machine is off. */
  private readonly waiting = new Set<() => void>();
  /** Things that somebody outside waits for. */
  private uses = 0;

  private constructor(options: MachineOptions) {
    this.options = options;
    const { host } = options;
    this.active = createKernel({
      host: {
        ...host,
        steady: () => host.steady(),
        epoch: () => host.epoch(),
        // A mistake in the kernel ends the machine, and not the program that uses this library.
        soon: (fn) => host.soon(() => this.guard(fn)),
        later: (ms, fn) => host.later(ms, () => this.guard(fn)),
      },
      memoryMB: options.memoryMB,
      interpretOnly: options.interpretOnly,
      maxCodeBytes: options.maxCodeBytes,
      reuseModules: options.reuseModules,
      logLevel: 6,
      console: { output: (b) => (this.consoleEar ? this.consoleEar(b.slice()) : this.early.length < 4096 && this.early.push(b.slice())) },
    });
    this.files = new MachineFiles((name, routine) => this.run(name, routine));
    this.kernel.onPanic = (message) => this.over('panic', 255, message);
    this.kernel.onPowerOff = (kind) => {
      this.settle();
      this.over(kind === 'restart' ? 'restart' : 'poweroff', 0, '');
    };
    this.kernel.processes.onInitExit = (status) => {
      this.settle();
      this.over('init', exitCodeOf(status), '');
    };
  }

  private use(n: 1 | -1): void {
    this.uses += n;
    if (n === 1 ? this.uses === 1 : this.uses === 0) this.options.busy?.(n === 1);
  }
  /** Run a routine in the kernel. Fails when the machine stops before it is done. */
  private run<T>(name: string, routine: (t: Task) => Blocking<T>): Promise<T> {
    this.check();
    return new Promise((resolve, reject) => {
      const stop = (): void => reject(this.offError());
      this.waiting.add(stop);
      this.use(1);
      const done = (): void => {
        if (this.waiting.delete(stop)) this.use(-1);
      };
      this.kernel.outside.run(name, routine).finally(done).then(resolve, reject);
    });
  }
  private guard(fn: () => void): void {
    try {
      fn();
    } catch (e) {
      if (this.end) return;
      this.kernel.panic(e instanceof Error ? (e.stack ?? e.message) : String(e));
    }
  }
  set onConsole(ear: (bytes: Uint8Array) => void) {
    this.consoleEar = ear;
    for (const b of this.early.splice(0)) ear(b);
  }

  private offError(): LinuxError {
    return new LinuxError('SHUT_DOWN', this.end?.reason === 'panic' ? `the machine stopped after an error: ${this.end.message}` : 'the machine is off');
  }
  private check(): void {
    if (this.end) throw this.offError();
  }
  /** Write everything to the disk now that would be written a little later. */
  store(): void {
    if (!this.root || !this.options.keep) return;
    try {
      this.kernel.filesystems.syncAll();
    } catch (e) {
      // A later sync can retry a failed background save.
      if (!(e instanceof Errno)) throw e;
      this.kernel.log(3, `cannot sync the disk: ${e.name}`);
    }
  }
  private diskFailure(e: unknown): void {
    if (this.diskError) return;
    const error = e instanceof Errno ? kernelError(e.errno, 'cannot save the disk') : e;
    const code = error instanceof Error && 'code' in error && typeof error.code === 'string' ? error.code : 'EIO';
    const message = error instanceof LinuxError ? error.message : `cannot save the disk: ${error instanceof Error ? error.message : String(error)}`;
    this.diskError = { code, message };
    // A user log callback must leave the rest of shutdown free to run.
    try { this.kernel.log(3, message); } catch { /* Keep the storage error. */ }
  }
  /** Bring the disk into order for the next one who uses it. Also for when there is no time for a proper shutdown. */
  settle(): void {
    if (!this.active) return;
    const { root, kernel } = this;
    this.root = null;
    if (!root || !this.options.keep) return;
    try {
      kernel.filesystems.syncAll();
      if (!root.readOnly) root.remount(true, '');
    } catch (e) {
      this.diskFailure(e);
    }
  }
  private over(reason: EndReason, exitCode: number, message: string): void {
    if (this.end) return;
    this.end = { reason, exitCode, message };
    this.kernel.halt();
    // Host handles outlive the guest. Release each even if another close fails.
    const release = (close: () => void): void => {
      try { close(); } catch { /* Keep closing the other resources. */ }
    };
    for (const sb of this.kernel.filesystems.instances) if (sb instanceof HostFs) release(() => sb.shutdown());
    release(() => this.gateway?.close());
    try {
      this.options.disk.close?.();
    } catch (e) {
      if (this.options.keep) this.diskFailure(e);
    }
    if (this.diskError) this.end.diskError = this.diskError;
    this.active = null;
    this.root = null;
    this.gateway = null;
    this.files.forgetStreams();
    for (const stop of this.waiting) stop();
    this.waiting.clear();
    if (this.uses > 0) this.options.busy?.(false);
    this.uses = -Infinity;
    this.completion.resolve(this.end);
  }

  /** Take ownership of the disk, including when startup fails. */
  static async boot(options: MachineOptions): Promise<Machine> {
    let machine: Machine | undefined;
    try {
      machine = new Machine(options);
      await machine.initialize();
      return machine;
    } catch (e) {
      if (!machine) options.disk.close?.();
      else {
        try {
          machine.settle();
        } finally {
          machine.over('panic', 255, 'it could not start');
        }
      }
      throw e instanceof Errno ? kernelError(e.errno, 'cannot start from this disk') : e;
    }
  }

  private async initialize(): Promise<void> {
    const { kernel, options } = this;
    const { disk, hostname } = options;
    kernel.devices.addDisk(disk);
    const env = { TERM: 'linux', HOME: '/root', ...options.env };
    const started = Promise.withResolvers<number>();
    await new Promise<void>((resolve, reject) => {
      kernel.post(() => {
        try {
          const start: InitOptions = { hostname, started: started.resolve };
          const t = startInit(
            kernel,
            (first) => {
              const root = mountRoot(kernel, first, disk.name);
              this.root = root;
              const stored = readConfig(root.root);
              this.config = stored ?? this.config;
              const init = typeof options.init === 'function' ? options.init(this.config) : options.init;
              this.init = init === 'auto' ? findInit(root.root, stored) : init;
              if (this.init && !this.init.length) throw new LinuxError('EINVAL', 'init needs a program to run');
              start.argv = this.init?.map(encodeText);
              start.env = [...this.config.env, ...Object.entries(env).map(([k, v]) => `${k}=${v}`)].map(encodeText);
              return root;
            },
            start,
          );
          this.connect(t);
          // Nothing has to wait yet.
          for (const s of options.shares) this.share(t, s).next();
          resolve();
        } catch (e) {
          kernel.halt();
          reject(e);
        }
      });
    });
    // Without its first program the machine is off by now.
    const names = this.end ? null : this.run('names', (t) => this.writeNames(t)).catch((e: unknown) => {
      // Init can finish while its hostname files are still being written.
      if (!(e instanceof LinuxError && e.code === 'SHUT_DOWN' && this.end)) throw e;
    });
    if (this.init) {
      names?.catch(() => {});
      // Such a machine has something to do by itself.
      if (!this.end) this.use(1);
      const errno = await Promise.race([started.promise, this.ended]);
      if (typeof errno !== 'number') throw this.offError();
      if (errno !== 0) throw kernelError(errno, this.init[0]!);
    }
    await names;
  }
  private connect(t: Task): void {
    const { net } = t.ns;
    net.setUp(net.lo, true);
    const { network, loopback, hostname } = this.options;
    if (!network) return;
    this.gateway = new Gateway(net, network, { loopback, hostname });
    this.gateway.configureGuest();
  }
  /** Show a directory or a file of the host. */
  private *share(t: Task, { guest, folder, owner }: Share): Blocking<void> {
    const { readOnly } = folder;
    const { filesystems, files } = this.kernel;
    const path = encodeText(guest);
    const stat = folder.lstat([]);
    if (!stat || isLink(stat.mode)) throw new LinuxError('ENOENT', `what should appear as ${guest} does not exist`);
    const type = hostFsType(this.kernel, folder, owner);
    const sb = type.mount({ task: t, typeName: type.name, source: 'host', readOnly, options: '', settings: null, blockDevice: () => fail(ENXIO) });
    filesystems.adopt(sb);
    try {
      yield* makeDirectories(t, isDir(stat.mode) ? path : path.replace(/[^/]*$/, ''));
      if (!isDir(stat.mode)) (files.open(t, path, O_WRONLY | O_CREAT, 0o644) as OpenFile).drop();
      const at = walk(t, path);
      if (isDir(at.dentry.inode.mode) !== isDir(stat.mode)) throw new LinuxError('ENOTDIR', `cannot put a ${isDir(stat.mode) ? 'directory' : 'file'} at ${guest}`);
      attachMount(filesystems.mountOf(sb, MS_NOSUID | MS_NODEV | MS_RELATIME | (readOnly ? MS_RDONLY : 0)), at.mount, at.dentry);
    } catch (e) {
      throw e instanceof Errno ? kernelError(e.errno, `cannot mount ${guest}`) : e;
    }
  }

  /** The files that tell programs who they are and whom to ask for names. */
  private *writeNames(t: Task): Blocking<void> {
    const { hostname, network } = this.options;
    const put = function* (path: string, text: string): Blocking<void> {
      const data = toBytes(encodeText(text));
      try {
        const old = fromBytes(yield* readWhole(t, path));
        if (old === fromBytes(data)) return;
      } catch (e) {
        if (!(e instanceof Errno)) throw e;
      }
      try {
        yield* writeWhole(t, path, data);
      } catch (e) {
        if (!(e instanceof Errno)) throw e;
        try {
          // A link to a file that a service would make later.
          t.kernel.files.unlink(t, path, {});
          yield* writeWhole(t, path, data);
        } catch (again) {
          if (!(again instanceof Errno)) throw again;
        }
      }
    };
    try {
      yield* makeDirectories(t, '/etc');
    } catch (e) {
      if (e instanceof Errno) return;
      throw e;
    }
    yield* put('/etc/hostname', `${hostname}\n`);
    yield* put('/etc/hosts', `127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n${network ? '10.0.2.15' : '127.0.1.1'}\t${hostname}\n`);
    if (network) yield* put('/etc/resolv.conf', 'nameserver 10.0.2.3\n');
  }

  async snapshot(): Promise<Uint8Array> {
    this.check();
    const file = new MemoryFile();
    const disk = SparseDisk.create('snapshot', file, this.options.disk.size);
    try {
      // Sync and copy in one turn, before the guest can change another block.
      this.kernel.filesystems.syncAll();
      await copyDisk(this.options.host, this.options.disk, disk);
      return file.toBytes();
    } catch (e) {
      throw e instanceof Errno ? kernelError(e.errno, 'cannot take a snapshot') : e;
    } finally {
      disk.close();
    }
  }

  async stats(): Promise<MachineStats> {
    this.check();
    const { kernel } = this;
    const { cpu, phys, processes, outside } = kernel;
    const { compiledRegions, compiledBytesTotal, builtModules, reusedModules, compileMs, decodedPages, evictedRegions, activeRegions, activeWasmBytes } = cpu.stats;
    const counts = { running: 0, sleeping: 0, stopped: 0, zombies: 0, totalStarted: processes.started, totalExited: processes.exited };
    for (const pid of kernel.initPidns.numbers.values()) {
      const p = pid.process;
      if (!p) continue;
      if (p.zombie) counts.zombies++;
      else if (p.stopped || p.leader.state === 'traced') counts.stopped++;
      else if ([...p.tasks].some((t) => t.state === 'runnable')) counts.running++;
      else counts.sleeping++;
    }
    let cached = 0;
    for (const cache of phys.caches) cached += cache.count;
    return {
      uptimeMs: kernel.now() / 1e6,
      cpu: { compiledRegionsTotal: compiledRegions, compiledBytesTotal, builtModulesTotal: builtModules, reusedModulesTotal: reusedModules, compileMsTotal: compileMs, decodedPagesTotal: decodedPages, evictedRegionsTotal: evictedRegions, activeRegions, activeWasmBytes },
      memory: { configuredBytes: this.options.memoryMB * 2 ** 20, pageSize: PAGE_SIZE, allocatedPages: phys.total - phys.free, freePages: phys.free, pageCacheBytes: cached * PAGE_SIZE },
      processes: counts,
      io: { ...outside.io },
    };
  }

  start(spec: StartSpec, events: StartEvents): Started {
    this.check();
    const { kernel } = this;
    const text = encodeText;
    let program: ReturnType<typeof kernel.outside.start> | null = null;
    this.use(1);
    const later = (fn: (p: NonNullable<typeof program>) => void): void => {
      if (!this.end) kernel.post(() => program && fn(program));
    };
    kernel.post(() => {
      program = kernel.outside.start(
        {
          limits: spec.limits, argv: spec.argv.map(text), cwd: text(spec.cwd), user: text(spec.user), terminal: spec.terminal,
          env: Object.entries(spec.env).map(([k, v]) => text(`${k}=${v}`)),
        },
        {
          ...events,
          started: (pid, errno, what) => {
            if (errno !== 0) this.use(-1);
            events.started(pid, errno, decodeText(what));
          },
          exited: (status, usage) => {
            this.use(-1);
            events.exited(status, usage);
          },
        },
        spec.window,
      );
    });
    return {
      write: (bytes) => later((p) => p.write(bytes)),
      end: () => later((p) => p.end()),
      more: (stream, bytes) => later((p) => p.more(stream, bytes)),
      resize: (size) => later((p) => p.resize(size)),
      signal: (signo) => later((p) => p.signal(signo)),
    };
  }

  async forward(r: ForwardRequest): Promise<{ port: number; close(): void }> {
    this.check();
    const { gateway } = this;
    if (!gateway) throw new LinuxError('ENETUNREACH', 'this machine has no network');
    // A host can finish binding long after shutdown. The gateway closes late listeners.
    const stopped = Promise.withResolvers<never>();
    const stop = (): void => stopped.reject(this.offError());
    this.waiting.add(stop);
    let listener;
    try {
      const opening = r.protocol === 'udp' ? gateway.forwardUdp(r.address, r.host, r.guest) : gateway.forwardTcp(r.address, r.host, r.guest);
      listener = await Promise.race([opening, stopped.promise]);
    } catch (e) {
      this.check();
      const code = (e as { code?: string }).code ?? (e instanceof Errno ? e.name : 'EIO');
      const why = { EADDRINUSE: 'something else uses it already', EACCES: 'this needs more rights' }[code] ?? code;
      throw new LinuxError(code, `cannot listen on port ${r.host} of ${r.address}: ${why}`, e);
    } finally {
      this.waiting.delete(stop);
    }
    this.check();
    return listener;
  }

  typeOnConsole(bytes: Uint8Array): void {
    if (!this.end) this.kernel.post(() => this.kernel.devices.console?.input(bytes));
  }
  resizeConsole(size: WinSize): void {
    if (!this.end) this.kernel.post(() => this.kernel.devices.console?.resize(size));
  }

  shutdown(grace: number): Promise<void> {
    return (this.stopping ??= this.stop(grace).then(() => {
      if (this.diskError) throw new LinuxError(this.diskError.code, this.diskError.message);
    }));
  }
  private async stop(grace: number): Promise<void> {
    if (this.end) return;
    await this.files.closeStreams();
    if (this.end) return;
    const { outside } = this.kernel;
    const signo = (this.config.stopSignal && signalNumber(this.config.stopSignal)) || null;
    // It may go off by itself on the way.
    if (grace > 0) await this.run('stop', (t) => outside.stopAll(t, signo, grace * 1e6)).catch(() => {});
    if (this.end) return;
    this.settle();
    this.over('shutdown', 0, '');
  }
}
