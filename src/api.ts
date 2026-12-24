/** The library as its users see it. The same in Node and in browsers. */
import type { End, FileEntry, FileStat, WriteOptions } from './machine/backend.ts';
import type { ImageConfig } from './image/config.ts';
import type { Progress } from './image/registry.ts';

export type { End, EndReason, FileEntry, FileStat, FileType, WriteOptions } from './machine/backend.ts';
export type { ImageConfig } from './image/config.ts';
export type { Progress } from './image/registry.ts';

export interface NetworkOptions {
  /** Let programs reach services on this computer, under the address 10.0.2.2. Off by default. */
  loopback?: boolean;
  /** In a browser: address of the relay that `linux-ts web` runs, like "ws://localhost:8080/net/...". */
  relay?: string;
}

export interface MountOptions {
  /** Directory on this computer. */
  host: string;
  /** Where programs find it. */
  guest: string;
  readOnly?: boolean;
}

export interface BootOptions {
  /**
   * What to start from: the name of a container image like "alpine" or
   * "python:3", a tar archive of a root filesystem or of an image, or a disk
   * image. Archives and disks are given by path, URL or as their content.
   * Default: "alpine".
   */
  image?: string | URL | Uint8Array | Blob;
  /**
   * Keep all changes. In Node this is the path of a disk image with an ext4
   * filesystem, in a browser a name in the storage of the site. It is made from
   * `image` when it does not exist yet. Without this, changes are gone when the
   * machine stops.
   */
  disk?: string;
  /** Size of a new disk in bytes. It only takes the room that its files need. Default: 16 GiB. */
  diskSize?: number;
  /** Memory in MiB. Default: 512. */
  memory?: number;
  /** Default: "linux-ts". */
  hostname?: string;
  /** Environment of all programs, on top of what the image says. */
  env?: Record<string, string>;
  /** Access to the network. On by default, in a browser when there is a relay. */
  network?: boolean | NetworkOptions;
  /** Directories of this computer that programs can use. Node only. */
  mounts?: MountOptions[];
  /**
   * A program that wants to be process 1 and to start everything else, like
   * ["/sbin/init"]. By default process 1 is a part of the kernel that only
   * waits, and the machine does what this library asks for. With "auto", the
   * image decides: an init system gets what it wants.
   */
  init?: string[] | 'auto';
  /** Hears about the download of an image. */
  onProgress?: (progress: Progress) => void;
  /** Gets messages of the kernel. */
  onLog?: (line: string) => void;
}

export interface TerminalSize {
  columns: number;
  rows: number;
}

export interface ProgramOptions {
  /** Added to the environment of the machine. */
  env?: Record<string, string>;
  /** Default: the working directory of the image. It is made if necessary. */
  cwd?: string;
  /** "name", "name:group" or numbers. Default: the user of the image, which is root most of the time. */
  user?: string;
}
export interface ExecOptions extends ProgramOptions {
  /** What the program reads. Default: nothing. */
  input?: string | Uint8Array | ReadableStream<Uint8Array | string>;
  /** Milliseconds after which the program is killed. */
  timeout?: number;
  /** Kills the program when it fires. */
  signal?: AbortSignal;
  /** Most bytes to collect from each of stdout and stderr. Default: 64 MiB. */
  maxOutput?: number;
}
export interface SpawnOptions extends ProgramOptions {
  /** Give the program a terminal, for shells, editors and the like. Its output is then all in `stdout`. */
  tty?: boolean | TerminalSize;
}

export interface ExitStatus {
  /** 128 plus the number of the signal if one ended the program, as in a shell. */
  exitCode: number;
  /** Like "SIGKILL", or null. */
  signal: string | null;
}
export interface ExecResult<T = string> extends ExitStatus {
  stdout: T;
  stderr: T;
}

export interface LinuxProcess {
  /** The process number, once the program runs. Fails when it cannot be started. */
  readonly pid: Promise<number>;
  readonly stdin: WritableStream<Uint8Array | string>;
  readonly stdout: ReadableStream<Uint8Array>;
  readonly stderr: ReadableStream<Uint8Array>;
  /** When the program ended. Fails when it cannot be started. */
  readonly exit: Promise<ExitStatus>;
  /** Like `exit`, but only once everything that was written until then can be read, or was read. */
  readonly done: Promise<ExitStatus>;
  /** Send a signal to the program and its process group. Default: "SIGTERM". */
  kill(signal?: string | number): void;
  /** Tell a program with a terminal that the window has another size. */
  resize(size: TerminalSize): void;
}

export interface LinuxFiles {
  read(path: string, options?: { offset?: number; length?: number }): Promise<Uint8Array>;
  /** The content as text in UTF-8. */
  readText(path: string): Promise<string>;
  /** Replaces the content, or adds to it with `append`. Makes missing directories. */
  write(path: string, data: string | Uint8Array, options?: WriteOptions): Promise<void>;
  exists(path: string): Promise<boolean>;
  stat(path: string): Promise<FileStat>;
  /** Like `stat`, but about a symbolic link itself. */
  lstat(path: string): Promise<FileStat>;
  list(path: string): Promise<FileEntry[]>;
  /** Makes all missing directories on the way. */
  mkdir(path: string, options?: { mode?: number }): Promise<void>;
  remove(path: string, options?: { recursive?: boolean }): Promise<void>;
  rename(from: string, to: string): Promise<void>;
  symlink(target: string, path: string): Promise<void>;
  readlink(path: string): Promise<string>;
  chmod(path: string, mode: number): Promise<void>;
  chown(path: string, uid: number, gid: number): Promise<void>;
  /** Unpack a tar archive into a directory. Returns the number of files. */
  unpack(archive: Uint8Array, path: string): Promise<number>;
  /** A directory with everything in it, as a tar archive. */
  pack(path: string): Promise<Uint8Array>;
}

export interface ForwardOptions {
  /** Port on this computer. 0 takes any that is free. Default: same as `guest`. */
  host?: number;
  /** Port in the machine. */
  guest: number;
  /** Address on this computer. Default: "127.0.0.1", which only this computer can reach. */
  address?: string;
  protocol?: 'tcp' | 'udp';
}
export interface Forward {
  readonly port: number;
  close(): void;
}

/** The terminal of the machine itself, where an init system asks for a login. */
export interface LinuxConsole {
  readonly output: ReadableStream<Uint8Array>;
  write(data: string | Uint8Array): void;
  resize(size: TerminalSize): void;
}

/** A running machine. */
export interface Linux extends AsyncDisposable {
  /** What the image says about how to run it. */
  readonly config: ImageConfig;
  /** The program that is process 1, if there is one. */
  readonly init: string[] | null;
  /** Run a program and collect its output. A string is a command for the shell. */
  exec(command: string | string[], options?: ExecOptions): Promise<ExecResult>;
  exec(command: string | string[], options: ExecOptions & { encoding: 'bytes' }): Promise<ExecResult<Uint8Array>>;
  /** Start a program and talk to it. Without a command it is the one of the image. */
  spawn(command?: string | string[], options?: SpawnOptions): LinuxProcess;
  readonly files: LinuxFiles;
  /** Let programs on this computer connect to a port of the machine. */
  forward(options: ForwardOptions): Promise<Forward>;
  readonly console: LinuxConsole;
  /** When the machine is off, and why. */
  readonly ended: Promise<End>;
  /** Ask all programs to end, store everything and switch off. After `timeout` milliseconds (default 2000) programs are killed. */
  shutdown(options?: { timeout?: number }): Promise<void>;
}
