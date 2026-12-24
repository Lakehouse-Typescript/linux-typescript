/**
 * What the library needs from a running machine. It is either in the same
 * thread or in a worker, so everything here can be sent as a message.
 */
import type { WinSize } from '../tty/termios.ts';
import type { ImageConfig } from '../image/config.ts';

export interface StartSpec {
  argv: string[];
  env: Record<string, string>;
  cwd: string;
  user: string;
  terminal: WinSize | null;
  /** How much output may be on the way before `more` is called. */
  window: number;
}
export interface StartEvents {
  /** `errno` is 0 when the program runs. Otherwise nothing else follows, and `what` names the file that caused it. */
  started(pid: number, errno: number, what: string): void;
  output(stream: 1 | 2, bytes: Uint8Array): void;
  closed(stream: 0 | 1 | 2): void;
  taken(bytes: number): void;
  exited(status: number): void;
  settled(): void;
}
export interface Started {
  write(bytes: Uint8Array): void;
  end(): void;
  more(stream: 1 | 2, bytes: number): void;
  resize(size: WinSize): void;
  signal(signo: number): void;
}

export type FileType = 'file' | 'directory' | 'symlink' | 'fifo' | 'socket' | 'char' | 'block';

export interface FileStat {
  type: FileType;
  /** Bytes. */
  size: number;
  /** Permission bits. */
  mode: number;
  uid: number;
  gid: number;
  inode: number;
  links: number;
  modified: Date;
  accessed: Date;
  changed: Date;
}
export interface FileEntry extends FileStat {
  name: string;
}
export interface WriteOptions {
  /** Permission bits of a new file, 0o644 by default. */
  mode?: number;
  append?: boolean;
}

/** Paths are absolute, or start at the root directory. All of this has the rights of root. */
export interface FileBackend {
  read(path: string, offset: number, length: number): Promise<Uint8Array>;
  write(path: string, data: Uint8Array, options: WriteOptions): Promise<void>;
  stat(path: string, follow: boolean): Promise<FileStat>;
  list(path: string): Promise<FileEntry[]>;
  mkdir(path: string, mode: number): Promise<void>;
  remove(path: string, recursive: boolean): Promise<void>;
  rename(from: string, to: string): Promise<void>;
  symlink(target: string, path: string): Promise<void>;
  readlink(path: string): Promise<string>;
  chmod(path: string, mode: number): Promise<void>;
  chown(path: string, uid: number, gid: number): Promise<void>;
  unpack(archive: Uint8Array, path: string): Promise<number>;
  pack(path: string): Promise<Uint8Array>;
}

export interface ForwardRequest {
  /** Address and port outside. Port 0 takes any that is free. */
  address: string;
  host: number;
  guest: number;
  protocol: 'tcp' | 'udp';
}

export type EndReason = 'shutdown' | 'poweroff' | 'restart' | 'init' | 'panic';
export interface End {
  reason: EndReason;
  /** Exit code of process 1, when that is why the machine stopped. */
  exitCode: number;
  message: string;
}

export interface Backend {
  readonly config: ImageConfig;
  /** The program that is process 1, if there is one. */
  readonly init: string[] | null;
  /** Called when the machine is off, whatever the reason. */
  onEnd: ((end: End) => void) | null;
  /** Gets what programs write to /dev/console. */
  set onConsole(ear: (bytes: Uint8Array) => void);
  readonly files: FileBackend;
  start(spec: StartSpec, events: StartEvents): Started;
  forward(request: ForwardRequest): Promise<{ port: number; close(): void }>;
  typeOnConsole(bytes: Uint8Array): void;
  resizeConsole(size: WinSize): void;
  /** Ask programs to end, wait `grace` milliseconds, store everything and stop. */
  shutdown(grace: number): Promise<void>;
}
