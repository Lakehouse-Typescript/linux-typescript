/** Files without a place in any directory: pipes, event counters, namespaces and the like. */
import { Inode, OpenFile, SuperBlock } from './vfs.ts';
import type { FileHandle, FileSystemType, Path, StatFs } from './vfs.ts';
import type { TaskContext } from '../kernel/context.ts';
import { EINVAL, ENXIO, EOPNOTSUPP, fail } from '../kernel/errno.ts';

class HiddenType implements FileSystemType {
  readonly name: string;
  readonly nodev = true;
  readonly userMountable = false;
  constructor(name: string) {
    this.name = name;
  }
  mount(): SuperBlock {
    return fail(EINVAL);
  }
}

/** One of the kernel's internal filesystems. Files in it only exist while they are open. */
export class HiddenFs extends SuperBlock {
  override internal = true;
  override noExec = true;
  private readonly magic: number;
  private lastIno = 0;

  constructor(name: string, dev: number, magic: number) {
    super(new HiddenType(name));
    this.dev = dev;
    this.magic = magic;
    this.source = name;
  }
  nextIno(): number {
    return ++this.lastIno;
  }
  statfs(): StatFs {
    return {
      type: this.magic, blockSize: 4096, blocks: 0, free: 0, available: 0, files: 0, filesFree: 0,
      id: [this.dev, 0], nameMax: 255, fragment: 4096,
    };
  }
}

export class HiddenInode extends Inode {
  constructor(sb: HiddenFs, mode: number, now: bigint, ino = sb.nextIno()) {
    super(sb, ino, mode);
    this.atime = this.mtime = this.ctime = this.btime = now;
  }
  override handle(_onlyToCompare?: boolean): FileHandle | null {
    return null;
  }
}

/** Behind files that are nothing but a descriptor. */
export class AnonInode extends HiddenInode {
  override open(_task: TaskContext, _path: Path, _flags: number): OpenFile {
    return fail(ENXIO);
  }
}
/** One whose owner and mode never change. Many files share it. */
export class FixedInode extends AnonInode {
  override setAttributes(): void {
    fail(EOPNOTSUPP);
  }
}

/** An open file that is only reachable through its descriptor. `kind` names it in /proc/PID/fd. */
export abstract class AnonFile extends OpenFile {
  private readonly kind: string;
  constructor(inode: Inode, kind: string, flags: number, path: Path | null = null) {
    super(inode, path, flags);
    this.kind = kind;
  }
  override get label(): string {
    return `anon_inode:${this.kind}`;
  }
  override get spliceable(): boolean {
    return false;
  }
  override get takesSplices(): boolean {
    return false;
  }
  /** There is no position, but asking for one is no error. */
  override seek(_task: TaskContext, _offset: number, _whence: number): number {
    return 0;
  }
}
