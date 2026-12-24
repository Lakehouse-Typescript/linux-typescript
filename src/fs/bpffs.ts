/**
 * The bpf filesystem: names keep maps, programs and links alive after the last
 * descriptor is closed, see BPF_OBJ_PIN in Documentation/userspace-api/ebpf/syscall.rst.
 */
import type { ByteString } from '../lib/bytes.ts';
import { EACCES, EINVAL, EIO, EOPNOTSUPP, EPERM, fail } from '../kernel/errno.ts';
import type { KernelServices } from '../kernel/services.ts';
import type { Task } from '../kernel/task.ts';
import { MemFs, MemInode } from './tmpfs.ts';
import type { FileSystemType, Inode, MountRequest, OpenFile, Owner } from './vfs.ts';
import { isDir, isReg, S_IFREG } from './vfs.ts';
import type { FileOps } from './ops.ts';
import { walkSlot } from './walk.ts';
import type { WalkOptions } from './walk.ts';

const MAGIC = 0xcafe4a11;

/** What can have a name. */
export interface Pinned {
  enter(): this;
  leave(): void;
}

class PinInode extends MemInode {
  declare readonly sb: BpfFs;
  content: Pinned | null = null;

  override lookup(name: ByteString): Inode | null {
    const found = super.lookup(name);
    // Names with a dot are reserved.
    return found ?? (name.includes('.') ? fail(EPERM) : null);
  }
  override create(name: ByteString, mode: number, owner: Owner, rdev: number): Inode {
    const { wanted } = this.sb;
    if (!wanted) return fail(EACCES);
    const made = super.create(name, mode, owner, rdev) as PinInode;
    made.content = wanted.enter();
    return made;
  }
  override tmpfile(): Inode {
    return fail(EOPNOTSUPP);
  }
  override open(): OpenFile | null {
    return isReg(this.mode) ? fail(EIO) : null;
  }
  override dispose(): void {
    super.dispose();
    this.content?.leave();
    this.content = null;
  }
}

class BpfFs extends MemFs {
  /** Only a name for this can be made right now. */
  wanted: Pinned | null = null;
  override make(mode: number, owner: Owner, rdev = 0): MemInode {
    return new PinInode(this, mode, owner, rdev);
  }
}

export class BpfFsType implements FileSystemType {
  readonly name = 'bpf';
  readonly nodev = true;
  readonly userMountable = true;
  private readonly kernel: KernelServices;
  constructor(kernel: KernelServices) {
    this.kernel = kernel;
  }
  mount(r: MountRequest): BpfFs {
    const { cred } = r.task;
    let mode = 0o1777;
    const owner = { uid: cred.fsuid, gid: cred.fsgid };
    for (const part of r.options.split(',').filter((o) => o !== '')) {
      const [, key, value = ''] = /^([^=]*)=?(.*)$/.exec(part)!;
      if (key === 'mode' && /^[0-7]+$/.test(value)) mode = parseInt(value, 8) & 0o1777;
      else if (key === 'uid' && /^\d+$/.test(value)) owner.uid = cred.userns.needUid(Number(value));
      else if (key === 'gid' && /^\d+$/.test(value)) owner.gid = cred.userns.needGid(Number(value));
      else if (!key!.startsWith('delegate_')) fail(EINVAL);
    }
    return new BpfFs(this, this.kernel, { mode, ...owner, magic: MAGIC });
  }
}

export function pin(files: FileOps, t: Task, what: Pinned, path: ByteString, options: WalkOptions): void {
  const slot = walkSlot(t, path, options);
  const { sb } = slot.dir.mount;
  if (!(sb instanceof BpfFs) || slot.mustBeDir) return fail(EPERM);
  sb.wanted = what;
  try {
    files.create(t, slot, S_IFREG | 0o600, 0);
  } finally {
    sb.wanted = null;
  }
}
/** What a file stands for, if it is one of these. */
export function pinnedAt(inode: Inode): Pinned {
  if (isDir(inode.mode) || !(inode instanceof PinInode) || !inode.content) return fail(EACCES);
  return inode.content;
}
