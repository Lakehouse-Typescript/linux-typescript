/** Memory that only its owner can look at, see memfd_secret(2). */
import type { TaskContext } from '../kernel/context.ts';
import { EINVAL, ENXIO, fail } from '../kernel/errno.ts';
import type { Kernel } from '../kernel/kernel.ts';
import { HiddenFs, HiddenInode } from './anon.ts';
import { PageCache } from './pagecache.ts';
import type { Inode, Mappable } from './vfs.ts';
import { OpenFile, S_IFREG } from './vfs.ts';

const SECRETMEM_MAGIC = 0x5345434d;

export class SecretFs extends HiddenFs {
  constructor(dev: number) {
    super('secretmem', dev, SECRETMEM_MAGIC);
  }
  override release(inode: Inode): void {
    inode.pages!.drop();
  }
}

class SecretInode extends HiddenInode {
  constructor(kernel: Kernel, fs: SecretFs) {
    super(fs, S_IFREG | 0o600, kernel.realtime());
    this.pages = new PageCache(kernel.phys, this, true);
    this.pages.secret = true;
  }
  /** The size is set once. */
  override checkSize(): void {
    if (this.size > 0) fail(EINVAL);
  }
  override open(): OpenFile {
    return fail(ENXIO);
  }
}

export class SecretFile extends OpenFile {
  constructor(kernel: Kernel, fs: SecretFs, owner: { uid: number; gid: number }, flags: number) {
    const inode = new SecretInode(kernel, fs);
    inode.uid = owner.uid;
    inode.gid = owner.gid;
    super(inode, null, flags);
  }
  override get label(): string {
    return '/secretmem (deleted)';
  }
  override mappable(_task: TaskContext, shared: boolean): Mappable {
    if (!shared) fail(EINVAL);
    return { pages: this.inode.pages, locked: true };
  }
}
