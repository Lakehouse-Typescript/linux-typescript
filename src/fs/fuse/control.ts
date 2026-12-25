/** /sys/fs/fuse/connections: one directory per connection, see Documentation/filesystems/fuse/fuse.rst. */
import { CAP_SYS_ADMIN } from '../../kernel/cred.ts';
import { ECONNABORTED, EINVAL, EPERM, fail } from '../../kernel/errno.ts';
import type { Kernel } from '../../kernel/kernel.ts';
import type { Task } from '../../kernel/task.ts';
import { devMinor } from '../vfs.ts';
import type { DirEmit, FileSystemType, Inode } from '../vfs.ts';
import { parseNumber, TextInode, VirtualDir, VirtualFs } from '../virtual.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { FuseFs } from './filesystem.ts';

const MAGIC = 0x65735543;

class ConnectionList extends VirtualDir {
  declare readonly sb: ControlFs;
  private readonly known = new Map<FuseFs, VirtualDir>();

  private get mounted(): FuseFs[] {
    const list = [...this.sb.kernel.filesystems.instances].filter((sb): sb is FuseFs => sb instanceof FuseFs);
    for (const old of this.known.keys()) if (!list.includes(old)) this.known.delete(old);
    this.nlink = 2 + list.length;
    return list;
  }
  override examine(): void {
    void this.mounted;
  }
  private dirOf(fs: FuseFs): VirtualDir {
    let dir = this.known.get(fs);
    if (!dir) this.known.set(fs, (dir = this.sb.make(fs)));
    return dir;
  }
  override lookup(name: ByteString): Inode | null {
    const fs = this.mounted.find((sb) => String(devMinor(sb.dev)) === name);
    return fs ? this.dirOf(fs) : null;
  }
  override iterate(cookie: number, emit: DirEmit): void {
    const list = this.mounted;
    for (let i = cookie - 2; i < list.length; i++) {
      const fs = list[i]!;
      if (!emit(String(devMinor(fs.dev)), this.dirOf(fs).ino, 4, i + 3)) return;
    }
  }
}

class ControlFs extends VirtualFs {
  private readonly onGone: () => void;
  constructor(type: FileSystemType, kernel: Kernel, onGone: () => void) {
    super(type, kernel, MAGIC);
    this.onGone = onGone;
    this.root = new ConnectionList(this, 0o755);
  }
  override revalidate(dir: Inode, name: ByteString, inode: Inode): boolean {
    return dir !== this.root || dir.lookup(name) === inode;
  }

  override shutdown(): void {
    this.onGone();
  }

  make({ conn, root }: FuseFs): VirtualDir {
    const dir = new VirtualDir(this, 0o500);
    const add = (name: string, mode: number, read: (() => string) | null, write?: (t: Task, text: ByteString) => void): void => {
      const inode = dir.add(name, new TextInode(this, mode, { ...(read ? { read } : {}), ...(write ? { write } : {}) }));
      [inode.uid, inode.gid] = [root.uid, root.gid];
    };
    const limit = (name: string, get: () => number, set: (n: number) => void): void => add(name, 0o600, () => `${get()}\n`, (t, text) => {
      const n = parseNumber(text, { min: 0, max: 0xffffffff });
      // Without rights over the whole machine only small numbers go.
      if (n > 0xffff && !t.capable(CAP_SYS_ADMIN)) fail(EPERM);
      set(Math.min(n, 0xffff));
    });
    add('waiting', 0o400, () => `${conn.waiting}\n`);
    add('abort', 0o200, () => fail(EINVAL), () => conn.abort(ECONNABORTED, true));
    limit('max_background', () => conn.maxBackground, (n) => (conn.maxBackground = n));
    limit('congestion_threshold', () => conn.congestion, (n) => (conn.congestion = n));
    dir.nlink = 2;
    [dir.uid, dir.gid] = [root.uid, root.gid];
    return dir;
  }
}

export function fuseControl(kernel: Kernel): FileSystemType {
  let instance: ControlFs | null = null;
  const type: FileSystemType = {
    name: 'fusectl',
    nodev: true,
    userMountable: false,
    mount: () => (instance ??= new ControlFs(type, kernel, () => (instance = null))),
  };
  return type;
}
