/** The filesystem without names that gives sockets an inode, so that fstat and /proc/PID/fd work. */
import { Inode, S_IFSOCK, SuperBlock } from '../fs/vfs.ts';
import type { FileHandle, FileSystemType, StatFs } from '../fs/vfs.ts';
import { ENODEV, fail } from '../kernel/errno.ts';
import { toBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';

const SOCKFS_MAGIC = 0x534f434b;

const sockfsType: FileSystemType = {
  name: 'sockfs',
  nodev: true,
  userMountable: false,
  // Only the kernel itself has an instance.
  mount: () => fail(ENODEV),
};

const PROTOCOL = 'system.sockprotoname';

export class SocketInode extends Inode {
  socket: { protocolName: string } | null = null;
  override readlink(): ByteString {
    return `socket:[${this.ino}]`;
  }
  override handle(): FileHandle | null {
    return null;
  }
  override get ownXattrs(): readonly ByteString[] {
    return this.socket ? [PROTOCOL] : [];
  }
  override listXattr(): ByteString[] {
    return [...this.ownXattrs];
  }
  override getXattr(name: ByteString): Uint8Array {
    return name === PROTOCOL && this.socket ? toBytes(`${this.socket.protocolName}\0`) : super.getXattr(name);
  }
}

export class SocketFs extends SuperBlock {
  private last = 1000;

  constructor() {
    super(sockfsType);
    this.source = 'sockfs';
    this.dev = 8;
    this.root = new SocketInode(this, 1, S_IFSOCK | 0o777);
  }
  /** Inode numbers are also what /proc/net and `ss` show. */
  make(uid: number, gid: number, now: bigint): SocketInode {
    const inode = new SocketInode(this, ++this.last, S_IFSOCK | 0o777);
    inode.uid = uid;
    inode.gid = gid;
    inode.atime = inode.mtime = inode.ctime = inode.btime = now;
    return inode;
  }
  override statfs(): StatFs {
    return {
      type: SOCKFS_MAGIC, blockSize: 4096, blocks: 0, free: 0, available: 0, files: 0, filesFree: 0, id: [0, 0], nameMax: 255, fragment: 4096,
    };
  }
}
