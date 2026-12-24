import { crc32c } from './crc.ts';
import type { Ext4Super } from './filesystem.ts';
import type { Ext4Inode } from './inode.ts';
import { FL, INO } from './layout.ts';

/**
 * Large attribute values, each in an inode without a name. Equal values share
 * one inode. It carries a count of its users and the hash of the value in
 * fields that such an inode has no other use for. (The documentation has the
 * two halves of the count the wrong way around: the low one is in i_version.)
 */
export class ValueInodes {
  private readonly fs: Ext4Super;
  /** Inodes by the hash of their value. Only a hint. */
  private readonly known = new Map<number, number>();

  constructor(fs: Ext4Super) {
    this.fs = fs;
  }

  private open(ino: number, size: number, owner: Ext4Inode | null = null): Ext4Inode {
    const inode = this.fs.getInode(ino);
    if (!(inode.flags & FL.EA_INODE) || inode.size !== size) this.fs.corrupt(`inode ${ino} does not hold an attribute value`, owner);
    return inode;
  }

  private users(inode: Ext4Inode): number {
    return inode.view.getUint32(INO.versionLo, true) + inode.view.getUint32(INO.ctime, true) * 2 ** 32;
  }
  private setUsers(inode: Ext4Inode, n: number): void {
    inode.touch();
    inode.view.setUint32(INO.versionLo, n, true);
    inode.view.setUint32(INO.ctime, Math.floor(n / 2 ** 32), true);
  }

  read(ino: number, size: number, owner: Ext4Inode): Uint8Array {
    const inode = this.open(ino, size, owner);
    const value = inode.readMeta(size);
    const hash = crc32c(this.fs.geo.seed, value);
    const good = inode.view.getInt32(INO.atime, true) === hash;
    // An older form names the owner instead of keeping a hash.
    const old = inode.view.getUint32(INO.mtime, true) === owner.ino && inode.generation === owner.generation;
    if (!good && !old) this.fs.corrupt(`attribute value in inode ${ino} is damaged`, owner);
    if (good) this.remember(hash, ino);
    return value;
  }

  private remember(hash: number, ino: number): void {
    if (this.known.size > 1024) this.known.clear();
    this.known.set(hash, ino);
  }

  private clusters(size: number): number {
    return Math.ceil(size / this.fs.clusterSize);
  }

  create(value: Uint8Array, owner: Ext4Inode): number {
    const { fs } = this;
    const hash = crc32c(fs.geo.seed, value);
    owner.addClusters(this.clusters(value.length));
    const twin = this.known.get(hash);
    const have = twin !== undefined ? fs.cachedInode(twin) : undefined;
    if (have && have.flags & FL.EA_INODE && have.size === value.length && this.users(have) > 0) {
      const content = have.readMeta(have.size);
      if (content.every((b, i) => b === value[i])) {
        this.setUsers(have, this.users(have) + 1);
        return have.ino;
      }
    }
    const inode = fs.newInode(owner, 0o100600, { uid: 0, gid: 0 }, FL.EA_INODE);
    inode.nlink = 1;
    inode.writeMeta(value);
    inode.view.setInt32(INO.atime, hash, true);
    inode.view.setUint32(INO.mtime, Number(fs.kernel.realtime() / 1_000_000_000n), true);
    this.setUsers(inode, 1);
    this.remember(hash, inode.ino);
    return inode.ino;
  }

  release(ino: number, size: number, owner: Ext4Inode): void {
    const inode = this.open(ino, size);
    owner.addClusters(-this.clusters(size));
    const left = this.users(inode) - 1;
    if (left > 0) this.setUsers(inode, left);
    else this.fs.eraseInode(inode);
  }
}
