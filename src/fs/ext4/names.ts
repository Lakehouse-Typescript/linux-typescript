import {
  EINVAL, EMLINK, ENAMETOOLONG, ENOENT, ENOTEMPTY, EPERM, EUCLEAN, fail,
} from '../../kernel/errno.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { toBytes } from '../../lib/bytes.ts';
import { S_IFDIR, S_IFLNK, S_IFMT, isDir } from '../vfs.ts';
import type { Owner } from '../vfs.ts';
import type { Directory, Slot } from './directory.ts';
import type { Ext4Super } from './filesystem.ts';
import type { Ext4Inode } from './inode.ts';
import { INO, LINK_MAX, MAP_BYTES, RO_COMPAT, TYPE_OF_MODE } from './layout.ts';

const typeOf = (inode: Ext4Inode): number => TYPE_OF_MODE[(inode.mode & S_IFMT) >>> 12]!;

/** Operations that change which names exist. Each is one operation of the store, so it happens completely or not at all. */
export class Names {
  private readonly fs: Ext4Super;

  constructor(fs: Ext4Super) {
    this.fs = fs;
  }

  private run<T>(dir: Ext4Inode, fn: (names: Directory) => T): T {
    this.fs.mustBeWritable();
    // A directory that was removed while someone still has it open.
    if (dir.nlink === 0) fail(ENOENT);
    return this.fs.atomicRetry(() => fn((dir.dir ??= this.fs.openDirectory(dir))));
  }

  /** The entry of `inode` in the directory. */
  private entry(names: Directory, name: ByteString, inode: Ext4Inode): Slot {
    const slot = names.find(name) ?? fail(ENOENT);
    if (slot.ino !== inode.ino) this.fs.corrupt(`entry leads to inode ${slot.ino}, not to ${inode.ino}`, names.inode);
    return slot;
  }

  // ---- link counts

  private addSubdirectory(dir: Ext4Inode): void {
    dir.touch();
    if (dir.nlink === 1) return;
    if (dir.nlink < LINK_MAX) dir.nlink++;
    // Too many to count. From now on the count says 1.
    else if (this.fs.geo.roCompat & RO_COMPAT.DIR_NLINK) dir.nlink = 1;
    else fail(EMLINK);
  }
  private removeSubdirectory(dir: Ext4Inode): void {
    dir.touch();
    if (dir.nlink > 2) dir.nlink--;
  }
  private removeLink(inode: Ext4Inode): void {
    inode.touch();
    if (inode.nlink > 0) inode.nlink--;
    if (inode.nlink === 0 && !inode.orphan) this.fs.orphans.add(inode);
  }

  // ---- new files

  create(dir: Ext4Inode, name: ByteString, mode: number, owner: Owner, rdev: number): Ext4Inode {
    return this.run(dir, (names) => {
      const inode = this.fs.newInode(dir, mode, owner);
      inode.nlink = 1;
      const type = mode & S_IFMT;
      if (type === 0o020000 || type === 0o060000) {
        inode.rdev = rdev;
        const small = rdev !== 0 && rdev < 65536;
        inode.view.setUint32(INO.map, small ? rdev : 0, true);
        inode.view.setUint32(INO.map + 4, small ? 0 : rdev, true);
      }
      names.add(name, inode.ino, typeOf(inode));
      return inode;
    });
  }

  mkdir(dir: Ext4Inode, name: ByteString, mode: number, owner: Owner): Ext4Inode {
    return this.run(dir, (names) => {
      const inode = this.fs.newInode(dir, (mode & 0o7777) | S_IFDIR, owner);
      this.fs.openDirectory(inode).init(dir.ino);
      inode.nlink = 2;
      names.add(name, inode.ino, typeOf(inode));
      this.addSubdirectory(dir);
      return inode;
    });
  }

  symlink(dir: Ext4Inode, name: ByteString, target: ByteString, owner: Owner): Ext4Inode {
    if (target.length === 0) fail(ENOENT);
    if (target.length >= this.fs.geo.blockSize) fail(ENAMETOOLONG);
    return this.run(dir, (names) => {
      const inode = this.fs.newInode(dir, S_IFLNK | 0o777, owner);
      inode.nlink = 1;
      if (target.length < MAP_BYTES) {
        inode.raw.set(toBytes(target), INO.map);
        inode.size = target.length;
      } else {
        inode.startMap();
        inode.writeMeta(toBytes(target));
      }
      names.add(name, inode.ino, typeOf(inode));
      return inode;
    });
  }

  tmpfile(dir: Ext4Inode, mode: number, owner: Owner): Ext4Inode {
    return this.run(dir, () => {
      const inode = this.fs.newInode(dir, mode, owner);
      this.fs.orphans.add(inode);
      return inode;
    });
  }

  link(dir: Ext4Inode, name: ByteString, target: Ext4Inode): void {
    if (isDir(target.mode)) fail(EPERM);
    if (target.nlink >= LINK_MAX) fail(EMLINK);
    this.run(dir, (names) => {
      target.touch();
      if (target.nlink === 0) this.fs.orphans.remove(target);
      target.nlink++;
      names.add(name, target.ino, typeOf(target));
    });
  }

  // ---- removal

  unlink(dir: Ext4Inode, name: ByteString, target: Ext4Inode): void {
    this.run(dir, (names) => {
      names.remove(this.entry(names, name, target));
      this.removeLink(target);
    });
  }

  /** A directory without entries loses its last name. */
  private removeDirectory(dir: Ext4Inode, target: Ext4Inode): void {
    if (!(target.dir ??= this.fs.openDirectory(target)).isEmpty()) fail(ENOTEMPTY);
    target.touch();
    target.nlink = 0;
    if (!target.orphan) this.fs.orphans.add(target);
    this.removeSubdirectory(dir);
  }

  rmdir(dir: Ext4Inode, name: ByteString, target: Ext4Inode): void {
    this.run(dir, (names) => {
      const slot = this.entry(names, name, target);
      this.removeDirectory(dir, target);
      names.remove(slot);
    });
  }

  rename(dir: Ext4Inode, name: ByteString, source: Ext4Inode, newDir: Ext4Inode, newName: ByteString, replaced: Ext4Inode | null, exchange: boolean): void {
    if (newDir.nlink === 0) fail(ENOENT);
    if (replaced === source) return;
    // Otherwise a crash could leave an empty file where a complete old one was.
    if (replaced && !exchange && source.pages && source.pages.dirtyCount > 0) source.pages.writeOut();
    this.run(dir, (names) => {
      const newNames = (newDir.dir ??= this.fs.openDirectory(newDir));
      const moves = dir !== newDir;
      const from = this.entry(names, name, source);
      if (exchange) {
        const other = replaced ?? fail(ENOENT);
        const to = this.entry(newNames, newName, other);
        names.replace(from, other.ino, typeOf(other));
        newNames.replace(to, source.ino, typeOf(source));
        if (moves) {
          this.moveDirectory(source, dir, newDir);
          this.moveDirectory(other, newDir, dir);
        }
        return;
      }
      if (replaced) {
        if (isDir(replaced.mode) !== isDir(source.mode)) fail(EINVAL);
        const to = this.entry(newNames, newName, replaced);
        if (isDir(replaced.mode)) this.removeDirectory(newDir, replaced);
        else this.removeLink(replaced);
        newNames.replace(to, source.ino, typeOf(source));
      } else {
        newNames.add(newName, source.ino, typeOf(source));
      }
      // Adding a name can move the others.
      names.remove(this.entry(names, name, source));
      if (moves) this.moveDirectory(source, dir, newDir);
    });
  }

  private moveDirectory(inode: Ext4Inode, from: Ext4Inode, to: Ext4Inode): void {
    if (!isDir(inode.mode)) return;
    if (inode.ino === this.fs.root.ino) fail(EUCLEAN);
    (inode.dir ??= this.fs.openDirectory(inode)).setParent(to.ino);
    this.removeSubdirectory(from);
    this.addSubdirectory(to);
  }
}
