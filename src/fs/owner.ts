/**
 * Owners of files as a mount shows them. See Documentation/filesystems/idmappings.rst
 * and "ID-mapped mounts" in mount_setattr(2).
 *
 * Two kinds of ids are in play, both numbers of the initial user namespace:
 * "stored" ids are what the inode holds, "seen" ids are what callers meet when
 * they come through a mount. They only differ on ID-mapped mounts. An id that
 * the mapping leaves out is -1.
 */
import type { UserNamespace } from '../kernel/cred.ts';
import type { Inode, Owner } from './vfs.ts';

export class IdMapping {
  readonly map: UserNamespace;
  private readonly fs: UserNamespace | null;

  /** `map` is the namespace given to mount_setattr(2), `fs` the one that mounted the filesystem. */
  constructor(map: UserNamespace, fs: UserNamespace | null) {
    this.map = map;
    this.fs = fs;
  }

  seenUid(stored: number): number {
    const id = this.fs ? this.fs.uidFromHost(stored) : stored;
    return id < 0 ? -1 : this.map.uidToHost(id);
  }
  seenGid(stored: number): number {
    const id = this.fs ? this.fs.gidFromHost(stored) : stored;
    return id < 0 ? -1 : this.map.gidToHost(id);
  }
  storedUid(seen: number): number {
    const id = this.map.uidFromHost(seen);
    return id < 0 || !this.fs ? id : this.fs.uidToHost(id);
  }
  storedGid(seen: number): number {
    const id = this.map.gidFromHost(seen);
    return id < 0 || !this.fs ? id : this.fs.gidToHost(id);
  }
}

export class SeenOwner implements Owner {
  readonly uid: number;
  readonly gid: number;
  /** For the ids in access lists. */
  readonly ids: IdMapping;

  constructor(ids: IdMapping, inode: Inode) {
    this.ids = ids;
    this.uid = ids.seenUid(inode.uid);
    this.gid = ids.seenGid(inode.gid);
  }
}

/** The mapping leaves the owner or the group out: such files can be read, but not changed. */
export const isUnmapped = (o: Owner): boolean => o.uid < 0 || o.gid < 0;
