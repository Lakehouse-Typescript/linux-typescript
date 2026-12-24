import { crc32c, crc32cU32 } from './crc.ts';
import type { Ext4Super } from './filesystem.ts';
import type { Ext4Inode } from './inode.ts';
import { INO, ORPHAN_MAGIC, RO_COMPAT, SB } from './layout.ts';
import type { Block } from './store.ts';

/**
 * Inodes that need work after a crash: files that were deleted while open, and
 * files in the middle of being cut off. They are entered in the orphan file if
 * there is one, otherwise in a list that starts in the superblock and runs
 * through the deletion times of the inodes.
 */
export class Orphans {
  private readonly fs: Ext4Super;
  /** The list, newest first, linked in both directions. */
  private readonly links = new Map<number, { newer: number; older: number }>();
  /** Blocks of the orphan file. */
  private readonly places: number[] = [];
  /** Slot of each inode in the orphan file. */
  private readonly slots = new Map<number, number>();
  private readonly freeSlots: number[] = [];
  private seed = 0;
  /** May new entries go into the file? */
  fileReady = false;
  /** The inode of the orphan file, or 0. It has no name. */
  fileInode = 0;

  constructor(fs: Ext4Super) {
    this.fs = fs;
  }

  private get perBlock(): number {
    return this.fs.geo.blockSize / 4 - 2;
  }

  /** Find the blocks of the orphan file. */
  openFile(ino: number): void {
    const file = this.fs.getInode(ino);
    this.fileInode = ino;
    this.seed = file.seed;
    const count = Math.floor(file.size / this.fs.geo.blockSize);
    for (let i = 0; i < count; i++) {
      const run = file.map!.lookup(i);
      if (run.physical === 0) this.fs.corrupt('orphan file has holes');
      this.places.push(run.physical);
    }
  }

  private checksum(block: Block): number {
    const c = crc32cU32(crc32cU32(this.seed, block.nr % 2 ** 32), Math.floor(block.nr / 2 ** 32));
    return crc32c(c, block.data, 0, this.perBlock * 4);
  }

  private fileBlock(index: number): Block {
    const { fs } = this;
    const block = fs.store.read(this.places[index]!);
    if (!block.checked) {
      if (block.view.getUint32(fs.geo.blockSize - 8, true) !== ORPHAN_MAGIC) fs.corrupt(`orphan file block ${index} has no magic number`);
      if (fs.geo.checksums && block.view.getInt32(fs.geo.blockSize - 4, true) !== this.checksum(block)) fs.corrupt(`checksum of orphan file block ${index} is wrong`);
      block.checked = true;
      block.seal = (b) => {
        if (fs.geo.checksums) b.view.setInt32(fs.geo.blockSize - 4, this.checksum(b), true);
      };
    }
    return block;
  }

  add(inode: Ext4Inode): void {
    const { store } = this.fs;
    inode.touch();
    inode.orphan = true;
    if (this.fileReady) {
      const slot = this.freeSlots.pop();
      if (slot !== undefined) {
        store.onUndo(() => {
          this.freeSlots.push(slot);
          this.slots.delete(inode.ino);
        });
        this.slots.set(inode.ino, slot);
        this.putSlot(slot, inode.ino);
        return;
      }
    }
    const head = this.head;
    this.links.set(inode.ino, { newer: 0, older: head });
    const next = this.links.get(head);
    if (next) next.newer = inode.ino;
    store.onUndo(() => {
      this.links.delete(inode.ino);
      if (next) next.newer = 0;
    });
    inode.view.setUint32(INO.dtime, head, true);
    this.head = inode.ino;
  }

  remove(inode: Ext4Inode): void {
    if (!inode.orphan) return;
    const { store } = this.fs;
    inode.touch();
    inode.orphan = false;
    const slot = this.slots.get(inode.ino);
    if (slot !== undefined) {
      this.slots.delete(inode.ino);
      this.freeSlots.push(slot);
      store.onUndo(() => {
        this.slots.set(inode.ino, slot);
        this.freeSlots.pop();
      });
      this.putSlot(slot, 0);
      return;
    }
    const link = this.links.get(inode.ino);
    if (!link) return;
    this.links.delete(inode.ino);
    const newer = this.links.get(link.newer);
    const older = this.links.get(link.older);
    if (newer) newer.older = link.older;
    if (older) older.newer = link.newer;
    store.onUndo(() => {
      this.links.set(inode.ino, link);
      if (newer) newer.older = inode.ino;
      if (older) older.newer = inode.ino;
    });
    if (link.newer === 0) {
      this.head = link.older;
    } else {
      const holder = this.fs.getInode(link.newer);
      holder.touch();
      holder.view.setUint32(INO.dtime, link.older, true);
    }
    inode.view.setUint32(INO.dtime, 0, true);
  }

  private putSlot(slot: number, ino: number): void {
    const block = this.fileBlock(Math.floor(slot / this.perBlock));
    this.fs.store.change(block);
    block.view.setUint32((slot % this.perBlock) * 4, ino, true);
  }

  private get head(): number {
    return this.fs.superBlock.view.getUint32(this.fs.superAt + SB.lastOrphan, true);
  }
  private set head(ino: number) {
    const { store, superBlock, superAt } = this.fs;
    store.change(superBlock);
    superBlock.view.setUint32(superAt + SB.lastOrphan, ino, true);
  }

  get empty(): boolean {
    return this.slots.size === 0 && this.links.size === 0;
  }

  /** Finish what the last user of the disk left behind. */
  recover(): void {
    const { fs } = this;
    const found: Ext4Inode[] = [];
    const get = (ino: number): Ext4Inode | null => {
      if (ino < fs.geo.firstInode || ino > fs.geo.inodes) return null;
      return fs.quietly(() => fs.getInode(ino));
    };
    if (this.places.length > 0 && fs.geo.roCompat & RO_COMPAT.ORPHAN_PRESENT) {
      for (let b = 0; b < this.places.length; b++) {
        const block = fs.quietly(() => this.fileBlock(b));
        if (!block) continue;
        for (let i = 0; i < this.perBlock; i++) {
          const ino = block.view.getUint32(i * 4, true);
          if (ino === 0) continue;
          const inode = get(ino);
          if (!inode || inode.orphan) {
            fs.atomic(() => this.putSlot(b * this.perBlock + i, 0));
            continue;
          }
          inode.orphan = true;
          this.slots.set(ino, b * this.perBlock + i);
          found.push(inode);
        }
      }
    }
    let newer = 0;
    for (let ino = this.head; ino !== 0; ) {
      const inode = get(ino);
      if (!inode || inode.orphan) {
        // Damaged. Cut the list off here, e2fsck finds what is behind it.
        fs.report(`list of orphans leads to inode ${ino}`);
        fs.atomic(() => {
          const last = newer === 0 ? null : fs.getInode(newer);
          last?.touch();
          if (last) last.view.setUint32(INO.dtime, 0, true);
          else this.head = 0;
        });
        const last = this.links.get(newer);
        if (last) last.older = 0;
        break;
      }
      const older = inode.view.getUint32(INO.dtime, true);
      inode.orphan = true;
      this.links.set(ino, { newer, older });
      found.push(inode);
      newer = ino;
      ino = older;
    }
    // Slots are taken from the end, so the first ones are used first.
    const taken = new Set(this.slots.values());
    for (let slot = this.places.length * this.perBlock - 1; slot >= 0; slot--) if (!taken.has(slot)) this.freeSlots.push(slot);
    this.fileReady = this.places.length > 0;
    for (const inode of found) fs.quietly(() => fs.finishOrphan(inode));
    if (found.length > 0) fs.note(`${found.length} deleted or cut off files were cleaned up`);
  }
}
