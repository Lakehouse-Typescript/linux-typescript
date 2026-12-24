import { crc32c } from './crc.ts';
import type { Disk } from './device.ts';

/**
 * Multiple mount protection: a block with a number that whoever uses the disk
 * keeps changing. We cannot wait and watch it like the documentation says, so
 * any sign of another user refuses the mount.
 */
const MAGIC = 0x004d4d50;
/** Nobody uses the disk. Seen on images that mke2fs or an unmount left behind. */
const CLEAN = 0xff4d4d50;

const SEQUENCE = 4;
const TIME = 8;
const NODE_NAME = 0x10;
const DEVICE_NAME = 0x50;
const CHECKSUM = 0x3fc;

export class MountGuard {
  private readonly disk: Disk;
  private readonly block: number;
  private readonly seed: number | null;
  private readonly data: Uint8Array;
  private readonly view: DataView;
  private sequence = 1;

  constructor(disk: Disk, block: number, seed: number | null) {
    this.disk = disk;
    this.block = block;
    this.seed = seed;
    this.data = new Uint8Array(disk.blockSize);
    this.view = new DataView(this.data.buffer);
  }

  /** Take the disk. Returns false when someone else has it, or had it when the power went off. */
  acquire(time: bigint): boolean {
    this.disk.read(this.block, this.data);
    if (this.view.getUint32(0, true) !== MAGIC || this.view.getUint32(SEQUENCE, true) !== CLEAN) return false;
    this.data.fill(0, NODE_NAME, DEVICE_NAME + 32);
    [...'linux-typescript'].forEach((c, i) => (this.data[NODE_NAME + i] = c.charCodeAt(0)));
    [...this.disk.device.name.slice(0, 31)].forEach((c, i) => (this.data[DEVICE_NAME + i] = c.charCodeAt(0) & 0xff));
    this.write(this.sequence, time);
    return true;
  }

  /** Show that we are still here. Returns false when someone else is, too. */
  renew(time: bigint): boolean {
    const now = new Uint8Array(this.disk.blockSize);
    this.disk.read(this.block, now);
    if (new DataView(now.buffer).getUint32(SEQUENCE, true) !== this.sequence) return false;
    this.sequence = (this.sequence % 0x7fffffff) + 1;
    this.write(this.sequence, time);
    return true;
  }

  release(time: bigint): void {
    this.write(CLEAN, time);
  }

  private write(sequence: number, time: bigint): void {
    this.view.setUint32(SEQUENCE, sequence, true);
    this.view.setBigUint64(TIME, time / 1_000_000_000n, true);
    if (this.seed !== null) this.view.setInt32(CHECKSUM, crc32c(this.seed, this.data, 0, CHECKSUM), true);
    this.disk.write(this.block, this.data);
    this.disk.flush();
  }
}
