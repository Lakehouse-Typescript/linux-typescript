import { EIO, Errno, EROFS, fail } from '../../kernel/errno.ts';
import type { KernelServices } from '../../kernel/services.ts';
import { LOG_ERR } from '../../kernel/services.ts';
import type { BlockDevice } from '../block.ts';

/** The disk, addressed in filesystem blocks. Turns any trouble of the host into EIO. */
export class Disk {
  readonly device: BlockDevice;
  readonly blockSize: number;
  readonly blocks: number;
  private readonly kernel: KernelServices;
  /** Bytes written since the mount, for the lifetime counter in the superblock. */
  written = 0;
  /** Something was written that a crash could still lose. */
  unflushed = false;
  /** Wait for the write cache of the disk. Off with the option "nobarrier". */
  barrier = true;

  constructor(kernel: KernelServices, device: BlockDevice, blockSize: number, blocks: number) {
    this.kernel = kernel;
    this.device = device;
    this.blockSize = blockSize;
    this.blocks = blocks;
  }

  private guard(what: string, block: number, run: () => void): void {
    try {
      run();
    } catch (e) {
      if (e instanceof Errno) throw e;
      this.kernel.log(LOG_ERR, `ext4 (${this.device.name}): ${what} of block ${block} failed: ${String(e)}`);
      fail(EIO);
    }
  }

  read(block: number, dst: Uint8Array): void {
    if (!(block >= 0) || block * this.blockSize + dst.length > this.device.size) fail(EIO);
    this.guard('read', block, () => this.device.read(block * this.blockSize, dst));
  }

  write(block: number, src: Uint8Array): void {
    if (this.device.readOnly) fail(EROFS);
    if (!(block >= 0) || block * this.blockSize + src.length > this.device.size) fail(EIO);
    this.unflushed = true;
    this.written += src.length;
    this.guard('write', block, () => this.device.write(block * this.blockSize, src));
  }

  flush(): void {
    if (!this.unflushed) return;
    if (this.barrier) this.guard('flush', 0, () => this.device.flush());
    this.unflushed = false;
  }

  discard(block: number, count: number): void {
    this.device.discard?.(block * this.blockSize, count * this.blockSize);
  }
}
