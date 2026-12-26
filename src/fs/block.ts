/**
 * A disk. All access is synchronous: in Node through a file descriptor, in the
 * browser through a synchronous OPFS handle in a worker, or plain memory.
 * Offsets and lengths are bytes and multiples of `sectorSize`.
 */
export interface BlockDevice {
  readonly name: string;
  /** Bytes. */
  readonly size: number;
  readonly sectorSize: number;
  readonly readOnly: boolean;
  read(offset: number, dst: Uint8Array): void;
  write(offset: number, src: Uint8Array): void;
  /** Return once everything written so far survives a crash. */
  flush(): void;
  /** The range may forget its content and read as zeros. */
  discard?(offset: number, length: number): void;
}

/** A disk in memory, stored sparsely. */
export class MemoryDisk implements BlockDevice {
  readonly name: string;
  readonly size: number;
  readonly sectorSize = 512;
  readonly readOnly: boolean;
  private static readonly CHUNK = 65536;
  private readonly chunks = new Map<number, Uint8Array>();

  constructor(name: string, size: number, content?: Uint8Array, readOnly = false) {
    this.name = name;
    this.size = size;
    this.readOnly = false;
    if (content) this.write(0, content);
    this.readOnly = readOnly;
  }

  read(offset: number, dst: Uint8Array): void {
    const C = MemoryDisk.CHUNK;
    for (let done = 0; done < dst.length; ) {
      const at = offset + done;
      const index = Math.floor(at / C);
      const within = at - index * C;
      const n = Math.min(C - within, dst.length - done);
      const chunk = this.chunks.get(index);
      if (chunk) dst.set(chunk.subarray(within, within + n), done);
      else dst.fill(0, done, done + n);
      done += n;
    }
  }

  write(offset: number, src: Uint8Array): void {
    const C = MemoryDisk.CHUNK;
    for (let done = 0; done < src.length; ) {
      const at = offset + done;
      const index = Math.floor(at / C);
      const within = at - index * C;
      const n = Math.min(C - within, src.length - done);
      let chunk = this.chunks.get(index);
      if (!chunk) this.chunks.set(index, (chunk = new Uint8Array(C)));
      chunk.set(n === src.length ? src : src.subarray(done, done + n), within);
      done += n;
    }
  }

  flush(): void {}

  discard(offset: number, length: number): void {
    const C = MemoryDisk.CHUNK;
    const end = offset + length;
    for (let i = Math.ceil(offset / C); (i + 1) * C <= end; i++) this.chunks.delete(i);
  }

  /** The whole content, for saving. */
  toBytes(): Uint8Array {
    const out = new Uint8Array(this.size);
    this.read(0, out);
    return out;
  }
}
