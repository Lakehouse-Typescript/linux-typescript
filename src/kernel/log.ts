import { toBytes } from '../lib/bytes.ts';
import { EFAULT, fail, isErrno } from './errno.ts';
import type { IoBuf } from './iobuf.ts';

const CAPACITY = 4096;

export interface LogRecord {
  sequence: number;
  /** Microseconds since boot. */
  time: number;
  /** Facility and level as in syslog(2). */
  priority: number;
  text: string;
  /** Bytes in the syslog line, including its prefix and newline. */
  size: number;
}

function format(r: LogRecord): string {
  const seconds = Math.floor(r.time / 1e6).toString().padStart(5);
  const fraction = String(r.time % 1e6).padStart(6, '0');
  return `<${r.priority}>[${seconds}.${fraction}] ${r.text}\n`;
}

/** /dev/kmsg has one cursor per open. Only syslog and /proc/kmsg share a byte stream. */
export class KernelLog {
  private readonly records: LogRecord[] = [];
  private next = 0;
  private taken = 0;
  private remainder: Uint8Array | null = null;
  private bytes = 0;
  private cleared = 0;

  get first(): number {
    return this.next - this.records.length;
  }
  get end(): number {
    return this.next;
  }
  get sinceClear(): number {
    return Math.max(this.first, this.cleared);
  }
  get unread(): number {
    return this.bytes;
  }
  at(sequence: number): LogRecord | undefined {
    if (sequence < this.first || sequence >= this.next) return undefined;
    return this.records[sequence % CAPACITY];
  }

  append(time: number, priority: number, text: string): void {
    const slot = this.next % CAPACITY;
    const old = this.records[slot];
    if (old && old.sequence === this.taken) {
      this.bytes -= this.remainder?.length ?? old.size;
      this.remainder = null;
      this.taken++;
    }
    // Kernel strings hold one character per byte. Don't encode a line just to count it.
    const size = '<>[.000000] \n'.length + String(priority).length + Math.max(5, String(Math.floor(time / 1e6)).length) + text.length;
    this.records[slot] = { sequence: this.next++, time, priority, text, size };
    this.bytes += size;
  }

  read(buf: IoBuf): number {
    let done = 0;
    while (this.taken < this.next && buf.left > 0) {
      const record = this.at(this.taken)!;
      // Split the first line if necessary. Leave later lines whole when they don't fit.
      if (done && record.size > buf.left) break;
      const line = this.remainder ?? toBytes(format(record));
      let n: number;
      try {
        n = buf.put(line);
      } catch (e) {
        if (done && isErrno(e, EFAULT)) break;
        throw e;
      }
      this.bytes -= n;
      done += n;
      if (n < line.length) {
        this.remainder = line.subarray(n);
        break;
      }
      this.remainder = null;
      this.taken++;
    }
    return done;
  }

  /** Select the newest complete lines that fit, then copy them in time order. */
  snapshot(buf: IoBuf): number {
    let start = this.next;
    let size = 0;
    while (start > this.sinceClear) {
      const record = this.at(start - 1)!;
      if (size + record.size > buf.left) break;
      size += record.size;
      start--;
    }
    // Bound temporary storage without making a guest memory copy per record.
    let batch = '';
    for (let i = start; i < this.next; i++) {
      batch += format(this.at(i)!);
      if (batch.length >= 32768 || i + 1 === this.next) {
        if (buf.put(toBytes(batch)) !== batch.length) fail(EFAULT);
        batch = '';
      }
    }
    return size;
  }

  clear(): void {
    this.cleared = this.next;
  }
}
