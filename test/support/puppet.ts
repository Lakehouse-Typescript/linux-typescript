/** A program in the machine that makes the system calls a test asks for, one after the other. */
import type { Linux, LinuxProcess } from '../../src/api.ts';
import { A0, A1, A2, A3, A4, A5, A7, asm, li, S0 } from '../cpu/support/asm.ts';

/** Where programs are. */
export const CODE = 0x10000;
const DATA = 0x20000;
const DATA_SIZE = 1 << 20;
/** The call: number, six arguments, and where the result goes. */
const CALL = 64;

/** A static program made of these instructions, which starts `entry` bytes into them. It has DATA_SIZE bytes of memory at DATA. */
export function programOf(words: readonly number[], entry = 0): Uint8Array {
  const file = new Uint8Array(4096 + words.length * 4);
  const v = new DataView(file.buffer);
  file.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  v.setUint16(16, 2, true);
  v.setUint16(18, 243, true);
  v.setUint32(20, 1, true);
  v.setBigUint64(24, BigInt(CODE + entry), true);
  v.setBigUint64(32, 64n, true);
  v.setUint16(52, 64, true);
  v.setUint16(54, 56, true);
  v.setUint16(56, 2, true);
  const segments = [{ flags: 5, offset: 4096, va: CODE, size: words.length * 4, memory: words.length * 4 }, { flags: 6, offset: 0, va: DATA, size: 0, memory: DATA_SIZE }];
  segments.forEach(({ flags, offset, va, size, memory }, i) => {
    const at = 64 + i * 56;
    v.setUint32(at, 1, true);
    v.setUint32(at + 4, flags, true);
    [offset, va, va, size, memory, 4096].forEach((n, k) => v.setBigUint64(at + 8 + k * 8, BigInt(n), true));
  });
  words.forEach((w, i) => v.setUint32(4096 + i * 4, w, true));
  return file;
}

function program(): Uint8Array {
  const call = [asm.ecall()];
  const body = [
    ...li(A0, 0), ...li(A1, DATA), ...li(A2, CALL), ...li(A7, 63), ...call, // read
    ...li(A1, CALL), asm.beq(A0, A1, 16), ...li(A0, 0), ...li(A7, 94), ...call, // exit_group at the end
    ...li(S0, DATA), asm.ld(A7, S0, 0), asm.ld(A0, S0, 8), asm.ld(A1, S0, 16), asm.ld(A2, S0, 24), asm.ld(A3, S0, 32), asm.ld(A4, S0, 40), asm.ld(A5, S0, 48), ...call,
    asm.sd(A0, S0, 56), ...li(A0, 1), ...li(A1, DATA + 56), ...li(A2, 8), ...li(A7, 64), ...call, // write
  ];
  return programOf([...body, asm.jal(0, -body.length * 4)]);
}

export type Argument = number | bigint | string | Uint8Array;

export class Puppet {
  private readonly process: LinuxProcess;
  private readonly input: WritableStreamDefaultWriter<Uint8Array | string>;
  private readonly output: ReadableStreamDefaultReader<Uint8Array>;
  private rest = new Uint8Array(0);

  private constructor(process: LinuxProcess) {
    this.process = process;
    this.input = process.stdin.getWriter();
    this.output = process.stdout.getReader();
  }
  static async start(linux: Linux, options: Parameters<Linux['spawn']>[1] = {}): Promise<Puppet> {
    if (!(await linux.files.exists('/puppet'))) await linux.files.write('/puppet', program(), { mode: 0o755 });
    return new Puppet(linux.spawn(['/puppet'], options));
  }
  async end(): Promise<void> {
    await this.input.close();
    await this.process.done;
  }

  private async take(n: number): Promise<Uint8Array> {
    while (this.rest.length < n) {
      const { value, done } = await this.output.read();
      if (done) throw new Error('the program is gone');
      const all = new Uint8Array(this.rest.length + value.length);
      all.set(this.rest);
      all.set(value, this.rest.length);
      this.rest = all;
    }
    const taken = this.rest.slice(0, n);
    this.rest = this.rest.slice(n);
    return taken;
  }
  private async raw(nr: number, args: (number | bigint)[], payload?: Uint8Array): Promise<Uint8Array> {
    const call = new DataView(new ArrayBuffer(CALL));
    [nr, ...args].forEach((a, i) => call.setBigInt64(i * 8, BigInt.asIntN(64, BigInt(a)), true));
    await this.input.write(new Uint8Array(call.buffer));
    if (payload) await this.input.write(payload);
    return nr === 64 && args[0] === 1 ? this.take(Number(args[2])) : new Uint8Array(0);
  }

  /** Look at the program's memory and change it. */
  async peek(at: number, length: number): Promise<Uint8Array> {
    const bytes = await this.raw(64, [1, at, length]);
    await this.take(8);
    return bytes;
  }
  async poke(at: number, bytes: Uint8Array): Promise<void> {
    await this.raw(63, [0, at, bytes.length], bytes);
    await this.take(8);
  }

  /** Where a buffer is while a call runs. Buffers of one call follow each other. */
  static at(index: number): number {
    return DATA + 4096 * (1 + index * 16);
  }
  /**
   * Makes a call and returns its result, errors as negative numbers. Strings
   * end with a zero. Buffers hold afterwards what the call left there. `more`
   * are buffers that others point to, see `at`.
   */
  async call(nr: number, args: Argument[], more: Uint8Array[] = []): Promise<number> {
    const buffers: Uint8Array[] = [];
    const place = (b: Uint8Array): number => Puppet.at(buffers.push(b) - 1);
    for (const b of more) place(b);
    const values = args.map((a) => (typeof a === 'string' ? place(new TextEncoder().encode(`${a}\0`)) : a instanceof Uint8Array ? place(a) : a));
    for (const [i, b] of buffers.entries()) {
      if (b.length === 0) continue;
      await this.raw(63, [0, Puppet.at(i), b.length], b);
      await this.take(8);
    }
    await this.raw(nr, values);
    const result = await this.take(8);
    for (const [i, b] of buffers.entries()) {
      if (b.length === 0) continue;
      b.set(await this.raw(64, [1, Puppet.at(i), b.length]));
      await this.take(8);
    }
    return Number(new DataView(result.buffer).getBigInt64(0, true));
  }
}
