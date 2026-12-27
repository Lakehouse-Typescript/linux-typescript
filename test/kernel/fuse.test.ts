import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const [MOUNT, UMOUNT2, OPENAT, CLOSE, READ, WRITE, VMSPLICE, SPLICE, PIPE2] = [40, 39, 56, 57, 63, 64, 75, 76, 59];
const [GETDENTS64, MPROTECT] = [61, 226];
// Consecutive offsets round to the same JavaScript number.
const COOKIE_BASE = 1n << 60n;
const [ENOENT, EFAULT, ENODEV, ENOSYS] = [2, 14, 19, 38];
const POSIX_ACL = 1 << 20;
const [DIRECTORY, FILE] = [0o40755, 0o100644];
const OPS: Record<number, string> = {
  1: 'LOOKUP', 2: 'FORGET', 3: 'GETATTR', 4: 'SETATTR', 14: 'OPEN', 15: 'READ', 16: 'WRITE', 18: 'RELEASE', 22: 'GETXATTR', 25: 'FLUSH', 26: 'INIT', 27: 'OPENDIR', 28: 'READDIR', 29: 'RELEASEDIR', 35: 'CREATE', 42: 'BATCH_FORGET',
};

/** One 64-bit number after the other, or two 32-bit numbers in the place of one. */
function numbers(...list: (number | bigint | [number, number])[]): Uint8Array {
  const v = new DataView(new ArrayBuffer(list.length * 8));
  list.forEach((n, i) => {
    if (!Array.isArray(n)) return v.setBigUint64(i * 8, BigInt(n), true);
    v.setUint32(i * 8, n[0], true);
    v.setUint32(i * 8 + 4, n[1], true);
  });
  return new Uint8Array(v.buffer);
}
const joined = (...parts: Uint8Array[]): Uint8Array => Uint8Array.from(parts.flatMap((p) => [...p]));
const word = (bytes: Uint8Array): string => new TextDecoder().decode(bytes).replace(/\0.*$/s, '');

/** A program that keeps files in its memory and serves them at /m. Node 1 is the directory, the files follow. */
class Server {
  readonly files: { name: string; mode: number; bytes: Uint8Array }[] = [];
  /** Take no more requests after an answer to this one, until it goes on. */
  stopAfter = '';
  goOn = (): void => {};
  /** The access list of every file. */
  private readonly acl: Uint8Array | null;
  private readonly puppet: Puppet;
  private readonly fd: number;
  /** What read(2) says when the filesystem is gone. */
  readonly end: Promise<number>;
  private constructor(puppet: Puppet, fd: number, files: Record<string, string>, acl: Uint8Array | null) {
    this.acl = acl;
    this.puppet = puppet;
    this.fd = fd;
    for (const [name, text] of Object.entries(files)) this.files.push({ name, mode: FILE, bytes: new TextEncoder().encode(text) });
    this.end = this.serve();
  }
  static async start(linux: Linux, files: Record<string, string>, at = '/m', acl: Uint8Array | null = null): Promise<Server> {
    await linux.exec(['mkdir', '-p', at]);
    const puppet = await Puppet.start(linux);
    const fd = await puppet.call(OPENAT, [-100, '/dev/fuse', 2, 0]);
    assert.ok(fd > 0);
    assert.equal(await puppet.call(MOUNT, ['test', at, 'fuse', 0, `fd=${fd},rootmode=40000,user_id=0,group_id=0,default_permissions,allow_other`]), 0);
    return new Server(puppet, fd, files, acl);
  }

  private async serve(): Promise<number> {
    const buffer = new Uint8Array(45056);
    for (;;) {
      const n = await this.puppet.call(READ, [this.fd, buffer, buffer.length]);
      if (n < 0) return n;
      const v = new DataView(buffer.buffer);
      const op = OPS[v.getUint32(4, true)] ?? 'other';
      const node = Number(v.getBigUint64(16, true));
      if (op === 'FORGET' || op === 'BATCH_FORGET') continue;
      const answer = this.answer(op, node, buffer.slice(40, n));
      const body = typeof answer === 'number' ? new Uint8Array(0) : answer;
      const reply = joined(numbers([16 + body.length, typeof answer === 'number' ? -answer : 0], Number(v.getBigUint64(8, true))), body);
      assert.equal(await this.puppet.call(WRITE, [this.fd, reply, reply.length]), reply.length);
      if (op === this.stopAfter) await new Promise<void>((done) => (this.goOn = done));
    }
  }
  private attributes(node: number): Uint8Array {
    const { bytes, mode } = this.files[node - 2] ?? { bytes: [], mode: DIRECTORY };
    const size = bytes.length;
    return numbers(node, size, Math.ceil(size / 512), 0, 0, 0, [0, 0], [0, mode], [1, 0], [0, 0], [4096, 0]);
  }
  private entry(node: number): Uint8Array {
    return joined(numbers(node, 0, 1, 1, 0), this.attributes(node));
  }
  private answer(op: string, node: number, args: Uint8Array): Uint8Array | number {
    const { files } = this;
    const v = new DataView(args.buffer);
    const file = files[node - 2];
    const [at, size] = args.length >= 24 ? [Number(v.getBigUint64(8, true)), v.getUint32(16, true)] : [0, 0];
    switch (op) {
      case 'INIT':
        return joined(numbers([7, 31], [65536, this.acl ? POSIX_ACL : 0], [0, 32768], [1, 0]), new Uint8Array(32));
      case 'LOOKUP': {
        const found = files.findIndex((f) => f.name === word(args));
        return found < 0 ? ENOENT : this.entry(found + 2);
      }
      case 'CREATE':
        files.push({ name: word(args.subarray(16)), mode: v.getUint32(4, true), bytes: new Uint8Array(0) });
        return joined(this.entry(files.length + 1), numbers(0, 0));
      case 'SETATTR':
        if (v.getUint32(0, true) & 8) file!.bytes = joined(file!.bytes, new Uint8Array(Math.max(0, at + size - file!.bytes.length))).slice(0, Number(v.getBigUint64(16, true)));
        return joined(numbers(1, 0), this.attributes(node));
      case 'GETATTR':
        return joined(numbers(1, 0), this.attributes(node));
      case 'GETXATTR':
        return this.acl ?? ENOSYS;
      case 'OPEN':
      case 'OPENDIR':
        return numbers(0, 0);
      case 'READ':
        return file!.bytes.slice(at, at + size);
      case 'WRITE': {
        const bytes = new Uint8Array(Math.max(file!.bytes.length, at + size));
        bytes.set(file!.bytes);
        bytes.set(args.subarray(40), at);
        file!.bytes = bytes;
        return numbers([size, 0]);
      }
      case 'READDIR': {
        const offset = v.getBigUint64(8, true);
        const first = offset === 0n ? 0 : Number(offset - COOKIE_BASE);
        return joined(...files.slice(first).map(({ name }, i) => {
          const entry = new Uint8Array(24 + Math.ceil(name.length / 8) * 8);
          entry.set(numbers(first + i + 2, COOKIE_BASE + BigInt(first + i + 1), [name.length, 8]));
          entry.set(new TextEncoder().encode(name), 24);
          return entry;
        }));
      }
      case 'FLUSH':
      case 'RELEASE':
      case 'RELEASEDIR':
        return new Uint8Array(0);
      default:
        return ENOSYS;
    }
  }
}

describe('FUSE', { skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
  let linux: Linux;
  let server: Server;
  const sh = async (command: string): Promise<string> => {
    const { stdout, stderr } = await linux.exec(command);
    return stdout + stderr;
  };
  before(async () => {
    ({ linux } = await inside());
    server = await Server.start(linux, { hello: 'Hello world\n', box: '' });
  });
  after(() => linux.shutdown());

  test('a program serves files', async () => {
    assert.equal(await sh('ls /m; cat /m/hello; cat /m/none'), "box\nhello\nHello world\ncat: can't open '/m/none': No such file or directory\n");
    assert.equal(await sh('stat -c "%s %a %h %i" /m/hello; grep -c " /m fuse " /proc/mounts'), '12 644 1 2\n1\n');
  });

  test('getdents64 retries at the exact 64-bit offset after a partial copy', async () => {
    const p = await Puppet.start(linux);
    try {
      const fd = await p.call(OPENAT, [-100, '/m', 0, 0]);
      assert.ok(fd >= 0);
      const end = Puppet.at(4);
      assert.equal(await p.call(MPROTECT, [end, 4096, 0]), 0);
      assert.equal(await p.call(GETDENTS64, [fd, end - 32, 4096]), 32);
      const first = await p.peek(end - 32, 32);
      assert.equal(word(first.subarray(19)), 'hello');
      assert.equal(new DataView(first.buffer).getBigUint64(8, true), COOKIE_BASE + 1n);
      assert.equal(await p.call(GETDENTS64, [fd, end, 4096]), -EFAULT);
      const next = new Uint8Array(24);
      assert.equal(await p.call(GETDENTS64, [fd, next, next.length]), 24);
      assert.equal(word(next.subarray(19)), 'box');
      assert.equal(new DataView(next.buffer).getBigUint64(8, true), COOKIE_BASE + 2n);
    } finally {
      await p.end();
    }
  });

  test('others write to them', async () => {
    assert.equal(await sh('echo one > /m/box; echo two >> /m/box; cat /m/box; seq 20000 > /m/new; seq 20000 | cmp - /m/new; wc -c < /m/new'), 'one\ntwo\n108894\n');
    assert.equal(word(server.files[1]!.bytes), 'one\ntwo\n');
    assert.equal(server.files[2]!.bytes.length, 108894);
  });

  test('a program that crashes leaves its core there', async () => {
    assert.equal(await sh('cd /m; ulimit -c unlimited; sh -c "kill -SEGV \\$\\$"; echo $?'), '139\nSegmentation fault (core dumped)\n');
    const core = server.files.find(({ name }) => name.startsWith('core'));
    assert.equal(word(core!.bytes.subarray(1, 4)), 'ELF');
  });

  test('pipes refer to pages, so changes afterwards still show', async () => {
    const p = await Puppet.start(linux);
    const ends = new Uint8Array(8);
    await p.call(PIPE2, [ends, 0]);
    const [out, into] = new Int32Array(ends.buffer) as unknown as [number, number];
    const text = (s: string): Uint8Array => new TextEncoder().encode(s);
    const got = async (n: number): Promise<string> => {
      const bytes = new Uint8Array(n);
      return new TextDecoder().decode(bytes.subarray(0, await p.call(READ, [out, bytes, n])));
    };
    const [vec, memory] = [Puppet.at(8), Puppet.at(9)];
    await p.poke(memory, text('before'));
    await p.poke(vec, numbers(memory, 6));
    assert.equal(await p.call(VMSPLICE, [into, vec, 1, 0]), 6);
    await p.poke(memory, text('after!'));
    assert.equal(await p.call(WRITE, [into, text(' more'), 5]), 5);
    assert.equal(await got(20), 'after! more');

    await linux.files.write('/tmp/file', 'old text');
    const file = await p.call(OPENAT, [-100, '/tmp/file', 0, 0]);
    assert.equal(await p.call(SPLICE, [file, 0, into, 0, 100, 0]), 8);
    await sh('echo -n new | dd of=/tmp/file conv=notrunc 2>/dev/null');
    assert.equal(await got(20), 'new text');
    await p.call(CLOSE, [file]);
    await p.end();
  });

  test('a program that waits for a busy server can be killed', async () => {
    const slow = await Server.start(linux, { hello: 'Hello world\n' }, '/slow');
    slow.stopAfter = 'OPEN';
    const cat = linux.spawn(['cat', '/slow/hello']);
    await sh('sleep 0.2');
    cat.kill('SIGKILL');
    // Closing the file is a request as well, and that one has to be answered.
    assert.match(await sh('sleep 0.1; grep State /proc/$(pgrep cat)/status'), /disk sleep/);
    slow.stopAfter = '';
    slow.goOn();
    assert.equal((await cat.exit).signal, 'SIGKILL');
    assert.equal(await sh('cat /slow/hello; umount /slow'), 'Hello world\n');
  });

  test('access lists without sense are an error', async () => {
    const odd = await Server.start(linux, { hello: 'Hello world\n' }, '/odd', Uint8Array.of(2, 0, 0, 0, 2, 0, 7, 0, 0, 0, 0, 0));
    assert.match(await sh('su -s /bin/cat nobody /odd/hello'), /I\/O error/);
    await sh('umount /odd');
    assert.equal(await odd.end, -ENODEV);
  });

  test('the server hears when it is over', async () => {
    const p = await Puppet.start(linux);
    assert.equal(await p.call(UMOUNT2, ['/m', 0]), 0);
    assert.equal(await server.end, -ENODEV);
    assert.equal(await sh('ls /m'), '');
    await p.end();
  });
});
