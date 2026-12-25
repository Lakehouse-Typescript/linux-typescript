import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { StructReader, StructWriter } from '../../src/lib/struct.ts';
import type { Linux } from '../../src/api.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const options = { skip: !(await online()) && 'Docker Hub cannot be reached' };
const [SOCKET, BIND, SENDTO, RECVFROM, SETUID, CLOSE] = [198, 200, 206, 207, 146, 57];
const [AF_NETLINK, SOCK_RAW, SOCK_NONBLOCK] = [16, 3, 0o4000];
const EAGAIN = -11;

/** A netlink socket of a puppet. */
class Channel {
  readonly puppet: Puppet;
  readonly fd: number;
  constructor(puppet: Puppet, fd: number) {
    this.puppet = puppet;
    this.fd = fd;
  }
  static async open(puppet: Puppet, protocol: number, groups = 0): Promise<Channel> {
    const fd = await puppet.call(SOCKET, [AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, protocol]);
    assert.ok(fd > 2);
    assert.equal(await puppet.call(BIND, [fd, new StructWriter(12).u16(AF_NETLINK).u16(0).u32(0).u32(groups).bytes, 12]), 0);
    return new Channel(puppet, fd);
  }
  send(type: number, flags: number, body: Uint8Array): Promise<number> {
    const message = new StructWriter(16 + body.length).u32(16 + body.length).u16(type).u16(flags).u32(1).u32(0).raw(body).bytes;
    return this.puppet.call(SENDTO, [this.fd, message, message.length, 0, new StructWriter(12).u16(AF_NETLINK).bytes, 12]);
  }
  /** What is there: messages without their header. */
  async take(): Promise<{ type: number; body: Uint8Array }[]> {
    const all = [];
    for (;;) {
      const b = new Uint8Array(8192);
      const n = await this.puppet.call(RECVFROM, [this.fd, b, b.length, 0, 0, 0]);
      if (n === EAGAIN) return all;
      assert.ok(n >= 16, `${n}`);
      const v = new DataView(b.buffer);
      all.push({ type: v.getUint16(4, true), body: b.slice(16, v.getUint32(0, true)) });
    }
  }
}

describe('events of processes', options, () => {
  const [CONNECTOR, LISTEN, IGNORE] = [11, 1, 2];
  const NAMES = new Map([[0, 'answer'], [1, 'fork'], [2, 'exec'], [4, 'uid'], [0x40, 'gid'], [0x80, 'sid'], [0x200, 'comm'], [0x80000000, 'exit']]);
  let linux: Linux;
  const puppets: Puppet[] = [];
  before(async () => void ({ linux } = await inside()));
  after(async () => {
    for (const p of puppets) await p.end();
    await linux?.shutdown();
  });
  const connect = async (settings = {}): Promise<Channel> => {
    const p = await Puppet.start(linux, settings);
    puppets.push(p);
    return Channel.open(p, CONNECTOR, 1);
  };
  const ask = (c: Channel, op: number, ...mask: number[]): Promise<number> => {
    const w = new StructWriter(24 + mask.length * 4).u32(1).u32(1).u32(0).u32(0).u16(4 + mask.length * 4).u16(0).u32(op);
    for (const m of mask) w.u32(m);
    return c.send(3, 0, w.bytes);
  };
  /** Name, thread, process and the numbers after them. */
  const events = async (c: Channel): Promise<[string, number, number, number, number][]> =>
    (await c.take()).map(({ body }) => {
      const r = new StructReader(body).skip(20);
      const what = NAMES.get(r.u32()) ?? '?';
      r.skip(12);
      return [what, r.u32(), r.u32(), r.u32(), r.u32()];
    });

  test('tell how a program starts, what it runs and how it ends', async () => {
    const c = await connect();
    assert.deepEqual(await events(c), []);
    await ask(c, LISTEN);
    assert.deepEqual(await events(c), [['answer', 0, 0, 0, 0]]);

    const { stdout } = await linux.exec(`sh -c 'echo $$; exec sh -c "exit 3"'; true`);
    const pid = Number(stdout);
    const seen = await events(c);
    const about = seen.filter(([what, a, , b]) => (what === 'fork' ? b : a) === pid);
    assert.deepEqual(about.map(([what]) => what), ['fork', 'exec', 'exec', 'exit']);
    assert.deepEqual(about.at(-1)!.slice(0, 4), ['exit', pid, pid, 3 << 8]);
  });

  test('leave out what a listener does not ask for', async () => {
    const c = await connect();
    await ask(c, LISTEN, 0x80000000);
    await events(c);
    await linux.exec('true');
    assert.deepEqual([...new Set((await events(c)).map(([what]) => what))], ['exit']);
    await ask(c, IGNORE);
    await events(c);
    await linux.exec('true');
    assert.deepEqual(await events(c), []);
  });

  test('stay with those who may know', async () => {
    await assert.rejects(connect({ user: '1000' }), /-1 !== 0/);
  });

  test('know about new owners', async () => {
    const c = await connect();
    await ask(c, LISTEN, 4);
    await events(c);
    const other = await Puppet.start(linux);
    puppets.push(other);
    await other.call(SETUID, [77]);
    const found = await events(c);
    assert.deepEqual(found.map(([what, , , real, effective]) => [what, real, effective]), [['uid', 77, 77]]);
  });
});

describe('statistics of tasks', options, () => {
  const [GENERIC, CONTROL, GETFAMILY] = [16, 16, 3];
  const [GET, PID, TGID, REGISTER] = [1, 1, 2, 3];
  let linux: Linux;
  let puppet: Puppet;
  let c: Channel;
  let family: number;
  before(async () => {
    ({ linux } = await inside());
    puppet = await Puppet.start(linux);
    c = await Channel.open(puppet, GENERIC);
    await c.send(CONTROL, 1, request(GETFAMILY, 2, new TextEncoder().encode('TASKSTATS\0')));
    family = new DataView(attributes((await c.take())[0]!.body.subarray(4)).get(1)!.slice().buffer).getUint16(0, true);
  });
  after(async () => {
    await puppet?.end();
    await linux?.shutdown();
  });
  const request = (command: number, type: number, value: Uint8Array): Uint8Array =>
    new StructWriter(8 + ((value.length + 3) & ~3)).u8(command).u8(1).u16(0).u16(4 + value.length).u16(type).raw(value).bytes;
  const attributes = (b: Uint8Array): Map<number, Uint8Array> => {
    const v = new DataView(b.buffer, b.byteOffset, b.length);
    const all = new Map<number, Uint8Array>();
    for (let at = 0; at + 4 <= b.length; at += (v.getUint16(at, true) + 3) & ~3) all.set(v.getUint16(at + 2, true) & 0x3fff, b.subarray(at + 4, at + v.getUint16(at, true)));
    return all;
  };
  const number = (n: number): Uint8Array => new StructWriter(4).u32(n).bytes;
  /** The fields that the tests look at, see Documentation/accounting/taskstats-struct.rst. */
  const statistics = (b: Uint8Array): { version: number; exit: number; name: string; pid: number; read: number; written: number } => {
    const v = new DataView(b.buffer, b.byteOffset, b.length);
    return {
      version: v.getUint16(0, true), exit: v.getUint32(4, true), name: new TextDecoder().decode(b.subarray(80, 112)).replace(/\0.*/, ''), pid: v.getUint32(128, true),
      read: Number(v.getBigUint64(216, true)), written: Number(v.getBigUint64(224, true)),
    };
  };

  test('of one that runs', async () => {
    const { stdout } = await linux.exec(`sh -c 'echo $$; printf %5000s x > /dev/null; sleep 100 > /dev/null; true' & sleep 0.2`);
    await c.send(family, 1, request(GET, PID, number(Number(stdout))));
    const [reply] = await c.take();
    const inner = attributes(attributes(reply!.body.subarray(4)).get(4)!);
    const found = statistics(inner.get(3)!);
    assert.equal(found.pid, Number(stdout));
    assert.ok(found.version >= 14, `${found.version}`);
    assert.equal(found.written, 4096, 'in whole KiB');
    await linux.exec(`kill ${stdout}; killall sleep`);
  });

  test('of those that end, for who asked for a processor', async () => {
    await c.send(family, 5, request(GET, REGISTER, new TextEncoder().encode('0\0')));
    await c.take();
    await linux.exec(`sh -c 'exit 7'`);
    const ended = (await c.take()).map(({ body }) => statistics(attributes(attributes(body.subarray(4)).get(4)!).get(3)!));
    assert.ok(ended.some((s) => s.exit === 7 << 8 && s.name === 'sh'), JSON.stringify(ended));
  });

  test('need privileges', async () => {
    const user = await Puppet.start(linux, { user: '1000' });
    const own = await Channel.open(user, GENERIC);
    await own.send(family, 1, request(GET, TGID, number(1)));
    const [reply] = await own.take();
    assert.deepEqual([reply!.type, new DataView(reply!.body.slice().buffer).getInt32(0, true)], [2, -1]);
    await user.call(CLOSE, [own.fd]);
    await user.end();
  });
});
