import assert from 'node:assert/strict';
import { test } from 'node:test';
import { StructReader, StructWriter } from '../../src/lib/struct.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const [OPENAT, CLOSE, READ, IOCTL] = [56, 57, 63, 29];
const [AIE_ON, UIE_ON, UIE_OFF, PIE_ON, PIE_OFF] = [0x7001, 0x7003, 0x7004, 0x7005, 0x7006];
const [ALM_SET, RD_TIME, SET_TIME, IRQP_SET, WKALM_SET, WKALM_RD] = [0x40247007, 0x80247009, 0x4024700a, 0x4008700c, 0x4028700f, 0x80287010];
const [O_RDONLY, O_NONBLOCK] = [0, 0o4000];
const [EAGAIN, EACCES, EBUSY, EINVAL] = [-11, -13, -16, -22];

const fields = (seconds: number): Uint8Array => {
  const d = new Date(seconds * 1000);
  const w = new StructWriter(36);
  for (const n of [d.getUTCSeconds(), d.getUTCMinutes(), d.getUTCHours(), d.getUTCDate(), d.getUTCMonth(), d.getUTCFullYear() - 1900]) w.u32(n);
  return w.bytes;
};
const seconds = (b: Uint8Array): number => {
  const r = new StructReader(b);
  const [s, m, h, day, month, year] = Array.from({ length: 6 }, () => r.u32()) as [number, number, number, number, number, number];
  return Date.UTC(year + 1900, month, day, h, m, s) / 1000;
};
const later = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms));

test('the hardware clock', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const puppet = await Puppet.start(linux);
  const open = (): Promise<number> => puppet.call(OPENAT, [-100, '/dev/rtc0', O_RDONLY | O_NONBLOCK, 0]);
  let fd = await open();
  const io = (request: number, arg: number | Uint8Array = 0): Promise<number> => puppet.call(IOCTL, [fd, request, arg]);
  const time = async (): Promise<number> => {
    const b = new Uint8Array(36);
    assert.equal(await io(RD_TIME, b), 0);
    return seconds(b);
  };
  /** How many events there were, and their kinds. */
  const events = async (): Promise<[number, number] | null> => {
    const b = new Uint8Array(8);
    const n = await puppet.call(READ, [fd, b, 8]);
    if (n === EAGAIN) return null;
    assert.equal(n, 8);
    return [new DataView(b.buffer).getUint32(0, true) >>> 8, b[0]!];
  };

  await t.test('belongs to one program at a time and has the time of the computer', async () => {
    assert.equal(await open(), EBUSY);
    assert.ok(Math.abs((await time()) - Date.now() / 1000) < 3);
    await linux.exec('date -s 2001-02-03');
    assert.ok(Math.abs((await time()) - Date.now() / 1000) < 3, 'the wall clock is another one');
  });
  await t.test('can be set', async () => {
    assert.equal(await io(SET_TIME, fields(1e9)), 0);
    assert.ok((await time()) - 1e9 < 3);
    assert.match((await linux.exec('cat /sys/class/rtc/rtc0/date; grep rtc_date /proc/driver/rtc')).stdout, /^2001-09-09\nrtc_date\t: 2001-09-09\n$/);
    const wrong = fields(1e9);
    wrong[0] = 60;
    assert.equal(await io(SET_TIME, wrong), EINVAL);
    assert.match((await linux.exec('killall -q x; hwclock -r')).stderr, /busy/);
  });
  await t.test('tells about seconds, a frequency and an alarm', async () => {
    assert.equal(await events(), null);
    await io(UIE_ON);
    await later(2100);
    const [seen, kind] = (await events())!;
    assert.ok(seen >= 2 && kind === 0x90);
    await io(UIE_OFF);
    assert.deepEqual([await io(IRQP_SET, 0), await io(IRQP_SET, 8193), await io(IRQP_SET, 512)], [EINVAL, EINVAL, 0]);
    await io(PIE_ON);
    await later(500);
    const [many, periodic] = (await events())!;
    assert.ok(many > 200 && many < 1000 && periodic === 0xc0, `${many}`);
    await io(PIE_OFF);
    await events();

    const now = await time();
    assert.equal(await io(ALM_SET, fields(now + 2)), 0);
    await io(AIE_ON);
    await later(1000 * (now + 2.2 - (await time())));
    assert.deepEqual(await events(), [1, 0xa0]);
    // It follows the clock when that is set.
    await io(WKALM_SET, new StructWriter(40).u8(1).at(4).raw(fields(now + 5000)).bytes);
    await io(SET_TIME, fields(now + 5000));
    await later(50);
    assert.deepEqual(await events(), [1, 0xa0]);
    const alarm = new Uint8Array(40);
    await io(WKALM_RD, alarm);
    assert.deepEqual([alarm[0], seconds(alarm.subarray(4))], [0, now + 5000]);
  });
  await t.test('stops when it is closed', async () => {
    await io(UIE_ON);
    await puppet.call(CLOSE, [fd]);
    assert.match((await linux.exec('cat /proc/driver/rtc')).stdout, /update IRQ enabled\t: no/);
    assert.equal((await linux.exec('hwclock -w && hwclock -s && date +%Y')).stdout, '2001\n');
    fd = await open();
  });
  await t.test('has limits for users', async () => {
    await puppet.call(146, [1000]);
    assert.deepEqual([await io(SET_TIME, fields(5)), await io(IRQP_SET, 64), await io(IRQP_SET, 128)], [EACCES, 0, EACCES]);
  });
  await puppet.end();
});
