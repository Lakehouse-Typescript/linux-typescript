import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { StructWriter } from '../../src/lib/struct.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const [epollCreate, epollCtl, openat, close, read, ppoll, socket, bind, recvfrom] = [20, 21, 56, 57, 63, 73, 198, 200, 207];
const [AT_FDCWD, O_RDONLY, O_WRONLY, EACCES] = [-100, 0, 1, -13];
const options = { skip: !(await online()) && 'Docker Hub cannot be reached' };

/** The answers are those of a real 6.18 system. */
class Watcher {
  readonly puppet: Puppet;
  constructor(puppet: Puppet) {
    this.puppet = puppet;
  }
  static async start(linux: Linux): Promise<Watcher> {
    return new Watcher(await Puppet.start(linux));
  }
  open(path: string, flags = O_RDONLY): Promise<number> {
    return this.puppet.call(openat, [AT_FDCWD, path, flags, 0]);
  }
  async poll(fd: number): Promise<number> {
    const fds = new StructWriter(8).u32(fd).u16(0x7fff).u16(0).bytes;
    await this.puppet.call(ppoll, [fds, 1, new Uint8Array(16), 0, 0]);
    return new DataView(fds.buffer).getUint16(6, true);
  }
  async read(fd: number): Promise<string | number> {
    const into = new Uint8Array(2000);
    const n = await this.puppet.call(read, [fd, into, into.length]);
    return n < 0 ? n : new TextDecoder().decode(into.subarray(0, n));
  }
}

test('programs learn when files in /proc change', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const w = await Watcher.start(linux);
  const epoll = await w.puppet.call(epollCreate, [0]);
  const watchable = async (path: string): Promise<number> => {
    const fd = await w.open(path);
    const r = await w.puppet.call(epollCtl, [epoll, 1, fd, new Uint8Array(16)]);
    await w.puppet.call(close, [fd]);
    return r;
  };
  for (const path of ['/proc/swaps', '/proc/self/mountinfo', '/proc/uptime', '/proc/pressure/memory', '/sys/kernel/address_bits', '/sys/fs/cgroup/cgroup.stat', '/dev/random']) {
    assert.equal(await watchable(path), 0, path);
  }
  for (const path of ['/proc', '/proc/self/stat', '/proc/self/mountstats', '/proc/self/ns/net', '/dev/null', '/etc/passwd']) assert.equal(await watchable(path), -1, path);

  const [mounts, name] = [await w.open('/proc/self/mounts'), await w.open('/proc/sys/kernel/hostname')];
  assert.deepEqual([await w.poll(mounts), await w.poll(name)], [0x41, 0x145]);
  await linux.exec('mount -t tmpfs none /mnt; hostname new');
  // Everybody hears of a change once.
  assert.deepEqual([await w.poll(mounts), await w.poll(name)], [0x4b, 0x4b]);
  assert.deepEqual([await w.poll(mounts), await w.poll(name)], [0x41, 0x145]);
  await w.puppet.end();
});

test('programs learn when files of control groups change', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  await linux.exec('mkdir /sys/fs/cgroup/watched');
  const w = await Watcher.start(linux);
  const fd = await w.open('/sys/fs/cgroup/watched/cgroup.events');
  assert.equal(await w.poll(fd), 0x14f, 'not read yet');
  assert.equal(await w.read(fd), 'populated 0\nfrozen 0\n');
  assert.equal(await w.poll(fd), 0x145);
  await linux.exec('echo 1 > /sys/fs/cgroup/watched/cgroup.freeze');
  assert.equal(await w.poll(fd), 0x14f, 'changed');
  await linux.exec('rmdir /sys/fs/cgroup/watched');
  assert.deepEqual([await w.poll(fd), await w.read(fd)], [0x14f, -19]);
  await w.puppet.end();
});

test('files that cannot be written', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const w = await Watcher.start(linux);
  for (const [path, error] of [['/sys/kernel/address_bits', EACCES], ['/proc/net/tcp', EACCES], ['/proc/self/ns/net', -1]] as const) assert.equal(await w.open(path, O_WRONLY), error, path);
  for (const path of ['/proc/uptime', '/proc/net/snmp', '/sys/fs/cgroup/cgroup.stat']) assert.ok((await w.open(path, O_WRONLY)) > 0, path);
  await w.puppet.end();
});

test('events about devices are sent again', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const w = await Watcher.start(linux);
  const s = await w.puppet.call(socket, [16, 3, 15]);
  assert.equal(await w.puppet.call(bind, [s, new StructWriter(12).u16(16).u16(0).u32(0).u32(1).bytes, 12]), 0);
  const events = async (text: string, file: string): Promise<string[]> => {
    const { stdout } = await linux.exec(`printf '${text}' > ${file} 2>/dev/null; echo $?`);
    if (stdout !== '0\n') return ['refused'];
    const into = new Uint8Array(2000);
    const n = await w.puppet.call(recvfrom, [s, into, into.length, 0x40, 0, 0]);
    return n < 0 ? [] : new TextDecoder().decode(into.subarray(0, n)).split('\0').filter((x) => x !== '' && !x.startsWith('SEQNUM'));
  };
  const nothing = '/sys/class/mem/null/uevent';
  const about = ['MAJOR=1', 'MINOR=3', 'DEVNAME=null', 'DEVMODE=0666'];
  const head = (action: string): string[] => [`${action}@/devices/virtual/mem/null`, `ACTION=${action}`, 'DEVPATH=/devices/virtual/mem/null', 'SUBSYSTEM=mem'];
  assert.deepEqual(await events('add\\n', nothing), [...head('add'), 'SYNTH_UUID=0', ...about]);
  const id = 'fe4d7c9d-b8c6-4a70-9ef1-3d8a58d18eed';
  assert.deepEqual(await events(`change ${id} A=1 B=abc`, nothing), [...head('change'), `SYNTH_UUID=${id}`, 'SYNTH_ARG_A=1', 'SYNTH_ARG_B=abc', ...about]);
  for (const text of ['ADD', 'add ', '\\n', 'add 0 A=1', `add ${id} A`, `add ${id} a_b=1`]) assert.deepEqual(await events(text, nothing), ['refused'], text);
  assert.deepEqual((await events('add', '/sys/class/net/lo/uevent')).slice(3), ['SUBSYSTEM=net', 'SYNTH_UUID=0', 'INTERFACE=lo', 'IFINDEX=1']);
  assert.deepEqual((await events('add', '/sys/bus/cpu/uevent')).slice(2), ['DEVPATH=/bus/cpu', 'SUBSYSTEM=bus', 'SYNTH_UUID=0']);
  await w.puppet.end();
});
