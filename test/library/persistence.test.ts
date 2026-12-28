import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LinuxError } from '../../src/error.ts';
import { MemoryFile } from '../../src/fs/sparse-disk.ts';
import { nodeHost } from '../../src/host/node.ts';
import { emptyConfig } from '../../src/image/config.ts';
import { fillDisk } from '../../src/image/convert.ts';
import { ENOSPC, Errno } from '../../src/kernel/errno.ts';
import { LinuxMachine } from '../../src/linux.ts';
import { Machine } from '../../src/machine/machine.ts';
import { RemoteMachine, serveMachine } from '../../src/machine/remote.ts';
import { boot } from '../../src/node.ts';

async function persistent(remote: boolean) {
  const disk = await fillDisk(nodeHost(), new MemoryFile(), { config: emptyConfig(), layers: (async function* () {})(), whiteouts: false });
  let closes = 0;
  const close = disk.close.bind(disk);
  disk.close = () => { closes++; close(); };
  const machine = await Machine.boot({
    host: nodeHost(undefined, true), disk, keep: true, memoryMB: 32, hostname: 'test',
    network: null, loopback: false, shares: [], init: null, env: {},
  });
  const worker = () => {
    const { port1, port2 } = new MessageChannel();
    serveMachine(port2, machine);
    return new RemoteMachine(port1, machine.config, null, () => { port1.close(); port2.close(); });
  };
  const linux = new LinuxMachine(remote ? worker() : machine, {}, () => { throw new Error('unexpected snapshot'); });
  await linux.files.write('/saved', 'data');
  return { linux, disk, machine, closes: () => closes };
}

for (const remote of [false, true]) {
  const where = remote ? 'over a channel' : 'locally';
  test(`shutdown reports the first disk error and still releases the machine ${where}`, async () => {
    const { linux, disk, closes } = await persistent(remote);
    disk.write = () => { throw new Errno(ENOSPC); };
    const close = disk.close;
    disk.close = () => { close(); throw new Error('later error'); };
    const failed = (e: unknown) => e instanceof LinuxError && e.code === 'ENOSPC';
    await assert.rejects(linux.shutdown({ timeout: 0 }), failed);
    const end = await linux.ended;
    assert.equal(end.reason, 'shutdown');
    assert.equal(end.diskError?.code, 'ENOSPC');
    assert.match(end.diskError!.message, /disk/);
    await assert.rejects(linux.shutdown(), failed);
    await assert.rejects(linux.files.read('/saved'), { code: 'SHUT_DOWN' });
    assert.equal(closes(), 1);
  });

  test(`a disk close failure reaches callers after guest poweroff ${where}`, async () => {
    const { linux, disk, machine, closes } = await persistent(remote);
    const close = disk.close;
    disk.close = () => { close(); throw new Error('final flush failed'); };
    machine.kernel.onPowerOff!('poweroff');
    const end = await linux.ended;
    assert.equal(end.reason, 'poweroff');
    assert.equal(end.diskError?.code, 'EIO');
    await assert.rejects(linux.shutdown(), { code: 'EIO', message: /final flush failed/ });
    assert.equal(closes(), 1);
  });
}

test('a failed background save or snapshot keeps the machine available for another sync', async () => {
  const { linux, disk, machine } = await persistent(true);
  const write = disk.write;
  let failures = 0;
  disk.write = () => { failures++; throw new Errno(ENOSPC); };
  try {
    machine.store();
    assert.ok(failures > 0);
    await assert.rejects(linux.snapshot(), { code: 'ENOSPC' });
    disk.write = write;
    const copy = await boot({ image: await machine.snapshot(), memory: 32, network: false });
    try {
      assert.equal(await copy.files.readText('/saved'), 'data');
    } finally {
      await copy.shutdown();
    }
  } finally {
    disk.write = write;
    await linux.shutdown({ timeout: 0 });
  }
  assert.equal((await linux.ended).diskError, undefined);
});
