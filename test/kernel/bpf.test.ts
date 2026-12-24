import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import type { Machine } from '../../src/machine/machine.ts';
import { inside, online } from '../library/support.ts';
import { alu, alur, atomic, BpfCalls, call, exit, helper, insn, jump, load, map, mov, movr, put, store } from '../support/bpf.ts';
import { Puppet } from '../support/puppet.ts';

const [EPERM, ENOENT, E2BIG, EBADF, EACCES, EEXIST, EINVAL] = [-1, -2, -7, -9, -13, -17, -22];
const [HASH, PROGRAMS, ARRAY, QUEUE] = [1, 3, 2, 22];
const [PACKETS, DEVICES] = [8, 15];
const [MULTI, REPLACE] = [2, 4];
const u32 = (n: number) => new Uint8Array(new Uint32Array([n]).buffer);
const u64 = (n: number) => new Uint8Array(new BigUint64Array([BigInt(n)]).buffer);

// The answers are those of a real 6.18 system.
describe('bpf(2)', { skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
  let machine: Machine;
  let linux: Linux;
  let puppet: Puppet;
  let bpf: BpfCalls;
  const close = (fd: number): Promise<number> => puppet.call(57, [fd]);
  const sh = async (script: string): Promise<string> => {
    const { stdout } = await linux.exec(`exec 2>&1; ${script}`);
    return stdout.trim();
  };
  before(async () => {
    ({ machine, linux } = await inside());
    puppet = await Puppet.start(linux);
    bpf = new BpfCalls(puppet);
  });
  after(async () => {
    await puppet?.end();
    await linux?.shutdown();
  });

  test('maps keep what was put there', async () => {
    const hash = await bpf.createMap(HASH, 4, 8, 2);
    const value = u64(0);
    assert.equal(await bpf.element(1, hash, u32(1), value), ENOENT);
    assert.equal(await bpf.element(2, hash, u32(1), u64(11)), 0);
    assert.equal(await bpf.element(2, hash, u32(1), u64(12), 1), EEXIST);
    assert.equal(await bpf.element(2, hash, u32(2), u64(22), 2), ENOENT);
    assert.equal(await bpf.element(2, hash, u32(2), u64(22)), 0);
    assert.equal(await bpf.element(2, hash, u32(3), u64(33)), E2BIG);
    assert.equal(await bpf.element(1, hash, u32(1), value), 0);
    assert.deepEqual(value, u64(11));
    // In no particular order. After a key that is not there comes the first.
    const [first, second] = [u32(0), u32(0)];
    assert.equal(await bpf.element(4, hash, u32(9), first), 0);
    assert.equal(await bpf.element(4, hash, first, second), 0);
    assert.deepEqual([first[0], second[0]].sort(), [1, 2]);
    assert.equal(await bpf.element(4, hash, second, u32(0)), ENOENT);
    assert.equal(await bpf.element(3, hash, u32(1)), 0);
    assert.equal(await bpf.element(3, hash, u32(1)), ENOENT);
    await close(hash);

    const array = await bpf.createMap(ARRAY, 4, 8, 2);
    assert.equal(await bpf.element(1, array, u32(1), value), 0);
    assert.deepEqual(value, u64(0));
    assert.equal(await bpf.element(1, array, u32(2), value), ENOENT);
    assert.equal(await bpf.element(3, array, u32(1)), EINVAL);
    await close(array);
    assert.equal(await bpf.createMap(ARRAY, 8, 8, 2), EINVAL);
    assert.equal(await bpf.createMap(HASH, 4, 8, 0), EINVAL);
  });

  test('programs are checked, and run', async () => {
    const array = await bpf.createMap(ARRAY, 4, 8, 2);
    const large = await bpf.createMap(ARRAY, 4, 64, 4);
    const queue = await bpf.createMap(QUEUE, 0, 8, 4);
    const find = (fd: number): number[] => [...put(4, 10, 0, -4), ...movr(2, 10), ...alu('add', 2, -4), ...map(1, fd), ...helper(1)];
    const found = (fd: number): number[] => [...find(fd), ...jump('jne', 1, 0, 0), ...exit];
    const fine: [string, number[], number][] = [
      ['a constant', [...mov(0, 0), ...exit], 0],
      ['a loop with an end', [...mov(0, 0), ...alu('add', 0, 1), ...jump('jlt', -2, 0, 100), ...exit], 100],
      ['the stack', [...put(8, 10, 7, -512), ...load(8, 0, 10, -512), ...exit], 7],
      ['the length of the packet', [...load(4, 0, 1, 0), ...exit], 50],
      ['a pointer on the stack', [...store(8, 10, 1, -8), ...load(8, 2, 10, -8), ...load(4, 0, 2, 0), ...exit], 50],
      ['a value of a map', [...found(array), ...load(8, 0, 0), ...exit], 0],
      ['an index below a limit', [...found(large), ...load(4, 1, 0), ...alu('and', 1, 63), ...alur('add', 0, 1), ...load(1, 0, 0), ...exit], 0],
      ['bytes of the packet', [...movr(6, 1), ...insn(0x20), ...exit], 0x0e0f1011],
      ['bytes of the packet through a helper', [...mov(2, 0), ...movr(3, 10), ...alu('add', 3, -8), ...mov(4, 8), ...helper(26), ...jump('jeq', 1, 0, 0), ...exit, ...load(4, 0, 10, -8), ...exit], 0x11100f0e],
      ['a function', [...mov(1, 5), ...call(1), ...exit, ...movr(0, 1), ...alu('add', 0, 1), ...exit], 6],
      ['atomic addition', [...put(8, 10, 5, -8), ...mov(1, 3), ...atomic(8, 0, 10, 1, -8), ...load(8, 0, 10, -8), ...exit], 8],
      ['a queue', [...put(8, 10, 3, -8), ...movr(2, 10), ...alu('add', 2, -8), ...mov(3, 0), ...map(1, queue), ...helper(87), ...movr(2, 10), ...alu('add', 2, -16), ...map(1, queue), ...helper(88), ...load(8, 0, 10, -16), ...exit], 3],
    ];
    for (const [name, code, expected] of fine) {
      const { result: fd, why } = await bpf.load(code);
      assert.ok(fd >= 0, `${name}: ${fd} ${why}`);
      assert.equal(await bpf.run(fd, Uint8Array.from({ length: 64 }, (_, i) => i)), expected, name);
      await close(fd);
    }
    const refused: [number[], number, string][] = [
      [[], E2BIG, ''],
      [exit, EACCES, 'R0 !read_ok'],
      [mov(0, 0), EINVAL, 'last insn is not an exit or jmp'],
      [[...mov(0, 0), ...exit, ...mov(0, 0), ...exit], EINVAL, 'unreachable insn 2'],
      [[...jump('ja', 5), ...mov(0, 0), ...exit], EINVAL, 'jump out of range from insn 0 to 6'],
      [[...mov(11, 0), ...exit], EINVAL, 'R11 is invalid'],
      [[...mov(10, 0), ...exit], EACCES, 'frame pointer is read only'],
      [[...insn(0xff), ...exit], EINVAL, 'unknown opcode ff'],
      [[...mov(0, 1), ...alu('div', 0, 0), ...exit], EINVAL, 'div by zero'],
      [[...mov(0, 1), ...alu('lsh', 0, 64), ...exit], EINVAL, 'invalid shift 64'],
      [[...put(8, 10, 0, 8), ...mov(0, 0), ...exit], EACCES, 'invalid write to stack R10 off=8 size=8'],
      [[...put(8, 10, 0, -520), ...mov(0, 0), ...exit], EACCES, 'invalid write to stack R10 off=-520 size=8'],
      [[...movr(2, 10), ...alur('add', 2, 1), ...mov(0, 0), ...exit], EACCES, 'R2 pointer += pointer prohibited'],
      [[...put(4, 1, 0), ...mov(0, 0), ...exit], EACCES, 'invalid bpf_context access off=0 size=4'],
      [[...load(4, 0, 1, 1000), ...exit], EACCES, 'invalid bpf_context access off=1000 size=4'],
      [[...mov(1, 5), ...load(4, 0, 1), ...exit], EACCES, "R1 invalid mem access 'scalar'"],
      [[...found(array), ...load(8, 0, 0, 8), ...exit], EACCES, 'R0 min value is outside of the allowed memory range'],
      [[...found(large), ...load(4, 1, 0), ...alur('add', 0, 1), ...load(1, 0, 0), ...exit], EACCES, 'R0 unbounded memory access, make sure to bounds check any such access'],
      [[...find(array), ...movr(0, 1), ...exit], EACCES, 'R1 !read_ok'],
      [[...map(1, 99), ...mov(0, 0), ...exit], EBADF, 'fd 99 is not pointing to valid bpf_map'],
      [[...helper(1), ...mov(0, 0), ...exit], EACCES, 'R1 type=ctx expected=map_ptr'],
      [[...helper(9999), ...mov(0, 0), ...exit], EINVAL, 'invalid func unknown#9999'],
      [[...mov(6, 1), ...call(1), ...exit, ...movr(0, 6), ...exit], EACCES, 'R6 !read_ok'],
      [[...call(-1), ...exit], E2BIG, 'the call stack of 9 frames is too deep'],
      [[...store(8, 10, 1, -8), ...put(4, 10, 0, -8), ...load(8, 2, 10, -8), ...load(4, 0, 2), ...exit], EACCES, "R2 invalid mem access 'scalar'"],
    ];
    for (const [code, result, why] of refused) assert.deepEqual(await bpf.load(code), { result, why });
    // Without an end, seen by walking it.
    assert.equal((await bpf.load([...mov(0, 0), ...mov(1, 0), ...jump('jeq', -1, 1, 0), ...exit])).result, EINVAL);
    for (const fd of [array, large, queue]) await close(fd);
  });

  test('programs decide about devices', async () => {
    await sh('mkdir -p /sys/fs/cgroup/dev/sub');
    const group = await puppet.call(56, [-100, '/sys/fs/cgroup/dev', 0, 0]);
    const inside = (script: string): Promise<string> => sh(`echo $$ > /sys/fs/cgroup/dev/sub/cgroup.procs; ${script}`);
    const tries = 'for d in null zero; do head -c 1 /dev/$d > /dev/$d && echo $d; done; rm -f /n; mknod /n c 1 3 && echo made; true';
    assert.equal(await inside(tries), 'null\nzero\nmade');
    // Everything but /dev/zero, c 1:5: the type is in the low half of the first word, then major and minor.
    const { result: zero } = await bpf.load([...load(4, 2, 1, 8), ...mov(0, 1), ...jump('jne', 1, 2, 5), ...mov(0, 0), ...exit], DEVICES);
    // No device files: the access is in the high half.
    const { result: make } = await bpf.load([...load(4, 2, 1, 0), ...alu('rsh', 2, 16), ...mov(0, 1), ...jump('jne', 1, 2, 1), ...mov(0, 0), ...exit], DEVICES);
    assert.equal(await bpf.attach(group, zero, MULTI), 0);
    assert.match(await inside(tries), /^null\n.*\/dev\/zero: Operation not permitted\nmade$/);
    assert.equal(await sh('head -c 1 /dev/zero | wc -c'), '1');
    assert.equal(await bpf.attach(group, zero, MULTI), EINVAL);
    assert.equal(await bpf.attach(group, make, MULTI), 0);
    assert.match(await inside(tries), /^null\n.*\/dev\/zero: Operation not permitted\nmknod: \/n: Operation not permitted$/);
    assert.equal(await bpf.detach(group, make), 0);
    assert.equal(await bpf.detach(group, make), ENOENT);
    assert.equal(await bpf.attach(group, make, MULTI | REPLACE, zero), 0);
    assert.equal(await inside(tries), 'null\nzero\nmknod: /n: Operation not permitted');
    // The group takes its programs along.
    for (const fd of [zero, make, group]) await close(fd);
    assert.equal(machine.kernel.bpf.programs.size, 1);
    await sh('rmdir /sys/fs/cgroup/dev/sub /sys/fs/cgroup/dev');
    assert.equal(machine.kernel.bpf.programs.size, 0);
  });

  test('programs look at packets of a group', async () => {
    const [ARRIVING, LEAVING] = [0, 1];
    const returns = (n: number, place: number) => bpf.load([...mov(0, n), ...exit], PACKETS, place);
    const [arriving, leaving, full] = [(await returns(1, ARRIVING)).result, (await returns(1, LEAVING)).result, (await returns(2, LEAVING)).result];
    assert.equal((await returns(2, ARRIVING)).result, EINVAL);
    assert.equal((await returns(4, LEAVING)).result, EINVAL);
    assert.equal((await returns(1, 2)).result, EINVAL);
    await sh('mkdir /sys/fs/cgroup/packets');
    const group = await puppet.call(56, [-100, '/sys/fs/cgroup/packets', 0, 0]);
    for (const place of [ARRIVING, LEAVING]) {
      for (const fd of [arriving, leaving]) {
        assert.equal(await bpf.attach(group, fd, MULTI, 0, place), 0);
        assert.equal(await bpf.detach(group, fd, place), 0);
      }
    }
    // What says that the way is full is only for packets that leave.
    assert.equal(await bpf.attach(group, full, MULTI, 0, ARRIVING), EINVAL);
    assert.equal(await bpf.attach(group, full, MULTI, 0, LEAVING), 0);
    for (const fd of [arriving, leaving, full, group]) await close(fd);
    await sh('rmdir /sys/fs/cgroup/packets');
  });

  test('names keep maps and programs', async () => {
    await sh('mount -t bpf none /sys/fs/bpf');
    const value = await bpf.createMap(ARRAY, 4, 8, 1);
    await bpf.element(2, value, u32(0), u64(5));
    assert.equal(await bpf.pin(value, '/sys/fs/bpf/kept'), 0);
    assert.equal(await bpf.pin(value, '/sys/fs/bpf/kept'), EEXIST);
    assert.equal(await bpf.pin(value, '/sys/fs/bpf/a.b'), EPERM);
    assert.equal(await bpf.pin(value, '/tmp/kept'), EPERM);
    await close(value);
    assert.equal(await sh('stat -c "%A %s" /sys/fs/bpf/kept; cat /sys/fs/bpf/kept; touch /sys/fs/bpf/x'), "-rw------- 0\ncat: can't open '/sys/fs/bpf/kept': I/O error\ntouch: /sys/fs/bpf/x: Permission denied");
    assert.equal(await bpf.get('/sys/fs/bpf/none'), ENOENT);
    assert.equal(await bpf.get('/etc/hostname'), EACCES);
    const again = await bpf.get('/sys/fs/bpf/kept');
    const read = u64(0);
    assert.equal(await bpf.element(1, again, u32(0), read), 0);
    assert.deepEqual(read, u64(5));
    await sh('rm /sys/fs/bpf/kept');
    await close(again);

    // A program and a map that lead to each other.
    const programs = await bpf.createMap(PROGRAMS, 4, 4, 1);
    const { result: program } = await bpf.load([...map(2, programs), ...mov(3, 0), ...helper(12), ...mov(0, 77), ...exit]);
    assert.equal(await bpf.element(2, programs, u32(0), u32(program)), 0);
    // Calls itself until there were too many.
    assert.equal(await bpf.run(program, new Uint8Array(64)), 77);
    await close(program);
    await close(programs);
    assert.deepEqual([machine.kernel.bpf.maps.size, machine.kernel.bpf.programs.size], [0, 0]);
    await sh('umount /sys/fs/bpf');
  });

  test('without privileges there is nothing', async () => {
    const user = await Puppet.start(linux, { user: '1000:1000' });
    const calls = new BpfCalls(user);
    assert.equal(await calls.createMap(ARRAY, 4, 8, 1), EPERM);
    assert.equal((await calls.load([...mov(0, 0), ...exit])).result, EPERM);
    await user.end();
  });
});
