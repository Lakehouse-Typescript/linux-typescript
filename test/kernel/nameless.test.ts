import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const [EVENTFD, EPOLL_CREATE, EPOLL_CTL, FCNTL, FLOCK, LINKAT, FCHMOD, OPENAT, CLOSE, READ, PREAD] = [19, 20, 21, 25, 32, 37, 52, 56, 57, 63, 67];
const [SOCKET, MMAP, MEMFD_CREATE, PIDFD_OPEN, MEMFD_SECRET, GETPID, FTRUNCATE] = [198, 222, 279, 434, 447, 172, 46];
const [EPERM, ENXIO, EBADF, EAGAIN, EXDEV, EINVAL, ESPIPE, EOPNOTSUPP] = [-1, -6, -9, -11, -18, -22, -29, -95];
const [AT_FDCWD, AT_EMPTY_PATH, O_RDWR, O_CREAT, O_PATH] = [-100, 0x1000, 2, 0o100, 0o10000000];
const [F_SETFL, F_GETFL, F_SETLEASE, F_GETLEASE, O_ASYNC] = [4, 3, 1024, 1025, 0o20000];

// The answers are those of real 6.17 and 6.18 systems.
describe('files without a name', { skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
  let linux: Linux;
  let puppet: Puppet;
  const fds = {} as Record<'event' | 'memfd' | 'secret' | 'pid' | 'socket' | 'space', number>;
  const each = async (names: readonly (keyof typeof fds)[], call: (fd: number) => Promise<number>): Promise<number[]> => {
    const out: number[] = [];
    for (const n of names) out.push(await call(fds[n]));
    return out;
  };

  before(async () => {
    ({ linux } = await inside());
    puppet = await Puppet.start(linux);
    fds.event = await puppet.call(EVENTFD, [0, 0]);
    fds.memfd = await puppet.call(MEMFD_CREATE, ['x', 0]);
    fds.secret = await puppet.call(MEMFD_SECRET, [0]);
    fds.pid = await puppet.call(PIDFD_OPEN, [await puppet.call(GETPID, []), 0]);
    fds.socket = await puppet.call(SOCKET, [1, 1, 0]);
    fds.space = await puppet.call(OPENAT, [AT_FDCWD, '/proc/self/ns/net', 0]);
  });
  after(async () => {
    await puppet?.end();
    await linux?.shutdown();
  });

  test('what does not belong to one file alone cannot be changed', async () => {
    assert.deepEqual(await each(['event', 'pid', 'space', 'memfd', 'secret'], (fd) => puppet.call(FCHMOD, [fd, 0o600])), [EOPNOTSUPP, EOPNOTSUPP, EPERM, 0, 0]);
    assert.deepEqual(await each(['pid', 'secret', 'memfd'], (fd) => puppet.call(FTRUNCATE, [fd, 4096])), [EOPNOTSUPP, 0, 0]);
  });
  test('they get no name, but some can be opened again', async () => {
    assert.deepEqual(await each(['event', 'secret', 'socket'], (fd) => puppet.call(LINKAT, [fd, '', AT_FDCWD, '/tmp/link', AT_EMPTY_PATH])), [EXDEV, EXDEV, EXDEV]);
    const open = async (fd: number): Promise<number> => {
      const again = await puppet.call(OPENAT, [AT_FDCWD, `/proc/self/fd/${fd}`, 0]);
      return again < 0 ? again : puppet.call(CLOSE, [again]);
    };
    assert.deepEqual(await each(['event', 'secret', 'socket', 'pid', 'space', 'memfd'], open), [ENXIO, ENXIO, ENXIO, 0, 0, 0]);
  });
  test('reading', async () => {
    const [buffer, length] = [new Uint8Array(8), 8];
    assert.deepEqual(await each(['event', 'socket', 'pid', 'space', 'memfd'], (fd) => puppet.call(PREAD, [fd, buffer, length, 0])), [ESPIPE, ESPIPE, EINVAL, EINVAL, length]);
    assert.equal(await puppet.call(READ, [fds.socket, buffer, 0]), 0);
  });
  test('waiting and signals', async () => {
    const epoll = await puppet.call(EPOLL_CREATE, [0]);
    assert.deepEqual(await each(['event', 'secret', 'space', 'pid'], (fd) => puppet.call(EPOLL_CTL, [epoll, 1, fd, new Uint8Array(16)])), [0, EPERM, EPERM, 0]);
    const announced = async (fd: number): Promise<number> => {
      await puppet.call(FCNTL, [fd, F_SETFL, O_ASYNC]);
      return (await puppet.call(FCNTL, [fd, F_GETFL])) & O_ASYNC;
    };
    assert.deepEqual(await each(['event', 'pid', 'socket'], announced), [0, 0, O_ASYNC]);
  });
  test('leases', async () => {
    const [read, write, none] = [0, 1, 2];
    const lease = (type: number) => (fd: number): Promise<number> => puppet.call(FCNTL, [fd, F_SETLEASE, type]);
    assert.deepEqual(await each(['event', 'socket', 'memfd', 'pid'], lease(write)), [EINVAL, EINVAL, EAGAIN, 0]);
    assert.deepEqual(await each(['event', 'socket', 'memfd', 'pid'], lease(read)), [EINVAL, EINVAL, 0, EAGAIN]);
    assert.deepEqual(await each(['memfd', 'pid'], (fd) => puppet.call(FCNTL, [fd, F_GETLEASE])), [read, write]);
    assert.deepEqual(await each(['memfd', 'pid'], lease(none)), [0, 0]);
  });
  test('running them', async () => {
    const run = (fd: number): Promise<number> => puppet.call(MMAP, [0, 4096, 5, 2, fd, 0]);
    assert.deepEqual(await each(['event', 'secret', 'socket'], run), [EPERM, EPERM, EPERM]);
    assert.ok((await run(fds.memfd)) > 0);
  });

  test('a descriptor that only names a file takes no locks with it', async () => {
    const file = await puppet.call(OPENAT, [AT_FDCWD, '/tmp/locked', O_RDWR | O_CREAT, 0o600]);
    const lock = new Uint8Array(32);
    lock[0] = 1;
    assert.equal(await puppet.call(FCNTL, [file, 6, lock]), 0);
    assert.equal(await puppet.call(FLOCK, [file, 2]), 0);
    const locks = async (): Promise<string[]> => (await linux.exec('cut -d " " -f 2 /proc/locks | sort')).stdout.trim().split('\n');
    assert.deepEqual(await locks(), ['FLOCK', 'POSIX']);
    await puppet.call(CLOSE, [await puppet.call(OPENAT, [AT_FDCWD, '/tmp/locked', O_PATH, 0])]);
    assert.deepEqual(await locks(), ['FLOCK', 'POSIX']);
    await puppet.call(CLOSE, [await puppet.call(OPENAT, [AT_FDCWD, '/tmp/locked', 0, 0])]);
    assert.deepEqual(await locks(), ['FLOCK']);
    assert.equal(await puppet.call(CLOSE, [file]), 0);
    assert.equal(await puppet.call(CLOSE, [file]), EBADF);
  });
});
