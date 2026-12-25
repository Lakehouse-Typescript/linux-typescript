import assert from 'node:assert/strict';
import { test } from 'node:test';
import { NR } from '../../src/kernel/nr.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

/** These end the program, or take away what it needs. */
const NOT = ['exit', 'exit_group', 'rt_sigsuspend', 'rt_sigreturn', 'reboot', 'kill', 'tkill', 'tgkill', 'clone', 'clone3', 'close', 'close_range', 'munmap', 'vhangup', 'seccomp', 'ptrace', 'setrlimit', 'prlimit64'];

// Whatever a program asks for, it hears about an error and nothing else happens.
test('calls with absurd arguments', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const puppet = await Puppet.start(linux);
  const buffer = Puppet.at(0);
  const fd = await puppet.call(NR.openat, [-100, '/root', 0, 0]);
  const rows = [
    [-1, -1, -1, -1, -1, -1],
    [2n ** 63n, 2n ** 63n, 2n ** 63n, 2n ** 63n, 2n ** 63n, 2n ** 63n],
    [buffer, buffer, -1, buffer, -1, buffer],
    [buffer, -1, buffer, 2n ** 63n, buffer, -1],
    [fd, buffer, 2n ** 63n, 2n ** 40n, buffer, -1],
    [fd, buffer, -1, 0, 0, 0],
    [0, buffer, 2 ** 31, buffer, 2 ** 31, buffer],
  ];
  for (const [name, nr] of Object.entries(NR)) {
    if (NOT.includes(name)) continue;
    for (const row of rows) {
      // Standard input and output belong to the puppet.
      if (row[0] === 0 && /read|splice|sendfile|epoll|recv|accept/.test(name)) continue;
      await Promise.race([puppet.call(nr, row, [new Uint8Array(512)]), new Promise((_, no) => setTimeout(no, 5000, new Error(`${name} ${row}`)).unref())]);
    }
  }
  assert.equal((await linux.exec('dmesg | grep -A9 Oops')).stdout, '');
});
