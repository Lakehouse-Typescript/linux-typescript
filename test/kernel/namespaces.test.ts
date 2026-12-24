import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inside, online } from '../library/support.ts';

const options = { skip: !(await online()) && 'Docker Hub cannot be reached' };

test('a namespace ends with its last user', options, async (t) => {
  const { machine, linux } = await inside();
  t.after(() => linux.shutdown());
  const { mountNamespaces } = machine.kernel;
  const before = mountNamespaces.size;
  const run = async (script: string): Promise<string> => {
    const { stdout, stderr, exitCode } = await linux.exec(script);
    assert.equal(exitCode, 0, stderr);
    return stdout.trim();
  };
  await run('unshare -m true');
  assert.equal(mountNamespaces.size, before);
  for (const use of ['stat -L /proc/self/ns/mnt', 'readlink /proc/self/ns/mnt', 'cat < /proc/self/ns/mnt 2>/dev/null; true']) {
    await run(`unshare -m sh -c '${use}'`);
    assert.equal(mountNamespaces.size, before, use);
  }

  // An open file and a mount keep it.
  const open = await run(`unshare -m sh -c 'sleep 100 & echo $!' > /tmp/pid; exec 3< /proc/$(cat /tmp/pid)/ns/mnt; kill $(cat /tmp/pid); sleep 0.1; readlink /proc/self/fd/3; nsenter --mount=/proc/self/fd/3 readlink /proc/self/ns/mnt`);
  const [held, entered] = open.split('\n');
  assert.match(held!, /^mnt:\[\d+\]$/);
  assert.equal(entered, held);
  assert.equal(mountNamespaces.size, before);
});
