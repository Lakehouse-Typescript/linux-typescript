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

test('user namespaces nest 33 deep', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const { stdout } = await linux.exec(`printf '#!/bin/sh\nunshare -Ur /tmp/deep $(($1 + 1)) 2>/dev/null || echo $1\n' > /tmp/deep; chmod +x /tmp/deep; /tmp/deep 0`);
  assert.equal(stdout, '33\n');
});

test('a mount of message queues outlives its namespace', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const { stdout } = await linux.exec(`mkdir /tmp/q; unshare -i sh -c 'mount -t mqueue mqueue /tmp/q; > /tmp/q/one'; ls /tmp/q; (> /tmp/q/two) 2>&1 | grep -o 'Permission denied'; rm /tmp/q/one; ls /tmp/q; umount /tmp/q`);
  assert.equal(stdout, 'one\nPermission denied\n');
});

// See the notes of mount_namespaces(7). The answers are those of a real 6.18 system.
test('mounts of others do not hold on to a name', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const { stdout } = await linux.exec(`exec 2>&1; mkdir /w; mount -t tmpfs none /w; mount --make-private /w; cd /w; mkdir gone moved over new top; touch file; echo below > top/x
    mkfifo ready go
    unshare -m sh -c 'for d in gone moved over; do mount --bind top $d; done; mount --bind top/x file; echo > ready; read x < go
      ls; cat to/x; ls over; grep -c " /w/" /proc/self/mountinfo; rmdir to' &
    read x < ready
    rmdir gone; rm file; mv moved to; mv -T new over; ls to; echo > go; wait
    mount --bind top to; rmdir to; umount to; rmdir to; ls`);
  assert.equal(stdout, `go
over
ready
to
top
below
1
rmdir: 'to': Resource busy
rmdir: 'to': Resource busy
go
over
ready
top
`);
});
