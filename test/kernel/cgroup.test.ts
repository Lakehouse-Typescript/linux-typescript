import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inside, online } from '../library/support.ts';

const options = { skip: !(await online()) && 'Docker Hub cannot be reached' };

test('memory.min keeps cached pages of a group while others go', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const { stdout, stderr } = await linux.exec(`
    cd /sys/fs/cgroup; echo +memory > cgroup.subtree_control
    mkdir a; echo +memory > a/cgroup.subtree_control; echo 20M > a/memory.max
    mkdir a/safe a/open a/hungry; echo 6M > a/safe/memory.min
    for g in safe open; do sh -c "echo 0 > a/$g/cgroup.procs; head -c $((8 << 20)) /dev/zero > /root/$g; sync"; done
    hungry() { sh -c "echo 0 > a/hungry/cgroup.procs; exec dd if=/dev/zero of=/dev/null bs=$1 count=1" 2>/dev/null; echo $?; }
    hungry 13M
    for g in safe open; do echo $g $((($(cat a/$g/memory.current) + (1 << 20)) >> 21)); done
    hungry 18M; grep '^oom_kill ' a/memory.events`);
  assert.equal(stderr, '');
  // In steps of 2 MB.
  assert.equal(stdout, '0\nsafe 3\nopen 0\n137\noom_kill 1\n');
});
