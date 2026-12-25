import assert from 'node:assert/strict';
import { test } from 'node:test';
import { A0, A1, A2, A7, asm, li, SP } from '../cpu/support/asm.ts';
import { inside, online } from '../library/support.ts';
import { programOf } from '../support/puppet.ts';

const options = { skip: !(await online()) && 'Docker Hub cannot be reached' };

test('a container made by hand', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  await linux.files.write('/inside', `
    hostname box; mount -t overlay none -o lowerdir=/,upperdir=/c/up,workdir=/c/work /c/root; cd /c/root
    mount --bind /dev dev; mount -t proc none proc; mount -t sysfs none sys; mount -t cgroup2 none sys/fs/cgroup
    echo > /c/ready; read x < /c/go
    mkdir old; pivot_root . old; cd /; umount -l old; rmdir old; echo kept > /made
    echo $(hostname) $(cat /proc/1/comm) $(cat /proc/self/cgroup) $(cut -d' ' -f2,3 /proc/self/mounts)
    ip addr add 10.9.0.2/24 dev veth0; ip link set veth0 up; ping -c1 -W2 10.9.0.1 | grep received
    (head -c 60000000 /dev/zero | tail | wc -c) 2>/dev/null
    (for i in $(seq 30); do sleep 1 & done) 2>&1 | grep -m1 -o "can't fork.*"
    exit 7`);
  const { stdout } = await linux.exec(`exec 2>&1
    mkdir /c; mount -t tmpfs none /c; mkdir /c/up /c/work /c/root; mkfifo /c/go /c/ready
    ip link add br0 type bridge; ip addr add 10.9.0.1/24 dev br0; ip link set br0 up
    echo '+memory +pids' > /sys/fs/cgroup/cgroup.subtree_control; mkdir /sys/fs/cgroup/c; cd /sys/fs/cgroup/c
    echo 20M > memory.max; echo 20 > pids.max
    sh -c 'echo 0 > cgroup.procs; exec unshare -m -u -i -n -p -f sh /inside' &
    read x < /c/ready; p=$(tail -1 cgroup.procs)
    ip link add v0 type veth; ip link set veth0 netns $p; ip link set v0 master br0; ip link set v0 up; echo > /c/go
    wait $!; echo "exit $?"; ls /made; cat /c/up/made; grep oom_kill memory.events; grep max pids.events; ip link show v0`);
  assert.equal(stdout, `box sh 0::/c / overlay /dev devtmpfs /proc proc /sys sysfs /sys/fs/cgroup cgroup2
1 packets transmitted, 1 packets received, 0% packet loss
0
can't fork: Resource temporarily unavailable
exit 7
ls: /made: No such file or directory
kept
oom_kill 1
max 1
ip: can't find device 'v0'
`);
});

// See cgroup_namespaces(7). The answers are those of a real 6.18 system.
test('a cgroup namespace has a root of its own', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  // unshare(CLONE_NEWCGROUP), then what the arguments say.
  await linux.files.write('/unshare', programOf([
    ...li(A0, 0x02000000), ...li(A7, 97), asm.ecall(), asm.addi(A1, SP, 16), asm.ld(A0, A1, 0), ...li(A2, 0), ...li(A7, 221), asm.ecall(),
  ]), { mode: 0o755 });
  const { stdout, stderr } = await linux.exec(`cd /sys/fs/cgroup; mkdir -p t/a/in t/b /m
    echo 0 > t/a/cgroup.procs; sleep 100 &
    /unshare /bin/sh -c '
      cd /sys/fs/cgroup; me() { cat /proc/self/cgroup; }; roots() { grep cgroup2 /proc/self/mountinfo | cut -d" " -f4,5; }
      me; cat /proc/1/cgroup; mount -t cgroup2 none /m; mount -t cgroup2 none /m 2>&1 | grep -o "Resource busy"; mkdir /m/new; ls -d t/a/new; roots
      echo 0 > /m/in/cgroup.procs; me; echo 0 > t/b/cgroup.procs; me'
    cat /proc/self/cgroup; grep ' /m ' /proc/self/mountinfo | cut -d' ' -f4; kill %1`);
  assert.equal(stderr, '');
  assert.equal(stdout, `0::/
0::/../..
Resource busy
t/a/new
/../.. /sys/fs/cgroup
/ /m
0::/in
0::/../b
0::/t/a
/t/a
`);
});
