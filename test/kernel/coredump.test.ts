import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inside, online } from '../library/support.ts';

test('a program gets the core dump', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  await linux.files.write('/save', `#!/bin/sh
cat > /tmp/core
echo "$# args: $2 $3 $4, $(id -u) in $(pwd), $(grep CoreDumping /proc/$1/status | tr '\\t' ' '), $(readlink /proc/$1/cwd)" > /tmp/told
`, { mode: 0o755 });
  const { stdout } = await linux.exec(`
    echo '|/save %P %s %e "%u' > /proc/sys/kernel/core_pattern; echo 2 > /proc/sys/kernel/core_pipe_limit; ulimit -c 0
    cd /var; adduser -D me; su me -c 'cd /etc; kill -SEGV $$'; echo $?
    cat /tmp/told; head -c 20 /tmp/core | od -An -tx1; rm /tmp/core
    echo '|/bin/false' > /proc/sys/kernel/core_pattern; sh -c 'kill -ABRT $$'; echo $?; ls /tmp`);
  // An ELF file of type 4 for processor 243.
  assert.equal(stdout, `139
4 args: 11 sh "1000, 0 in /, CoreDumping: 1, /etc
 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00
 04 00 f3 00
134
told
`);
});
