import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { boot } from '../../src/node.ts';
import type { Linux } from '../../src/node.ts';
import { cases } from './cases.ts';
import { online, remote } from './support.ts';

const options = { skip: !(await online()) && 'Docker Hub cannot be reached' };
const top = mkdtempSync(join(tmpdir(), 'linux-ts-test-'));
let linux: Linux;
before(async () => {
  if (!options.skip) linux = await boot({ image: 'alpine', env: { GREETING: 'hi' }, hostname: 'box' });
});
after(async () => {
  await linux?.shutdown();
  rmSync(top, { recursive: true });
});

const world = { get linux() { return linux; }, boot };
for (const c of cases) test(c.name, options, () => c.run(world));

test('the same with the machine at the other end of a channel', options, async (t) => {
  const far = await remote({ env: { GREETING: 'hi' }, hostname: 'box' });
  for (const c of cases) await t.test(c.name, () => c.run({ linux: far, boot: remote }));
  await far.shutdown();
});

test('the network in both directions', options, async () => {
  await linux.files.write('/serve', 'while true; do printf "HTTP/1.0 200 OK\\r\\n\\r\\nserved" | nc -l -p 80; done');
  await linux.exec('sh /serve >/dev/null 2>&1 &');
  const f = await linux.forward({ host: 0, guest: 80 });
  let answer = '';
  for (let i = 0; i < 50 && answer === ''; i++) answer = await fetch(`http://127.0.0.1:${f.port}/`).then((r) => r.text()).catch(() => '');
  assert.equal(answer, 'served');
  await assert.rejects(linux.forward({ host: f.port, guest: 80 }), { code: 'EADDRINUSE' });
  f.close();
  // Services of this computer are only there for machines that may use them.
  const server = createServer((_, res) => res.end('hello'));
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  const url = `http://10.0.2.2:${(server.address() as AddressInfo).port}/`;
  assert.notEqual((await linux.exec(['wget', '-T', '2', '-qO-', url])).exitCode, 0);
  const other = await boot({ image: 'alpine', network: { loopback: true } });
  assert.equal((await other.exec(['wget', '-qO-', url])).stdout, 'hello');
  await other.shutdown();
  server.close();
});

test('a disk keeps everything, and only one machine uses it', options, async () => {
  const disk = join(top, 'my.img');
  const first = await boot({ image: 'alpine', disk, diskSize: 2 ** 30 });
  await first.exec('echo kept > /root/file; sleep 100 &');
  await assert.rejects(boot({ disk }), { code: 'EBUSY' });
  await first.shutdown();
  assert.ok(!existsSync(`${disk}.lock`));
  const check = spawnSync('e2fsck', ['-fn', disk]);
  if (!check.error) assert.equal(check.status, 0, check.stdout.toString());
  const second = await boot({ disk });
  assert.equal((await second.exec('cat /root/file; df -m / | tail -1 | awk \'{print ($2 > 900 && $2 < 1024)}\'')).stdout, 'kept\n1\n');
  assert.deepEqual(second.config.command, ['/bin/sh']);
  await second.shutdown();
  // The same disk as an image: changes are gone afterwards.
  const third = await boot({ image: disk });
  await third.exec('echo gone > /root/file');
  await third.shutdown();
  const fourth = await boot({ image: pathToFileURL(disk) });
  assert.equal(await fourth.files.readText('/root/file'), 'kept\n');
  await fourth.shutdown();
});

test('Node ends when nobody waits for the machine', options, () => {
  const script = join(top, 'end.ts');
  writeFileSync(script, `import { boot } from ${JSON.stringify(new URL('../../src/node.ts', import.meta.url).href)};\nconst l = await boot();\nawait l.exec('sleep 1000 >/dev/null 2>&1 &');\nconsole.log((await l.exec('sleep 0.2; echo done')).stdout);`);
  const r = spawnSync(process.execPath, [script], { timeout: 20000 });
  assert.equal(r.stdout.toString(), 'done\n\n', r.stderr.toString());
  assert.equal(r.status, 0);
});
