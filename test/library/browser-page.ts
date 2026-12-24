/** Runs in the browser, see browser.test.ts. */
import { boot, disks } from '../../src/browser.ts';
import type { BrowserBootOptions } from '../../src/browser.ts';
import { cases } from './cases.ts';
import { assert } from './check.ts';

type Settings = { server: string; echo: string; tar: string; large: string; sum: string };

const more: Record<string, (s: Settings, start: (o?: BrowserBootOptions) => ReturnType<typeof boot>) => Promise<void>> = {
  async 'a disk in the storage of the site'(_, start) {
    const first = await start({ disk: 'my disk', diskSize: 2 ** 30 });
    await first.exec('echo kept > /root/file');
    await assert.rejects(start({ disk: 'my disk' }), { code: 'EBUSY' });
    await first.shutdown();
    const [d] = await disks.list();
    assert.equal(d!.name, 'my disk');
    assert.ok(d!.size > 5e6 && d!.size < 1e8);
    const second = await boot({ disk: 'my disk' });
    assert.equal((await second.exec("cat /root/file; df -m / | tail -1 | awk '{print ($2 > 900 && $2 < 1024)}'")).stdout, 'kept\n1\n');
    await second.shutdown();
    // As a file it is an image like any other.
    const third = await boot({ image: await disks.read('my disk') });
    assert.equal(await third.files.readText('/root/file'), 'kept\n');
    await third.shutdown();
    await disks.remove('my disk');
    assert.deepEqual(await disks.list(), []);
    await assert.rejects(disks.read('my disk'), { code: 'ENOENT' });
  },
  async 'a disk that could not be made leaves nothing'(_, start) {
    await assert.rejects(start({ disk: 'x', image: './nothing-here.disk' }), { code: 'NETWORK' });
    const linux = await start({ disk: 'x' });
    assert.equal((await linux.exec(['echo', 'fine'])).stdout, 'fine\n');
    await linux.shutdown();
    await disks.remove('x');
  },
  async 'an archive by address and as a file'({ tar }) {
    const seen: string[] = [];
    const first = await boot({ image: tar, onProgress: (p) => seen.push(p.phase) });
    assert.match(await first.files.readText('/etc/os-release'), /Alpine/);
    await first.shutdown();
    assert.ok(seen.includes('download') && seen.includes('unpack'));
    const second = await boot({ image: await (await fetch(tar)).blob() });
    assert.match((await second.exec('cat /etc/os-release')).stdout, /Alpine/);
    await second.shutdown();
  },
  async 'a large disk is read in parts'({ large, sum }) {
    const linux = await boot({ image: large });
    assert.equal((await linux.exec('md5sum /large')).stdout, sum);
    await linux.shutdown();
  },
  async 'the network goes through the server'({ echo }, start) {
    const closed = await start();
    assert.ok((await closed.exec(['wget', '-T', '2', '-qO-', echo])).exitCode !== 0);
    await closed.shutdown();
    const linux = await start({ network: { loopback: true } });
    assert.equal((await linux.exec(['wget', '-qO-', echo])).stdout, 'hello');
    const f = await linux.forward({ host: 0, guest: 80 });
    assert.ok(f.port > 0);
    f.close();
    await linux.shutdown();
  },
  async 'what goes wrong says why'({ server }) {
    await assert.rejects(boot({ image: 'alpine' }), { code: 'NETWORK' });
    await assert.rejects(boot({ image: 'no/such-image-here', server }), { name: 'LinuxError' });
    await assert.rejects(boot({ image: 'alpine', server: server.replace(/[^/]+\/$/, 'wrong/') }), { code: 'NETWORK' });
    await assert.rejects(boot({ image: new Uint8Array(5000) }), { code: 'IMAGE_DAMAGED' });
    await assert.rejects(boot({ image: 'alpine', mounts: [{ host: '/', guest: '/x' }] }), { code: 'ENOTSUP' });
  },
};

Object.assign(window, {
  names: [...cases.map((c) => c.name), ...Object.keys(more).map((n) => `in a browser: ${n}`)],
  async run(name: string, settings: Settings): Promise<string> {
    const start = (o: BrowserBootOptions = {}): ReturnType<typeof boot> => boot({ image: 'alpine', server: settings.server, ...o });
    try {
      const special = more[name.replace('in a browser: ', '')];
      if (special && name.startsWith('in a browser: ')) await special(settings, start);
      else {
        const linux = await start({ env: { GREETING: 'hi' }, hostname: 'box' });
        await cases.find((c) => c.name === name)!.run({ linux, boot: start });
        await linux.shutdown();
      }
      return '';
    } catch (e) {
      return e instanceof Error ? `${e.name} ${e.message}\n${e.stack}` : String(e);
    }
  },
});
