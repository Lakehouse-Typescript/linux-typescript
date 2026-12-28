import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CONFIG_ATTRIBUTE } from '../../src/image/config.ts';
import { packTar, TarReader } from '../../src/image/tar.ts';
import type { TarEntry } from '../../src/image/tar.ts';
import { boot } from '../../src/node.ts';

function entries(archive: Uint8Array): TarEntry[] {
  const out: TarEntry[] = [];
  const reader = new TarReader({ entry: (e) => out.push(e), data() {}, done() {} });
  reader.write(archive);
  reader.end();
  return out;
}

test('file archives keep extended attributes once per inode and omit disk configuration', async () => {
  const image = packTar([{ name: 'etc', mode: 0o040755 }]);
  const linux = await boot({ image, memory: 64, network: false });
  try {
    const { files } = linux;
    const directory = new Map([['user.empty', new Uint8Array()]]);
    const caps = new Uint8Array(20);
    caps[3] = 2;
    const attributes = new Map([['user.data', Uint8Array.of(0, 10, 61, 255)], ['security.capability', caps]]);
    const original = packTar([
      { name: '.', mode: 0o040755, xattrs: new Map(directory).set(CONFIG_ATTRIBUTE, Uint8Array.of(1)) },
      { name: 'one', data: Uint8Array.of(42), xattrs: attributes },
      { name: 'two', hard: true, link: 'one' },
      { name: 'link', mode: 0o120777, link: 'one' },
      { name: 'private', data: Uint8Array.of(9), xattrs: new Map([[CONFIG_ATTRIBUTE, new Uint8Array()]]) },
    ]);
    await files.unpack(original, '/source');
    const packed = await files.pack('/source');
    await files.unpack(packed, '/copy');
    for (const archive of [packed, await files.pack('/copy')]) {
      const all = entries(archive);
      assert.deepEqual(all.map((e) => e.name).sort(), ['./', 'link', 'one', 'two']);
      assert.deepEqual(all.find((e) => e.type === '5')!.xattrs, directory);
      const file = all.find((e) => e.type === '0')!;
      assert.deepEqual(file.xattrs, attributes);
      const hard = all.find((e) => e.type === '1')!;
      assert.equal(hard.link, file.name);
      assert.equal(hard.xattrs.size, 0);
      assert.equal(all.find((e) => e.type === '2')!.xattrs.size, 0);
    }
    assert.equal((await files.stat('/copy/two')).links, 2);
    assert.deepEqual(await files.read('/copy/link'), Uint8Array.of(42));
  } finally {
    await linux.shutdown();
  }
});
