/** Every example of the documentation runs. */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { RUN_OPTIONS } from '../../src/cli/run.ts';
import { online } from './support.ts';

const options = { skip: !(await online()) && 'Docker Hub cannot be reached', concurrency: 3 };
const root = new URL('../../', import.meta.url);
const top = mkdtempSync(join(tmpdir(), 'linux-ts-test-'));
after(() => rmSync(top, { recursive: true }));
mkdirSync(join(top, 'site'));

const read = (file: string): string => readFileSync(new URL(file, root), 'utf8');
const blocks = (file: string): string[] => [...read(file).matchAll(/```(?:js|ts)\n(.*?)```/gs)].map((m) => m[1]!);

const SERVER = `
await linux.files.write('/answer', 'while read line && [ \${#line} -gt 1 ]; do :; done; printf "HTTP/1.0 200 OK\\r\\n\\r\\n"');
await linux.exec('nc -lk -p 80 -e sh /answer >/dev/null 2>&1 & while ! nc -z 127.0.0.1 80; do sleep 0.1; done');`;

test('examples', options, async (t) => {
  const node = JSON.stringify(new URL('src/node.ts', root).href);
  const all = ['README.md', 'docs/library.md'].flatMap((f) => blocks(f).map((code, i) => ({ name: `${f} ${i + 1}`, code }))).filter(({ code }) => !code.includes('document.'));
  assert.ok(all.length >= 8);
  await Promise.all(all.map(({ name, code }, i) => t.test(name, async () => {
    const has = (what: string): boolean => new RegExp(`(const|import) (\\{[^}]*\\b)?${what}\\b`).test(code);
    const script = [
      ...['boot', 'LinuxError'].filter((n) => !has(n)).map((n) => `import { ${n} } from ${node};`),
      has('linux') ? '' : 'const linux = await boot();',
      // What the surrounding text takes for granted.
      code.includes("await fetch('http://127.0.0.1:8080/')") ? SERVER : '',
      code.replaceAll(/'linux-typescript(\/node)?'/g, node).replaceAll('8080', String(18200 + i)).replaceAll('alpine:3.22', 'alpine'),
      code.includes('linux.shutdown') ? '' : 'await linux.shutdown?.();',
      'process.exit();',
    ].join('\n');
    const path = join(top, `example-${i}.ts`);
    writeFileSync(path, script);
    const p = spawn(process.execPath, [path], { cwd: top });
    let err = '';
    p.stderr.on('data', (b: Buffer) => (err += b.toString()));
    assert.equal(await new Promise((done) => p.on('close', done)), 0, `${err}\n${script}`);
  })));
});

test('options in the text exist', () => {
  const known = new Set(RUN_OPTIONS.map((o) => `--${o.name}`));
  for (const [option] of read('docs/cli.md').match(/^## Run$.*?^## /gms)![0].matchAll(/--[a-z][a-z-]+/g)) assert.ok(known.has(option) || option === '--rm', option);
  for (const file of ['README.md', 'docs/cli.md', 'docs/library.md', 'docs/browser.md', 'docs/architecture.md', 'docs/development.md']) {
    for (const [, target] of read(file).matchAll(/\]\((?!http)([^)#]+)\)/g)) assert.ok(readFileSync(new URL(target!, new URL(file, root))), target);
  }
});
