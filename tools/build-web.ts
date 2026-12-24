/** Completes dist/ after the compiler: the terminal page in as few files as possible, and the command as something that can be executed. */
import { chmodSync, copyFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const root = fileURLToPath(new URL('../', import.meta.url));
const web = `${root}dist/web/`;

await build({
  entryPoints: { page: `${root}src/web/page.ts`, worker: `${root}src/worker.ts`, 'page-style': `${root}src/web/page.css` },
  outdir: web, bundle: true, format: 'esm', target: 'es2022', logLevel: 'warning',
  // The names stay, for messages about errors.
  minifyWhitespace: true, minifySyntax: true, legalComments: 'none',
});
copyFileSync(`${root}src/web/index.html`, `${web}index.html`);
copyFileSync(`${root}node_modules/@xterm/xterm/LICENSE`, `${web}LICENSE-xterm.txt`);
chmodSync(`${root}dist/cli.js`, 0o755);
