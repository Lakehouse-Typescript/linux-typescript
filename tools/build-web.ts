/** Completes dist/ after the compiler: the terminal page in as few files as possible, and the command as something that can be executed. */
import { chmodSync, copyFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { buildCore, LIBRARY, REGION_PARAMS } from '../src/cpu/core.ts';

const root = fileURLToPath(new URL('../', import.meta.url));
const web = `${root}dist/web/`;

// Assemble both interpreters once. The host decides which multiply-add it supports at boot.
const core = (fused: boolean): string => Buffer.from(buildCore(fused)).toString('base64');
writeFileSync(`${root}dist/cpu/core.js`, `
export const LIBRARY = ${JSON.stringify(LIBRARY)};
export const REGION_PARAMS = ${JSON.stringify(REGION_PARAMS)};
export function buildCore(fused) {
  const encoded = fused ? '${core(true)}' : '${core(false)}';
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(encoded);
  const raw = atob(encoded);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes;
}
`);

await build({
  entryPoints: { page: `${root}src/web/page.ts`, worker: `${root}dist/worker.js`, 'page-style': `${root}src/web/page.css` },
  outdir: web, bundle: true, format: 'esm', target: 'es2022', logLevel: 'warning',
  // The names stay, for messages about errors.
  minifyWhitespace: true, minifySyntax: true, legalComments: 'none',
});
copyFileSync(`${root}src/web/index.html`, `${web}index.html`);
copyFileSync(`${root}node_modules/@xterm/xterm/LICENSE`, `${web}LICENSE-xterm.txt`);
chmodSync(`${root}dist/cli.js`, 0o755);
