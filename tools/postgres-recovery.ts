/** Local PostgreSQL recovery check, using Alpine or a prepared Alpine image. */
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { boot } from '../src/node.ts';
import type { Linux } from '../src/node.ts';

async function run(linux: Linux, argv: string[]): Promise<string> {
  const r = await linux.exec(argv, {
    user: 'postgres', timeout: 240000,
    env: { PGDATA: '/tmp/cluster', PGHOST: '/tmp', LC_ALL: 'C' },
  });
  if (r.exitCode) {
    const log = await linux.files.readText('/tmp/postgres.log').catch(() => '');
    assert.fail(`${argv[0]} exited with ${r.exitCode}\n${r.stdout}\n${r.stderr}\n${log}`);
  }
  return r.stdout.trim();
}
const start = (linux: Linux) => run(linux, ['pg_ctl', '-w', '-t', '120', '-l', '/tmp/postgres.log', '-o', "-h '' -k /tmp -c shared_buffers=8MB", 'start']);
const sql = (linux: Linux, query: string) => run(linux, ['psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-d', 'postgres', '-c', query]);

const dir = mkdtempSync(join(tmpdir(), 'pg-check-'));
const disk = join(dir, 'pg.img');
try {
  const writer = await boot({ image: process.argv[2] ?? 'alpine', disk, memory: 512 });
  try {
    if (!(await writer.files.exists('/usr/bin/pg_ctl'))) {
      const install = await writer.exec(['apk', 'add', '--no-cache', 'postgresql', 'postgresql-client'], { timeout: 360000 });
      assert.equal(install.exitCode, 0, install.stderr);
    }
    await run(writer, ['initdb', '--no-locale', '-A', 'trust']);
    await start(writer);
    await sql(writer, 'CREATE TABLE t (id integer PRIMARY KEY, v integer)');
    await Promise.all(Array.from({ length: 4 }, (_, i) => sql(writer,
      `INSERT INTO t SELECT x, x * 3 FROM generate_series(${i * 2500 + 1}, ${(i + 1) * 2500}) AS x`)));
    await run(writer, ['pg_ctl', '-w', '-m', 'immediate', 'stop']);
  } finally {
    await writer.shutdown();
  }
  const reader = await boot({ disk, memory: 512, network: false });
  try {
    await start(reader);
    const result = await sql(reader, 'SELECT count(*), min(id), max(id), sum(id), count(*) FILTER (WHERE v IS DISTINCT FROM id*3) FROM t');
    assert.equal(result, '10000|1|10000|50005000|0');
    await run(reader, ['pg_ctl', '-w', '-m', 'fast', 'stop']);
    console.log('Verified 10,000 PostgreSQL rows from four clients after immediate stop and disk reopen.');
  } finally {
    await reader.shutdown();
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
