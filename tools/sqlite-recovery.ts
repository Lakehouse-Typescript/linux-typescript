/** Local WAL recovery check. Run with node tools/sqlite-recovery.ts [python image]. */
import assert from 'node:assert/strict';
import { boot } from '../src/node.ts';
import type { Linux, MachineSnapshot } from '../src/node.ts';

const python = (machine: Linux, code: string) => machine.exec(['python3', '-c', `
import os, sqlite3
db = sqlite3.connect('/data.db')
${code}`]);
const source = await boot({ image: process.argv[2] ?? 'python:3-slim', memory: 256, network: false });
let snapshot: MachineSnapshot;
try {
  const writer = await python(source, `
assert db.execute("pragma journal_mode=wal").fetchone() == ('wal',)
db.execute("pragma synchronous=full")
db.execute("create table t(i integer primary key, v)")
db.execute("""with recursive x(n) as (select 1 union all select n+1 from x where n<1000000)
              insert into t select n,n*3 from x""")
db.commit()
db.execute("pragma cache_size=32")
db.execute("delete from t where i<=50000")
assert db.execute("select count(*) from t").fetchone()[0] == 950000
os._exit(77)
`);
  assert.equal(writer.exitCode, 77, writer.stderr);
  snapshot = await source.snapshot();
} finally {
  await source.shutdown();
}
const clone = await snapshot.clone({ network: false, memory: 256 });
try {
  const reader = await python(clone, `
print(db.execute('select count(*),min(i),max(i),sum(i),sum(v is not i*3) from t').fetchone())
print(db.execute('pragma integrity_check').fetchone()[0])
`);
  assert.equal(reader.exitCode, 0, reader.stderr);
  assert.equal(reader.stdout, '(1000000, 1, 1000000, 500000500000, 0)\nok\n');
  console.log('Verified 1,000,000 committed rows and SQLite integrity after writer exit and cloning.');
} finally {
  await clone.shutdown();
}
