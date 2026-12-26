/** Local integration check. Requires javac 11+ on the host and the Alpine package mirror. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { boot } from '../src/node.ts';

function compile(): Buffer {
  const dir = mkdtempSync(join(tmpdir(), 'runtime-check-'));
  try {
    const source = join(dir, 'Exchange.java');
    writeFileSync(source, `
import java.nio.file.*;
public class Exchange {
  public static void main(String[] args) throws Exception {
    byte[] data = Files.readAllBytes(Path.of("/input"));
    if (data.length != 1048576) throw new AssertionError();
    for (int i = 0; i < data.length; i++) {
      if (data[i] != (byte)i) throw new AssertionError(i);
      data[i] ^= 0x5a;
    }
    Files.write(Path.of("/output"), data);
    System.out.println(System.getProperty("java.version"));
  }
}`);
    execFileSync('javac', ['--release', '11', source]);
    return readFileSync(join(dir, 'Exchange.class'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const program = compile();
const linux = await boot({ image: 'alpine', memory: 768 });
try {
  const run = async (argv: string[]) => {
    const r = await linux.exec(argv, { timeout: 360000 });
    assert.equal(r.exitCode, 0, r.stderr || r.stdout);
    return r.stdout.trim();
  };
  await run(['apk', 'add', '--no-cache', 'nodejs', 'openjdk21-jre-headless']);
  await linux.files.write('/Exchange.class', program);
  const node = await run(['node', '-e', `
    const data = Buffer.alloc(1 << 20);
    for (let i = 0; i < data.length; i++) data[i] = i;
    require('node:fs/promises').writeFile('/input', data).then(() => console.log(process.version));
  `]);
  const java = await run(['java', '-cp', '/', 'Exchange']);
  const result = await linux.files.read('/output');
  assert.equal(result.length, 1 << 20);
  for (let i = 0; i < result.length; i++) if (result[i] !== ((i & 255) ^ 0x5a)) assert.fail(`wrong byte at ${i}`);
  console.log(`Verified 1 MiB through guest Node.js ${node} and Java ${java} NIO.`);
} finally {
  await linux.shutdown();
}
