/** The same image in turns with the Linux kernel of this machine, which needs root and loop devices. */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, lstatSync, mkdirSync, readFileSync, readdirSync, readlinkSync, rmdirSync } from 'node:fs';
import { test } from 'node:test';
import { FLAVOURS, Fuzzer } from './fuzz.ts';
import { MB, check, contents, get, loadDisk, makeImage, messages, mount, noTools, run, saveDisk, tempFile } from './support.ts';
import type { Tree } from './support.ts';
import type { StoredExtent } from '../../src/fs/vfs.ts';

/** Call `use` while the image is mounted by the real kernel. */
function withMount(image: string, use: (dir: string) => void): void {
  const dir = tempFile();
  mkdirSync(dir);
  run('mount', ['-o', 'loop', image, dir]);
  try {
    use(dir);
  } finally {
    run('umount', [dir]);
    rmdirSync(dir);
  }
}

function loopWorks(): boolean {
  if (process.getuid?.() !== 0) return false;
  try {
    const image = tempFile();
    saveDisk(makeImage(16 * MB), image);
    withMount(image, () => {});
    return true;
  } catch {
    return false;
  }
}
const skip = noTools || (loopWorks() ? false : 'loop mounts do not work here');

function treeOf(top: string): Tree {
  const out: Tree = {};
  const visit = (dir: Buffer, path: string): void => {
    for (const name of readdirSync(dir, { encoding: 'buffer' })) {
      const file = Buffer.concat([dir, Buffer.from('/'), name]);
      const at = `${path}/${name.toString('latin1')}`;
      const kind = (lstatSync(file).mode >> 12).toString(8);
      const content = kind === '10' ? readFileSync(file) : kind === '12' ? readlinkSync(file, { encoding: 'buffer' }) : Buffer.alloc(0);
      out[at] = `${kind} ${content.toString('latin1')}`;
      if (kind === '4') visit(file, at);
    }
  };
  visit(Buffer.from(top), '');
  return out;
}

function assertSame(a: Tree, b: Tree): void {
  assert.deepEqual(Object.keys(a).sort(), Object.keys(b).sort());
  // Not deepEqual: nobody wants to see the difference of two large files.
  for (const [path, content] of Object.entries(a)) assert.ok(content === b[path], `${path} differs`);
}

const WORK = `
set -e
mkdir k; cd k
for i in $(seq 1 700); do echo $i > file$i; done
rm -f file*7
head -c 700000 /dev/urandom > big
ln -s $(printf 'x%.0s' $(seq 1 100)) link
truncate -s 1000000 file1
fallocate -l 100000 space 2>/dev/null || true
fallocate -p -o 8192 -l 100000 big 2>/dev/null || true
sync
`;

const FLAGS: Record<string, number> = { last: 1, not_aligned: 0x100, inline: 0x200, unwritten: 0x800, merged: 0x1000 };

/** What the ioctl of the real kernel says, by way of filefrag(8). */
function realExtents(file: string): StoredExtent[] {
  const out: StoredExtent[] = [];
  for (const line of run('filefrag', ['-v', '-b1', file]).split('\n')) {
    const m = /^ *\d+: *(\d+)\.\. *\d+: *(\d+)\.\. *\d+: *(\d+):(.*)$/.exec(line);
    if (!m) continue;
    const flags = Object.keys(FLAGS).filter((f) => new RegExp(`\\b${f}\\b`).test(m[4]!)).reduce((n, f) => n | FLAGS[f]!, 0);
    const [logical, physical, length] = [Number(m[1]), Number(m[2]), Number(m[3])];
    const before = out[out.length - 1];
    // It joins neighbours only sometimes.
    if (before && before.flags === (flags & ~1) && before.logical + before.length === logical && before.physical + before.length === physical) {
      before.length += length;
      before.flags = flags;
    } else out.push({ logical, physical, length, flags });
  }
  return out;
}

const seeds = Number(process.env['EXT4_FUZZ'] ?? 0);
for (const flavour of seeds ? Object.keys(FLAVOURS) : ['default', 'ext3', 'inline']) {
  test(`in turns with the real kernel: ${flavour}`, { skip }, () => {
    for (let seed = 101; seed <= 100 + (seeds || 1); seed++) {
      const image = tempFile();
      const crashed = tempFile();
      const f = new Fuzzer(FLAVOURS[flavour]!(), seed, { steps: 0 });
      for (let i = 0; i < 500; i++) f.step();
      // Committed, but not unmounted: the other side has to recover our journal.
      f.fs.sync();
      const ours = contents(f.fs);
      saveDisk(f.disk, image);
      f.close();

      let theirs: Tree = {};
      withMount(image, (dir) => {
        assertSame(treeOf(dir), ours);
        const r = spawnSync('sh', ['-c', WORK], { cwd: dir, encoding: 'latin1' });
        assert.equal(r.status, 0, r.stderr);
        theirs = treeOf(dir);
        // This copy has a journal of the real kernel that is not empty.
        copyFileSync(image, crashed);
      });

      for (const file of [crashed, image]) {
        const disk = loadDisk(file);
        const fs = mount(disk);
        assertSame(contents(fs), theirs);
        assert.equal(get(fs, 'k/file12').size, 3);
        assert.deepEqual(messages(fs).filter((m) => /error|damaged/.test(m)), []);
        fs.shutdown();
        check(disk);
      }

      const names = ['big', 'space', 'file1', 'file12', '.'];
      let places: StoredExtent[][] = [];
      withMount(image, (dir) => void (places = names.map((n) => realExtents(`${dir}/k/${n}`))));
      const fs = mount(loadDisk(image), { readOnly: true });
      assert.deepEqual(names.map((n) => (n === '.' ? get(fs, 'k') : get(fs, `k/${n}`)).extents!(0, Infinity)), places);
      assert.ok(places[0]!.length > 1);
    }
  });
}
