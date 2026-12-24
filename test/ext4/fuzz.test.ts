/**
 * Random work. `EXT4_FUZZ=n npm test` runs n seeds of everything, much longer
 * than the default, which only makes sure that nothing is badly broken.
 */
import { test } from 'node:test';
import { crashTest } from './crash.ts';
import { damageTest, failingDiskTest } from './damage.ts';
import { FLAVOURS, fuzz } from './fuzz.ts';
import { noTools } from './support.ts';

const seeds = Number(process.env['EXT4_FUZZ'] ?? 0);
const all = Object.keys(FLAVOURS);

for (const flavour of seeds ? all : ['default', 'own', '1k', 'ext2', 'inline']) {
  test(`random work on ${flavour}`, { skip: noTools }, () => {
    if (!seeds) return fuzz(flavour, 1, { steps: 300, every: 150, forgetful: flavour === '1k', hasty: flavour === 'own' });
    for (let seed = 1; seed <= seeds; seed++) fuzz(flavour, seed, { steps: 2000, every: 400, maxFile: seed % 3 ? 600_000 : 8_000_000, forgetful: seed % 2 === 0, hasty: seed % 5 > 2, memory: seed % 2 ? 64 : 5 });
  });
}

// Without a journal a crash may break things.
const journaled = all.filter((f) => !['ext2', 'ext2-4k', 'no-journal'].includes(f));
for (const flavour of seeds ? journaled : ['default', 'orphan-file']) {
  test(`crashes of ${flavour}`, { skip: noTools }, () => {
    for (let seed = 1; seed <= (seeds || 1); seed++) crashTest(flavour, seed, seeds ? 300 : 40, 0.04);
  });
}

for (const flavour of seeds ? all : ['default', 'no-checksums']) {
  test(`damaged ${flavour}`, { skip: noTools }, () => {
    for (let seed = 1; seed <= (seeds || 1); seed++) damageTest(flavour, seed, seeds ? 300 : 15);
  });
}

for (const flavour of seeds ? journaled : ['no-checksums']) {
  test(`damaged journal of ${flavour}`, { skip: noTools }, () => {
    for (let seed = 1; seed <= (seeds || 1); seed++) damageTest(flavour, seed, seeds ? 300 : 12, true);
  });
}

for (const flavour of seeds ? journaled : ['default']) {
  test(`a failing disk with ${flavour}`, { skip: noTools }, () => {
    for (let seed = 1; seed <= (seeds || 1); seed++) failingDiskTest(flavour, seed, seeds ? 100 : 5);
  });
}
