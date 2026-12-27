import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LinuxError, isLinuxError } from '../src/error-catalog.ts';
import { isLinuxError as fromRoot } from '../src/api.ts';

test('LinuxError matches by class and code', () => {
  assert.equal(fromRoot, isLinuxError);
  const error: unknown = new LinuxError('ENOENT', 'Missing path');
  assert.equal(isLinuxError(error, 'EINVAL'), false);
  assert.equal(isLinuxError(error, 'EINVAL', 'ENOENT'), true);
  assert.ok(isLinuxError(error, 'ENOENT'));
  const actual: 'ENOENT' = error.code;
  assert.equal(actual, 'ENOENT');
  assert.ok(isLinuxError(error));
  assert.equal(isLinuxError({ code: 'ENOENT' }), false);
  assert.equal(isLinuxError(null), false);
});
