import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inet, World } from './support/program.ts';

test('tcp over loopback', () => {
  const w = new World();
  const p = w.program();
  const l = p.listen(inet('127.0.0.1', 80));
  const c = p.socket(2, 1);
  assert.equal(p.connect(c, inet('127.0.0.1', 80)), 0);
  const a = p.call('accept', l, 0, 0);
  assert.ok(a > 0);
  assert.equal(p.send(c, 'hello'), 5);
  assert.equal(p.recv(a), 'hello');
  p.close(c);
  assert.equal(p.recv(a), '');
});

test('udp over loopback', () => {
  const w = new World();
  const p = w.program();
  const a = p.socket(2, 2);
  const b = p.socket(2, 2);
  assert.equal(p.bind(a, inet('127.0.0.1', 99)), 0);
  assert.equal(p.send(b, 'x', 0, inet('127.0.0.1', 99)), 1);
  assert.equal(p.recv(a), 'x');
});

test('unix sockets', () => {
  const w = new World();
  const p = w.program();
  const [a, b] = p.pair();
  assert.equal(p.send(a, 'x'), 1);
  assert.equal(p.recv(b), 'x');
});
