import assert from 'node:assert/strict';
import { test } from 'node:test';
import { O_PATH } from '../../src/fs/vfs.ts';
import { SCM_RIGHTS, SOL_SOCKET } from '../../src/net/constants.ts';
import { inet, nameOf, World } from './support/program.ts';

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

test('a connection that finds no free descriptor stays in the queue', () => {
  const w = new World();
  const p = w.program();
  const l = p.listen(inet('127.0.0.1', 80));
  const idle = p.socket(2, 1);
  const c = p.socket(2, 1);
  assert.equal(p.connect(c, inet('127.0.0.1', 80)), 0);
  const { files } = p.task;
  files.limit = files.reserve();
  assert.equal(nameOf(p.call('accept', files.limit, 0, 0)), 'EBADF');
  assert.equal(nameOf(p.call('accept4', l, 0, 0, 1)), 'EINVAL');
  for (const fd of [l, idle]) assert.equal(nameOf(p.call('accept', fd, 0, 0)), 'EMFILE');
  files.limit++;
  assert.equal(nameOf(p.call('accept', idle, 0, 0)), 'EINVAL');
  const a = p.call('accept', l, 0, 0);
  assert.equal(p.send(c, 'hello'), 5);
  assert.equal(p.recv(a), 'hello');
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

test('a descriptor that is only a place can be sent, not used', () => {
  const w = new World();
  const p = w.program();
  const [a, b] = p.pair();
  const [place] = p.pair();
  p.task.files.get(place).flags |= O_PATH;
  assert.equal(nameOf(p.send(place, 'x')), 'EBADF');
  const rights = { level: SOL_SOCKET, type: SCM_RIGHTS, data: new Uint8Array([place, 0, 0, 0]) };
  assert.equal(p.sendmsg(a, 'x', [rights]), 1);
  const got = p.recvmsg(b);
  assert.ok(typeof got !== 'string' && got.controls[0]?.type === SCM_RIGHTS);
});
