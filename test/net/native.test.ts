/**
 * Scripts of socket calls, whose output was recorded on a real Linux and has to
 * be the same when our network answers the calls. Needs Linux, gcc, python3 and
 * the right to make network namespaces, and is skipped elsewhere.
 *
 * NET_NATIVE=1 compares with the kernel of this machine instead of the records,
 * NET_RECORD=1 also writes them down. NET_RANDOM="FIRST COUNT CALLS" compares
 * other random sequences with the kernel of this machine.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { join } from 'node:path';
import { suite, test } from 'node:test';
import { RealWorld, remoteHelper, runNative, runRemote } from './support/remote.ts';

const here = import.meta.dirname;
const env = { PYTHONDONTWRITEBYTECODE: '1' };
const live = Boolean(process.env.NET_NATIVE || process.env.NET_RECORD);

/** The first lines that differ, with what led to them. */
function difference(real: string, ours: string): string {
  const a = real.split('\n');
  const b = ours.split('\n');
  const at = a.findIndex((l, i) => l !== b[i]);
  const from = Math.max(0, a.findLastIndex((l, i) => i <= at && l.startsWith('# ')), at - 30);
  return [`line ${at + 1}`, ...a.slice(from, at), '--- Linux', ...a.slice(at, at + 5), '--- here', ...b.slice(at, at + 5)].join('\n');
}

async function compare(script: string, args: string[], record: string | null): Promise<void> {
  const command = ['python3', join(here, 'scripts', `${script}.py`), ...args];
  const file = record && join(here, 'recorded', `${record}.txt`);
  let real: string;
  if (live || file === null) {
    real = (await runNative(command, env)).out;
    if (process.env.NET_RECORD && file) fs.writeFileSync(file, real);
  } else real = fs.readFileSync(file, 'utf8');
  const { out } = await runRemote(new RealWorld(), command, env);
  if (out !== real) assert.fail(difference(real, out));
}

const skip = remoteHelper() === null;
suite('as on Linux', { skip, concurrency: 2 }, () => {
  // The slow ones first, so that they do not end alone.
  const scripts = [
    'tcp_segments', 'link_news', 'ip_packets', 'netfilter', 'tcp_states', 'own_addresses', 'icmp_errors', 'tcp_ports',
    'udp_sockets', 'netlink_dumps', 'unix_sockets', 'descriptors', 'udp_lite', 'router_news', 'group_sources', 'socket_filters', 'unix_shutdown',
    'net_settings', 'stream_reads', 'near_routes', 'raw_counters',
    'bind_again', 'rules_on_connect', 'raw_messages', 'full_tables',
  ];
  for (const script of scripts) {
    test(script, () => compare(script, [], script));
  }
  test('random calls', () => compare('random_calls', ['1', '60', '40'], 'random_calls'));
  test('random messages', () => compare('random_calls', ['1', '60', '40', 'raw,icmp,ping,udplite'], 'random_messages'));

  const more = process.env.NET_RANDOM?.split(' ');
  if (more) test('other random calls', { timeout: 3600_000 }, () => compare('random_calls', more, null));
});
