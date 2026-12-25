/**
 * Scripts of socket calls, whose output was recorded on a real Linux and has to
 * be the same when our network answers the calls. Needs Linux, gcc, python3 and
 * the right to make network namespaces, and is skipped elsewhere.
 *
 * NET_NATIVE=1 compares with the kernel of this machine instead of the records,
 * NET_RECORD=1 also writes them down. NET_RANDOM="FIRST COUNT CALLS" compares
 * other random sequences with the kernel of this machine. NET_ALL=1 adds the slow scripts.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { join } from 'node:path';
import { suite, test } from 'node:test';
import type { TestContext } from 'node:test';
import { RealWorld, remoteHelper, runNative, runRemote } from './support/remote.ts';

const here = import.meta.dirname;
const env = { PYTHONDONTWRITEBYTECODE: '1' };
const live = Boolean(process.env.NET_NATIVE || process.env.NET_RECORD);
const all = live || Boolean(process.env.NET_ALL);

/** The first lines that differ, with what led to them. */
function difference(real: string, ours: string): string {
  const a = real.split('\n');
  const b = ours.split('\n');
  const at = a.findIndex((l, i) => l !== b[i]);
  const from = Math.max(0, a.findLastIndex((l, i) => i <= at && l.startsWith('# ')), at - 30);
  return [`line ${at + 1}`, ...a.slice(from, at), '--- Linux', ...a.slice(at, at + 5), '--- here', ...b.slice(at, at + 5)].join('\n');
}

async function compare(t: TestContext, script: string, args: string[], record: string | null, ipv6 = false): Promise<void> {
  const command = ['python3', join(here, 'scripts', `${script}.py`), ...args];
  const file = record && join(here, 'recorded', `${record}.txt`);
  let real: string;
  if ((live && !ipv6) || file === null) {
    real = (await runNative(command, env)).out;
    if (process.env.NET_RECORD && file) fs.writeFileSync(file, real);
  } else real = fs.readFileSync(file, 'utf8');
  let { out } = await runRemote(new RealWorld(ipv6), command, env);
  if (out !== real && record !== null) {
    // Some scripts tell answers that come at once from delayed ones, and a busy machine can stop a
    // script for longer than that. What is really different is so again.
    t.diagnostic(`differed once: ${difference(real, out)}`);
    ({ out } = await runRemote(new RealWorld(ipv6), command, env));
  }
  if (out !== real) assert.fail(difference(real, out));
}

const skip = remoteHelper() === null;
suite('as on Linux', { skip, concurrency: 2 }, () => {
  // The slow ones first, so that they do not end alone.
  const scripts = [
    'tcp_segments', 'ip_packets', 'own_addresses', 'netfilter', 'tcp_states', 'icmp_errors', 'tcp_ports', 'udp_sockets', 'netlink_dumps',
    'unix_sockets', 'descriptors', 'udp_lite', 'router_news', 'group_sources', 'raw_counters', 'raw_messages', 'full_tables',
    'vlan_tags', 'device_calls', 'packet_addresses', 'ip_pieces',
  ];
  // Recorded on a machine with IPv6, which the one that runs the tests may not have.
  const ipv6 = ['ip6_packets'];
  const slow = [
    'rules_on_connect', 'net_settings', 'link_news', 'bind_again', 'near_routes', 'stream_reads', 'unix_shutdown', 'socket_filters', 'neighbour_probes',
  ];
  for (const script of scripts) {
    test(script, (t) => compare(t, script, [], script));
  }
  for (const script of ipv6) {
    test(script, (t) => compare(t, script, [], script, true));
  }
  for (const script of slow) {
    test(script, { skip: all ? false : 'slow, runs with NET_ALL=1' }, (t) => compare(t, script, [], script));
  }
  test('random calls', (t) => compare(t, 'random_calls', ['1', '60', '40'], 'random_calls'));
  test('random messages', (t) => compare(t, 'random_calls', ['1', '60', '40', 'raw,icmp,ping,udplite'], 'random_messages'));

  const more = process.env.NET_RANDOM?.split(' ');
  if (more) test('other random calls', { timeout: 3600_000 }, (t) => compare(t, 'random_calls', more, null));
});
