/**
 * Lets a kernel in a browser use the network of this machine.
 *
 *   node tools/net-relay.ts [--port 8086] [--address 127.0.0.1] [--token SECRET] [--no-loopback]
 *
 * Prints the address to give to `BrowserNetwork`, with its secret in it.
 */
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { NodeNetwork } from '../src/host/net-node.ts';
import { Relay } from '../src/host/net-relay.ts';
import type { HostNetwork } from '../src/net/gateway/host.ts';

export interface ServerOptions {
  port?: number;
  address?: string;
  token?: string;
  loopback?: boolean;
  host?: HostNetwork;
}
/** Start a relay with a server of its own. Resolves with the address to give to `BrowserNetwork`. */
export function startRelay(options: ServerOptions = {}): Promise<{ url: string; close(): void }> {
  const { port = 0, address = '127.0.0.1', token = randomBytes(16).toString('hex'), loopback = true, host = new NodeNetwork() } = options;
  const relay = new Relay(host, { token, loopback });
  const server = createServer((_request, response) => {
    response.writeHead(426, { 'content-type': 'text/plain' }).end('This is a relay for linux-typescript. It speaks WebSocket.\n');
  });
  server.on('upgrade', (request, socket, head) => relay.upgrade(request, socket, head));
  return new Promise((done, failed) => {
    server.once('error', failed);
    server.listen(port, address, () => {
      const a = server.address() as { port: number };
      done({
        url: `ws://${address.includes(':') ? `[${address}]` : address}:${a.port}/${token}`,
        close: () => {
          server.close();
          relay.close();
        },
      });
    });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const value = (name: string): string | undefined => {
    const i = process.argv.indexOf(`--${name}`);
    return i < 0 ? undefined : process.argv[i + 1];
  };
  const { url } = await startRelay({
    port: Number(value('port') ?? 8086), address: value('address'), token: value('token'), loopback: !process.argv.includes('--no-loopback'),
  });
  console.log(url);
}
