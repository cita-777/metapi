import { once } from 'node:events';
import { createServer } from 'node:net';

export const LOOPBACK_HOST = '127.0.0.1';

export async function loopbackEndpoint() {
  const server = createServer();
  server.listen(0, LOOPBACK_HOST);
  await once(server, 'listening');
  const { port } = server.address();
  server.close();
  await once(server, 'close');
  return { port, base: `http://${LOOPBACK_HOST}:${port}` };
}

if (import.meta.main) console.log((await loopbackEndpoint()).port);
