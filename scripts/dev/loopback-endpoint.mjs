import { once } from 'node:events';
import { createServer } from 'node:net';

// 子进程需要明确的端口号。返回前释放监听，让它可以绑定同一地址。
export async function selectLoopbackEndpoint() {
  await using server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { address: host, port } = server.address();
  return { host, port, base: `http://${host}:${port}` };
}

if (import.meta.main) console.log((await selectLoopbackEndpoint()).port);
