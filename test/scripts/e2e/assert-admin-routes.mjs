import assert from 'node:assert/strict';
import { subscribe } from 'node:diagnostics_channel';
import contract from '../../../src/server/contracts/generated/admin.openapi.json' with { type: 'json' };

// 脚本插件的独立检查发现不了其他插件重新注册的旧地址。这里观察回环 E2E 实际启动的服务。
const expected = Object.entries(contract.paths).flatMap(([path, operations]) =>
  Object.keys(operations).map(method => `${method.toUpperCase()} ${path}`));
for (const path of ['/api/desktop/health', '/api/oauth/callback/{provider}']) {
  expected.push(`GET ${path}`, `HEAD ${path}`);
}
expected.sort();

subscribe('fastify.initialization', ({ fastify }) => {
  const routes = [];
  fastify.addHook('onRoute', ({ method, url }) => {
    if (!url.startsWith('/api/') || url === '/api/trpc/:path') return;
    const path = url.replace(/:(\w+)/g, '{$1}');
    for (const verb of [method].flat()) routes.push(`${verb} ${path}`);
  });
  fastify.addHook('onReady', async () => {
    try {
      assert.deepEqual(routes.sort(), expected);
    } catch (error) {
      // 回环服务默认关闭请求日志，保留差异让 CI 能直接定位多出或缺失的注册。
      console.error(error.message);
      throw error;
    }
  });
});
