import { once } from 'node:events';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { build, createServer as createViteServer, loadConfigFromFile } from 'vite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { assertBuiltWebVersion } from '../release/web-release.mjs';

const root = process.cwd();
const require = createRequire(resolve(root, 'package.json'));

const fixtures: string[] = [];
function versionFixture(version: string) {
  const dir = realpathSync(mkdtempSync(resolve(tmpdir(), 'metapi-web-version-')));
  fixtures.push(dir);
  for (const name of ['scripts', 'node_modules']) symlinkSync(resolve(root, name), resolve(dir, name), 'junction');
  for (const name of [
    'vite.config.ts',
    'src/web/v2g/vite.config.ts',
    'src/shared/urlNormalization.js',
    'src/web/devProxyTarget.ts',
  ]) {
    const target = resolve(dir, name);
    mkdirSync(dirname(target), { recursive: true });
    copyFileSync(resolve(root, name), target);
  }
  writeFileSync(resolve(dir, 'src/web/v2g/index.html'), '<script type="module" src="/src/entry.js"></script>');
  mkdirSync(resolve(dir, 'src/web/public'), { recursive: true });
  writeFileSync(resolve(dir, 'src/web/public/probe.txt'), 'shared');
  writeFileSync(resolve(dir, 'package.json'), JSON.stringify({ type: 'module', version }));
  return dir;
}

async function listen(server: Server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return 'http://127.0.0.1:' + (server.address() as AddressInfo).port;
}

afterEach(() => {
  vi.unstubAllEnvs();
  for (const dir of fixtures.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('2.x 管理前端', () => {
  it.each(['development', 'demo'])('%s 只在管理端代理请求，只在演示端提供 Worker', async (mode) => {
    const dir = versionFixture('2.1.0-dev.10');
    const requests: string[] = [];
    await using backend = createServer((request, response) => {
      requests.push(request.url ?? '');
      response.end(request.headers.host);
    });
    const target = await listen(backend);
    vi.stubEnv('DEV_PROXY_TARGET', target);
    vi.stubEnv('FRONTEND_PORT', '5182');
    const { config } = (await loadConfigFromFile({ command: 'serve', mode }, resolve(dir, 'vite.config.ts')))!;
    const vite = await createViteServer({
      ...config, configFile: false, mode, logLevel: 'silent',
      optimizeDeps: { noDiscovery: true },
      server: { ...config.server, middlewareMode: true, watch: null, hmr: false },
    });
    try {
      await using frontend = createServer(vite.middlewares);
      const base = await listen(frontend);
      const demo = mode === 'demo';
      expect(vite.config.server.port).toBe(demo ? 5174 : 5182);
      if (demo) expect(vite.config.preview.port).toBe(4174);
      const routes = ['/healthz', '/api', '/api/sites?active=1', '/monitor-proxy/check', '/v1/models'];
      for (const path of [...routes, '/healthz-extra', '/api-docs', '/monitor-proxy-ui', '/v10']) {
        const response = await fetch(base + path, { headers: { accept: 'application/json' } });
        const body = await response.text();
        if (!demo && routes.includes(path)) expect(body, path).toBe(new URL(target).host);
      }
      const worker = await fetch(base + '/mockServiceWorker.js', { headers: { accept: 'text/javascript' } });
      const workerContent = await worker.text();
      if (demo) {
        expect(worker.status).toBe(200);
        expect(worker.headers.get('content-type')).toContain('javascript');
        expect(workerContent).toBe(readFileSync(require.resolve('msw/mockServiceWorker.js'), 'utf8'));
      } else {
        expect(worker.status).toBe(404);
      }
      expect(requests).toEqual(demo ? [] : routes);
    } finally {
      await vite.close();
    }
  });

  it('正式构建删掉演示分支和 Worker，演示构建才包含它们', async () => {
    const dir = versionFixture('2.0.0');
    const source = resolve(dir, 'src/web/v2g/src');
    mkdirSync(source, { recursive: true });
    writeFileSync(resolve(source, 'demo-only.js'), "export const marker = 'metapi-demo-only-marker';");
    writeFileSync(resolve(source, 'entry.js'), [
      'if (__METAPI_DEMO__) {',
      "  void import('@/demo-only.js').then(({ marker }) => console.log(marker));",
      '} else {',
      "  console.log('formal');",
      '}',
    ].join('\n'));
    for (const mode of ['production', 'demo']) {
      const demo = mode === 'demo';
      const configFile = resolve(dir, 'vite.config.ts');
      const output = resolve(dir, demo ? 'dist/web-demo' : 'dist/web');
      const config = (await loadConfigFromFile({ command: 'build', mode }, configFile))!.config;
      expect(config.build?.outDir).toBe(output);
      mkdirSync(output, { recursive: true });
      writeFileSync(resolve(output, 'obsolete.js'), 'old');
      const result = await build({ configFile, mode, logLevel: 'silent' });
      const files = (Array.isArray(result) ? result : [result]).flatMap(item => 'output' in item ? item.output : []);
      assertBuiltWebVersion(readFileSync(resolve(output, 'index.html'), 'utf8'), '2.0.0');
      expect(readFileSync(resolve(output, 'probe.txt'), 'utf8')).toBe('shared');
      expect(existsSync(resolve(output, 'obsolete.js'))).toBe(false);
      expect(existsSync(resolve(output, 'mockServiceWorker.js'))).toBe(demo);
      expect(files.some(item => item.type === 'chunk' && item.code.includes('metapi-demo-only-marker'))).toBe(demo);
    }
  });

  it.each(['v2.0.0', '2.0.0-rc.1', '1.4.0', '1.4.1-dev.2', '3.0.0'])('开发、正式与演示模式都拒绝 %s', async (version) => {
    const config = resolve(versionFixture(version), 'vite.config.ts');
    for (const command of ['serve', 'build'] as const) {
      for (const mode of ['production', 'demo']) {
        await expect(loadConfigFromFile({ command, mode }, config, undefined, 'silent'))
          .rejects.toThrow(/package.json release version|No web entry/);
      }
    }
  });

  it.each([
    ['production', 'src/web/v2g/src/demo/data.js', /Demo module in production build/],
    ['production', 'src/server/services/example.js', /Server module in web build/],
    ['demo', 'src/server/services/example.js', /Server module in web build/],
    ['demo', 'src/web/pages/legacy.js', /Legacy page in web build/],
  ])('%s 拒绝共享模块间接引入 %s', async (mode, file, error) => {
    const dir = versionFixture('2.0.0');
    const target = resolve(dir, file);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, 'export const page = "private";');
    writeFileSync(resolve(dir, 'src/shared/bridge.js'), "export { page } from '../../" + file + "';");
    const entry = resolve(dir, 'entry.js');
    writeFileSync(entry, "import('./src/shared/bridge.js').then(({ page }) => console.log(page));");
    await expect(build({
      configFile: resolve(dir, 'vite.config.ts'),
      mode,
      logLevel: 'silent',
      build: { write: false, rollupOptions: { input: entry } },
    })).rejects.toThrow(error);
  });

  it('管理端和渲染器从根安装解析到同一份 React', () => {
    const fromWeb = createRequire(resolve(root, 'src/web/v2g/src/main.tsx'));
    const renderer = fromWeb.resolve('react-dom/client');
    expect(renderer).toBe(require.resolve('react-dom/client'));
    expect(fromWeb.resolve('react')).toBe(require.resolve('react'));
    expect(createRequire(renderer).resolve('react')).toBe(require.resolve('react'));
    expect(fromWeb('react-dom/package.json').version).toBe(fromWeb('react/package.json').version);
  });
});
