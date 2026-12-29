import { fileURLToPath } from 'node:url';
import { loadConfigFromFile } from 'vite';
import { afterEach, describe, expect, it, vi } from 'vitest';

afterEach(() => vi.unstubAllEnvs());

describe('Vite 同源后端代理', () => {
  it('健康检查使用相同后端与 changeOrigin，并且不吞掉相似的前端路径', async () => {
    vi.stubEnv('DEV_PROXY_TARGET', 'http://localhost:4555');
    const loaded = await loadConfigFromFile(
      { command: 'serve', mode: 'test' },
      fileURLToPath(new URL('../../vite.config.ts', import.meta.url)),
    );
    expect(loaded).not.toBeNull();
    const proxies = loaded!.config.server?.proxy ?? {};
    const matches = (path: string) => Object.entries(proxies)
      .filter(([key]) => key.startsWith('^') ? new RegExp(key).test(path) : path.startsWith(key));

    for (const path of ['/healthz', '/api/trpc/settings.read', '/monitor-proxy/ldoh/', '/v1/files/file-1/content']) {
      const entries = matches(path);
      expect(entries, path).toHaveLength(1);
      expect(entries[0][1]).toMatchObject({ target: 'http://localhost:4555', changeOrigin: true });
    }
    for (const path of ['/healthz/', '/healthz-extra', '/healthz/check', '/settings', '/settings/notify', '/v1-preview']) {
      expect(matches(path), path).toHaveLength(0);
    }
  });
});
