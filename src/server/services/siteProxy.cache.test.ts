import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { hasOriginalContentSite, invalidateSiteProxyCache, resolveSiteProxyUrlByRequestUrl } from './siteProxy.js';

const { sites, setting } = vi.hoisted(() => ({ sites: vi.fn(), setting: vi.fn() }));
vi.mock('../db/index.js', () => ({
  schema: { sites: {}, settings: { key: 'key' } },
  db: { select: () => ({ from: () => ({ all: sites, where: () => ({ get: setting }) }) }) },
}));

const siteUrl = 'https://site.test';
const proxyUrl = 'http://127.0.0.1:7890';

beforeEach(() => {
  invalidateSiteProxyCache();
  sites.mockReset().mockResolvedValue([{ siteUrl, preserveOriginalContent: true, useSystemProxy: true }]);
  setting.mockReset().mockResolvedValue({ value: proxyUrl });
});
afterEach(() => { vi.useRealTimers(); });

it('站点缓存过期时，正文开关和代理地址共用一次刷新', async () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  await hasOriginalContentSite();
  vi.advanceTimersByTime(3000);
  expect(await Promise.all([hasOriginalContentSite(), resolveSiteProxyUrlByRequestUrl(siteUrl), hasOriginalContentSite()]))
    .toEqual([true, proxyUrl, true]);
  expect(sites).toHaveBeenCalledTimes(2);
  expect(setting).toHaveBeenCalledTimes(2);
});

it('失效后立即发起新查询，旧查询晚到也不能覆盖新缓存', async () => {
  const old = Promise.withResolvers<[]>();
  sites.mockReturnValueOnce(old.promise);
  const pending = hasOriginalContentSite();
  invalidateSiteProxyCache();
  const fresh = hasOriginalContentSite();
  expect(sites).toHaveBeenCalledTimes(2);
  expect(await fresh).toBe(true);
  old.resolve([]);
  await pending;
  expect(await hasOriginalContentSite()).toBe(true);
  expect(sites).toHaveBeenCalledTimes(2);
});

it('查询失败时按未开启处理，下一次请求可以恢复', async () => {
  setting.mockRejectedValueOnce(new Error('读取设置失败'));
  expect(await hasOriginalContentSite()).toBe(false);
  expect(await hasOriginalContentSite()).toBe(true);
  expect(setting).toHaveBeenCalledTimes(2);
});
