import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { hasOriginalContentSite, invalidateSiteProxyCache, resolveSiteProxyUrlByRequestUrl } from './siteProxy.js';

const { sites, setting } = vi.hoisted(() => ({ sites: vi.fn(), setting: vi.fn() }));
vi.mock('../db/index.js', () => ({
  schema: { sites: {}, settings: { key: 'key' } },
  db: { select: () => ({ from: () => ({ all: sites, where: () => ({ get: setting }) }) }) },
}));

const siteUrl = 'https://site.test';
const proxyUrl = 'http://127.0.0.1:7890';
const oldProxyUrl = 'http://127.0.0.1:7891';

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  invalidateSiteProxyCache();
  sites.mockReset().mockResolvedValue([{ siteUrl, preserveOriginalContent: true, useSystemProxy: true }]);
  setting.mockReset().mockResolvedValue({ value: proxyUrl });
});
afterEach(() => { vi.useRealTimers(); });

it('站点缓存过期时，正文开关和代理地址共用一次刷新', async () => {
  await hasOriginalContentSite();
  vi.advanceTimersByTime(3000);
  expect(await Promise.all([hasOriginalContentSite(), resolveSiteProxyUrlByRequestUrl(siteUrl), hasOriginalContentSite()]))
    .toEqual([true, proxyUrl, true]);
  expect(sites).toHaveBeenCalledTimes(2);
  expect(setting).toHaveBeenCalledTimes(2);
});

it('查询未满三秒时共用，满三秒后共用新查询，旧结果只返回给原来的调用方', async () => {
  const oldRows = [{ siteUrl, preserveOriginalContent: false, proxyUrl: oldProxyUrl }];
  const old = Promise.withResolvers<typeof oldRows>();
  sites.mockReturnValueOnce(old.promise);
  const first = resolveSiteProxyUrlByRequestUrl(siteUrl);
  vi.advanceTimersByTime(2_999);
  const shared = hasOriginalContentSite();
  expect(sites).toHaveBeenCalledTimes(1);

  vi.advanceTimersByTime(1);
  const fresh = Promise.all([hasOriginalContentSite(), resolveSiteProxyUrlByRequestUrl(siteUrl)]);
  expect(sites).toHaveBeenCalledTimes(2);
  expect(await fresh).toEqual([true, proxyUrl]);

  old.resolve(oldRows);
  expect(await Promise.all([first, shared])).toEqual([oldProxyUrl, false]);
  expect(await hasOriginalContentSite()).toBe(true);
  expect(await resolveSiteProxyUrlByRequestUrl(siteUrl)).toBe(proxyUrl);
  expect(sites).toHaveBeenCalledTimes(2);
  expect(setting).toHaveBeenCalledTimes(2);
});

it('旧查询在新查询进行中返回，后续调用仍共用新查询', async () => {
  const old = Promise.withResolvers<{ value: string }>();
  const fresh = Promise.withResolvers<{ value: string }>();
  setting.mockReturnValueOnce(old.promise).mockReturnValueOnce(fresh.promise);
  const first = resolveSiteProxyUrlByRequestUrl(siteUrl);
  vi.advanceTimersByTime(3_000);
  const second = resolveSiteProxyUrlByRequestUrl(siteUrl);
  expect(setting).toHaveBeenCalledTimes(2);

  old.resolve({ value: oldProxyUrl });
  expect(await first).toBe(oldProxyUrl);
  const shared = resolveSiteProxyUrlByRequestUrl(siteUrl);
  fresh.resolve({ value: proxyUrl });
  expect(await Promise.all([second, shared])).toEqual([proxyUrl, proxyUrl]);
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

it('查询失败后三秒内按未开启处理，到期后重新查询并恢复', async () => {
  setting.mockRejectedValueOnce(new Error('读取设置失败'));
  expect(await hasOriginalContentSite()).toBe(false);

  vi.advanceTimersByTime(2_999);
  expect(await hasOriginalContentSite()).toBe(false);
  expect(await resolveSiteProxyUrlByRequestUrl(siteUrl)).toBeNull();
  expect(sites).toHaveBeenCalledTimes(1);
  expect(setting).toHaveBeenCalledTimes(1);

  vi.advanceTimersByTime(1);
  expect(await hasOriginalContentSite()).toBe(true);
  expect(await resolveSiteProxyUrlByRequestUrl(siteUrl)).toBe(proxyUrl);
  expect(sites).toHaveBeenCalledTimes(2);
  expect(setting).toHaveBeenCalledTimes(2);
});

it('查询失败后主动失效缓存可以立即重新查询', async () => {
  sites.mockRejectedValueOnce(new Error('读取站点失败'));
  expect(await resolveSiteProxyUrlByRequestUrl(siteUrl)).toBeNull();
  invalidateSiteProxyCache();
  expect(await hasOriginalContentSite()).toBe(true);
  expect(sites).toHaveBeenCalledTimes(2);
  expect(setting).toHaveBeenCalledTimes(2);
});
