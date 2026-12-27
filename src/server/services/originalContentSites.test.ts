import Fastify from 'fastify';
import { afterAll, afterEach, beforeEach, expect, it, vi } from 'vitest';
import { originalRequestText, registerOriginalRequestCapture } from '../proxy-core/originalRequestCapture.js';
import { invalidateOriginalContentSites, mayHaveOriginalContentSite } from './originalContentSites.js';
import { invalidateSiteProxyCache, resolveSiteProxyUrlByRequestUrl } from './siteProxy.js';

const { sites, setting } = vi.hoisted(() => ({ sites: vi.fn(), setting: vi.fn() }));
vi.mock('../db/index.js', () => ({
  schema: { sites: {}, settings: { key: 'key' } },
  db: { select: () => ({ from: () => ({
    all: sites, where: () => ({ get: setting, limit: () => ({ get: sites }) }),
  }) }) },
}));

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  invalidateOriginalContentSites();
  invalidateSiteProxyCache();
  sites.mockReset();
  setting.mockReset();
});
afterEach(() => { vi.useRealTimers(); });

it('未知时暂存，过期时先用旧值，并发请求只刷新一次', async () => {
  sites.mockResolvedValueOnce(undefined).mockResolvedValueOnce({ id: 1 });
  expect(mayHaveOriginalContentSite()).toBe(true);
  expect(mayHaveOriginalContentSite()).toBe(true);
  await vi.advanceTimersByTimeAsync(0);
  vi.advanceTimersByTime(2_999);
  expect(mayHaveOriginalContentSite()).toBe(false);
  expect(sites).toHaveBeenCalledTimes(1);

  vi.advanceTimersByTime(1);
  expect(mayHaveOriginalContentSite()).toBe(false);
  expect(mayHaveOriginalContentSite()).toBe(false);
  await vi.advanceTimersByTimeAsync(0);
  expect(mayHaveOriginalContentSite()).toBe(true);
  expect(sites).toHaveBeenCalledTimes(2);
  expect(setting).not.toHaveBeenCalled();
});

it.each([
  ['查询满三秒', () => vi.advanceTimersByTime(1), false],
  ['主动失效', invalidateOriginalContentSites, true],
] as const)('%s后，旧查询不能覆盖新结果', async (_, replace, capture) => {
  const old = Promise.withResolvers<undefined>();
  sites.mockResolvedValueOnce(undefined).mockReturnValueOnce(old.promise).mockResolvedValueOnce({ id: 1 });
  mayHaveOriginalContentSite();
  await vi.advanceTimersByTimeAsync(0);
  vi.advanceTimersByTime(3_000);
  expect(mayHaveOriginalContentSite()).toBe(false);
  vi.advanceTimersByTime(2_999);
  expect(mayHaveOriginalContentSite()).toBe(false);
  expect(sites).toHaveBeenCalledTimes(2);
  replace();
  expect(mayHaveOriginalContentSite()).toBe(capture);
  await vi.advanceTimersByTimeAsync(0);
  expect(sites).toHaveBeenCalledTimes(3);
  expect(mayHaveOriginalContentSite()).toBe(true);
  old.resolve(undefined);
  await vi.advanceTimersByTimeAsync(0);
  expect(mayHaveOriginalContentSite()).toBe(true);
  expect(sites).toHaveBeenCalledTimes(3);
});

it('刷新失败后保留已知值，从失败时起三秒内不再查库', async () => {
  const failure = Promise.withResolvers<never>();
  sites.mockResolvedValueOnce(undefined).mockReturnValueOnce(failure.promise).mockResolvedValueOnce({ id: 1 });
  mayHaveOriginalContentSite();
  await vi.advanceTimersByTimeAsync(0);
  vi.advanceTimersByTime(3_000);
  expect(mayHaveOriginalContentSite()).toBe(false);
  vi.advanceTimersByTime(1_000);
  failure.reject(new Error('读取失败'));
  await vi.advanceTimersByTimeAsync(0);
  vi.advanceTimersByTime(2_999);
  expect(mayHaveOriginalContentSite()).toBe(false);
  expect(sites).toHaveBeenCalledTimes(2);
  vi.advanceTimersByTime(1);
  expect(mayHaveOriginalContentSite()).toBe(false);
  await vi.advanceTimersByTimeAsync(0);
  expect(mayHaveOriginalContentSite()).toBe(true);
  expect(sites).toHaveBeenCalledTimes(3);
});

const app = Fastify();
registerOriginalRequestCapture(app);
const path = '/v1/messages';
const payload = ' { "model": "test" } ';
app.post(path, async (request) => ({ body: request.body, original: originalRequestText(request) }));
afterAll(() => app.close());

async function send() {
  const response = await app.inject({ method: 'POST', url: path, headers: { 'content-type': 'application/json' }, payload });
  return response.json();
}

it('站点查询没有返回时，对话入口仍完成解析并暂存原文', async () => {
  const pending = Promise.withResolvers<undefined>();
  sites.mockReturnValueOnce(pending.promise);
  const parsed = vi.fn();
  const request = send().then(parsed);
  try {
    await vi.waitFor(() => expect(parsed).toHaveBeenCalledWith({ body: { model: 'test' }, original: payload }));
    expect(sites).toHaveBeenCalledTimes(1);
  } finally {
    pending.resolve(undefined);
    await request;
  }
});

it('入口查询失败后，按 URL 仍能读到站点代理', async () => {
  const siteUrl = 'https://site.test';
  const proxyUrl = 'http://127.0.0.1:7890';
  sites.mockRejectedValueOnce(new Error('读取站点失败')).mockResolvedValueOnce([{ siteUrl, proxyUrl }]);
  const parsed = await send();
  expect(mayHaveOriginalContentSite()).toBe(true);
  expect(sites).toHaveBeenCalledTimes(1);
  expect(setting).not.toHaveBeenCalled();
  expect(await resolveSiteProxyUrlByRequestUrl(siteUrl)).toBe(proxyUrl);
  expect(parsed.original).toBe(payload);
});
