import { fetchMock } from '../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';

const { withSiteProxyRequestInitMock } = vi.hoisted(() => ({
  withSiteProxyRequestInitMock: vi.fn(),
}));

const ANYROUTER_CHALLENGE_HTML = readFileSync(
  new URL('./platforms/__fixtures__/anyrouter-challenge.html', import.meta.url),
  'utf8',
);
const ANYROUTER_CHALLENGE_ACW = '699dbedad126579b6bc0ebb91eaae8d7af3548b5';

vi.mock('./siteProxy.js', async (original) => ({
  ...await original<typeof import('./siteProxy.js')>(),
  withSiteProxyRequestInit: (...args: unknown[]) => withSiteProxyRequestInitMock(...args),
}));

import { fetchModelPricingCatalog } from './modelPricingService.js';

describe('New API 定价', () => {
  beforeEach(() => {
    fetchMock.mockReset();
    withSiteProxyRequestInitMock.mockReset();
    withSiteProxyRequestInitMock.mockImplementation(async (_url: string, init: Record<string, unknown>) => init);
  });

  it.each([['new-api', 903], ['anyrouter', 902]] as const)('%s 遇到验证页时复用定价读取流程', async (platform, id) => {
    fetchMock
      .mockResolvedValueOnce(new Response(ANYROUTER_CHALLENGE_HTML, {
        status: 200,
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'set-cookie': 'cdn_sec_tc=challenge-seed; Path=/; HttpOnly',
        },
      }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: [{
          model_name: 'claude-haiku-4-5-20251001',
          quota_type: 0,
          model_ratio: 2.5,
          completion_ratio: 5,
          cache_ratio: 0.1,
          create_cache_ratio: 1.25,
          enable_groups: ['default'],
        }],
        group_ratio: { default: 1 },
      }), {
        status: 200,
        headers: { 'content-type': 'application/json; charset=utf-8' },
      }));

    const catalog = await fetchModelPricingCatalog({
      site: {
        id,
        url: 'https://pricing.example.com',
        platform,
      },
      account: {
        id: 77,
        accessToken: 'challenge-seed',
        extraConfig: null,
      },
      modelName: 'claude-haiku-4-5-20251001',
      totalTokens: 0,
    });

    expect(catalog?.models[0]?.groupPricing?.default).toMatchObject({
      inputPerMillion: 5,
      outputPerMillion: 25,
      cacheReadPerMillion: 0.5,
      cacheCreationPerMillion: 6.25,
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0][1].headers.Cookie).toBeUndefined();
    expect(fetchMock.mock.calls.every(([url, init]) => new URL(url).pathname === '/api/pricing' && init.method === 'GET')).toBe(true);
    expect(fetchMock.mock.calls[1][1]?.headers?.Cookie || '').toContain('session=challenge-seed');
    expect(fetchMock.mock.calls[1][1]?.headers?.Cookie || '').toContain('cdn_sec_tc=challenge-seed');
    expect(fetchMock.mock.calls[1][1]?.headers?.Cookie || '').toContain(`acw_sc__v2=${ANYROUTER_CHALLENGE_ACW}`);
  });
  it.each([
    ['anyrouter', 99004, 's'.repeat(80), true],
    ['new-api', 99005, 's'.repeat(80), true],
    ['anyrouter', 99004, 't'.repeat(32), false],
    ['new-api', 99005, 't'.repeat(32), false],
    ['anyrouter', 99004, `nap_${'A'.repeat(43)}`, false],
    ['new-api', 99005, `nap_${'A'.repeat(43)}`, false],
  ] as const)('%s 按凭据选择首个请求并保留分组定价（%#）', async (platform, id, token, cookieFirst) => {
    fetchMock.mockImplementation(async (_url, { headers }) => {
      const group = headers.Cookie === 'session=' + token ? 'member' : 'default';
      return Response.json({
        data: [{ model_name: 'fixture-model', enable_groups: [group] }],
        group_ratio: { [group]: group === 'member' ? 0.5 : 1 },
      });
    });
    const catalog = await fetchModelPricingCatalog({
      site: { id, url: 'https://pricing.example.test', platform },
      account: { id: token.length, accessToken: token, extraConfig: null }, modelName: 'fixture-model',
    });
    expect(catalog?.models[0].groupPricing[cookieFirst ? 'member' : 'default']?.inputPerMillion).toBe(cookieFirst ? 1 : 2);
    expect(fetchMock).toHaveBeenCalledOnce();
    const [url, init] = fetchMock.mock.calls[0];
    expect(new URL(url).pathname).toBe('/api/pricing');
    expect(init.headers.Cookie).toBe(cookieFirst ? 'session=' + token : undefined);
    expect(init.headers.Authorization === (cookieFirst ? undefined : `Bearer ${token}`)).toBe(true);
  });

  it.each([false, true])('模型说明只取自定价目录，保留模型名大小写并忽略空值（包装响应 %s）', async (wrapped) => {
    const rows = [
      { model_name: ' Qwen/Model ', model_description: ' Chat model ' },
      { model_name: 'blank', model_description: '  ' },
      { model_name: 'no-description' },
      { model_name: ' ', model_description: 'orphan' },
    ];
    fetchMock.mockResolvedValueOnce(Response.json(wrapped ? { data: rows } : rows));
    const catalog = await fetchModelPricingCatalog({
      site: { id: wrapped ? 99010 : 99011, url: 'https://pricing.example.test', platform: 'new-api' },
      account: { id: 1, accessToken: 'fixture=', extraConfig: null }, modelName: 'Qwen/Model',
    });

    expect(catalog?.models.map(({ modelName, modelDescription }) => [modelName, modelDescription]))
      .toEqual([['blank', null], ['no-description', null], ['Qwen/Model', 'Chat model']]);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(new URL(fetchMock.mock.calls[0][0]).pathname).toBe('/api/pricing');
  });

  it('New API 普通 JSON 只请求一次，带等号的会话按 Cookie 读取', async () => {
    fetchMock.mockResolvedValueOnce(Response.json({
      data: [{ model_name: 'fixture-model', quota_type: 0, model_ratio: 1, completion_ratio: 1, enable_groups: ['default'] }],
    }));
    const result = await fetchModelPricingCatalog({
      site: { id: 99003, url: 'https://pricing.example.test', platform: 'new-api' },
      account: { id: 1, accessToken: 'ordinary=', extraConfig: null }, modelName: 'fixture-model',
    });
    expect(result).not.toBeNull();
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][1].headers.Cookie).toBe('session=ordinary=');
  });

  it.each([
    { id: 99006, payload: { success: false } },
    { id: 99007, payload: { data: [] } },
    { id: 99008, payload: { data: [{ model_name: ' ' }] } },
  ])('裸会话的 Cookie 返回 200 但价格表不可用时用同一凭据尝试 Bearer（%#）', async ({ id, payload }) => {
    fetchMock.mockImplementation(async (_url, { headers }) => Response.json(
      headers.Authorization === 'Bearer fixture='
        ? { data: [{ model_name: 'fixture-model', model_ratio: 3 }] }
        : payload,
    ));
    const catalog = await fetchModelPricingCatalog({
      site: { id, url: 'https://pricing.example.test', platform: 'new-api' },
      account: { id: 1, accessToken: 'fixture=', extraConfig: null }, modelName: 'fixture-model',
    });
    expect(catalog?.models[0].groupPricing.default.inputPerMillion).toBe(6);
    expect(fetchMock.mock.calls.map(([url, init]) => [init.method, new URL(url).pathname, init.headers.Cookie, init.headers.Authorization]))
      .toEqual([
        ['GET', '/api/pricing', 'session=fixture=', undefined],
        ['GET', '/api/pricing', undefined, 'Bearer fixture='],
      ]);
  });

  it('continues pricing lookup after a cookie candidate hits an ESA challenge', async () => {
    fetchMock.mockImplementation(async (_url: string, init: { headers?: Record<string, string> }) => {
      const headers = init?.headers || {};
      if (headers.Cookie === 'token=session=fixture' && !headers.Authorization) {
        return new Response(JSON.stringify({ data: [{ model_name: 'fixture-model', quota_type: 0, model_ratio: 1, completion_ratio: 1, enable_groups: ['default'] }], group_ratio: { default: 1 } }), { headers: { 'content-type': 'application/json' } });
      }
      return new Response('<html><meta name="aliyun_waf_aa" content="fixture"></html>', { status: 403, headers: { 'content-type': 'text/html' } });
    });
    const result = await fetchModelPricingCatalog({ site: { id: 99002, url: 'https://pricing-esa.example.test', platform: 'new-api' }, account: { id: 1, accessToken: 'session=fixture', extraConfig: null }, modelName: 'fixture-model' });
    expect(result).not.toBeNull();
    expect(fetchMock.mock.calls.some(([, init]) => init?.headers?.Cookie === 'token=session=fixture')).toBe(true);
    expect(fetchMock.mock.calls.every(([, init]) => !!init?.headers?.Cookie && !init?.headers?.Authorization)).toBe(true);
  });

  it('Cookie 候选共用 8 秒时限，切换 Bearer 时才开始新的 8 秒', async () => {
    const cookie = new AbortController();
    const bearer = new AbortController();
    const timeout = vi.spyOn(AbortSignal, 'timeout')
      .mockReturnValueOnce(cookie.signal)
      .mockReturnValueOnce(bearer.signal);
    try {
      fetchMock.mockResolvedValueOnce(new Response('<meta name="aliyun_waf_aa" content="fixture">'))
        .mockResolvedValueOnce(Response.json({ data: [] }))
        .mockImplementationOnce(async () => {
          cookie.abort();
          return Response.json({ data: [{ model_name: 'fixture-model', model_ratio: 3 }] });
        })
        .mockResolvedValueOnce(Response.json({ data: [] }));
      const catalog = await fetchModelPricingCatalog({
        site: { id: 99009, url: 'https://pricing.example.test', platform: 'new-api' },
        account: { id: 1, accessToken: 'fixture=', extraConfig: null }, modelName: 'fixture-model',
      });
      expect(catalog?.models[0].groupPricing.default.inputPerMillion).toBe(6);
      expect(timeout.mock.calls).toEqual([[8_000], [8_000]]);
      expect(timeout.mock.invocationCallOrder[1]).toBeGreaterThan(fetchMock.mock.invocationCallOrder[1]);
      expect(fetchMock).toHaveBeenCalledTimes(3);
      expect(fetchMock.mock.calls[0][1].signal).toBe(cookie.signal);
      expect(fetchMock.mock.calls[1][1].signal).toBe(cookie.signal);
      expect(fetchMock.mock.calls[2][1].signal).toBe(bearer.signal);
      expect(fetchMock.mock.calls[2][1].headers.Authorization).toBe('Bearer fixture=');
    } finally {
      timeout.mockRestore();
    }
  });

});
