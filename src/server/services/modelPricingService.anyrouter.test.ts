import { beforeEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';

const { fetchMock, withSiteProxyRequestInitMock } = vi.hoisted(() => ({
  fetchMock: vi.fn(),
  withSiteProxyRequestInitMock: vi.fn(),
}));

const ANYROUTER_CHALLENGE_HTML = readFileSync(
  new URL('./platforms/__fixtures__/anyrouter-challenge.html', import.meta.url),
  'utf8',
);
const ANYROUTER_CHALLENGE_ACW = '699dbedad126579b6bc0ebb91eaae8d7af3548b5';

vi.mock('undici', () => ({
  fetch: (...args: unknown[]) => fetchMock(...args),
}));

vi.mock('./siteProxy.js', () => ({
  withSiteProxyRequestInit: (...args: unknown[]) => withSiteProxyRequestInitMock(...args),
}));

import { fetchModelPricingCatalog } from './modelPricingService.js';

describe('modelPricingService anyrouter pricing', () => {
  beforeEach(() => {
    fetchMock.mockReset();
    withSiteProxyRequestInitMock.mockReset();
    withSiteProxyRequestInitMock.mockImplementation(async (_url: string, init: Record<string, unknown>) => init);
  });

  it('reuses anyrouter shield challenge flow when fetching pricing', async () => {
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
        id: 902,
        url: 'https://anyrouter.example.com',
        platform: 'anyrouter',
      },
      account: {
        id: 77,
        accessToken: 'challenge-seed',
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
    expect(fetchMock.mock.calls[1][1]?.headers?.Cookie || '').toContain('session=challenge-seed');
    expect(fetchMock.mock.calls[1][1]?.headers?.Cookie || '').toContain('cdn_sec_tc=challenge-seed');
    expect(fetchMock.mock.calls[1][1]?.headers?.Cookie || '').toContain(`acw_sc__v2=${ANYROUTER_CHALLENGE_ACW}`);
  });
  it('continues pricing lookup after a cookie candidate hits an ESA challenge', async () => {
    fetchMock.mockImplementation(async (_url: string, init: { headers?: Record<string, string> }) => {
      const headers = init?.headers || {};
      if (headers.Cookie === 'token=session=fixture' && !headers.Authorization) {
        return new Response(JSON.stringify({ data: [{ model_name: 'fixture-model', quota_type: 0, model_ratio: 1, completion_ratio: 1, enable_groups: ['default'] }], group_ratio: { default: 1 } }), { headers: { 'content-type': 'application/json' } });
      }
      return new Response('<html><meta name="aliyun_waf_aa" content="fixture"></html>', { status: 403, headers: { 'content-type': 'text/html' } });
    });
    const result = await fetchModelPricingCatalog({ site: { id: 99002, url: 'https://pricing-esa.example.test', platform: 'anyrouter' }, account: { id: 1, accessToken: 'session=fixture' }, modelName: 'fixture-model' });
    expect(result).not.toBeNull();
    expect(fetchMock.mock.calls.some(([, init]) => init?.headers?.Cookie === 'token=session=fixture')).toBe(true);
    expect(fetchMock.mock.calls.every(([, init]) => !!init?.headers?.Cookie && !init?.headers?.Authorization)).toBe(true);
  });

});
