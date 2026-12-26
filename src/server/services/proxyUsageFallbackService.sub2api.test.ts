import { fetchMock } from '../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { readFileSync } from 'node:fs';

vi.mock('./siteProxy.js', () => ({
  withExplicitProxyRequestInit: (_proxyUrl: string | null | undefined, init: RequestInit) => init,
  withSiteRecordProxyRequestInit: (_site: unknown, init: RequestInit) => init,
}));

import {
  resolveProxyUsageWithSelfLogFallback,
  shouldLookupSelfLog,
} from './proxyUsageFallbackService.js';

describe('proxyUsageFallbackService sub2api', () => {
  beforeEach(() => {
    fetchMock.mockReset();
  });

  it('always enables usage lookup for sub2api to recover exact billing cost', () => {
    expect(shouldLookupSelfLog('sub2api', {
      promptTokens: 70354,
      completionTokens: 1148,
      totalTokens: 71502,
    })).toBe(true);
  });

  it('recovers exact cost from sub2api /api/v1/usage and matches by api key value', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      code: 0,
      message: 'success',
      data: {
        items: [
          {
            id: 1001,
            model: 'gpt-5.4',
            input_tokens: 512,
            output_tokens: 32,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            total_cost: 0.001088,
            actual_cost: 0.001088,
            duration_ms: 23000,
            created_at: '2026-03-07T06:12:30.000Z',
            api_key: {
              id: 91,
              key: 'sk-wrong',
              name: 'wrong-key',
            },
          },
          {
            id: 1002,
            model: 'gpt-5.4',
            input_tokens: 70354,
            output_tokens: 1148,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            total_cost: 0.143004,
            actual_cost: 0.143004,
            duration_ms: 23000,
            created_at: '2026-03-07T06:12:29.000Z',
            api_key: {
              id: 92,
              key: 'sk-route',
              name: 'upstream-key-name',
            },
          },
        ],
        total: 2,
        page: 1,
        page_size: 20,
        pages: 1,
      },
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const result = await resolveProxyUsageWithSelfLogFallback({
      site: {
        url: 'https://sub2api.example.com',
        platform: 'sub2api',
      },
      account: {
        accessToken: 'jwt-access-token',
        apiToken: 'sk-account-level',
      },
      tokenValue: 'sk-route',
      tokenName: 'local-token-name',
      modelName: 'gpt-5.4',
      requestStartedAtMs: Date.parse('2026-03-07T06:12:07.000Z'),
      requestEndedAtMs: Date.parse('2026-03-07T06:12:30.000Z'),
      localLatencyMs: 23000,
      usage: {
        promptTokens: 0,
        completionTokens: 0,
        totalTokens: 0,
      },
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]?.[0] || '')).toContain('/api/v1/usage?');
    expect(String(fetchMock.mock.calls[0]?.[0] || '')).toContain('model=gpt-5.4');
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'GET',
      headers: {
        Authorization: 'Bearer jwt-access-token',
      },
    });
    expect(result).toMatchObject({
      promptTokens: 70354,
      completionTokens: 1148,
      totalTokens: 71502,
      recoveredFromSelfLog: true,
      estimatedCostFromQuota: 0.143004,
    });
  });

  it('treats explicit zero upstream usage as upstream instead of unknown', async () => {
    const result = await resolveProxyUsageWithSelfLogFallback({
      site: {
        url: 'https://newapi.example.com',
        platform: 'new-api',
      },
      account: {
        accessToken: 'jwt-access-token',
      },
      modelName: 'gpt-5.4',
      requestStartedAtMs: Date.parse('2026-03-07T06:12:07.000Z'),
      requestEndedAtMs: Date.parse('2026-03-07T06:12:30.000Z'),
      localLatencyMs: 23000,
      upstreamUsagePresent: true,
      usage: {
        promptTokens: 0,
        completionTokens: 0,
        totalTokens: 0,
      },
    });

    expect(result).toMatchObject({
      promptTokens: 0,
      completionTokens: 0,
      totalTokens: 0,
      recoveredFromSelfLog: false,
      usageSource: 'upstream',
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it('continues cookie candidates and Bearer fallback after ESA challenges', async () => {
    const now = Date.now();
    fetchMock.mockImplementation(async (_url, init) => init.headers.Cookie
      ? new Response('<html><meta name="aliyun_waf_aa" content="fixture"></html>', { status: 403 })
      : usageReply(now));
    expect((await readUsage(now, 'anyrouter', 'session=fixture')).recoveredFromSelfLog).toBe(true);
    expect(fetchMock.mock.calls.map(([, init]) => init.headers.Cookie)).toEqual([
      'session=fixture', 'session=session=fixture', 'token=session=fixture', undefined,
    ]);
    expect(fetchMock.mock.calls.at(-1)?.[1].headers.Authorization).toBe('Bearer session=fixture');
  });

  function usageReply(now: number, groupRatio = 1) {
    return Response.json({ data: { items: [{
      model_name: 'fixture-model', created_at: Math.floor(now / 1000), prompt_tokens: 3, completion_tokens: 1, quota: 4,
      other: { group_ratio: groupRatio },
    }] } });
  }

  function readUsage(now: number, platform: string, accessToken: string) {
    return resolveProxyUsageWithSelfLogFallback({
      site: { url: 'https://usage.example.test', platform }, account: { accessToken, platformUserId: 42 },
      modelName: 'fixture-model', requestStartedAtMs: now - 100, requestEndedAtMs: now, localLatencyMs: 100,
      usage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
    });
  }

  it.each([
    ['anyrouter', 's'.repeat(80), true],
    ['new-api', 's'.repeat(80), true],
    ['anyrouter', 't'.repeat(32), false],
    ['new-api', 't'.repeat(32), false],
    ['anyrouter', `nap_${'T'.repeat(43)}`, false],
    ['new-api', `nap_${'T'.repeat(43)}`, false],
  ] as const)('%s 自助日志读取只发一次请求并保留账号分组倍率（%#）', async (platform, token, cookieFirst) => {
    const now = Date.now();
    fetchMock.mockImplementation(async (_url, { headers }) => usageReply(now, headers.Cookie === 'session=' + token ? 0.5 : 2));
    const usage = await readUsage(now, platform, token);
    expect(usage.selfLogBillingMeta?.groupRatio).toBe(cookieFirst ? 0.5 : 2);
    expect(fetchMock).toHaveBeenCalledOnce();
    const [url, init] = fetchMock.mock.calls[0];
    expect(new URL(url).pathname).toBe('/api/log/self');
    expect(init.headers['New-Api-User']).toBe('42');
    expect(init.headers.Cookie).toBe(cookieFirst ? 'session=' + token : undefined);
    expect(init.headers.Authorization === (cookieFirst ? undefined : `Bearer ${token}`)).toBe(true);
  });

  it.each(['new-api', 'anyrouter'])('%s 用量查询只对已知验证页重试，保留用户头与原分页参数', async (platform) => {
    const now = Date.now();
    const token = `nap_${'T'.repeat(43)}`;
    const challenge = readFileSync(new URL('./platforms/__fixtures__/anyrouter-challenge.html', import.meta.url), 'utf8');
    fetchMock.mockResolvedValueOnce(new Response(challenge, {
      headers: { 'content-type': 'text/html', 'set-cookie': 'cdn_sec_tc=fixture' },
    })).mockResolvedValueOnce(usageReply(now));
    expect((await readUsage(now, platform, token)).recoveredFromSelfLog).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    for (const [url, init] of fetchMock.mock.calls) {
      expect(new URL(url).pathname).toBe('/api/log/self');
      expect(new URL(url).searchParams.get('page_size')).toBe('20');
      expect(new URL(url).searchParams.get('size')).toBe('20');
      expect(init.method).toBe('GET');
      expect(init.headers['New-Api-User']).toBe('42');
      expect(init.headers.Authorization === `Bearer ${token}`).toBe(true);
    }
    expect(fetchMock.mock.calls[0][1].headers.Cookie).toBeUndefined();
    expect(fetchMock.mock.calls[1][1].headers.Cookie).toContain('cdn_sec_tc=fixture');
    expect(fetchMock.mock.calls[1][1].headers.Cookie).not.toContain('session=');
    fetchMock.mockReset().mockResolvedValueOnce(usageReply(now));
    expect((await readUsage(now, platform, 'ordinary')).recoveredFromSelfLog).toBe(true);
    expect(fetchMock).toHaveBeenCalledOnce();
  });
});
