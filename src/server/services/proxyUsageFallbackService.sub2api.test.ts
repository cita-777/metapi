import { deferNextFetch, fetchMock } from '../test-fixtures/undiciMock.js';
import { mergeProxyUsage, parseProxyUsage } from './proxyUsageParser.js';
import { resolveProxyLogBilling } from './proxyBilling.js';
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
      upstreamUsagePresent: false,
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
      upstreamUsagePresent: false,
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

describe('Sub2API 账单归属', () => {
  const end = Date.parse('2026-05-24T13:55:27Z');
  const usage = { promptTokens: 215101, completionTokens: 466, totalTokens: 215567 };
  const missing = { promptTokens: 0, completionTokens: 0, totalTokens: 0 };
  const row = {
    model: 'gpt-5.4', created_at: end - 4000, duration_ms: 14764, api_key: { key: 'fixture', name: 'route' },
    input_tokens: 1213, output_tokens: 466, cache_read_tokens: 213888, cache_creation_tokens: 0,
    actual_cost: 0.001904835, rate_multiplier: 0.03,
  };
  let serial = 0;
  function request(upstreamUsagePresent = true) {
    return {
      site: { url: `https://usage-${serial}.example.test`, platform: 'sub2api' },
      account: { accessToken: 'fixture' }, tokenValue: 'fixture', tokenName: 'route',
      requestStartedAtMs: end - 64_000, requestEndedAtMs: end, localLatencyMs: 64_000,
      modelName: row.model, upstreamUsagePresent, usage: upstreamUsagePresent ? usage : missing,
    };
  }
  function page(...changes: Record<string, unknown>[]) {
    const items = changes.map((patch, i) => ({ id: i + 1, ...row, ...patch }));
    return Response.json({ code: 0, data: { items } });
  }
  function respond(...changes: Record<string, unknown>[]) {
    fetchMock.mockImplementation(async () => page(...changes));
  }
  beforeEach(() => {
    serial++;
    fetchMock.mockReset();
  });

  it.each([
    ['OpenAI 显式零读取', { input_tokens: 100, input_tokens_details: { cached_tokens: 0 } }, false],
    ['OpenAI 读写都缺失', { input_tokens: 100 }, true],
    ['OpenAI 仅读取', { input_tokens: 100, input_tokens_details: { cached_tokens: 80 } }, true],
    ['OpenAI 显式零写入', { input_tokens: 100, input_tokens_details: { cached_tokens: 80, cache_creation_tokens: 0 } }, false],
    ['Anthropic 仅读取', { input_tokens: 10, cache_read_input_tokens: 80 }, true],
    ['Anthropic 仅写入', { input_tokens: 10, cache_creation_input_tokens: 10 }, true],
    ['Anthropic 显式零读取', { input_tokens: 10, cache_read_input_tokens: 0 }, false],
    ['Anthropic 分时写入为零', { input_tokens: 10, cache_creation: { ephemeral_5m_input_tokens: 0 } }, false],
  ] as const)('%s 时读写缓存独立匹配', async (_label, input, expected) => {
    respond({ input_tokens: 10, cache_read_tokens: 80, cache_creation_tokens: 10, output_tokens: 5 });
    const parsed = parseProxyUsage({ usage: { ...input, output_tokens: 5 } });
    expect((await resolveProxyUsageWithSelfLogFallback({ ...request(), usage: parsed })).recoveredFromSelfLog).toBe(expected);
  });

  it('OpenAI 后续帧缺失缓存时保留早先的零读取，排除另一个同用量请求', async () => {
    respond(
      { input_tokens: 10, cache_read_tokens: 90, output_tokens: 5, actual_cost: 2 },
      { input_tokens: 100, cache_read_tokens: 0, output_tokens: 5, actual_cost: 1 },
    );
    const first = parseProxyUsage({ usage: { input_tokens: 100, input_tokens_details: { cached_tokens: 0 } } });
    const parsed = mergeProxyUsage(first, parseProxyUsage({ usage: { output_tokens: 5 } }));
    expect((await resolveProxyUsageWithSelfLogFallback({ ...request(), usage: parsed })).estimatedCostFromQuota).toBe(1);
  });

  it('仅带缓存的 Anthropic 帧参与账单匹配，不改变其他平台使用的计费数值', async () => {
    const parsed = mergeProxyUsage(
      parseProxyUsage({ usage: { cache_read_input_tokens: 90 } }),
      parseProxyUsage({ usage: { input_tokens: 100, output_tokens: 5 } }),
    );
    expect(parsed).toMatchObject({
      promptTokens: 100, completionTokens: 5, cacheReadTokens: 0, cacheCreationTokens: 0, promptTokensIncludeCache: null,
    });
    respond(
      { input_tokens: 10, cache_read_tokens: 90, output_tokens: 5, actual_cost: 2 },
      { input_tokens: 100, cache_read_tokens: 80, output_tokens: 5, actual_cost: 3 },
      { input_tokens: 100, cache_read_tokens: 90, output_tokens: 5, actual_cost: 1 },
    );
    expect((await resolveProxyUsageWithSelfLogFallback({ ...request(), usage: parsed })).estimatedCostFromQuota).toBe(1);
  });

  it.each([
    [0, 0], [undefined, 2],
  ])('输入费用为 %s 时独立保留输出与缓存价格', async (input_cost, expectedInput) => {
    const million = 1_000_000;
    respond({
      input_tokens: million, output_tokens: million, cache_read_tokens: million, cache_creation_tokens: million,
      input_cost, output_cost: 1, cache_read_cost: 0.25, cache_creation_cost: 0.5, rate_multiplier: 1, actual_cost: 1.75,
    });
    const parsedUsage = parseProxyUsage({ usage: { input_tokens: 3 * million, output_tokens: million } });
    const input = request();
    const resolvedUsage = await resolveProxyUsageWithSelfLogFallback({ ...input, usage: parsedUsage });
    const bill = await resolveProxyLogBilling({
      site: { ...input.site, id: serial }, account: { id: serial, extraConfig: null }, modelName: input.modelName, parsedUsage, resolvedUsage,
    });
    expect(bill.estimatedCost).toBe(1.75);
    expect(bill.billingDetails?.breakdown).toEqual({
      inputPerMillion: expectedInput, inputCost: expectedInput, outputPerMillion: 1, outputCost: 1,
      cacheReadPerMillion: 0.25, cacheReadCost: 0.25, cacheCreationPerMillion: 0.5, cacheCreationCost: 0.5, totalCost: 1.75,
    });
    expect(Object.values(bill.billingDetails!.pricing).every(Number.isFinite)).toBe(true);
  });

  it('输入含读写缓存时按总输入和输出匹配，允许上游比本地短很多', async () => {
    respond({ cache_read_tokens: 213800, cache_creation_tokens: 88, cache_creation_5m_tokens: 88 });
    const result = await resolveProxyUsageWithSelfLogFallback(request());
    expect(result).toMatchObject({
      ...usage, usageSource: 'self-log', estimatedCostFromQuota: row.actual_cost,
      selfLogBillingMeta: { cacheReadTokens: 213800, cacheCreationTokens: 88, groupRatio: 0.03, promptTokensIncludeCache: true },
    });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('输入不含缓存时保持协议原口径，且缓存读写数参与消歧', async () => {
    respond({ input_tokens: 1213, cache_read_tokens: 100, cache_creation_tokens: 1, actual_cost: 1 },
      { cache_read_tokens: 100, cache_creation_tokens: 2 });
    const parsed = {
      promptTokens: 1213, completionTokens: 466, totalTokens: 1679,
      cacheReadTokens: 100, cacheCreationTokens: 2, promptTokensIncludeCache: false,
    };
    expect(await resolveProxyUsageWithSelfLogFallback({ ...request(), usage: parsed })).toMatchObject({
      promptTokens: 1213, totalTokens: 1679, estimatedCostFromQuota: row.actual_cost,
      selfLogBillingMeta: { cacheReadTokens: 100, cacheCreationTokens: 2, promptTokensIncludeCache: false },
    });
  });

  it.each([
    { input_tokens: 1214 }, { output_tokens: 465 }, { created_at: end - 100_000 }, { created_at: end + 100_000 },
    { api_key: { key: 'different', name: 'route' } }, { api_key: { name: 'different' } }, { model: 'other' },
  ])('用量、令牌、模型或时间不符时不回填 %j', async (patch) => {
    respond({ duration_ms: 64_000, ...patch });
    expect(await resolveProxyUsageWithSelfLogFallback(request())).toMatchObject({
      ...usage, recoveredFromSelfLog: false, usageSource: 'upstream',
    });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('缺少用量时允许较短上游耗时，排除超长、过早以及过晚记录', async () => {
    respond({ duration_ms: 84_000, actual_cost: 1 }, { created_at: end - 20_000, actual_cost: 2 },
      { created_at: end + 20_000, actual_cost: 3 }, {});
    expect(await resolveProxyUsageWithSelfLogFallback(request(false))).toMatchObject({
      ...usage, usageSource: 'self-log', estimatedCostFromQuota: row.actual_cost,
    });
  });

  it('缺少用量时，即使金额相同也不能混用不同用量的候选', async () => {
    respond({}, { output_tokens: 465 });
    expect(await resolveProxyUsageWithSelfLogFallback(request(false)))
      .toMatchObject({ recoveredFromSelfLog: false, usageSource: 'unknown' });
  });

  it.each([{ api_key: null }, { duration_ms: null }, { input_tokens: null }, { output_tokens: null }])(
    '缺少用量时不靠不完整的账单推断费用 %j', async (patch) => {
      respond(patch);
      expect((await resolveProxyUsageWithSelfLogFallback(request(false))).recoveredFromSelfLog).toBe(false);
    },
  );

  it('显式含缓存的输入不能按不含缓存的值匹配', async () => {
    respond({ input_tokens: usage.promptTokens });
    const parsed = { ...usage, promptTokensIncludeCache: true };
    expect((await resolveProxyUsageWithSelfLogFallback({ ...request(), usage: parsed })).recoveredFromSelfLog).toBe(false);
  });

  it('分离缓存口径中显式的零缓存不能匹配非零缓存', async () => {
    respond({});
    const parsed = {
      promptTokens: 1213, completionTokens: 466, totalTokens: 1679,
      cacheReadTokens: 0, cacheCreationTokens: 0, promptTokensIncludeCache: false,
    };
    expect((await resolveProxyUsageWithSelfLogFallback({ ...request(), usage: parsed })).recoveredFromSelfLog).toBe(false);
  });

  it('New API 沿用原来的双向耗时限制', async () => {
    respond({ model_name: row.model, prompt_tokens: 23, completion_tokens: 1, quota: 500, request_time: 14764 });
    const input = { ...request(false), site: { ...request().site, platform: 'new-api' } };
    expect((await resolveProxyUsageWithSelfLogFallback(input)).recoveredFromSelfLog).toBe(false);
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('显式零用量不匹配非零记录', async () => {
    respond({ duration_ms: 64_000 });
    expect(await resolveProxyUsageWithSelfLogFallback({ ...request(), usage: missing, upstreamUsagePresent: true }))
      .toMatchObject({ ...missing, usageSource: 'upstream' });
  });

  it('并发同模型同令牌依输入输出匹配各自账单，不按耗时或列表顺序分配', async () => {
    respond({ duration_ms: 64000, output_tokens: 467, actual_cost: 2 }, {});
    const results = await Promise.all([request(), { ...request(), usage: { ...usage, completionTokens: 467, totalTokens: 215568 } }]
      .map(resolveProxyUsageWithSelfLogFallback));
    expect(results.map((result) => result.estimatedCostFromQuota)).toEqual([row.actual_cost, 2]);
  });

  it('有上游请求标识时区分同用量不同金额的并发请求', async () => {
    respond({ request_id: 'client:b', actual_cost: 2 }, { request_id: 'client:a' });
    const results = await Promise.all(['a', 'b'].map((clientRequestId) =>
      resolveProxyUsageWithSelfLogFallback({ ...request(), clientRequestId })));
    expect(results.map((result) => result.estimatedCostFromQuota)).toEqual([row.actual_cost, 2]);
  });

  it('无编号时仍能区分同一毫秒、相同耗时、用量不同的记录，且不重复回填', async () => {
    respond({ id: undefined }, { id: undefined, output_tokens: 467, actual_cost: 2 });
    const other = { ...request(), usage: { ...usage, completionTokens: 467, totalTokens: 215568 } };
    const results = await Promise.all([request(), other, request()].map(resolveProxyUsageWithSelfLogFallback));
    expect(results.map((item) => item.estimatedCostFromQuota)).toEqual([row.actual_cost, 2, null]);
  });

  it.each([true, false])('候选费用不同且无法区分时不回填（有用量 %s）', async (known) => {
    respond({ duration_ms: 64_000 }, { duration_ms: 63_999, actual_cost: 2 });
    const input = request(known);
    const results = await Promise.all([input, input].map(resolveProxyUsageWithSelfLogFallback));
    expect(results.map((item) => item.recoveredFromSelfLog)).toEqual([false, false]);
  });

  it.each([1, 2])('同费用同用量的 %i 条记录各至多使用一次', async (count) => {
    respond(...Array.from({ length: count }, () => ({ duration_ms: 64_000 })));
    const results = await Promise.all([request(), request()].map(resolveProxyUsageWithSelfLogFallback));
    expect(results.filter((result) => result.recoveredFromSelfLog)).toHaveLength(count);
    expect((await resolveProxyUsageWithSelfLogFallback(request())).recoveredFromSelfLog).toBe(false);
  });

  it.each([0, undefined, null, '', -1])('区分零费用和未提供有效实际费用 %j', async (actual_cost) => {
    respond({ actual_cost, total_cost: 1, duration_ms: 64_000 });
    const result = await resolveProxyUsageWithSelfLogFallback(request());
    if (actual_cost === 0) expect(result.estimatedCostFromQuota).toBe(0);
    else expect(result.estimatedCostFromQuota).toBeNull();
  });

  it('首个凭据返回空列表后继续查询，命中即止', async () => {
    fetchMock.mockResolvedValueOnce(page()).mockResolvedValueOnce(page({}));
    const result = await resolveProxyUsageWithSelfLogFallback({
      ...request(), account: { accessToken: 'panel', apiToken: 'other' },
    });
    expect(result.estimatedCostFromQuota).toBe(row.actual_cost);
    expect(fetchMock.mock.calls.map(([, init]) => init.headers.Authorization)).toEqual(['Bearer panel', 'Bearer fixture']);
  });

  it('流结束后优先补查返回非空列表的凭据', async () => {
    vi.useFakeTimers();
    try {
      fetchMock.mockResolvedValueOnce(page()).mockResolvedValueOnce(page({ output_tokens: 10 })).mockResolvedValueOnce(page({}));
      const pending = resolveProxyUsageWithSelfLogFallback({ ...request(), account: { accessToken: 'panel' }, streamEnded: true });
      await vi.advanceTimersByTimeAsync(150);
      expect((await pending).estimatedCostFromQuota).toBe(row.actual_cost);
      expect(fetchMock.mock.calls.map(([, init]) => init.headers.Authorization)).toEqual([
        'Bearer panel', 'Bearer fixture', 'Bearer fixture',
      ]);
    } finally {
      vi.useRealTimers();
    }
  });

  it('首轮全空时仅等一次，补查可覆盖最后一个凭据', async () => {
    vi.useFakeTimers();
    try {
      fetchMock.mockImplementation(async () => fetchMock.mock.calls.length === 6 ? page({}) : page());
      const pending = resolveProxyUsageWithSelfLogFallback({
        ...request(), account: { accessToken: 'panel', apiToken: 'other' }, streamEnded: true,
      });
      await vi.advanceTimersByTimeAsync(149);
      expect(fetchMock).toHaveBeenCalledTimes(3);
      await vi.advanceTimersByTimeAsync(1);
      expect((await pending).estimatedCostFromQuota).toBe(row.actual_cost);
      const credentials = ['Bearer panel', 'Bearer fixture', 'Bearer other'];
      expect(fetchMock.mock.calls.map(([, init]) => init.headers.Authorization)).toEqual([...credentials, ...credentials]);
    } finally {
      vi.useRealTimers();
    }
  });

  it('有用量时不占用缺费记录，费用补齐后并发请求至多采用一次', async () => {
    fetchMock.mockResolvedValueOnce(page({ actual_cost: undefined }));
    respond({});
    const first = await resolveProxyUsageWithSelfLogFallback(request());
    expect(first).toMatchObject({ recoveredFromSelfLog: false, usageSource: 'upstream' });
    const results = await Promise.all([request(), request()].map(resolveProxyUsageWithSelfLogFallback));
    expect(results.filter((result) => result.estimatedCostFromQuota === row.actual_cost)).toHaveLength(1);
  });

  it.each([0, row.actual_cost])('同一条记录补齐实际费用 %s 后可回填，并发补查只采用一次', async (actual_cost) => {
    vi.useFakeTimers();
    try {
      fetchMock.mockResolvedValueOnce(page({ actual_cost: undefined })).mockResolvedValueOnce(page({ actual_cost: undefined }));
      respond({ actual_cost });
      const input = { ...request(), streamEnded: true };
      const pending = Promise.all([input, input].map(resolveProxyUsageWithSelfLogFallback));
      await vi.advanceTimersByTimeAsync(150);
      const results = await pending;
      expect(results.filter((result) => result.estimatedCostFromQuota === actual_cost)).toHaveLength(1);
      expect(results.filter((result) => !result.recoveredFromSelfLog)).toHaveLength(1);
      expect(fetchMock).toHaveBeenCalledTimes(4);
    } finally {
      vi.useRealTimers();
    }
  });

  it('另一条记录有费用不能解除原记录的歧义', async () => {
    vi.useFakeTimers();
    try {
      fetchMock.mockResolvedValueOnce(page({ id: 1, actual_cost: undefined })).mockResolvedValueOnce(page({ id: 2 }));
      const pending = resolveProxyUsageWithSelfLogFallback({ ...request(), streamEnded: true });
      await vi.advanceTimersByTimeAsync(150);
      expect((await pending).recoveredFromSelfLog).toBe(false);
      expect(fetchMock).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it('上游未报用量且补查后仍缺费用时，采用账单用量并占用记录', async () => {
    vi.useFakeTimers();
    try {
      respond({ actual_cost: undefined });
      const input = request(false);
      const pending = resolveProxyUsageWithSelfLogFallback({ ...input, streamEnded: true });
      await vi.advanceTimersByTimeAsync(150);
      expect(await pending).toMatchObject({ ...usage, usageSource: 'self-log', estimatedCostFromQuota: null });
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect((await resolveProxyUsageWithSelfLogFallback(input)).recoveredFromSelfLog).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it('流结束后只补查一次有效但尚无匹配的列表，共用时限', async () => {
    vi.useFakeTimers();
    try {
      respond({ output_tokens: 300 });
      const pending = resolveProxyUsageWithSelfLogFallback({ ...request(), streamEnded: true });
      await vi.advanceTimersByTimeAsync(1000);
      expect(await pending).toMatchObject({ ...usage, recoveredFromSelfLog: false });
      expect(fetchMock).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    [false, 0, 1000], [true, 0, 1150], [true, 7600, 400],
  ] as const)('空列表后的凭据回退共用剩余预算（流已结束 %s，首查 %i ms，剩余 %i ms）', async (streamEnded, elapsed, remaining) => {
    vi.useFakeTimers();
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const first = deferNextFetch();
      fetchMock.mockImplementation((_url, { signal }) => new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      }));
      const pending = resolveProxyUsageWithSelfLogFallback({
        ...request(), account: { accessToken: 'panel', apiToken: 'other' }, streamEnded,
      });
      await first.started;
      await vi.advanceTimersByTimeAsync(elapsed);
      first.respond(page());
      await vi.advanceTimersByTimeAsync(remaining - 1);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(fetchMock.mock.calls[1][1].headers.Authorization).toBe('Bearer fixture');
      expect(fetchMock.mock.calls[1][1].signal.aborted).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      expect(fetchMock.mock.calls[1][1].signal.aborted).toBe(true);
      expect((await pending).recoveredFromSelfLog).toBe(false);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      warn.mockRestore();
      vi.useRealTimers();
    }
  });

  it('补查超时后不切换凭据或继续查询', async () => {
    vi.useFakeTimers();
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      fetchMock.mockResolvedValueOnce(page({ output_tokens: 300 }));
      fetchMock.mockImplementation((_url, { signal }) => new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      }));
      const pending = resolveProxyUsageWithSelfLogFallback({
        ...request(), account: { accessToken: 'panel', apiToken: 'other' }, streamEnded: true,
      });
      await vi.advanceTimersByTimeAsync(1150);
      expect(await pending).toMatchObject({ ...usage, recoveredFromSelfLog: false });
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      warn.mockRestore();
      vi.useRealTimers();
    }
  });
});
