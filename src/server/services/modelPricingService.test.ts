import '../test-fixtures/isolatedDb.js';
import { deferNextFetch, fetchMock } from '../test-fixtures/undiciMock.js';
import { createLogicalRequestLifecycle, runWithLogicalRequest } from '../proxy-core/logicalRequestLifecycle.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveUpstreamEndpointCandidates } from './upstreamEndpointDerivation.js';
import {
  buildProxyBillingDetails,
  calculateModelUsageBreakdown,
  calculateModelUsageCost,
  estimateProxyCost,
  fallbackTokenCost,
  fetchModelPricingCatalog,
  getCachedModelEndpointTypes,
  getCachedModelPricingCatalog,
  getCachedModelRoutingReferenceCost,
  refreshModelPricingCatalog,
  type PricingModel,
} from './modelPricingService.js';

describe('共享定价目录', () => {
  let id = 0;
  const modelName = 'vendor/text';
  function request(platform: string) {
    id++;
    return {
      site: { id, url: 'https://example.org', platform },
      account: { id, apiToken: 'example-model', extraConfig: JSON.stringify({ proxyUrl: 'http://127.0.0.1:8080' }) },
      modelName, promptTokens: 1_000_000,
    };
  }
  const catalog = () => Response.json({ data: [{
    id: modelName, architecture: { modality: 'text->text' }, pricing: { prompt: '0.000004', completion: '0.000008' },
    model_name: modelName, model_ratio: 2,
  }] });

  beforeEach(() => { fetchMock.mockReset(); });

  const endpoints = (name: string, model = modelName, ratio = 2) => Response.json({ data: [{
    model_name: model, model_ratio: ratio, supported_endpoint_types: [name],
  }] });

  it.each([
    ['站点地址', { url: 'http://127.0.0.1/other' }, {}],
    ['平台', { platform: 'claude' }, {}],
    ['身份代次', {}, { identityRevision: 2 }],
    ['访问令牌', {}, { accessToken: 'second' }],
    ['默认 Key', {}, { apiToken: 'second' }],
    ['上游用户', {}, { extraConfig: '{"platformUserId":7}' }],
    ['连接代理', {}, { extraConfig: '{"proxyUrl":"http://127.0.0.1:8080"}' }],
    ['使用系统代理的选择', {}, { extraConfig: '{"useSystemProxy":true}' }],
  ] as const)('更换%s后重新取价，目录、端点声明和参考价同步变化', async (_, site, account) => {
    const input = request('openai');
    const first = { ...input, account: { ...input.account, identityRevision: 1, extraConfig: null } };
    const next = { ...input, site: { ...input.site }, account: { ...first.account } };
    fetchMock.mockResolvedValueOnce(endpoints('messages')).mockResolvedValueOnce(endpoints('chat', modelName, 3));
    expect(await resolveUpstreamEndpointCandidates(first, modelName, 'openai')).toEqual(['messages', 'responses', 'chat']);
    expect(getCachedModelEndpointTypes(first)).toEqual(['messages']);
    expect(getCachedModelEndpointTypes(next)).toEqual(['messages']);
    Object.assign(next.site, site);
    Object.assign(next.account, account);
    expect(getCachedModelPricingCatalog(next)).toBeNull();
    expect(getCachedModelRoutingReferenceCost(next)).toBeNull();
    expect(getCachedModelEndpointTypes(next)).toBeUndefined();
    expect(await estimateProxyCost(next)).toBe(6);
    expect(getCachedModelRoutingReferenceCost(next)).toBe(6);
    expect(getCachedModelEndpointTypes(next)).toEqual(['chat']);
    expect(getCachedModelRoutingReferenceCost(first)).toBe(4);
    expect(await estimateProxyCost(first)).toBe(4);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('仅改名称、备注、启停、余额和签到记录或使用等价站点地址与平台时不重新取价', async () => {
    const input = request('claude');
    const account = { ...input.account, identityRevision: 1, extraConfig: null };
    fetchMock.mockResolvedValueOnce(catalog());
    expect(await estimateProxyCost({ ...input, account })).toBe(4);
    const edited = {
      ...input, site: { ...input.site, platform: 'anthropic', url: input.site.url + '///' },
      account: { ...account, username: 'renamed', status: 'disabled', balance: 10, lastCheckinAt: new Date().toISOString(),
        extraConfig: JSON.stringify({ note: 'note', displayName: 'alias' }) },
    };
    expect(await estimateProxyCost(edited)).toBe(4);
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('旧失败不挡新凭据，连续换两次 Key 后各自使用自己的价格或无价回退', async () => {
    const input = request('openai');
    const second = { ...input, account: { ...input.account, apiToken: 'second' } };
    const third = { ...input, account: { ...input.account, apiToken: 'third' } };
    fetchMock.mockResolvedValueOnce(Response.json({})).mockResolvedValueOnce(Response.json({}))
      .mockResolvedValueOnce(catalog()).mockResolvedValueOnce(endpoints('chat', modelName, 3));
    expect(await fetchModelPricingCatalog(input)).toBeNull();
    expect(await estimateProxyCost(second)).toBe(4);
    expect(await estimateProxyCost(third)).toBe(6);
    expect(await estimateProxyCost(input)).toBe(fallbackTokenCost(input.promptTokens));
    expect(await buildProxyBillingDetails(input)).toBeNull();
    expect(getCachedModelRoutingReferenceCost(second)).toBe(4);
    expect(getCachedModelRoutingReferenceCost(third)).toBe(6);
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it.each(['同名模型', '其他模型', '空目录'])('旧身份的%s晚到，端点推导与通道统计仍使用新身份的声明', async (stale) => {
    const input = request('openai');
    const first = { ...input, account: { ...input.account, identityRevision: 1 } };
    const next = { ...input, account: { ...input.account, identityRevision: 2, apiToken: 'second' } };
    const slow = deferNextFetch();
    fetchMock.mockResolvedValueOnce(endpoints('messages'));
    const pending = refreshModelPricingCatalog(first);
    await slow.started;
    try {
      expect(getCachedModelEndpointTypes(next)).toBeUndefined();
      await refreshModelPricingCatalog(next);
      expect(getCachedModelEndpointTypes(next)).toEqual(['messages']);
    } finally {
      if (stale === '空目录') {
        fetchMock.mockResolvedValueOnce(Response.json({ data: [] })); // 公开目录也为空
        slow.respond(Response.json({ data: [] }));
      } else {
        slow.respond(endpoints('responses', stale === '同名模型' ? modelName : 'vendor/other', 3));
      }
      await pending;
    }
    expect(getCachedModelEndpointTypes(next)).toEqual(['messages']);
    expect(getCachedModelPricingCatalog(next)?.models[0]).toMatchObject({ modelName, supportedEndpointTypes: ['messages'] });
    expect(getCachedModelRoutingReferenceCost(next)).toBe(4);
    expect(await estimateProxyCost(next)).toBe(4);
    expect(await estimateProxyCost(first)).toBe(stale === '同名模型' ? 6 : fallbackTokenCost(input.promptTokens));
    expect(getCachedModelEndpointTypes(first)).toEqual(stale === '同名模型' ? ['responses'] : undefined);
    expect(await resolveUpstreamEndpointCandidates(next, modelName, 'openai')).toEqual(['messages', 'responses', 'chat']);
    expect(fetchMock).toHaveBeenCalledTimes(stale === '空目录' ? 3 : 2);
  });

  it.each(['openai', 'openrouter'])('%s 同凭据只查一次，新凭据不等旧查询，旧失败不让新凭据冷却', async (platform) => {
    const input = request(platform);
    const next = { ...input, account: { ...input.account, accessToken: 'second' } };
    const slow = deferNextFetch();
    fetchMock.mockImplementation(async () => catalog());
    const old = estimateProxyCost(input);
    await slow.started;
    const fresh = Promise.all([estimateProxyCost(next), buildProxyBillingDetails(next)]);
    try {
      await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
      const [cost, details] = await fresh;
      expect([cost, details?.breakdown.totalCost]).toEqual([4, 4]);
    } finally {
      if (platform === 'openai') fetchMock.mockResolvedValueOnce(Response.json({})); // 公开目录也为空
      slow.respond(Response.json({}));
      await Promise.all([old, fresh]);
    }
    expect(await estimateProxyCost(next)).toBe(4);
    expect(getCachedModelRoutingReferenceCost(next)).toBe(platform === 'openai' ? 4 : 6);
    expect(await refreshModelPricingCatalog(next)).not.toBeNull();
  });

  it('等待同一 Key 的取价失败期间原地换 Key，旧请求不会拿新 Key 补查', async () => {
    const input = request('openrouter');
    const slow = deferNextFetch();
    const first = estimateProxyCost(input);
    await slow.started;
    const waiter = estimateProxyCost(input);
    input.account.apiToken = 'second';
    fetchMock.mockResolvedValueOnce(catalog());
    slow.respond(Response.json({}));
    expect(await Promise.all([first, waiter])).toEqual([2, 2]);
    expect(await estimateProxyCost(input)).toBe(4);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('写入时清理已过期的旧凭据目录', async () => {
    vi.useFakeTimers();
    try {
      const now = Date.now();
      const input = request('openai');
      fetchMock.mockImplementation(async () => catalog());
      await fetchModelPricingCatalog(input);
      vi.advanceTimersByTime(600_000);
      await fetchModelPricingCatalog(request('openai'));
      vi.setSystemTime(now); // 即使时钟回拨，已清理的目录也不会再次命中
      expect(getCachedModelPricingCatalog(input)).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('模型名仅大小写不同时，统计优先精确匹配，端点推导保留目录排序后的首项', async () => {
    const input = request('openai');
    const [first, second] = [modelName, modelName.toUpperCase()].sort((a, b) => a.localeCompare(b));
    const current = { ...input, account: { ...input.account, identityRevision: 1 }, modelName: second };
    fetchMock.mockResolvedValueOnce(Response.json({ data: [
      { model_name: second, supported_endpoint_types: ['chat'] },
      { model_name: first, supported_endpoint_types: ['messages'] },
    ] }));
    expect(await resolveUpstreamEndpointCandidates(current, second, 'openai')).toEqual(['messages', 'responses', 'chat']);
    expect(getCachedModelEndpointTypes(current)).toEqual(['chat']);
    // 同协议不可用时，优先模式的回退顺序也沿用缓存目录的排序，不能再次查询。
    expect(await resolveUpstreamEndpointCandidates(current, second, 'responses', undefined, undefined, {
      protocolRouting: { protocol: 'responses', mode: 'prefer' }, protocolSupport: 'unsupported',
    })).toEqual(['messages', 'responses', 'chat']);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('取价期间更新账户对象也不能把旧声明标为新代次，新声明在十分钟后失效', async () => {
    const requestInput = request('openai');
    const input = { ...requestInput, account: { ...requestInput.account, identityRevision: 1 } };
    const slow = deferNextFetch();
    const pending = refreshModelPricingCatalog(input);
    await slow.started;
    input.account.identityRevision++;
    slow.respond(endpoints('messages'));
    await pending;
    expect(getCachedModelEndpointTypes(input)).toBeUndefined();
    vi.useFakeTimers();
    try {
      fetchMock.mockResolvedValueOnce(endpoints('chat'));
      await refreshModelPricingCatalog(input);
      vi.advanceTimersByTime(599_999);
      expect(getCachedModelEndpointTypes(input)).toEqual(['chat']);
      vi.advanceTimersByTime(1);
      expect(getCachedModelEndpointTypes(input)).toBeUndefined();
    } finally {
      vi.useRealTimers();
    }
  });

  it('端点推导等待查询期间身份发生变化时，不采用旧身份返回的声明', async () => {
    const input = request('openai');
    const current = { ...input, account: { ...input.account, identityRevision: 1 } };
    const slow = deferNextFetch();
    const pending = resolveUpstreamEndpointCandidates(current, modelName, 'openai');
    await slow.started;
    current.account.identityRevision++;
    slow.respond(endpoints('messages'));
    expect(await pending).toEqual(['responses', 'chat', 'messages']);
    expect(getCachedModelEndpointTypes(current)).toBeUndefined();
  });

  it('发起者中途断开后，共用查询的两次结算和后续请求都拿到实际单价', async () => {
    const input = request('openrouter');
    const started = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    fetchMock.mockImplementationOnce(async (_url, { signal }) => {
      started.resolve();
      await release.promise;
      signal.throwIfAborted();
      return catalog();
    });
    const lifecycle = createLogicalRequestLifecycle();
    try {
      const first = runWithLogicalRequest(lifecycle, () => estimateProxyCost(input));
      await started.promise;
      const waiter = estimateProxyCost(input);
      lifecycle.terminate('client_abort');
      release.resolve();
      expect(await Promise.all([first, waiter])).toEqual([4, 4]);
      expect(await estimateProxyCost(input)).toBe(4);
      expect(fetchMock).toHaveBeenCalledOnce();
    } finally {
      release.resolve();
      lifecycle.release();
    }
  });

  it.each([
    ['openrouter', 'client_abort'], ['openrouter', 'timeout'], ['openai', 'timeout'], ['new-api', 'client_abort'],
  ] as const)('%s 请求结束（%s）后仍通过账号代理取价，后续结算命中正常缓存', async (platform, cause) => {
    const input = request(platform);
    fetchMock.mockImplementation(async () => catalog());
    const lifecycle = createLogicalRequestLifecycle();
    try {
      lifecycle.terminate(cause);
      const cost = await runWithLogicalRequest(lifecycle, () => estimateProxyCost(input));
      expect([cost, await estimateProxyCost(input)]).toEqual([4, 4]);
      expect(fetchMock).toHaveBeenCalledOnce();
      const { signal, dispatcher } = fetchMock.mock.calls[0][1];
      expect(signal.aborted).toBe(false);
      expect(dispatcher).toBeDefined();
    } finally {
      lifecycle.release();
    }
  });

  it.each(['上游异常', '上游超时'])('OpenRouter %s 后仍冷却 60 秒', async (reason) => {
    const input = request('openrouter');
    vi.useFakeTimers();
    try {
      if (reason === '上游异常') fetchMock.mockResolvedValueOnce(new Response(null, { status: 503 }));
      else fetchMock.mockRejectedValueOnce(new DOMException('timeout', 'TimeoutError'));
      fetchMock.mockResolvedValueOnce(catalog());
      expect(await estimateProxyCost(input)).toBe(2);
      vi.advanceTimersByTime(59_999);
      expect(await estimateProxyCost(input)).toBe(2);
      expect(fetchMock).toHaveBeenCalledOnce();
      vi.advanceTimersByTime(1);
      expect(await estimateProxyCost(input)).toBe(4);
      expect(fetchMock).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('modelPricingService', () => {
  it('calculates token-based cost from model ratio and completion ratio', () => {
    const model: PricingModel = {
      modelName: 'gpt-4o',
      quotaType: 0,
      modelRatio: 2,
      completionRatio: 1.5,
      modelPrice: null,
      enableGroups: ['vip'],
    };

    const cost = calculateModelUsageCost(
      model,
      {
        promptTokens: 1000,
        completionTokens: 500,
        totalTokens: 1500,
      },
      { default: 1, vip: 2 },
    );

    expect(cost).toBe(0.014);
  });

  it('falls back to total tokens when split token usage is missing', () => {
    const model: PricingModel = {
      modelName: 'claude-sonnet',
      quotaType: 0,
      modelRatio: 1,
      completionRatio: 2,
      modelPrice: null,
      enableGroups: ['default'],
    };

    const cost = calculateModelUsageCost(
      model,
      {
        promptTokens: 0,
        completionTokens: 0,
        totalTokens: 2000,
      },
      { default: 1 },
    );

    expect(cost).toBe(0.004);
  });

  it('calculates per-call cost when quota type is call-based', () => {
    const model: PricingModel = {
      modelName: 'gpt-image-1',
      quotaType: 1,
      modelRatio: 1,
      completionRatio: 1,
      modelPrice: 0.3,
      enableGroups: ['vip'],
    };

    const cost = calculateModelUsageCost(
      model,
      {
        promptTokens: 0,
        completionTokens: 0,
        totalTokens: 0,
      },
      { default: 1, vip: 1.5 },
    );

    expect(cost).toBe(0.45);
  });

  it('splits cache read and cache creation costs from prompt cost', () => {
    const model: PricingModel = {
      modelName: 'gpt-4o',
      quotaType: 0,
      modelRatio: 2.5,
      completionRatio: 5,
      cacheRatio: 0.1,
      cacheCreationRatio: 1.25,
      modelPrice: null,
      enableGroups: ['default'],
    };

    const detail = calculateModelUsageBreakdown(
      model,
      {
        promptTokens: 146638,
        completionTokens: 172,
        totalTokens: 146810,
        cacheReadTokens: 145692,
        cacheCreationTokens: 945,
        promptTokensIncludeCache: true,
      },
      { default: 1 },
    );

    expect(detail).toMatchObject({
      usage: {
        billablePromptTokens: 1,
        cacheReadTokens: 145692,
        cacheCreationTokens: 945,
      },
      pricing: {
        modelRatio: 2.5,
        completionRatio: 5,
        cacheRatio: 0.1,
        cacheCreationRatio: 1.25,
        groupRatio: 1,
      },
      breakdown: {
        inputPerMillion: 5,
        outputPerMillion: 25,
        cacheReadPerMillion: 0.5,
        cacheCreationPerMillion: 6.25,
        inputCost: 0.000005,
        outputCost: 0.0043,
        cacheReadCost: 0.072846,
        cacheCreationCost: 0.005906,
        totalCost: 0.083057,
      },
    });
  });

  it('keeps prompt tokens intact when upstream reports cache tokens separately', () => {
    const model: PricingModel = {
      modelName: 'claude-sonnet',
      quotaType: 0,
      modelRatio: 3,
      completionRatio: 5,
      cacheRatio: 0.3,
      cacheCreationRatio: 1.25,
      modelPrice: null,
      enableGroups: ['default'],
    };

    const cost = calculateModelUsageCost(
      model,
      {
        promptTokens: 120,
        completionTokens: 30,
        totalTokens: 150,
        cacheReadTokens: 1000,
        cacheCreationTokens: 40,
        promptTokensIncludeCache: false,
      },
      { default: 1 },
    );

    expect(cost).toBe(0.00372);
  });

  it('uses a fixed estimate for usage without pricing', () => {
    expect(fallbackTokenCost(1500)).toBe(0.003);
    expect(fallbackTokenCost(0)).toBe(0);
  });
});
