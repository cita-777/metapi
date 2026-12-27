import '../test-fixtures/isolatedDb.js';
import { deferNextFetch, fetchMock } from '../test-fixtures/undiciMock.js';
import { createLogicalRequestLifecycle, runWithLogicalRequest } from '../proxy-core/logicalRequestLifecycle.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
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

  const endpoints = (name: string) => Response.json({ data: [{
    model_name: modelName, model_ratio: 2, supported_endpoint_types: [name],
  }] });

  it('更换身份后不再引用旧端点声明，保留价格和路由参考价的缓存行为', async () => {
    const input = request('openai');
    const first = { ...input, account: { ...input.account, identityRevision: 1 } };
    const next = { ...input, account: { ...input.account, identityRevision: 2, apiToken: 'second' } };
    fetchMock.mockResolvedValueOnce(endpoints('messages'));
    const { resolveUpstreamEndpointCandidates } = await import('./upstreamEndpointDerivation.js');
    await resolveUpstreamEndpointCandidates(first, modelName, 'openai');
    expect(getCachedModelEndpointTypes(first)).toEqual(['messages']);
    const costKey = { siteId: input.site.id, accountId: input.account.id, modelName };
    const price = getCachedModelRoutingReferenceCost(costKey);
    expect(price).toBeGreaterThan(0);
    expect(getCachedModelEndpointTypes(next)).toBeUndefined();
    expect(getCachedModelEndpointTypes(input)).toBeUndefined();
    expect(getCachedModelPricingCatalog(next)?.models[0].supportedEndpointTypes).toEqual([]);
    expect((await fetchModelPricingCatalog(next))?.models[0].supportedEndpointTypes).toEqual([]);
    expect(await estimateProxyCost(next)).toBe(4);
    expect(getCachedModelRoutingReferenceCost(costKey)).toBe(price);
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('旧身份的目录晚到时不会覆盖新身份刚刷新的端点声明', async () => {
    const input = request('openai');
    const first = { ...input, account: { ...input.account, identityRevision: 1 } };
    const next = { ...input, account: { ...input.account, identityRevision: 2, apiToken: 'second' } };
    const slow = deferNextFetch();
    fetchMock.mockResolvedValueOnce(endpoints('responses'));
    const pending = refreshModelPricingCatalog(first);
    await slow.started;
    try {
      expect(getCachedModelEndpointTypes(next)).toBeUndefined();
      await refreshModelPricingCatalog(next);
      expect(getCachedModelEndpointTypes(next)).toEqual(['responses']);
    } finally {
      slow.respond(endpoints('messages'));
      await pending;
    }
    expect(getCachedModelEndpointTypes(next)).toEqual(['responses']);
    expect(getCachedModelEndpointTypes(first)).toBeUndefined();
    expect(getCachedModelPricingCatalog(next)?.models[0].supportedEndpointTypes).toEqual(['responses']);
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
