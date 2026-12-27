import '../test-fixtures/isolatedDb.js';
import { fetchMock } from '../test-fixtures/undiciMock.js';
import { createLogicalRequestLifecycle, runWithLogicalRequest } from '../proxy-core/logicalRequestLifecycle.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  calculateModelUsageBreakdown,
  calculateModelUsageCost,
  estimateProxyCost,
  fallbackTokenCost,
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
