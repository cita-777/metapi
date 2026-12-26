import '../../test-fixtures/isolatedDb.js';
import { Response } from 'undici';
import { describe, expect, it, vi } from 'vitest';
import { calculateModelUsageBreakdown, fetchModelPricingCatalog, type PricingData } from '../modelPricingService.js';
import { getAdapter } from './index.js';
import { OpenRouterAdapter } from './openrouter.js';

const rates = {
  prompt: '0.000002', completion: '0.000008',
  input_cache_read: '0.000001', input_cache_write: '0.000002',
};
const thresholds = [
  { min_prompt_tokens: 400_000, completion: '0.000016' },
  { min_prompt_tokens: 200_000, prompt: '0.000004' },
];

async function price(overrides: unknown[], base: Record<string, unknown> = rates) {
  class Catalog extends OpenRouterAdapter {
    protected override async fetchJsonResponse() {
      return Response.json({ data: [{
        id: 'vendor/text', architecture: { modality: 'text->text' }, pricing: { ...base, overrides },
      }] });
    }
  }
  const catalog = await new Catalog().getModelPricing('https://example.org/api/v1', 'example-model');
  const model = catalog.models.get('vendor/text');
  if (!model) throw new Error('缺少基础目录价');
  return (promptTokens: number, extra?: {
    promptTokensIncludeCache: boolean | null; cacheReadTokens: number; cacheCreationTokens: number;
  }) => calculateModelUsageBreakdown(model, {
    promptTokens, completionTokens: 10, totalTokens: promptTokens + 10, ...extra,
  }, catalog.groupRatio);
}

it('已缓存失败的 Key 不等待其他取价，未失败的 Key 仍合并请求', async () => {
  const gate = Promise.withResolvers<PricingData>();
  const read = vi.spyOn(getAdapter('openrouter')!, 'getModelPricing')
    .mockRejectedValueOnce(new Error('unavailable')).mockReturnValue(gate.promise);
  const load = (tokenValue: string) => fetchModelPricingCatalog({
    site: { id: 10, url: 'https://example.org/api/v1', platform: 'openrouter' },
    account: { id: 10, apiToken: 'example-a', extraConfig: null }, modelName: 'vendor/text', tokenValue,
  });
  try {
    expect(await load('example-a')).toBeNull();
    const pending = Promise.all([load('example-b'), load('example-c')]);
    const done = vi.fn();
    const cached = load('example-a').then(done);
    try {
      await vi.waitFor(() => expect(done).toHaveBeenCalledWith(null));
      expect(read).toHaveBeenCalledTimes(2);
    } finally {
      gate.resolve({ models: new Map(), groupRatio: { default: 1 } });
      await cached;
    }
    expect((await pending).every(Boolean)).toBe(true);
    expect(read).toHaveBeenCalledTimes(2);
  } finally {
    read.mockRestore();
  }
});

it('取价失败按各自的 60 秒到期，轮换和达到上限都不会提前重查失败的 Key', async () => {
  const read = vi.spyOn(getAdapter('openrouter')!, 'getModelPricing').mockRejectedValue(new Error('unavailable'));
  const load = (key: number) => fetchModelPricingCatalog({
    site: { id: 9, url: 'https://example.org/api/v1', platform: 'openrouter' },
    account: { id: 9, apiToken: 'example-0', extraConfig: null }, modelName: 'vendor/text', tokenValue: 'example-' + key,
  });
  vi.useFakeTimers();
  try {
    await load(0);
    vi.advanceTimersByTime(10_000);
    for (let i = 1; i <= 64; i++) await load(i);
    await load(0);
    await load(1);
    expect(read).toHaveBeenCalledTimes(64);
    vi.advanceTimersByTime(50_000);
    await load(1);
    expect(read).toHaveBeenCalledTimes(64);
    await load(0);
    expect(read).toHaveBeenCalledTimes(65);
    vi.advanceTimersByTime(10_000);
    await load(1);
    expect(read).toHaveBeenCalledTimes(66);
  } finally {
    read.mockRestore();
    vi.useRealTimers();
  }
});

describe('OpenRouter 长上下文计费', () => {
  it('严格超过阈值才切档，整次请求采用最高命中档，缺省字段从基础价继承', async () => {
    const bill = await price(thresholds);
    expect(bill(200_000)?.breakdown).toMatchObject({ inputPerMillion: 2, outputPerMillion: 8 });
    expect(bill(200_001)?.breakdown).toMatchObject({ inputPerMillion: 4, outputPerMillion: 8, totalCost: 0.800084 });
    expect(bill(400_000)?.breakdown).toMatchObject({ inputPerMillion: 4, outputPerMillion: 8 });
    expect(bill(400_001)).toMatchObject({
      pricing: { minPromptTokens: 400_000, modelRatio: 1, completionRatio: 8, cacheRatio: 0.5, cacheCreationRatio: 1 },
      breakdown: { inputPerMillion: 2, outputPerMillion: 16, totalCost: 0.800162 },
    });
  });

  it.each([true, false, null])('缓存读写计入阈值且只计算一次，promptTokensIncludeCache=%s', async (included) => {
    const bill = await price(thresholds);
    const extra = { promptTokensIncludeCache: included, cacheReadTokens: 1, cacheCreationTokens: 1 };
    const atLimit = included === false ? 199_998 : 200_000;
    expect(bill(atLimit, extra)?.breakdown.inputPerMillion).toBe(2);
    expect(bill(atLimit + 1, extra)).toMatchObject({
      usage: { billablePromptTokens: 199_999 },
      pricing: { modelRatio: 2, completionRatio: 2, cacheRatio: 0.25, cacheCreationRatio: 0.5 },
      breakdown: { inputPerMillion: 4, outputPerMillion: 8, cacheReadPerMillion: 1, cacheCreationPerMillion: 2, totalCost: 0.800079 },
    });
  });

  it('忽略时段、分段、多条件、未知条件和无效价格，保留基础价及合规阶梯', async () => {
    const bill = await price([
      { utc_start: 0, utc_end: 0, prompt: '1' }, { utc_days: ['monday'], completion: '1' },
      { min_unit_index: 1, prompt: '1' }, { min_prompt_tokens: 1, utc_start: 0, prompt: '1' },
      { min_prompt_tokens: 2, future_condition: true, prompt: '1' },
      { min_prompt_tokens: 3, prompt: '-1' }, { min_prompt_tokens: 4, completion: 'NaN' },
      { min_prompt_tokens: 5, input_cache_read: 'bad', prompt: '1' },
      { min_prompt_tokens: 6, input_cache_write: '-1', prompt: '1' },
      { min_prompt_tokens: 7, request: '0.01', prompt: '1' },
      { min_prompt_tokens: 8.5, completion: '1' }, { min_prompt_tokens: -1, prompt: '1' },
      { min_prompt_tokens: 10, prompt: '0.000007' },
      { min_prompt_tokens: 11, completion: null, prompt: '1' }, null,
    ]);
    expect(bill(10)?.breakdown).toMatchObject({ inputPerMillion: 2, outputPerMillion: 8 });
    expect(bill(12)?.breakdown).toMatchObject({ inputPerMillion: 7, outputPerMillion: 8 });
  });

  it('基础输入免费时仍保留非零输出价，长上下文可只覆盖输入价', async () => {
    const bill = await price([{ min_prompt_tokens: 100, prompt: rates.prompt }], { ...rates, prompt: '0' });
    expect(bill(100)).toMatchObject({
      pricing: { modelRatio: 0, directPrices: { outputPerMillion: 8, cacheReadPerMillion: 1, cacheCreationPerMillion: 2 } },
      breakdown: { inputPerMillion: 0, outputPerMillion: 8, totalCost: 0.00008 },
    });
    expect(bill(101)?.breakdown).toMatchObject({ inputPerMillion: 2, outputPerMillion: 8, totalCost: 0.000282 });
  });

  it('输入免费时按命中档分别结算输出和缓存，跨档后只继承基础单价', async () => {
    const bill = await price([
      { min_prompt_tokens: 100, completion: '0', input_cache_read: '0.000004' },
      { min_prompt_tokens: 200, prompt: rates.prompt, input_cache_write: '0' },
    ], { ...rates, prompt: '0' });
    const cache = { promptTokensIncludeCache: false, cacheReadTokens: 20, cacheCreationTokens: 10 };
    expect(bill(70, cache)?.breakdown).toEqual({
      inputPerMillion: 0, outputPerMillion: 8, cacheReadPerMillion: 1, cacheCreationPerMillion: 2,
      inputCost: 0, outputCost: 0.00008, cacheReadCost: 0.00002, cacheCreationCost: 0.00002, totalCost: 0.00012,
    });
    expect(bill(71, cache)?.breakdown).toEqual({
      inputPerMillion: 0, outputPerMillion: 0, cacheReadPerMillion: 4, cacheCreationPerMillion: 2,
      inputCost: 0, outputCost: 0, cacheReadCost: 0.00008, cacheCreationCost: 0.00002, totalCost: 0.0001,
    });
    expect(bill(171, cache)?.breakdown).toEqual({
      inputPerMillion: 2, outputPerMillion: 8, cacheReadPerMillion: 1, cacheCreationPerMillion: 0,
      inputCost: 0.000342, outputCost: 0.00008, cacheReadCost: 0.00002, cacheCreationCost: 0, totalCost: 0.000442,
    });
  });

  it('免费基础档可以切换到独立的非零输入、输出和缓存价', async () => {
    const bill = await price([{ min_prompt_tokens: 100, ...rates }], { prompt: '0', completion: '0' });
    expect(bill(100)?.breakdown.totalCost).toBe(0);
    expect(bill(101)).toMatchObject({
      pricing: { modelRatio: 1, completionRatio: 4 },
      breakdown: { inputPerMillion: 2, outputPerMillion: 8, cacheReadPerMillion: 1, cacheCreationPerMillion: 2, totalCost: 0.000282 },
    });
  });
});
