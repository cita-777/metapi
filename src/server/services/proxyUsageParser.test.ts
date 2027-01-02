import { describe, expect, it } from 'vitest';
import {
  captureProxyUsage,
  mergeProxyUsage,
  parseProxyUsage,
  pullSseDataEvents,
  readDirectUsage,
} from './proxyUsageParser.js';

describe('proxyUsageParser', () => {
  it.each([
    { usage: { prompt_tokens: 2, completion_tokens: 1 }, tokenUsage: { total_tokens: 999 } },
    { token_usage: { input_tokens: 2, output_tokens: 1 } },
    { tokenUsage: { promptTokens: 2, completionTokens: 1 } },
    { usage_metadata: { prompt_token_count: 2, candidates_token_count: 1 } },
    { prompt_tokens: 2, total_tokens: 3 },
  ])('直接转发只读取一份用量回执 %j', (payload) => {
    expect(readDirectUsage(payload)).toMatchObject({ promptTokens: 2, completionTokens: 1, totalTokens: 3 });
  });

  it('直接转发区分零用量与缺失、无效或仅出现在返回内容里的数字', () => {
    expect(readDirectUsage({ usage: { total_tokens: 0 } })?.totalTokens).toBe(0);
    expect(readDirectUsage({ usage: { total_tokens: -1 } })).toBeNull();
    expect(readDirectUsage({ usage: {}, data: [{ total_tokens: 123 }] })).toBeNull();
    expect(readDirectUsage({ usage: { total_tokens: null } })).toBeNull();
    const mixed = { usage: { prompt_tokens: 2, completion_tokens: [999], cache_read_input_tokens: true } };
    expect(readDirectUsage(mixed)).toMatchObject({ totalTokens: 2, cacheReadTokens: 0 });
    expect(parseProxyUsage(mixed)).toEqual(readDirectUsage(mixed));
    expect(captureProxyUsage({ usage: { completion_tokens: [999] } }).upstreamUsagePresent).toBe(false);
  });

  it('嵌套回执只报缓存时保留账单匹配信息，不凭空增加普通计费量', () => {
    const payload = { usage: { prompt_tokens: 0, completion_tokens: 0, cache_read_input_tokens: 7 } };
    expect(readDirectUsage(payload)).toEqual(parseProxyUsage(payload));
    expect(readDirectUsage(payload)).toMatchObject({
      totalTokens: 0, cacheReadTokens: 0, reportedCache: { read: 7, includedInPrompt: false },
    });
  });

  it('parses standard OpenAI usage fields', () => {
    const usage = parseProxyUsage({
      usage: {
        prompt_tokens: 123,
        completion_tokens: 45,
        total_tokens: 168,
      },
    });

    expect(usage).toEqual({
      promptTokens: 123,
      completionTokens: 45,
      totalTokens: 168,
      cacheReadTokens: 0,
      cacheCreationTokens: 0,
      reportedCache: {},
      promptTokensIncludeCache: null,
    });
  });

  it('parses input/output token style usage fields', () => {
    const usage = parseProxyUsage({
      usage: {
        input_tokens: 80,
        output_tokens: 20,
      },
    });

    expect(usage).toEqual({
      promptTokens: 80,
      completionTokens: 20,
      totalTokens: 100,
      cacheReadTokens: 0,
      cacheCreationTokens: 0,
      reportedCache: {},
      promptTokensIncludeCache: null,
    });
  });

  it.each([
    [{ promptTokenCount: 12, candidatesTokenCount: 34 }, 12, 34, 46, undefined],
    [{ promptTokenCount: 19, thoughtsTokenCount: 3, totalTokenCount: 22 }, 19, 3, 22, undefined],
    [{ thoughtsTokenCount: 3 }, 0, 3, 3, undefined],
    [{ toolUsePromptTokenCount: 7 }, 7, 0, 7, undefined],
    [{ cachedContentTokenCount: 5 }, 0, 0, 0, 5],
    [{ promptTokenCount: 19, candidatesTokenCount: 6, cachedContentTokenCount: 0, totalTokenCount: 28 }, 19, 6, 28, 0],
    [{ promptTokenCount: 19, totalTokenCount: 28 }, 19, 0, 28, undefined],
    [{ thoughtsTokenCount: 0, thoughts_token_count: 4, cachedContentTokenCount: 0 }, 0, 0, 0, 0],
  ] as const)('Gemini 只采用实报分项 %j', (usageMetadata, promptTokens, completionTokens, totalTokens, read) => {
    const payload = { usageMetadata };
    expect(captureProxyUsage(payload).upstreamUsagePresent).toBe(true);
    const usage = parseProxyUsage(payload);
    expect(usage).toMatchObject({
      promptTokens, completionTokens, totalTokens, cacheReadTokens: read ?? 0,
      cacheCreationTokens: 0, promptTokensIncludeCache: true,
    });
    expect(usage.reportedCache).toEqual(read == null ? {} : { read });
  });

  it.each([
    [{ candidatesTokenCount: 6 }, 19, 6, 25, 0],
    [{ thoughtsTokenCount: 3 }, 19, 5, 24, 0],
    [{ toolUsePromptTokenCount: 2 }, 21, 2, 23, 0],
    [{ cachedContentTokenCount: 5 }, 19, 2, 21, 5],
  ] as const)('Gemini 后续帧只更新 %j 时，总数至少覆盖输入和输出', (usageMetadata, promptTokens, completionTokens, totalTokens, cacheReadTokens) => {
    const frames = [
      { usageMetadata: { promptTokenCount: 19, candidatesTokenCount: 2, totalTokenCount: 21 } },
      { usageMetadata },
    ];
    const expected = { promptTokens, completionTokens, totalTokens, cacheReadTokens };
    expect(frames.map(parseProxyUsage).reduce(mergeProxyUsage)).toMatchObject(expected);
    expect(parseProxyUsage(frames)).toMatchObject(expected);
  });

  it('Gemini 和封装的下划线用量按独立分项合并，重复快照、空占位和尾帧不重复计费', () => {
    const first = { usageMetadata: { promptTokenCount: 19, cachedContentTokenCount: 5, thoughtsTokenCount: 3 } };
    const next = { response: { usage_metadata: {
      prompt_token_count: null, tool_use_prompt_token_count: 2, candidates_token_count: 4,
    } } };
    const last = { response: { usage_metadata: { candidates_token_count: 6, total_token_count: 30 } } };
    const frames = [first, next, next, {}, last];
    const expected = {
      promptTokens: 21, completionTokens: 9, totalTokens: 30, cacheReadTokens: 5,
      promptTokensIncludeCache: true, reportedCache: { read: 5 },
    };
    expect(frames.map(parseProxyUsage).reduce(mergeProxyUsage)).toMatchObject(expected);
    expect(parseProxyUsage(frames)).toMatchObject(expected);
  });

  it('Gemini 缺失与明确上报零分开处理，不从候选的工具参数取用量', () => {
    for (const key of ['thoughts_token_count', 'cached_content_token_count', 'tool_use_prompt_token_count']) {
      expect(captureProxyUsage({ response: { usage_metadata: { [key]: 0 } } }).upstreamUsagePresent).toBe(true);
      expect(captureProxyUsage({ usage_metadata: { [key]: null } }).upstreamUsagePresent).toBe(false);
    }
    const args = { usageMetadata: { thoughtsTokenCount: 100, candidatesTokenCount: 100 } };
    const payload = { candidates: [{ content: { parts: [{ functionCall: { args } }] } }] };
    expect(captureProxyUsage(payload).upstreamUsagePresent).toBe(false);
    expect(parseProxyUsage({ ...payload, usageMetadata: { thoughtsTokenCount: 3 } }).completionTokens).toBe(3);
  });

  it('OpenAI 输出已含推理，不叠加同名扩展字段', () => {
    const usage = {
      input_tokens: 19, output_tokens: 9, output_tokens_details: { reasoning_tokens: 3 },
      thoughtsTokenCount: 3, cachedContentTokenCount: 5,
    };
    expect(parseProxyUsage({ usage })).toMatchObject({ promptTokens: 19, completionTokens: 9, cacheReadTokens: 0 });
    expect(parseProxyUsage({ usage_metadata: { input_tokens: 19, output_tokens: 9, total_tokens: 28 } }))
      .toMatchObject({ promptTokens: 19, completionTokens: 9, promptTokensIncludeCache: null });
  });

  it('parses deeply nested usage payloads', () => {
    const usage = parseProxyUsage({
      data: {
        result: {
          response: {
            usage: {
              prompt_tokens: 210,
              completion_tokens: 40,
              total_tokens: 250,
            },
          },
        },
      },
    });

    expect(usage).toEqual({
      promptTokens: 210,
      completionTokens: 40,
      totalTokens: 250,
      cacheReadTokens: 0,
      cacheCreationTokens: 0,
      reportedCache: {},
      promptTokensIncludeCache: null,
    });
  });

  it('正文、工具参数和重排文档不能补报或覆盖回执，包括明确为零的回执', () => {
    const extra = { usage: { total_tokens: 999 } };
    for (const body of [
      { choices: [{ message: { metadata: extra } }] },
      { type: 'response.output_item.added', item: { arguments: extra } },
      { type: 'content_block_start', content_block: { type: 'tool_use', input: extra } },
      { results: [{ document: extra }] },
    ]) {
      expect(captureProxyUsage(body).upstreamUsagePresent).toBe(false);
      const zero = { ...body, usage: { total_tokens: 0 } };
      expect(captureProxyUsage(zero).upstreamUsagePresent).toBe(true);
      expect(parseProxyUsage(zero).totalTokens).toBe(0);
    }
    const message = { usage: { input_tokens: 3 }, content: [{ type: 'tool_use', input: extra }] };
    expect(parseProxyUsage({ type: 'message_start', message }).totalTokens).toBe(3);
  });

  it('按协议识别内层回执，长输出不会把后面的回执挤掉', () => {
    const usage = { total_tokens: 4 };
    const outer = { usage: { total_tokens: 999 } };
    expect(parseProxyUsage({ type: 'response.completed', ...outer, response: { usage } }).totalTokens).toBe(4);
    expect(parseProxyUsage({ type: 'message_start', ...outer, message: { usage } }).totalTokens).toBe(4);
    const output = Array.from({ length: 300 }, (_, index) => ({ index }));
    expect(parseProxyUsage({ response: { output, data: { result: { usage } } } }).totalTokens).toBe(4);
    expect(parseProxyUsage({ results: [{ document: outer }], meta: { billed_units: { input_tokens: 4 } } }).totalTokens).toBe(4);
  });

  it('Groq 流的 x_groq 只读取 usage，由顶层回执优先结算', () => {
    const x_groq = { usage: { prompt_tokens: 20, completion_tokens: 5 }, total_tokens: 999 };
    expect(captureProxyUsage({ choices: [], x_groq })).toMatchObject({
      upstreamUsagePresent: true, parsedUsage: { totalTokens: 25 },
    });
    expect(parseProxyUsage({ x_groq, usage: { total_tokens: 0 } }).totalTokens).toBe(0);
    expect(captureProxyUsage({ x_groq: { total_tokens: 999 } }).upstreamUsagePresent).toBe(false);
  });

  it('Kimi 按候选上报时只记一次输入，重复尾帧不重复结算，最终汇总优先', () => {
    const choice = (index: number, completion_tokens: number) => ({
      index, delta: {}, finish_reason: 'stop', usage: { prompt_tokens: 20, completion_tokens },
    });
    const first = choice(0, 5);
    const second = choice(1, 2);
    let current = captureProxyUsage();
    for (const item of [second, first, second]) current = captureProxyUsage({ choices: [item] }, current);
    const expected = { promptTokens: 20, completionTokens: 7, totalTokens: 27 };
    expect(current).toMatchObject({ upstreamUsagePresent: true, parsedUsage: expected });
    expect(parseProxyUsage({ choices: [first, second] })).toMatchObject(expected);
    const total = captureProxyUsage({ choices: [], usage: { prompt_tokens: 20, completion_tokens: 6 } }, current);
    expect(total.parsedUsage.totalTokens).toBe(26);
    expect(captureProxyUsage({ choices: [first] }, total).parsedUsage.totalTokens).toBe(26);
  });

  it('falls back to usage detail objects when aggregate fields are absent', () => {
    const usage = parseProxyUsage({
      usage: {
        prompt_tokens_details: {
          text_tokens: 7,
          cached_tokens: 3,
          duration_ms: 999,
        },
        completion_tokens_details: {
          reasoning_tokens: 20,
        },
      },
    });

    expect(usage).toEqual({
      promptTokens: 10,
      completionTokens: 20,
      reasoningTokens: 20,
      totalTokens: 30,
      cacheReadTokens: 3,
      cacheCreationTokens: 0,
      reportedCache: { read: 3 },
      promptTokensIncludeCache: true,
    });
  });

  it('明细中的耗时和倍率不是用量，缓存写入明细不额外增加输入', () => {
    expect(readDirectUsage({ usage: { completion_tokens_details: { duration_ms: 999 } } })).toBeNull();
    expect(readDirectUsage({ usage: { cache_creation: { multiplier: 2 } } })).toBeNull();
    const input_tokens_details = { cached_tokens: 3, cache_write_tokens: 4 };
    const usage = { input_tokens: 12, output_tokens: 2, input_tokens_details };
    expect(readDirectUsage({ usage })).toMatchObject({
      totalTokens: 14, cacheReadTokens: 3, cacheCreationTokens: 4, promptTokensIncludeCache: true,
      reportedCache: { read: 3, creation: 4 },
    });
    expect(readDirectUsage({ usage: { input_tokens_details: { cache_write_tokens: 0 } } })?.reportedCache)
      .toEqual({ creation: 0, includedInPrompt: true });
  });

  it('parses anthropic cache usage fields without treating input tokens as cache-inclusive', () => {
    const usage = parseProxyUsage({
      usage: {
        input_tokens: 120,
        output_tokens: 30,
        cache_read_input_tokens: 1000,
        cache_creation_input_tokens: 40,
      },
    });

    expect(usage).toEqual({
      promptTokens: 120,
      completionTokens: 30,
      totalTokens: 150,
      cacheReadTokens: 1000,
      cacheCreationTokens: 40,
      reportedCache: { read: 1000, creation: 40 },
      promptTokensIncludeCache: false,
    });
  });

  it.each([0, undefined])('从总量推导输入时只计算一次缓存（普通输入 %s）', (input_tokens) => {
    const usage = {
      input_tokens, output_tokens: 1, total_tokens: 13,
      cache_read_input_tokens: 5, cache_creation_input_tokens: 7,
    };
    expect(parseProxyUsage({ usage })).toMatchObject({
      promptTokens: 12, completionTokens: 1, totalTokens: 13, promptTokensIncludeCache: true,
    });
  });

  it('总量已含单列的缓存时，不把缓存算作输出', () => {
    const usage = {
      input_tokens: 3, output_tokens: 0, total_tokens: 15,
      cache_read_input_tokens: 5, cache_creation_input_tokens: 7,
    };
    expect(readDirectUsage({ usage })).toMatchObject({
      promptTokens: 3, completionTokens: 0, totalTokens: 15, promptTokensIncludeCache: false,
    });
  });

  it('merges usage snapshots by keeping richer values', () => {
    const merged = mergeProxyUsage(
      {
        promptTokens: 0,
        completionTokens: 0,
        totalTokens: 0,
        cacheReadTokens: 0,
        cacheCreationTokens: 0,
        promptTokensIncludeCache: null,
      },
      {
        promptTokens: 90,
        completionTokens: 30,
        totalTokens: 120,
        cacheReadTokens: 0,
        cacheCreationTokens: 0,
        promptTokensIncludeCache: null,
      },
    );

    expect(merged).toEqual({
      promptTokens: 90,
      completionTokens: 30,
      totalTokens: 120,
      cacheReadTokens: 0,
      cacheCreationTokens: 0,
      reportedCache: {},
      promptTokensIncludeCache: null,
    });
  });

  it('preserves earlier input and cache counters when merging partial Anthropic usage snapshots', () => {
    const startUsage = {
      promptTokens: 3,
      completionTokens: 0,
      totalTokens: 3,
      cacheReadTokens: 100,
      cacheCreationTokens: 20,
      promptTokensIncludeCache: false,
    };
    const deltaUsage = {
      promptTokens: 0,
      completionTokens: 10,
      totalTokens: 10,
      cacheReadTokens: 0,
      cacheCreationTokens: 0,
      promptTokensIncludeCache: null,
    };

    expect(mergeProxyUsage(startUsage, deltaUsage)).toEqual({
      promptTokens: 3,
      completionTokens: 10,
      totalTokens: 13,
      cacheReadTokens: 100,
      cacheCreationTokens: 20,
      reportedCache: { read: 100, creation: 20 },
      promptTokensIncludeCache: false,
    });
  });

  it('跨帧分别保留明确的零读写数，忽略空占位和后续缺项', () => {
    const read = parseProxyUsage({ usage: { input_tokens_details: { cached_tokens: 0, cache_creation_tokens: null } } });
    expect(read.reportedCache).toEqual({ read: 0, includedInPrompt: true });
    const write = parseProxyUsage({ usage: { inputTokensDetails: { cacheCreationTokens: '0' } } });
    expect(write.reportedCache).toEqual({ creation: 0, includedInPrompt: true });
    const tokens = parseProxyUsage({ usage: { input_tokens: 100, output_tokens: 5 } });
    expect(mergeProxyUsage(mergeProxyUsage(read, write), tokens)).toMatchObject({
      promptTokens: 100, completionTokens: 5, cacheReadTokens: 0, cacheCreationTokens: 0,
      promptTokensIncludeCache: null, reportedCache: { read: 0, creation: 0, includedInPrompt: true },
    });
  });

  it('does not treat null placeholders as explicit upstream usage', () => {
    expect(captureProxyUsage({
      usage: {
        total_tokens: null,
        cache_creation: {},
      },
    }).upstreamUsagePresent).toBe(false);
  });

  it('treats explicit zero usage values as upstream usage', () => {
    expect(captureProxyUsage({
      usage: {
        total_tokens: 0,
      },
    }).upstreamUsagePresent).toBe(true);
    expect(captureProxyUsage({
      usage: {
        prompt_tokens_details: {
          cached_tokens: 0,
        },
      },
    }).upstreamUsagePresent).toBe(true);
  });

  it('单 CR、跨块 CRLF 与空行共存时完整提取计量事件', () => {
    const first = pullSseDataEvents('data: {"a":1}\r\rdata: {"b":\r');
    expect(first.events).toEqual(['{"a":1}']);
    expect(pullSseDataEvents(first.rest + '\ndata: 2}\n\rdata: [DONE]\r\r').events).toEqual(['{"b":\n2}']);
  });

  it('pulls SSE data events across chunk boundaries', () => {
    const first = pullSseDataEvents('data: {"a":1}\n\ndata: {"b":');
    expect(first.events).toEqual(['{"a":1}']);
    expect(first.rest).toBe('data: {"b":');

    const second = pullSseDataEvents(`${first.rest}2}\n\ndata: [DONE]\n\n`);
    expect(second.events).toEqual(['{"b":2}']);
    expect(second.rest).toBe('');
  });
});
