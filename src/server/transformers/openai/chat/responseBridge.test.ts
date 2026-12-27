import { describe, expect, it } from 'vitest';

import {
  buildNormalizedFinalToOpenAiChatChunks,
  buildNormalizedFinalToOpenAiChatPayload,
  normalizeOpenAiChatFinalToNormalized,
} from './responseBridge.js';

describe('openai chat response bridge', () => {
  it('在 Chat 响应的 choices 中保留对象型工具参数', () => {
    const args = { skill: 'demo:review' };
    const tool = { id: 'call_test', type: 'function', function: { name: 'Skill', arguments: args } };
    const normalized = normalizeOpenAiChatFinalToNormalized({
      choices: [{ index: 0, message: { role: 'assistant', tool_calls: [tool] }, finish_reason: 'tool_calls' }],
    }, 'gpt-test');
    expect(buildNormalizedFinalToOpenAiChatPayload(normalized)).toMatchObject({
      choices: [{ message: { tool_calls: [{ function: { arguments: JSON.stringify(args) } }] } }],
    });
  });

  it('normalizes final chat payloads into normalized responses', () => {
    const normalized = normalizeOpenAiChatFinalToNormalized({
      id: 'chatcmpl-1',
      model: 'gpt-5',
      created: 123,
      choices: [{
        index: 0,
        finish_reason: 'stop',
        message: {
          role: 'assistant',
          content: 'hello',
          reasoning_content: 'think',
        },
      }],
    }, 'gpt-5');

    expect(normalized).toMatchObject({
      id: 'chatcmpl-1',
      model: 'gpt-5',
      content: 'hello',
      reasoningContent: 'think',
      finishReason: 'stop',
    });
  });

  it('builds final chat payloads and synthetic chunks from normalized responses', () => {
    const normalized = {
      id: 'chatcmpl-1',
      model: 'gpt-5',
      created: 123,
      content: 'hello',
      reasoningContent: 'think',
      finishReason: 'stop',
      toolCalls: [],
    };

    const payload = buildNormalizedFinalToOpenAiChatPayload(normalized as any, {
      promptTokens: 11,
      completionTokens: 7,
      totalTokens: 18,
    });
    const chunks = buildNormalizedFinalToOpenAiChatChunks(normalized as any);

    expect(payload).toMatchObject({
      id: 'chatcmpl-1',
      model: 'gpt-5',
      usage: {
        prompt_tokens: 11,
        completion_tokens: 7,
        total_tokens: 18,
      },
      choices: [{
        index: 0,
        finish_reason: 'stop',
        message: {
          role: 'assistant',
          content: 'hello',
          reasoning_content: 'think',
        },
      }],
    });
    expect(chunks[0]).toMatchObject({
      id: 'chatcmpl-1',
      model: 'gpt-5',
      choices: [{
        index: 0,
        delta: {
          role: 'assistant',
          content: 'hello',
        },
      }],
    });
  });

  it('保留 Chat 整包的顶层、各 choice、消息及用量明细，归一化字段优先', () => {
    const usage = {
      prompt_tokens: 7, completion_tokens: 2, total_tokens: 9,
      prompt_tokens_details: { cached_tokens: 2, method: 'custom' }, extra: { units: 3 },
    };
    const normalized = normalizeOpenAiChatFinalToNormalized({
      model: 'source', system_fingerprint: 'fp', service_tier: 'default', extra: [1], usage,
      choices: [
        { index: 5, logprobs: null, message: { content: '<think>plan</think>ok', audio: { id: 'sample' } } },
        {
          index: 2, logprobs: { content: [] }, choice_flag: 1,
          message: {
            content: [{ type: 'text', text: 'part' }, { type: 'text', text: ' two' }],
            reasoning: 'note', meta: true,
          },
        },
      ],
    }, 'fallback');
    const payload = buildNormalizedFinalToOpenAiChatPayload({ ...normalized, model: 'display' }, {
      promptTokens: 7, completionTokens: 2, totalTokens: 9,
    });
    expect(payload).toMatchObject({
      model: 'display', system_fingerprint: 'fp', service_tier: 'default', extra: [1], usage,
      choices: [
        {
          index: 2, logprobs: { content: [] }, choice_flag: 1,
          message: { content: 'part two', reasoning_content: 'note', meta: true },
        },
        { index: 5, logprobs: null, message: { content: 'ok', reasoning_content: 'plan', audio: { id: 'sample' } } },
      ],
    });
    expect(JSON.stringify(payload)).not.toContain('"reasoning":');
  });

  it('缺省 content 的 Chat 消息保留 parts 中的正文，独立的推理字段不回填正文', () => {
    const normalized = normalizeOpenAiChatFinalToNormalized({
      choices: [
        { message: { parts: [{ type: 'text', text: 'visible' }] } },
        { message: { reasoning: 'plan' } },
      ],
    }, 'test');
    expect(normalized.choices).toMatchObject([
      { content: 'visible' }, { content: '', reasoningContent: 'plan' },
    ]);
  });

  it.each([null, [], [{ index: 0, tag: 'A' }]].map((tool_calls) => ({ tool_calls })))(
    '整包和合成流都不恢复未接受的工具列表 $tool_calls', ({ tool_calls }) => {
      const function_call = { name: 'legacy', arguments: '{}' };
      const message = { role: 'user', content: 'ok', tool_calls, function_call };
      const normalized = normalizeOpenAiChatFinalToNormalized({ choices: [{ message }] }, 'test');
      const expected = { role: 'assistant', content: 'ok', function_call };
      expect(buildNormalizedFinalToOpenAiChatPayload(normalized).choices).toEqual([
        { index: 0, message: expected, finish_reason: 'stop' },
      ]);
      expect(buildNormalizedFinalToOpenAiChatChunks(normalized)[0].choices).toEqual([
        { index: 0, delta: expected, finish_reason: null },
      ]);
    },
  );

  it('整包和流式回退过滤无效工具后按原始项保留扩展和下标', () => {
    const tool_calls = [
      { index: 0, tag: 'A' },
      { index: 1, tag: 'B', function: { arguments: 'x', extra: 'first' } },
      { tag: 'C', function: { name: 'second', extra: 'second' } },
      { index: 1, tag: 'D', function: { arguments: 'y', extra: 'third' } },
      { index: 0, tag: 'E', function: { arguments: 'z', extra: 'last' } },
    ];
    const normalized = normalizeOpenAiChatFinalToNormalized({ choices: [{ message: { tool_calls } }] }, 'test');
    expect(buildNormalizedFinalToOpenAiChatPayload(normalized)).toMatchObject({
      choices: [{ message: { tool_calls: tool_calls.slice(1) } }],
    });
    expect(buildNormalizedFinalToOpenAiChatChunks(normalized)[0]).toMatchObject({
      choices: [{ delta: { tool_calls: [
        tool_calls[1], { ...tool_calls[2], index: 2 }, tool_calls[3], tool_calls[4],
      ] } }],
    });
  });

  it('消息只有工具时保留显式空值和函数扩展，补齐缺失的 id', () => {
    const normalized = normalizeOpenAiChatFinalToNormalized({
      choices: [{ message: { content: null, tool_calls: [{ function: { name: 'find', arguments: '{}', extra: 1 } }] } }],
    }, 'test');
    expect(buildNormalizedFinalToOpenAiChatPayload(normalized)).toMatchObject({
      choices: [{ message: { content: null, tool_calls: [{ id: 'call_0', function: { name: 'find', extra: 1 } }] } }],
    });
  });

  it('非原生 Chat 整包不复制其他协议的原始字段', () => {
    const normalized = normalizeOpenAiChatFinalToNormalized({
      type: 'message', id: 'msg', content: [{ type: 'text', text: 'ok' }],
      usage: { input_tokens: 3, output_tokens: 1, vendor: true }, vendor: 'private',
    }, 'test');
    const payload = buildNormalizedFinalToOpenAiChatPayload(normalized, {
      promptTokens: 3, completionTokens: 1, totalTokens: 4,
    });
    expect(payload).not.toHaveProperty('vendor');
    expect(payload).toHaveProperty('usage', { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 });
  });

  it('原生 Chat 整包回退到 SSE 时保留原 choice 下标和扩展，用量仅随结束块发送', () => {
    const usage = { prompt_tokens: 1, completion_tokens: 2, total_tokens: 3, custom: true };
    const normalized = normalizeOpenAiChatFinalToNormalized({
      service_tier: 'default', usage,
      choices: [{ index: 4, logprobs: { content: [] }, message: { content: '<think>plan</think>ok', meta: 1 } }],
    }, 'test');
    const chunks = buildNormalizedFinalToOpenAiChatChunks(normalized);
    expect(chunks).toMatchObject([
      {
        object: 'chat.completion.chunk', service_tier: 'default',
        choices: [{ index: 4, logprobs: { content: [] }, delta: { content: 'ok', reasoning_content: 'plan', meta: 1 } }],
      },
      { choices: [{ index: 4, finish_reason: 'stop' }], usage },
    ]);
    expect(chunks[0]).not.toHaveProperty('usage');
    expect(JSON.stringify(chunks)).not.toContain('<think>');
  });

  it('preserves tool-call semantics when bridging normalized tool-turn finals back to chat payloads', () => {
    const normalized = {
      id: 'chatcmpl-tool-1',
      model: 'gpt-5',
      created: 123,
      content: '',
      reasoningContent: 'plan first',
      finishReason: 'tool_calls',
      toolCalls: [{
        id: 'call_1',
        name: 'lookup_weather',
        arguments: '{"city":"Shanghai"}',
      }],
    };

    const payload = buildNormalizedFinalToOpenAiChatPayload(normalized as any, {
      promptTokens: 11,
      completionTokens: 7,
      totalTokens: 18,
    });
    const chunks = buildNormalizedFinalToOpenAiChatChunks(normalized as any);

    expect(payload).toMatchObject({
      id: 'chatcmpl-tool-1',
      model: 'gpt-5',
      choices: [{
        index: 0,
        finish_reason: 'tool_calls',
        message: {
          role: 'assistant',
          content: '',
          reasoning_content: 'plan first',
          tool_calls: [{
            id: 'call_1',
            type: 'function',
            function: {
              name: 'lookup_weather',
              arguments: '{"city":"Shanghai"}',
            },
          }],
        },
      }],
    });
    expect(chunks[0]).toMatchObject({
      id: 'chatcmpl-tool-1',
      model: 'gpt-5',
      choices: [{
        index: 0,
        delta: {
          role: 'assistant',
          content: '',
          reasoning_content: 'plan first',
          tool_calls: [{
            index: 0,
            id: 'call_1',
            type: 'function',
            function: {
              name: 'lookup_weather',
              arguments: '{"city":"Shanghai"}',
            },
          }],
        },
      }],
    });
    expect(chunks[1]).toMatchObject({
      choices: [{
        index: 0,
        finish_reason: 'tool_calls',
      }],
    });
  });

  it('builds synthetic chunks for multi-choice finals even when some choices omit toolCalls', () => {
    const chunks = buildNormalizedFinalToOpenAiChatChunks({
      id: 'chatcmpl-multi-1',
      model: 'gpt-5',
      created: 123,
      content: '',
      reasoningContent: '',
      finishReason: 'stop',
      toolCalls: [],
      choices: [
        {
          index: 0,
          role: 'assistant',
          content: '',
          toolCalls: [{
            id: 'call_multi_1',
            name: 'lookup_weather',
            arguments: '{"city":"Paris"}',
          }],
          finishReason: 'tool_calls',
        },
        {
          index: 1,
          role: 'assistant',
          content: 'done',
          finishReason: 'stop',
        },
      ],
    } as any);

    expect(chunks[0]).toMatchObject({
      choices: [
        {
          index: 0,
          delta: {
            tool_calls: [{
              id: 'call_multi_1',
              type: 'function',
            }],
          },
        },
        {
          index: 1,
          delta: {
            role: 'assistant',
            content: 'done',
          },
        },
      ],
    });
    expect(chunks[1]).toMatchObject({
      choices: [
        { index: 0, finish_reason: 'tool_calls' },
        { index: 1, finish_reason: 'stop' },
      ],
    });
  });
});
