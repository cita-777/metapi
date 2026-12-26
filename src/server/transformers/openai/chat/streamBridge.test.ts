import { describe, expect, it } from 'vitest';

import { createClaudeDownstreamContext } from '../../shared/normalized.js';
import { openAiChatStream } from './streamBridge.js';

function parseSsePayloads(lines: string[]): Array<Record<string, unknown>> {
  return lines
    .filter((line) => line.startsWith('data: ') && line.trim() !== 'data: [DONE]')
    .map((line) => JSON.parse(line.slice(6)) as Record<string, unknown>);
}

describe('openai chat stream bridge', () => {
  it('保留各层流式字段，并优先输出归一化的内容和工具下标', () => {
    const context = openAiChatStream.createContext('test');
    const logprobs = { content: [{ token: 'a', logprob: -0.2 }] };
    const usage = { prompt_tokens: 2, prompt_tokens_details: { cached_tokens: 1, mode: 'partial' } };
    const input = {
      id: 'x', model: 'native', system_fingerprint: 'fp', service_tier: 'default', vendor: { batch: 4 }, usage,
      choices: [{
        index: 0, logprobs, choice_info: false,
        delta: {
          content: '<think>plan</think>', vendor_delta: [1],
          tool_calls: [{ id: 'search', info: true, function: { name: 'query', arguments: '{}', extra: 5 } }],
        },
      }],
    };
    const event = openAiChatStream.normalizeEvent(input, context, 'test');
    context.model = 'display';
    const [chunk] = parseSsePayloads(openAiChatStream.serializeEvent(event, context));
    expect(chunk).toMatchObject({
      object: 'chat.completion.chunk', model: 'display', system_fingerprint: 'fp', service_tier: 'default',
      vendor: { batch: 4 }, usage,
      choices: [{
        index: 0, logprobs, choice_info: false,
        delta: {
          reasoning_content: 'plan', vendor_delta: [1],
          tool_calls: [{ index: 0, id: 'search', info: true, function: { name: 'query', arguments: '{}', extra: 5 } }],
        },
      }],
    });
    expect(JSON.stringify(chunk)).not.toContain('<think>');
    expect(input.choices[0].delta.content).toBe('<think>plan</think>');
  });

  it('按 choice 下标保留乱序扩展，推理别名只输出一次', () => {
    const context = openAiChatStream.createContext('test');
    const event = openAiChatStream.normalizeEvent({
      choices: [
        { index: 4, logprobs: null, delta: { content: 'four', extra: 4 } },
        { index: 1, meta: 'one', delta: { content: 'one', reasoning: 'plan', extra: 1 } },
      ],
    }, context, 'test');
    const [chunk] = parseSsePayloads(openAiChatStream.serializeEvent(event, context));
    expect(chunk.choices).toMatchObject([
      { index: 1, meta: 'one', delta: { content: 'one', reasoning_content: 'plan', extra: 1 } },
      { index: 4, logprobs: null, delta: { content: 'four', extra: 4 } },
    ]);
    expect(JSON.stringify(chunk)).not.toContain('"reasoning":');
    expect(chunk).not.toHaveProperty('usage');
  });

  it('normalizes stream payloads with choice metadata', () => {
    const context = openAiChatStream.createContext('gpt-5');
    const normalized = openAiChatStream.normalizeEvent({
      id: 'chatcmpl-stream-1',
      model: 'gpt-5',
      choices: [{
        index: 0,
        finish_reason: null,
        delta: {
          role: 'assistant',
          content: 'hello',
          reasoning_content: 'think',
        },
      }],
    }, context, 'gpt-5');

    expect(normalized).toMatchObject({
      choiceIndex: 0,
      role: 'assistant',
      contentDelta: 'hello',
      reasoningDelta: 'think',
    });
  });

  it('分批到达的 choice 各自保留推理状态和附加字段', () => {
    const context = openAiChatStream.createContext('test');
    const events = [
      { id: 'first', choices: [{ index: 3, delta: { content: '<thi', extra: 'start' } }] },
      { id: 'next', choices: [{ index: 0, delta: { content: 'plain' } }] },
      { choices: [{ index: 3, delta: { content: 'nk>hidden</think>answer' } }] },
      { choices: [{ index: 0, logprobs: { content: [] } }] },
    ];
    const output = events.flatMap((payload) => parseSsePayloads(openAiChatStream.serializeEvent(
      openAiChatStream.normalizeEvent(payload, context, 'test'), context,
    )));
    expect(output).toMatchObject([
      { id: 'first', choices: [{ index: 3, delta: { extra: 'start' } }] },
      { id: 'next', choices: [{ index: 0, delta: { content: 'plain' } }] },
      { id: 'next', choices: [{ index: 3, delta: { content: 'answer', reasoning_content: 'hidden' } }] },
      { id: 'next', choices: [{ index: 0, logprobs: { content: [] } }] },
    ]);
    expect(output[0].choices).toEqual([{ index: 3, delta: { extra: 'start' } }]);
    expect(output[3].choices).toEqual([{ index: 0, logprobs: { content: [] } }]);
  });

  it('serializes stream events and done markers as openai chat chunks', () => {
    const context = openAiChatStream.createContext('gpt-5');
    const lines = openAiChatStream.serializeEvent({
      role: 'assistant',
      contentDelta: 'hello',
    } as any, context, createClaudeDownstreamContext());
    const doneLines = openAiChatStream.serializeDone(context, createClaudeDownstreamContext());

    const payloads = parseSsePayloads(lines);
    expect(payloads[0]).toMatchObject({
      model: 'gpt-5',
      choices: [{
        index: 0,
        delta: {
          role: 'assistant',
          content: 'hello',
        },
      }],
    });
    expect(doneLines.join('')).toContain('[DONE]');
  });

  it('round-trips tool-call deltas without flattening them into plain text', () => {
    const context = openAiChatStream.createContext('gpt-5');
    const normalized = openAiChatStream.normalizeEvent({
      id: 'chatcmpl-stream-tool-1',
      model: 'gpt-5',
      choices: [{
        index: 0,
        finish_reason: null,
        delta: {
          role: 'assistant',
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
    }, context, 'gpt-5');

    expect(normalized).toMatchObject({
      choiceIndex: 0,
      choiceEvents: [{
        index: 0,
        role: 'assistant',
        toolCallDeltas: [{
          index: 0,
          id: 'call_1',
          name: 'lookup_weather',
          argumentsDelta: '{"city":"Shanghai"}',
        }],
      }],
    });

    const payloads = parseSsePayloads(
      openAiChatStream.serializeEvent(normalized, context, createClaudeDownstreamContext()),
    );

    expect(payloads[0]).toMatchObject({
      model: 'gpt-5',
      choices: [{
        index: 0,
        delta: {
          role: 'assistant',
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
        finish_reason: null,
      }],
    });
  });

  it('does not replay historical tool identity on later multi-choice argument deltas', () => {
    const context = openAiChatStream.createContext('gpt-5');

    const started = openAiChatStream.normalizeEvent({
      id: 'chatcmpl-stream-multi-tool-1',
      model: 'gpt-5',
      choices: [
        {
          index: 0,
          finish_reason: null,
          delta: {
            role: 'assistant',
            content: 'choice-0',
          },
        },
        {
          index: 1,
          finish_reason: null,
          delta: {
            role: 'assistant',
            tool_calls: [{
              index: 0,
              id: 'call_1',
              type: 'function',
              function: {
                name: 'lookup_weather',
              },
            }],
          },
        },
      ],
    }, context, 'gpt-5');

    openAiChatStream.serializeEvent(started, context, createClaudeDownstreamContext());

    const continued = openAiChatStream.normalizeEvent({
      id: 'chatcmpl-stream-multi-tool-1',
      model: 'gpt-5',
      choices: [
        {
          index: 1,
          finish_reason: null,
          delta: {
            tool_calls: [{
              index: 0,
              function: {
                arguments: '{"city":"Shanghai"}',
              },
            }],
          },
        },
      ],
    }, context, 'gpt-5');

    const payloads = parseSsePayloads(
      openAiChatStream.serializeEvent(continued, context, createClaudeDownstreamContext()),
    );
    const toolCall = ((((payloads[0] as any).choices[0] as any).delta.tool_calls[0]) as Record<string, unknown>);

    expect((payloads[0] as any).choices[0]).toMatchObject({
      index: 1,
      delta: {
        tool_calls: [{
          index: 0,
          function: {
            arguments: '{"city":"Shanghai"}',
          },
        }],
      },
      finish_reason: null,
    });
    expect(toolCall.id).toBeUndefined();
    expect(toolCall.type).toBeUndefined();
    expect((toolCall.function as Record<string, unknown>).name).toBeUndefined();
  });
});
