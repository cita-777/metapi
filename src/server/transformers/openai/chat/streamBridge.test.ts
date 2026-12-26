import { describe, expect, it } from 'vitest';

import { createClaudeDownstreamContext } from '../../shared/normalized.js';
import { applyOpenAiChatStreamEvent, createOpenAiChatAggregateState, finalizeOpenAiChatAggregate } from './aggregator.js';
import { normalizeOpenAiChatFinalToNormalized } from './responseBridge.js';
import { openAiChatStream } from './streamBridge.js';

function parseSsePayloads(lines: string[]): Array<Record<string, unknown>> {
  return lines
    .filter((line) => line.startsWith('data: ') && line.trim() !== 'data: [DONE]')
    .map((line) => JSON.parse(line.slice(6)) as Record<string, unknown>);
}

describe('openai chat stream bridge', () => {
  it('聚合结果与结束前交付的正文和推理尾部一致', () => {
    const context = openAiChatStream.createContext('test');
    const state = createOpenAiChatAggregateState();
    for (const choices of [
      [{ index: 0, delta: { content: 'x<' } }, { index: 1, delta: { content: '<think>y' } }],
      [{ index: 1, delta: { content: 'z</thi' }, finish_reason: 'stop' }],
      [{ index: 0, finish_reason: 'length' }],
    ]) {
      const event = openAiChatStream.normalizeEvent({ choices }, context, 'test');
      applyOpenAiChatStreamEvent(state, event);
      openAiChatStream.serializeEvent(event, context);
    }
    expect(finalizeOpenAiChatAggregate(state, normalizeOpenAiChatFinalToNormalized({}, 'test')).choices).toMatchObject([
      { index: 0, content: 'x<', reasoningContent: '', finishReason: 'length' },
      { index: 1, content: '', reasoningContent: 'yz</thi', finishReason: 'stop' },
    ]);
  });

  it.each(['delta', 'message'])('原生流忽略 %s 中未接受的工具列表和角色，保留旧版调用', (key) => {
    const context = openAiChatStream.createContext('test');
    const emit = (fields: unknown) => {
      const event = openAiChatStream.normalizeEvent({ choices: [{ [key]: fields }] }, context, 'test');
      return parseSsePayloads(openAiChatStream.serializeEvent(event, context))[0].choices;
    };
    emit({ content: 'start' });
    expect(emit({ role: 'assistant' })).toEqual([{ index: 0, delta: { role: 'assistant' } }]);
    const function_call = { name: 'legacy', arguments: '{}' };
    for (const tool_calls of [[{ index: 0, tag: 'A' }], null, []]) {
      expect(emit({ content: 'ok', role: 'user', tool_calls, function_call })).toEqual([
        { index: 0, delta: { content: 'ok', function_call } },
      ]);
    }
  });

  it.each(['delta', 'message'])('从 %s 过滤无效工具后仍按原始项合并扩展', (key) => {
    const context = openAiChatStream.createContext('test');
    const tool_calls = [
      { index: 0, tag: 'A', function: { extra: 'ignore' } },
      { index: 1, tag: 'B', function: { arguments: 'x', extra: 'first' } },
      { tag: 'C', function: { name: 'second', extra: 'second' } },
      { index: 1, tag: 'D', function: { arguments: 'y', extra: 'third' } },
      { index: 0, tag: 'E', function: { arguments: 'z', extra: 'last' } },
    ];
    const event = openAiChatStream.normalizeEvent({ choices: [{ [key]: { tool_calls } }] }, context, 'test');
    const [chunk] = parseSsePayloads(openAiChatStream.serializeEvent(event, context));
    expect(chunk.choices).toMatchObject([{ delta: { tool_calls: [
      tool_calls[1], { ...tool_calls[2], index: 2 }, tool_calls[3], tool_calls[4],
    ] } }]);
  });

  it('主次 choice 按 Chat 规则区分分段推理和正文并独立处理跨块标签', () => {
    const context = openAiChatStream.createContext('test');
    const emit = (choices: unknown[]) => parseSsePayloads(openAiChatStream.serializeEvent(
      openAiChatStream.normalizeEvent({ choices }, context, 'test'), context,
    ))[0].choices;
    const first = emit([
      { index: 0, delta: { content: [{ type: 'reasoning', text: 'first' }, { type: 'text', text: 'one' }] } },
      { index: 4, delta: { content: [{ type: 'reasoning', text: 'plan' }] } },
    ]);
    expect(first).toEqual([
      { index: 0, delta: { role: 'assistant', content: 'one', reasoning_content: 'first' } },
      { index: 4, delta: { role: 'assistant', reasoning_content: 'plan' } },
    ]);
    emit([{ index: 4, delta: { content: '<thi' } }]);
    expect(emit([
      { index: 4, delta: { content: 'nk>hidden</think>two' } },
      { index: 0, delta: { content: 'plain' } },
    ])).toMatchObject([
      { index: 0, delta: { content: 'plain' } },
      { index: 4, delta: { content: 'two', reasoning_content: 'hidden' } },
    ]);
  });

  it('非原生 Chat 的流式内容继续按混合协议解析', () => {
    const context = openAiChatStream.createContext('test');
    const event = openAiChatStream.normalizeEvent({
      choices: [{ delta: { content: [{ thought: true, text: 'hidden' }, { text: 'ok' }] } }],
    }, context, 'test', false);
    expect(event).toMatchObject({ contentDelta: 'ok', reasoningDelta: 'hidden' });
    expect(event).not.toHaveProperty('chatPayload');
  });

  it('独立的推理字段不能改变后续正文的跨块标签状态', () => {
    const context = openAiChatStream.createContext('test');
    const events = [{ reasoning_content: '<thi' }, { content: 'next' }].map((delta) => (
      openAiChatStream.normalizeEvent({ choices: [{ delta }] }, context, 'test')
    ));
    expect(events[0].reasoningDelta).toBe('<thi');
    expect(events[0].contentDelta).toBeUndefined();
    expect(events[1].contentDelta).toBe('next');
  });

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

  it('首块空 choices 提供的标识沿用到多 choice 和结束块，纯用量尾块保持原样', () => {
    const context = openAiChatStream.createContext('requested');
    const identity = { id: 'upstream', model: 'resolved', created: 123 };
    const head = { ...identity, choices: [], prompt_filter_results: [{ prompt_index: 0 }] };
    const tail = { choices: [], usage: { total_tokens: 4 } };
    const frames = [
      head,
      { choices: [{ index: 2, delta: { content: '<thi' } }, { index: 0, delta: { content: 'a' } }] },
      { choices: [{ index: 2, delta: { content: 'nk>plan</think>b' }, finish_reason: 'stop' }] },
      { choices: [{ index: 0, finish_reason: 'stop' }] },
      tail,
    ];
    const output = frames.flatMap((payload) => parseSsePayloads(openAiChatStream.serializeEvent(
      openAiChatStream.normalizeEvent(payload, context, 'requested'), context,
    )));
    expect(output).toMatchObject([
      head,
      { ...identity, choices: [{ index: 0, delta: { content: 'a' } }, { index: 2 }] },
      { ...identity, choices: [{ index: 2, delta: { content: 'b', reasoning_content: 'plan' } }] },
      { ...identity, choices: [{ index: 0, finish_reason: 'stop' }] },
      tail,
    ]);
    expect(output.at(-1)).toEqual(tail);
  });

  it('空 choices 忽略空字符串标识，有效时间戳沿用整数归一化', () => {
    const context = openAiChatStream.createContext('requested');
    const initial = { id: context.id, model: context.model, created: context.created };
    const empty = { id: '', model: '  ', created: '', choices: [] };
    openAiChatStream.normalizeEvent(empty, context, 'requested');
    expect(context).toMatchObject(initial);
    openAiChatStream.normalizeEvent({ id: 'later', model: 'actual', created: '42.9', choices: [] }, context, 'requested');
    openAiChatStream.normalizeEvent(empty, context, 'requested');
    expect(context).toMatchObject({ id: 'later', model: 'actual', created: 42 });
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
