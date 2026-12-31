import { describe, expect, it } from 'vitest';
import { asRecord } from '../../../shared/values.js';
import { parseProtocolObject } from '../../../test-fixtures/protocol/serialized.js';

import type { AnthropicExtendedStreamEvent } from './aggregator.js';
import type { AnthropicMessagesNormalizedFinalResponse } from './responseBridge.js';
import { anthropicMessagesTransformer, serializeAnthropicFinalAsStream } from './index.js';

function readEvents(serialized: string) {
  const { events, rest } = anthropicMessagesTransformer.pullSseEvents(serialized);
  expect(rest).toBe('');
  return events.map(({ event, data }) => {
    const { type, index, delta, content_block } = parseProtocolObject(data);
    expect(type).toBe(event);
    return { type, index, delta: asRecord(delta), content_block: asRecord(content_block) };
  });
}

function collectSerializedEvents(events: AnthropicExtendedStreamEvent[]) {
  const streamContext = anthropicMessagesTransformer.createStreamContext('claude-opus-4-6');
  const downstreamContext = anthropicMessagesTransformer.createDownstreamContext();
  const serialized = events
    .flatMap((event) => anthropicMessagesTransformer.serializeStreamEvent(event, streamContext, downstreamContext))
    .join('');

  return readEvents(serialized);
}

describe('anthropicMessagesStream.serializeEvent', () => {
  it.each(['单项', '两项', '第二项已有签名', '仅 ID', '稀疏下标'])('Responses 迟到签名写入仍打开的所属思考块，%s', (mode) => {
    const stream = anthropicMessagesTransformer.createStreamContext('test');
    const downstream = anthropicMessagesTransformer.createDownstreamContext();
    const send = (payload: object) => {
      const event = anthropicMessagesTransformer.transformStreamEvent(payload, stream, 'test');
      const lines = anthropicMessagesTransformer.serializeStreamEvent(event, stream, downstream);
      return readEvents(lines.join(''));
    };
    const items = (mode === '单项' ? ['first'] : ['first', 'second']).map((text) => ({
      type: 'reasoning', id: 'rs_' + text, summary: [{ type: 'summary_text', text }], encrypted_content: 'sig-' + text,
    }));
    const events = items.flatMap((item, index) => {
      const output_index = mode === '仅 ID' ? undefined : mode === '稀疏下标' ? index + 3 : index;
      const signed = index === 1 && mode === '第二项已有签名';
      const summary = send({
        type: 'response.reasoning_summary_text.delta', output_index, item_id: item.id, delta: item.summary[0].text,
      });
      const done = send({
        type: 'response.output_item.done', output_index, item: signed ? item : { ...item, encrypted_content: null },
      });
      expect(done.map((e) => e.delta?.type ?? e.type)).toEqual(signed ? ['signature_delta', 'content_block_stop'] : []);
      return [...summary, ...done];
    });
    events.push(...send({ type: 'response.completed', response: { status: 'completed', output: items } }));
    const blocks = events.filter((e) => e.type === 'content_block_start');
    expect(blocks.map((e) => e.content_block?.type)).toEqual(mode === '单项' ? ['thinking'] : ['thinking', 'thinking', 'thinking']);
    expect(events.filter((e) => e.type === 'content_block_stop').map((e) => e.index)).toEqual(blocks.map((e) => e.index));
    expect(events.filter((e) => e.type === 'content_block_delta').map((e) =>
      [e.index, e.delta?.thinking ?? e.delta?.signature])).toEqual(mode === '单项'
      ? [[0, 'first'], [0, 'sig-first']]
      : [[0, 'first'], [1, 'second'], [1, 'sig-second'], [2, 'sig-first']]);
  });

  it('buffers signature deltas until the active thinking block closes', () => {
    const events = collectSerializedEvents([
      {
        anthropic: {
          startBlock: {
            kind: 'thinking',
            index: 0,
          },
        },
      },
      {
        reasoningDelta: 'step-1',
      },
      {
        anthropic: {
          signatureDelta: 'sig-buffered-until-stop',
        },
      },
      {
        reasoningDelta: 'step-2',
      },
      {
        anthropic: {
          stopBlockIndex: 0,
        },
      },
    ]);

    expect(events.map((item) => ({
      type: item.type,
      deltaType: item.delta?.type,
      thinking: item.delta?.thinking,
      signature: item.delta?.signature,
    }))).toEqual([
      {
        type: 'message_start',
        deltaType: undefined,
        thinking: undefined,
        signature: undefined,
      },
      {
        type: 'content_block_start',
        deltaType: undefined,
        thinking: undefined,
        signature: undefined,
      },
      {
        type: 'content_block_delta',
        deltaType: 'thinking_delta',
        thinking: 'step-1',
        signature: undefined,
      },
      {
        type: 'content_block_delta',
        deltaType: 'thinking_delta',
        thinking: 'step-2',
        signature: undefined,
      },
      {
        type: 'content_block_delta',
        deltaType: 'signature_delta',
        thinking: undefined,
        signature: 'sig-buffered-until-stop',
      },
      {
        type: 'content_block_stop',
        deltaType: undefined,
        thinking: undefined,
        signature: undefined,
      },
    ]);
  });

  it('flushes a buffered signature when an explicit thinking block closes before redacted thinking', () => {
    const events = collectSerializedEvents([
      {
        anthropic: {
          startBlock: {
            kind: 'thinking',
            index: 0,
          },
        },
      },
      {
        anthropic: {
          signatureDelta: 'sig-buffered',
        },
      },
      {
        anthropic: {
          startBlock: {
            kind: 'redacted_thinking',
            index: 1,
          },
          redactedThinkingData: 'ciphertext',
        },
      },
    ]);

    expect(events.map((item) => item.type)).toEqual([
      'message_start',
      'content_block_start',
      'content_block_delta',
      'content_block_stop',
      'content_block_start',
    ]);
    expect(events[1]?.content_block).toEqual({
      type: 'thinking',
      thinking: '',
    });
    expect(events[2]?.delta).toEqual({
      type: 'signature_delta',
      signature: 'sig-buffered',
    });
    expect(events[3]?.index).toBe(0);
    expect(events[4]?.content_block).toEqual({
      type: 'redacted_thinking',
      data: 'ciphertext',
    });
  });

  it('closes the previous tool_use block before starting the next one and keeps JSON increments on the same block', () => {
    const events = collectSerializedEvents([
      {
        toolCallDeltas: [{
          index: 0,
          id: 'call_1',
          name: 'lookup_city',
          argumentsDelta: '{"city":"par',
        }],
      },
      {
        toolCallDeltas: [{
          index: 0,
          argumentsDelta: 'is"}',
        }],
      },
      {
        toolCallDeltas: [{
          index: 1,
          id: 'call_2',
          name: 'lookup_weather',
          argumentsDelta: '{"days":2}',
        }],
      },
    ]);

    expect(events.map((item) => ({
      type: item.type,
      index: item.index,
      blockType: item.content_block?.type,
      deltaType: item.delta?.type,
      partialJson: item.delta?.partial_json,
    }))).toEqual([
      {
        type: 'message_start',
        index: undefined,
        blockType: undefined,
        deltaType: undefined,
        partialJson: undefined,
      },
      {
        type: 'content_block_start',
        index: 0,
        blockType: 'tool_use',
        deltaType: undefined,
        partialJson: undefined,
      },
      {
        type: 'content_block_delta',
        index: 0,
        blockType: undefined,
        deltaType: 'input_json_delta',
        partialJson: '{"city":"par',
      },
      {
        type: 'content_block_delta',
        index: 0,
        blockType: undefined,
        deltaType: 'input_json_delta',
        partialJson: 'is"}',
      },
      {
        type: 'content_block_stop',
        index: 0,
        blockType: undefined,
        deltaType: undefined,
        partialJson: undefined,
      },
      {
        type: 'content_block_start',
        index: 1,
        blockType: 'tool_use',
        deltaType: undefined,
        partialJson: undefined,
      },
      {
        type: 'content_block_delta',
        index: 1,
        blockType: undefined,
        deltaType: 'input_json_delta',
        partialJson: '{"days":2}',
      },
    ]);
  });

  it('flushes a buffered signature on finish even when no thinking delta ever arrived', () => {
    const events = collectSerializedEvents([
      {
        anthropic: {
          signatureDelta: 'sig-finish-only',
        },
      },
      {
        finishReason: 'stop',
        done: true,
      },
    ]);

    expect(events.map((item) => item.type)).toEqual([
      'message_start',
      'content_block_start',
      'content_block_delta',
      'content_block_stop',
      'message_delta',
      'message_stop',
    ]);
    expect(events[1]?.content_block).toEqual({
      type: 'thinking',
      thinking: '',
    });
    expect(events[2]?.delta).toEqual({
      type: 'signature_delta',
      signature: 'sig-finish-only',
    });
    expect(events[4]?.delta).toEqual({
      stop_reason: 'end_turn',
      stop_sequence: null,
    });
  });

  it('keeps redacted_thinking open until an explicit stop arrives', () => {
    const streamContext = anthropicMessagesTransformer.createStreamContext('claude-opus-4-6');
    const downstreamContext = anthropicMessagesTransformer.createDownstreamContext();

    const send = (event: AnthropicExtendedStreamEvent) => readEvents(
      anthropicMessagesTransformer.serializeStreamEvent(event, streamContext, downstreamContext).join(''),
    );
    const startEvents = send({
      anthropic: { startBlock: { kind: 'redacted_thinking', index: 1 }, redactedThinkingData: 'ciphertext' },
    });
    const stopEvents = send({ anthropic: { stopBlockIndex: 1 } });

    expect(startEvents.map((item) => item.type)).toEqual([
      'message_start',
      'content_block_start',
    ]);
    expect(startEvents[1]?.content_block).toEqual({
      type: 'redacted_thinking',
      data: 'ciphertext',
    });
    expect(stopEvents.map((item) => item.type)).toEqual([
      'content_block_stop',
    ]);
    expect(stopEvents[0]?.index).toBe(1);
  });
});

describe('serializeAnthropicFinalAsStream', () => {
  it('emits thinking signature and tool_use blocks for normalized final payloads', () => {
    const streamContext = anthropicMessagesTransformer.createStreamContext('claude-opus-4-6');
    const downstreamContext = anthropicMessagesTransformer.createDownstreamContext();

    const serialized = serializeAnthropicFinalAsStream({
      id: 'resp_final_stream',
      model: 'claude-opus-4-6',
      created: 1700000000,
      content: '',
      reasoningContent: 'plan quietly',
      reasoningSignature: 'sig-final',
      finishReason: 'tool_calls',
      toolCalls: [{
        id: 'call_1',
        name: 'lookup_city',
        arguments: '{"city":"Paris"}',
      }],
    }, streamContext, downstreamContext).join('');

    const events = readEvents(serialized);

    expect(events).toContainEqual(expect.objectContaining({
      type: 'content_block_delta',
      delta: expect.objectContaining({ type: 'signature_delta', signature: 'sig-final' }),
    }));
    expect(events).toContainEqual(expect.objectContaining({
      type: 'content_block_start',
      content_block: expect.objectContaining({ type: 'tool_use', id: 'call_1', name: 'lookup_city' }),
    }));
    expect(events).toContainEqual(expect.objectContaining({
      type: 'content_block_delta',
      delta: expect.objectContaining({ type: 'input_json_delta', partial_json: '{"city":"Paris"}' }),
    }));
  });

  it('preserves native anthropic block order and cleans tagged signatures when serializing fallback streams', () => {
    const streamContext = anthropicMessagesTransformer.createStreamContext('claude-opus-4-6');
    const downstreamContext = anthropicMessagesTransformer.createDownstreamContext();

    const native: AnthropicMessagesNormalizedFinalResponse = {
      id: 'resp_native_order_1',
      model: 'claude-opus-4-6',
      created: 1700000000,
      content: '',
      reasoningContent: '',
      finishReason: 'tool_calls',
      toolCalls: [],
      nativeContent: [
        {
          type: 'thinking',
          thinking: 'plan first',
          signature: 'metapi:anthropic-signature:sig-native',
        },
        {
          type: 'tool_use',
          id: 'toolu_lookup',
          name: 'lookup_city',
          input: { city: 'Paris' },
        },
        {
          type: 'text',
          text: 'done',
        },
      ],
    };
    const serialized = serializeAnthropicFinalAsStream(native, streamContext, downstreamContext).join('');
    const events = readEvents(serialized);

    expect(events
      .filter((item) => item.type === 'content_block_start')
      .map((item) => item.content_block?.type)).toEqual([
      'thinking',
      'tool_use',
      'text',
    ]);
    expect(events).toContainEqual(expect.objectContaining({
      type: 'content_block_delta',
      delta: expect.objectContaining({ type: 'signature_delta', signature: 'sig-native' }),
    }));
    expect(events).toContainEqual(expect.objectContaining({
      type: 'content_block_delta',
      delta: expect.objectContaining({ type: 'input_json_delta', partial_json: '{"city":"Paris"}' }),
    }));
  });

  it('preserves redacted_thinking in generic normalized final fallback streams', () => {
    const streamContext = anthropicMessagesTransformer.createStreamContext('claude-opus-4-6');
    const downstreamContext = anthropicMessagesTransformer.createDownstreamContext();

    const serialized = serializeAnthropicFinalAsStream({
      id: 'resp_redacted_1',
      model: 'claude-opus-4-6',
      created: 1700000000,
      content: 'visible text',
      reasoningContent: 'plan quietly',
      reasoningSignature: 'metapi:anthropic-signature:sig-redacted',
      redactedReasoningContent: 'ciphertext',
      finishReason: 'stop',
      toolCalls: [],
    }, streamContext, downstreamContext).join('');

    const events = readEvents(serialized);

    expect(events
      .filter((item) => item.type === 'content_block_start')
      .map((item) => item.content_block?.type)).toEqual([
      'thinking',
      'redacted_thinking',
      'text',
    ]);
    expect(events).toContainEqual(expect.objectContaining({
      type: 'content_block_start',
      content_block: expect.objectContaining({ type: 'redacted_thinking', data: 'ciphertext' }),
    }));
    expect(events).toContainEqual(expect.objectContaining({
      type: 'content_block_delta',
      delta: expect.objectContaining({ type: 'signature_delta', signature: 'sig-redacted' }),
    }));
  });
});
