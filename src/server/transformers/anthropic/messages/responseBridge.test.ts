import { describe, expect, it } from 'vitest';

import type { NormalizedFinalResponse } from '../../shared/normalized.js';
import {
  anthropicMessagesResponseBridge,
  buildNormalizedFinalToAnthropicMessagesBody,
  normalizeAnthropicMessagesFinalToNormalized,
} from './responseBridge.js';
import { anthropicMessagesUsage } from './usage.js';

describe('anthropic messages response bridge', () => {
  it('normalizes native anthropic finals into normalized final responses', () => {
    const normalized = normalizeAnthropicMessagesFinalToNormalized({
      id: 'msg_native_1',
      type: 'message',
      role: 'assistant',
      model: 'claude-test',
      content: [
        {
          type: 'thinking',
          thinking: 'plan first',
          signature: 'sig-native',
        },
        {
          type: 'text',
          text: 'done',
        },
      ],
      stop_reason: 'end_turn',
      stop_sequence: null,
      usage: {
        input_tokens: 100,
        output_tokens: 30,
      },
    }, 'claude-test');

    expect(normalized).toMatchObject({
      id: 'msg_native_1',
      model: 'claude-test',
      content: 'done',
      reasoningContent: 'plan first',
    });
  });

  it('builds anthropic messages payloads from normalized final responses', () => {
    const upstreamPayload = {
      id: 'msg_native_1',
      type: 'message',
      role: 'assistant',
      model: 'claude-test',
      content: [
        {
          type: 'thinking',
          thinking: 'plan first',
          signature: 'sig-native',
        },
        {
          type: 'text',
          text: 'done',
        },
      ],
      stop_reason: 'end_turn',
      stop_sequence: null,
      usage: {
        input_tokens: 100,
        output_tokens: 30,
      },
    };

    const normalized = normalizeAnthropicMessagesFinalToNormalized(upstreamPayload, 'claude-test');
    const payload = buildNormalizedFinalToAnthropicMessagesBody(
      normalized,
      anthropicMessagesUsage.fromPayload(upstreamPayload),
    );

    expect(payload).toEqual({
      id: 'msg_native_1',
      type: 'message',
      role: 'assistant',
      model: 'claude-test',
      content: [
        {
          type: 'thinking',
          thinking: 'plan first',
          signature: 'sig-native',
        },
        {
          type: 'text',
          text: 'done',
        },
      ],
      stop_reason: 'end_turn',
      stop_sequence: null,
      usage: {
        input_tokens: 100,
        output_tokens: 30,
      },
    });
  });

  it('preserves responses output-item ordering when serializing to anthropic blocks', () => {
    const normalized = normalizeAnthropicMessagesFinalToNormalized({
      id: 'resp_order_1',
      object: 'response',
      model: 'gpt-5',
      status: 'completed',
      output: [
        {
          id: 'rs_reasoning_1',
          type: 'reasoning',
          encrypted_content: 'metapi:anthropic-signature:sig-resp-1',
          summary: [
            { type: 'summary_text', text: 'plan first' },
          ],
        },
        {
          id: 'fc_weather_1',
          type: 'function_call',
          call_id: 'call_weather_1',
          name: 'lookup_weather',
          arguments: '{"city":"Paris"}',
        },
        {
          id: 'msg_order_1',
          type: 'message',
          role: 'assistant',
          status: 'completed',
          content: [
            { type: 'output_text', text: 'done' },
          ],
        },
      ],
      usage: {
        input_tokens: 12,
        output_tokens: 6,
      },
    }, 'gpt-5');

    const payload = buildNormalizedFinalToAnthropicMessagesBody(normalized, {
      promptTokens: 12,
      completionTokens: 6,
      totalTokens: 18,
    });

    expect(payload.content).toEqual([
      {
        type: 'thinking',
        thinking: 'plan first',
        signature: 'sig-resp-1',
      },
      {
        type: 'tool_use',
        id: 'call_weather_1',
        name: 'lookup_weather',
        input: { city: 'Paris' },
      },
      {
        type: 'text',
        text: 'done',
      },
    ]);
  });

  it('maps responses web_search_call items into anthropic server tool blocks', () => {
    const normalized = normalizeAnthropicMessagesFinalToNormalized({
      id: 'resp_search_1',
      object: 'response',
      model: 'gpt-5',
      status: 'completed',
      output: [
        {
          id: 'ws_1',
          type: 'web_search_call',
          status: 'completed',
          action: {
            query: 'weather in Paris',
          },
        },
        {
          id: 'msg_search_1',
          type: 'message',
          role: 'assistant',
          status: 'completed',
          content: [
            { type: 'output_text', text: 'It is sunny.' },
          ],
        },
      ],
      usage: {
        input_tokens: 9,
        output_tokens: 4,
      },
    }, 'gpt-5');

    const payload = buildNormalizedFinalToAnthropicMessagesBody(normalized, {
      promptTokens: 9,
      completionTokens: 4,
      totalTokens: 13,
    });

    expect(payload.content).toEqual([
      {
        type: 'server_tool_use',
        id: 'srvtoolu_ws_1',
        name: 'web_search',
        input: {
          query: 'weather in Paris',
        },
      },
      {
        type: 'web_search_tool_result',
        tool_use_id: 'srvtoolu_ws_1',
        content: [],
      },
      {
        type: 'text',
        text: 'It is sunny.',
      },
    ]);
  });
});

const normalized: NormalizedFinalResponse = {
  id: 'chatcmpl-1',
  model: 'claude-test',
  created: 456,
  content: 'done',
  reasoningContent: '',
  finishReason: 'stop',
  toolCalls: [],
};

describe('anthropicMessagesResponseBridge.serializeFinal', () => {
  it('round-trips native anthropic thinking/tool/text block order and signature', () => {
    const payload = {
      id: 'msg_native-1',
      type: 'message',
      role: 'assistant',
      model: 'claude-test',
      content: [
        {
          type: 'thinking',
          thinking: 'plan first',
          signature: 'sig-native',
        },
        {
          type: 'tool_use',
          id: 'toolu_lookup',
          name: 'lookup_weather',
          input: { city: 'Paris' },
        },
        {
          type: 'text',
          text: 'done',
        },
      ],
      stop_reason: 'tool_use',
      stop_sequence: null,
      usage: {
        input_tokens: 100,
        output_tokens: 30,
        cache_read_input_tokens: 12,
        cache_creation_input_tokens: 8,
        cache_creation: {
          ephemeral_5m_input_tokens: 5,
          ephemeral_1h_input_tokens: 3,
        },
      },
    };

    const normalized = anthropicMessagesResponseBridge.normalizeFinal(payload, 'claude-test');

    expect(anthropicMessagesResponseBridge.serializeFinal(
      normalized,
      anthropicMessagesUsage.fromPayload(payload),
    )).toEqual({
      id: 'msg_native-1',
      type: 'message',
      role: 'assistant',
      model: 'claude-test',
      content: [
        {
          type: 'thinking',
          thinking: 'plan first',
          signature: 'sig-native',
        },
        {
          type: 'tool_use',
          id: 'toolu_lookup',
          name: 'lookup_weather',
          input: { city: 'Paris' },
        },
        {
          type: 'text',
          text: 'done',
        },
      ],
      stop_reason: 'tool_use',
      stop_sequence: null,
      usage: {
        input_tokens: 100,
        output_tokens: 30,
        cache_read_input_tokens: 12,
        cache_creation_input_tokens: 8,
        cache_creation: {
          ephemeral_5m_input_tokens: 5,
          ephemeral_1h_input_tokens: 3,
        },
      },
    });
  });

  it('preserves anthropic cache read and cache creation semantics from parsed usage', () => {
    expect(anthropicMessagesResponseBridge.serializeFinal(normalized, {
      promptTokens: 100,
      completionTokens: 30,
      totalTokens: 150,
      cacheReadTokens: 12,
      cacheCreationTokens: 8,
      promptTokensIncludeCache: false,
    })).toEqual({
      id: 'msg_chatcmpl-1',
      type: 'message',
      role: 'assistant',
      model: 'claude-test',
      content: [{ type: 'text', text: 'done' }],
      stop_reason: 'end_turn',
      stop_sequence: null,
      usage: {
        input_tokens: 100,
        output_tokens: 30,
        cache_read_input_tokens: 12,
        cache_creation_input_tokens: 8,
      },
    });
  });

  it('emits cache_creation breakdown when detailed anthropic usage fields are available', () => {
    expect(anthropicMessagesResponseBridge.serializeFinal(normalized, {
      promptTokens: 100,
      completionTokens: 30,
      totalTokens: 150,
      cacheReadInputTokens: 12,
      cacheCreationInputTokens: 8,
      ephemeral5mInputTokens: 5,
      ephemeral1hInputTokens: 3,
      promptTokensIncludingCache: 120,
    })).toEqual({
      id: 'msg_chatcmpl-1',
      type: 'message',
      role: 'assistant',
      model: 'claude-test',
      content: [{ type: 'text', text: 'done' }],
      stop_reason: 'end_turn',
      stop_sequence: null,
      usage: {
        input_tokens: 100,
        output_tokens: 30,
        cache_read_input_tokens: 12,
        cache_creation_input_tokens: 8,
        cache_creation: {
          ephemeral_5m_input_tokens: 5,
          ephemeral_1h_input_tokens: 3,
        },
      },
    });
  });

  it('cleans tagged signatures and preserves redacted_thinking for generic normalized finals', () => {
    const payload = anthropicMessagesResponseBridge.serializeFinal({
      id: 'chatcmpl-redacted-1',
      model: 'claude-test',
      created: 456,
      content: 'visible text',
      reasoningContent: 'plan quietly',
      reasoningSignature: 'metapi:anthropic-signature:sig-clean',
      redactedReasoningContent: 'ciphertext',
      finishReason: 'stop',
      toolCalls: [],
    } as any, {
      promptTokens: 9,
      completionTokens: 3,
      totalTokens: 12,
    });

    expect(payload.content).toEqual([
      {
        type: 'thinking',
        thinking: 'plan quietly',
        signature: 'sig-clean',
      },
      {
        type: 'redacted_thinking',
        data: 'ciphertext',
      },
      {
        type: 'text',
        text: 'visible text',
      },
    ]);
  });

  it('cleans tagged native thinking signatures while preserving native anthropic block order', () => {
    const sourcePayload = {
      id: 'msg_native-tagged-1',
      type: 'message',
      role: 'assistant',
      model: 'claude-test',
      content: [
        {
          type: 'thinking',
          thinking: 'plan first',
          signature: 'metapi:anthropic-signature:sig-native',
        },
        {
          type: 'tool_use',
          id: 'toolu_lookup',
          name: 'lookup_weather',
          input: { city: 'Paris' },
        },
        {
          type: 'text',
          text: 'done',
        },
      ],
      stop_reason: 'tool_use',
      stop_sequence: null,
      usage: {
        input_tokens: 100,
        output_tokens: 30,
      },
    };

    const normalized = anthropicMessagesResponseBridge.normalizeFinal(sourcePayload, 'claude-test');
    const payload = anthropicMessagesResponseBridge.serializeFinal(
      normalized,
      anthropicMessagesUsage.fromPayload(sourcePayload),
    );

    expect(payload.content).toEqual([
      {
        type: 'thinking',
        thinking: 'plan first',
        signature: 'sig-native',
      },
      {
        type: 'tool_use',
        id: 'toolu_lookup',
        name: 'lookup_weather',
        input: { city: 'Paris' },
      },
      {
        type: 'text',
        text: 'done',
      },
    ]);
  });
});
