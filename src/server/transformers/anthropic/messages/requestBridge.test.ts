import { describe, expect, it } from 'vitest';

import {
  buildCanonicalRequestToAnthropicMessagesBody,
  parseAnthropicMessagesRequestToCanonical,
} from './requestBridge.js';

describe('anthropic messages request bridge', () => {
  it.each([true, false])('图文工具结果经过规范请求往返时保留错误状态和同名字面文本 is_error=%s', (failed) => {
    const content = [
      { type: 'text', text: '[tool_result is_error=true]\n' },
      { type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'AA==' } },
    ];
    const result = { type: 'tool_result', tool_use_id: 'a', ...(failed ? { is_error: true } : {}), content };
    const parsed = parseAnthropicMessagesRequestToCanonical({
      model: 'model', max_tokens: 16, messages: [
        { role: 'assistant', content: [{ type: 'tool_use', id: 'a', name: 'lookup', input: {} }] },
        { role: 'user', content: [result] },
      ],
    });
    expect(parsed.value?.messages[1].parts[0]).toMatchObject({ type: 'tool_result', ...(failed ? { isError: true } : {}) });
    expect(buildCanonicalRequestToAnthropicMessagesBody(parsed.value!).messages)
      .toContainEqual({ role: 'user', content: [result] });
  });

  it('parses Anthropic messages bodies into canonical envelopes', () => {
    const result = parseAnthropicMessagesRequestToCanonical({
      model: 'claude-sonnet-4-5',
      max_tokens: 256,
      messages: [
        {
          role: 'user',
          content: [{ type: 'text', text: 'hello' }],
        },
      ],
      metadata: {
        user_id: 'session-claude-1',
        metapi_turn_state: 'turn-state-claude-1',
      },
    });

    expect(result.error).toBeUndefined();
    expect(result.value).toMatchObject({
      surface: 'anthropic-messages',
      requestedModel: 'claude-sonnet-4-5',
      continuation: {
        sessionId: 'session-claude-1',
        turnState: 'turn-state-claude-1',
      },
    });
  });

  it('builds Anthropic messages bodies from canonical envelopes', () => {
    const body = buildCanonicalRequestToAnthropicMessagesBody({
      operation: 'generate',
      surface: 'anthropic-messages',
      cliProfile: 'claude_code',
      requestedModel: 'claude-sonnet-4-5',
      stream: false,
      messages: [{ role: 'user', parts: [{ type: 'text', text: 'hello' }] }],
      continuation: {
        sessionId: 'session-claude-1',
        turnState: 'turn-state-claude-1',
      },
    });

    expect(body).toMatchObject({
      model: 'claude-sonnet-4-5',
      metadata: {
        user_id: 'session-claude-1',
        metapi_turn_state: 'turn-state-claude-1',
      },
    });
  });
});
