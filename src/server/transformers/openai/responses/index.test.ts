import { describe, expect, it } from 'vitest';

import { openAiResponsesTransformer } from './index.js';

describe('openAiResponsesTransformer.inbound', () => {
  it('等价的两种输出格式声明沿用原生 text.format，忽略对象键顺序', () => {
    const text = { format: {
      type: 'json_schema', name: 'answer', schema: { type: 'object', additionalProperties: false }, extension: 'keep',
    }, verbosity: 'high' };
    const request = { model: 'gpt-5', input: 'hello', text, response_format: {
      type: 'json_schema', json_schema: { name: 'answer', schema: { additionalProperties: false, type: 'object' } },
    } };
    const result = openAiResponsesTransformer.transformRequest(request);
    expect(result.value?.parsed.normalizedBody.text).toEqual(text);
    expect(result.value?.parsed.normalizedBody).not.toHaveProperty('response_format');
    expect(request.response_format).toBeDefined();
  });

  it.each([
    { type: 'json_schema', json_schema: { name: 'answer', schema: { type: 'number' } } },
    { type: 'json_schema', json_schema: { name: 'answer', schema: { type: 'string' }, strict: true } },
    { type: 'json_schema' },
  ])('拒绝与 text.format 冲突或不合法的 response_format %j', (response_format) => {
    const text = { format: { type: 'json_schema', name: 'answer', schema: { type: 'string' } } };
    expect(openAiResponsesTransformer.transformRequest({ model: 'gpt-5', input: 'hello', text, response_format })
      .error?.statusCode).toBe(400);
  });

  it('parses responses requests into canonical envelopes', () => {
    const result = openAiResponsesTransformer.parseRequest({
      model: 'gpt-5',
      input: 'hello',
      previous_response_id: 'resp_prev_1',
      prompt_cache_key: 'cache-key',
      reasoning: {
        effort: 'high',
      },
    });

    expect(result.error).toBeUndefined();
    expect(result.value).toMatchObject({
      operation: 'generate',
      surface: 'openai-responses',
      cliProfile: 'generic',
      requestedModel: 'gpt-5',
      stream: false,
      continuation: {
        previousResponseId: 'resp_prev_1',
        promptCacheKey: 'cache-key',
      },
      messages: [
        {
          role: 'user',
          parts: [{ type: 'text', text: 'hello' }],
        },
      ],
      reasoning: {
        effort: 'high',
      },
    });
  });

  it('builds responses requests from canonical envelopes', () => {
    const body = openAiResponsesTransformer.buildProtocolRequest({
      operation: 'generate',
      surface: 'openai-responses',
      cliProfile: 'codex',
      requestedModel: 'gpt-5',
      stream: true,
      messages: [{ role: 'user', parts: [{ type: 'text', text: 'hello' }] }],
      continuation: {
        previousResponseId: 'resp_prev_1',
        promptCacheKey: 'cache-key',
      },
      reasoning: {
        effort: 'high',
      },
    });

    expect(body).toMatchObject({
      model: 'gpt-5',
      stream: true,
      previous_response_id: 'resp_prev_1',
      prompt_cache_key: 'cache-key',
      input: [
        {
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: 'hello' }],
        },
      ],
      reasoning: {
        effort: 'high',
      },
    });
  });

  it('round-trips continuation turnState through responses metadata bridging', () => {
    const built = openAiResponsesTransformer.buildProtocolRequest({
      operation: 'generate',
      surface: 'openai-responses',
      cliProfile: 'codex',
      requestedModel: 'gpt-5',
      stream: false,
      messages: [{ role: 'user', parts: [{ type: 'text', text: 'hello' }] }],
      continuation: {
        turnState: 'turn-state-responses-1',
      },
    });

    expect(built).toMatchObject({
      metadata: {
        metapi_turn_state: 'turn-state-responses-1',
      },
    });

    const parsed = openAiResponsesTransformer.parseRequest({
      model: 'gpt-5',
      input: 'hello',
      metadata: {
        metapi_turn_state: 'turn-state-responses-1',
      },
    });

    expect(parsed.error).toBeUndefined();
    expect(parsed.value).toMatchObject({
      continuation: {
        turnState: 'turn-state-responses-1',
      },
    });
  });

  it('returns a protocol request envelope with a normalized responses body', () => {
    const result = openAiResponsesTransformer.transformRequest({
      model: 'gpt-5',
      input: 'hello',
      reasoning: {
        effort: 'high',
      },
    });

    expect(result.error).toBeUndefined();
    expect(result.value).toMatchObject({
      protocol: 'openai/responses',
      model: 'gpt-5',
      stream: false,
      rawBody: {
        model: 'gpt-5',
        input: 'hello',
      },
      parsed: {
        normalizedBody: {
          model: 'gpt-5',
          input: [
            {
              type: 'message',
              role: 'user',
              content: [
                {
                  type: 'input_text',
                  text: 'hello',
                },
              ],
            },
          ],
          stream: false,
        },
      },
    });
  });

  it('rejects requests without a model at the transformer boundary', () => {
    const result = openAiResponsesTransformer.transformRequest({
      input: 'hello',
    });

    expect(result.error).toEqual({
      statusCode: 400,
      payload: {
        error: {
          message: 'model is required',
          type: 'invalid_request_error',
        },
      },
    });
  });
});
