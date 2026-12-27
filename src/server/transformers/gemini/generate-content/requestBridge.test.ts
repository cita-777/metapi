import { describe, expect, it } from 'vitest';

import { canonicalRequestFromOpenAiBody } from '../../canonical/openAiRequestBridge.js';
import {
  buildGeminiGenerateContentRequestFromOpenAi,
  buildCanonicalRequestToGeminiGenerateContentBody,
  parseGeminiGenerateContentRequestToCanonical,
} from './requestBridge.js';

describe('gemini generate-content request bridge', () => {
  it('parses Gemini generateContent bodies into canonical envelopes', () => {
    const result = parseGeminiGenerateContentRequestToCanonical({
      model: 'gemini-2.5-pro',
      contents: [
        {
          role: 'user',
          parts: [{ text: 'hello' }],
        },
      ],
      generationConfig: {
        thinkingConfig: {
          thinkingBudget: 512,
        },
      },
    });

    expect(result.error).toBeUndefined();
    expect(result.value).toMatchObject({
      surface: 'gemini-generate-content',
      requestedModel: 'gemini-2.5-pro',
      reasoning: {
        budgetTokens: 512,
      },
      messages: [
        {
          role: 'user',
          parts: [{ type: 'text', text: 'hello' }],
        },
      ],
    });
  });

  it('builds Gemini generateContent bodies from canonical envelopes', () => {
    const body = buildCanonicalRequestToGeminiGenerateContentBody({
      operation: 'generate',
      surface: 'gemini-generate-content',
      cliProfile: 'gemini_cli',
      requestedModel: 'gemini-2.5-pro',
      stream: false,
      messages: [{ role: 'user', parts: [{ type: 'text', text: 'hello' }] }],
      reasoning: {
        budgetTokens: 512,
      },
      tools: [{ name: 'lookup', inputSchema: { type: 'object' } }],
      toolChoice: 'required',
    });

    expect(body).toMatchObject({
      contents: [
        {
          role: 'user',
          parts: [{ text: 'hello' }],
        },
      ],
      tools: [
        {
          functionDeclarations: [
            {
              name: 'lookup',
              parameters: { type: 'object' },
            },
          ],
        },
      ],
      toolConfig: {
        functionCallingConfig: {
          mode: 'ANY',
        },
      },
      generationConfig: {
        thinkingConfig: {
          thinkingBudget: 512,
        },
      },
    });
  });

  it('injects provider thought signatures into functionCall parts', () => {
    const result = buildGeminiGenerateContentRequestFromOpenAi({
      modelName: 'gemini-3-flash-preview',
      body: {
        model: 'gemini-3-flash-preview',
        messages: [
          { role: 'user', content: 'What is the weather?' },
          {
            role: 'assistant',
            content: 'Let me check.',
            tool_calls: [
              {
                id: 'call_123',
                type: 'function',
                function: { name: 'get_weather', arguments: '{"city":"Tokyo"}' },
                provider_specific_fields: { thought_signature: 'real_sig_abc' },
              },
            ],
          },
          { role: 'tool', tool_call_id: 'call_123', content: '{"temp":"22C"}' },
        ],
      },
    }) as Record<string, unknown>;

    const contents = result.contents as Array<Record<string, unknown>>;
    const modelMessages = contents.filter((content) => content.role === 'model');
    const functionCallParts = modelMessages
      .flatMap((message) => message.parts as Array<Record<string, unknown>>)
      .filter((part) => 'functionCall' in part);

    expect(functionCallParts).toHaveLength(1);
    expect(functionCallParts[0].thoughtSignature).toBe('real_sig_abc');
  });

  it('splits text and signed functionCall parts into separate model messages', () => {
    const result = buildGeminiGenerateContentRequestFromOpenAi({
      modelName: 'gemini-3-flash-preview',
      body: {
        model: 'gemini-3-flash-preview',
        messages: [
          { role: 'user', content: 'Read the file.' },
          {
            role: 'assistant',
            content: 'I will read it.',
            tool_calls: [
              {
                id: 'call_456',
                type: 'function',
                function: { name: 'Read', arguments: '{"path":"/tmp/x"}' },
                provider_specific_fields: { thought_signature: 'sig_split_test' },
              },
            ],
          },
          { role: 'tool', tool_call_id: 'call_456', content: 'file content here' },
        ],
      },
    }) as Record<string, unknown>;

    const contents = result.contents as Array<Record<string, unknown>>;
    const modelMessages = contents.filter((content) => content.role === 'model');

    expect(modelMessages).toHaveLength(2);
    const textParts = modelMessages[0].parts as Array<Record<string, unknown>>;
    expect(textParts.every((part) => 'text' in part && !('thoughtSignature' in part))).toBe(true);
    expect((modelMessages[1].parts as Array<Record<string, unknown>>).every((part) => 'functionCall' in part)).toBe(true);
    expect((modelMessages[1].parts as Array<Record<string, unknown>>)[0].thoughtSignature).toBe('sig_split_test');
  });

  it('disables thinking config when signatures are missing for non-gemini targets', () => {
    const result = buildGeminiGenerateContentRequestFromOpenAi({
      modelName: 'claude-sonnet-4-5',
      body: {
        model: 'claude-sonnet-4-5',
        reasoning_effort: 'high',
        messages: [
          { role: 'user', content: 'Do something.' },
          {
            role: 'assistant',
            tool_calls: [
              {
                id: 'call_no_sig_non_gemini',
                type: 'function',
                function: { name: 'Bash', arguments: '{"command":"ls"}' },
              },
            ],
          },
          { role: 'tool', tool_call_id: 'call_no_sig_non_gemini', content: 'file1\nfile2' },
        ],
      },
    }) as Record<string, unknown>;

    const contents = result.contents as Array<Record<string, unknown>>;
    const modelMessages = contents.filter((content) => content.role === 'model');
    const functionCallParts = modelMessages
      .flatMap((message) => message.parts as Array<Record<string, unknown>>)
      .filter((part) => 'functionCall' in part);

    expect(functionCallParts).toHaveLength(1);
    expect(functionCallParts[0].thoughtSignature).toBeUndefined();
    expect((result.generationConfig as Record<string, unknown> | undefined)?.thinkingConfig).toBeUndefined();
  });

  it('injects a dummy thought signature when thinking is enabled and no signature is available', () => {
    const result = buildGeminiGenerateContentRequestFromOpenAi({
      modelName: 'gemini-3-flash-preview',
      body: {
        model: 'gemini-3-flash-preview',
        reasoning_effort: 'high',
        messages: [
          { role: 'user', content: 'Do something.' },
          {
            role: 'assistant',
            tool_calls: [
              {
                id: 'call_no_sig',
                type: 'function',
                function: { name: 'Bash', arguments: '{"command":"ls"}' },
              },
            ],
          },
          { role: 'tool', tool_call_id: 'call_no_sig', content: 'file1\nfile2' },
        ],
      },
    }) as Record<string, unknown>;

    const contents = result.contents as Array<Record<string, unknown>>;
    const modelMessages = contents.filter((content) => content.role === 'model');
    const functionCallParts = modelMessages
      .flatMap((message) => message.parts as Array<Record<string, unknown>>)
      .filter((part) => 'functionCall' in part);

    expect(functionCallParts).toHaveLength(1);
    expect(typeof functionCallParts[0].thoughtSignature).toBe('string');
    expect((functionCallParts[0].thoughtSignature as string).length).toBeGreaterThan(0);
  });

  it('preserves IDs and names for parallel OpenAI tool calls returned out of order', () => {
    const result = buildGeminiGenerateContentRequestFromOpenAi({
      modelName: 'gemini-3-flash-preview',
      body: {
        model: 'gemini-3-flash-preview',
        messages: [
          { role: 'user', content: 'Read two files.' },
          {
            role: 'assistant',
            tool_calls: [
              {
                id: 'call_a',
                type: 'function',
                function: { name: 'Read', arguments: '{"path":"/a"}' },
                provider_specific_fields: { thought_signature: 'sig_a' },
              },
              {
                id: 'call_b',
                type: 'function',
                function: { name: 'Read', arguments: '{"path":"/b"}' },
                provider_specific_fields: { thought_signature: 'sig_b' },
              },
            ],
          },
          { role: 'tool', tool_call_id: 'call_b', content: 'content b' },
          { role: 'tool', tool_call_id: 'call_a', content: 'content a' },
        ],
      },
    }) as Record<string, unknown>;

    expect(result.contents).toMatchObject([
      { role: 'user' },
      { role: 'model', parts: [
        { functionCall: { name: 'Read', id: 'call_a' }, thoughtSignature: 'sig_a' },
        { functionCall: { name: 'Read', id: 'call_b' }, thoughtSignature: 'sig_b' },
      ] },
      { parts: [{ functionResponse: { name: 'Read', id: 'call_b', response: { result: 'content b' } } }] },
      { parts: [{ functionResponse: { name: 'Read', id: 'call_a', response: { result: 'content a' } } }] },
    ]);
  });

  it('does not inject thoughtSignature when thinking is not enabled', () => {
    const result = buildGeminiGenerateContentRequestFromOpenAi({
      body: {
        model: 'gemini-2.5-flash',
        messages: [
          { role: 'user', content: 'Hello' },
          {
            role: 'assistant',
            tool_calls: [
              {
                id: 'call_no_think',
                type: 'function',
                function: { name: 'Read', arguments: '{"path":"/x"}' },
              },
            ],
          },
          { role: 'tool', tool_call_id: 'call_no_think', content: 'data' },
        ],
      },
      modelName: 'gemini-2.5-flash',
    }) as Record<string, unknown>;

    const contents = result.contents as Array<Record<string, unknown>>;
    const modelMsgs = contents.filter((c) => c.role === 'model');
    const fcParts = modelMsgs
      .flatMap((m) => (m.parts as Array<Record<string, unknown>>))
      .filter((p) => 'functionCall' in p);

    expect(fcParts.length).toBe(1);
    // No thinking → no signature injected
    expect(fcParts[0].thoughtSignature).toBeUndefined();
  });

  it('injects dummy signature for Gemini 3 tool history even without explicit thinking config', () => {
    const result = buildGeminiGenerateContentRequestFromOpenAi({
      body: {
        model: 'gemini-3.5-flash',
        messages: [
          { role: 'user', content: 'List files.' },
          {
            role: 'assistant',
            tool_calls: [
              {
                id: 'call_ls',
                type: 'function',
                function: { name: 'ls', arguments: '{"path":"/tmp"}' },
              },
            ],
          },
          { role: 'tool', tool_call_id: 'call_ls', content: 'file1\nfile2' },
        ],
      },
      modelName: 'gemini-3.5-flash',
    }) as Record<string, unknown>;

    const contents = result.contents as Array<Record<string, unknown>>;
    const modelMsgs = contents.filter((c) => c.role === 'model');
    const fcParts = modelMsgs
      .flatMap((m) => (m.parts as Array<Record<string, unknown>>))
      .filter((p) => 'functionCall' in p);

    expect(fcParts).toHaveLength(1);
    expect(fcParts[0].thoughtSignature).toEqual(expect.any(String));
  });

  it('uses canonical tool-call names for Gemini functionResponse parts', () => {
    const body = buildCanonicalRequestToGeminiGenerateContentBody({
      operation: 'generate',
      surface: 'gemini-generate-content',
      cliProfile: 'generic',
      requestedModel: 'gemini-2.5-pro',
      stream: false,
      messages: [
        {
          role: 'assistant',
          parts: [{
            type: 'tool_call',
            id: 'call_weather',
            name: 'lookup_weather',
            argumentsJson: '{"city":"Paris"}',
          }],
        },
        {
          role: 'tool',
          parts: [{
            type: 'tool_result',
            toolCallId: 'call_weather',
            resultJson: { temperature: '22C' },
          }],
        },
      ],
    });

    expect(body.contents).toEqual([
      {
        role: 'model',
        parts: [{
          functionCall: {
            id: 'call_weather',
            name: 'lookup_weather',
            args: { city: 'Paris' },
          },
        }],
      },
      {
        role: 'user',
        parts: [{
          functionResponse: {
            id: 'call_weather',
            name: 'lookup_weather',
            response: {
              result: { temperature: '22C' },
            },
          },
        }],
      },
    ]);
  });

  it('Gemini 工具历史经规范请求往返后恢复对应的函数名和 ID', () => {
    const parsed = parseGeminiGenerateContentRequestToCanonical({
      model: 'gemini-fixture',
      contents: [
        { role: 'model', parts: [{ functionCall: { name: 'lookup' } }, { functionCall: { id: 'given', name: 'read' } }] },
        { role: 'user', parts: [
          { functionResponse: { id: 'given', name: 'read', response: { value: 1 } } },
          { functionResponse: { name: 'lookup', response: { value: 2 } } },
        ] },
      ],
    });
    expect(buildCanonicalRequestToGeminiGenerateContentBody(parsed.value!).contents).toMatchObject([
      { role: 'model', parts: [
        { functionCall: { name: 'lookup', id: 'call_0' } }, { functionCall: { name: 'read', id: 'given' } },
      ] },
      { role: 'user', parts: [{ functionResponse: { id: 'given', name: 'read' } }] },
      { role: 'user', parts: [{ functionResponse: { id: 'call_0', name: 'lookup' } }] },
    ]);
  });

  it('maps OpenAI generic file blocks to Gemini inlineData parts', () => {
    const canonical = canonicalRequestFromOpenAiBody({
      surface: 'openai-chat',
      body: {
        model: 'gemini-2.5-pro',
        messages: [
          {
            role: 'user',
            content: [
              { type: 'text', text: 'summarize this file' },
              {
                type: 'file',
                file: {
                  filename: 'brief.pdf',
                  mime_type: 'application/pdf',
                  file_data: 'JVBERi0xLjc=',
                },
              },
            ],
          },
        ],
      },
    });

    const request = buildCanonicalRequestToGeminiGenerateContentBody(canonical);
    expect(request.contents).toEqual([
      {
        role: 'user',
        parts: [
          { text: 'summarize this file' },
          {
            inlineData: {
              mimeType: 'application/pdf',
              data: 'JVBERi0xLjc=',
            },
          },
        ],
      },
    ]);
  });
});

it('兼容和规范请求保留图片位置、文本边界和 JSON Schema', () => {
  const url = 'https://example.com/image.png';
  const schema = { type: 'object', properties: { response_mime_type: { type: 'string' } }, additionalProperties: false };
  const body = {
    model: 'model',
    messages: [{ role: 'user', content: [
      { type: 'text', text: '\n  before' }, { type: 'image_url', image_url: { url } },
      { type: 'text', text: 'after\t' }, { type: 'image_url', image_url: { url: 'data:image/png;base64,AA==' } },
    ] }],
    response_format: { type: 'json_schema', json_schema: { name: 'answer', schema } },
  };
  const canonical = canonicalRequestFromOpenAiBody({ body, surface: 'openai-chat' });
  for (const request of [
    buildGeminiGenerateContentRequestFromOpenAi({ body, modelName: 'model' }),
    buildCanonicalRequestToGeminiGenerateContentBody(canonical),
  ]) {
    expect(request).toMatchObject({
      contents: [{ role: 'user', parts: [
        { text: '\n  before' }, { fileData: { fileUri: url } },
        { text: 'after\t' }, { inlineData: { mimeType: 'image/png', data: 'AA==' } },
      ] }],
      generationConfig: { responseMimeType: 'application/json', responseJsonSchema: schema },
    });
  }
});

it('工具结果的下划线图片字段经规范请求往返后仍绑定到调用，保留普通响应对象的用户键名', () => {
  const parsed = parseGeminiGenerateContentRequestToCanonical({
    model: 'model',
    contents: [
      { role: 'model', parts: [{ function_call: { id: 'a', name: 'lookup' } }] },
      { role: 'user', parts: [{ function_response: {
        name: 'lookup', id: 'a', response: { user_id: 1 },
        parts: [{ inline_data: { mime_type: 'image/jpeg', data: 'AA==' } }],
      } }] },
    ],
  });
  expect(buildCanonicalRequestToGeminiGenerateContentBody(parsed.value!).contents).toMatchObject([
    { role: 'model', parts: [{ functionCall: { name: 'lookup', id: 'a' } }] },
    { role: 'user', parts: [{ functionResponse: {
      name: 'lookup', id: 'a', response: { result: { user_id: 1 } }, parts: [{ inlineData: { mimeType: 'image/jpeg', data: 'AA==' } }],
    } }] },
  ]);
});

it('来自 Responses 的指示已在系统消息中时只发送一次', () => {
  const instructions = '  rule\n';
  const request = buildGeminiGenerateContentRequestFromOpenAi({
    modelName: 'model', instructions,
    body: { messages: [{ role: 'system', content: instructions }, { role: 'user', content: 'start' }] },
  });
  expect(request.systemInstruction).toMatchObject({ parts: [{ text: instructions }] });
});

it.each([
  { user_id: 1, items: ['a', 'b'] },
  { type: 'directory', entries: ['a'] },
])('普通对象工具结果不被误读为多模态内容块 %j', (result) => {
  const body = { model: 'model', messages: [
    { role: 'assistant', tool_calls: [{ id: 'a', type: 'function', function: { name: 'lookup', arguments: '{}' } }] },
    { role: 'tool', tool_call_id: 'a', content: result },
  ] };
  const canonical = canonicalRequestFromOpenAiBody({ body, surface: 'openai-chat' });
  for (const request of [
    buildGeminiGenerateContentRequestFromOpenAi({ body, modelName: 'model' }),
    buildCanonicalRequestToGeminiGenerateContentBody(canonical),
  ]) {
    expect(request.contents).toMatchObject([
      { role: 'model' }, { parts: [{ functionResponse: { id: 'a', name: 'lookup', response: { result } } }] },
    ]);
  }
});
