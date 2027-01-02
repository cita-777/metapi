import { describe, expect, it } from 'vitest';

import { createGeminiGenerateContentAggregateState } from './aggregator.js';
import { extractGeminiGenerateContentResponseMetadata, serializeGeminiGenerateContentAggregateResponse } from './responseBridge.js';
import { extractGeminiUsage } from './usage.js';
import {
  applyJsonPayloadToAggregate,
  applySsePayloadsToAggregate,
  serializeUpstreamJsonPayload,
  consumeUpstreamSseBuffer,
  geminiGenerateContentStream,
  parseGeminiStreamPayload,
  serializeAggregateSsePayload,
} from './streamBridge.js';

describe('gemini generate-content stream bridge', () => {
  it('parses SSE payloads and preserves trailing rest blocks', () => {
    const parsed = parseGeminiStreamPayload([
      'data: {"responseId":"resp-1","candidates":[{"content":{"parts":[{"text":"hello"}]}}]}',
      '',
      'data: [DONE]',
      '',
      'data: {"responseId":"partial"',
    ].join('\n'), 'text/event-stream');

    expect(parsed.format).toBe('sse');
    expect(parsed.events).toHaveLength(1);
    expect(parsed.rest).toBe('data: {"responseId":"partial"');
  });

  it.each([
    [false, true], [true, false], [true, true], [false, false],
  ])('流式响应按上下游决定封装，保留分块、用量和结束标记 (%s → %s)', (upstream, downstream) => {
    const state = createGeminiGenerateContentAggregateState();
    const event = { candidates: [{ content: { parts: [{ text: 'hello' }] } }], usageMetadata: { totalTokenCount: 7 } };
    const envelope = { upstream, downstream };
    const data = (wrap: boolean) => `data: ${JSON.stringify(wrap ? { response: event } : event)}`;
    const prefix = data(upstream).slice(0, 9);
    const first = consumeUpstreamSseBuffer(state, prefix, envelope);
    expect(first.lines).toEqual([]);
    const done = 'data: [DONE]\r\n\r\n';
    const result = consumeUpstreamSseBuffer(state, first.rest + data(upstream).slice(9) + '\r\n\r\n' + done, envelope);
    expect(result.events).toEqual([event]);
    expect(result.lines.map((s) => s.trim())).toEqual([data(downstream), done.trim()]);
    expect(result.rest).toBe('');
    expect(state.usage).toMatchObject({ totalTokenCount: 7 });
  });

  it('aggregates upstream SSE blocks while preserving raw lines and serializable final output', () => {
    const state = geminiGenerateContentStream.createAggregateState();
    const result = applySsePayloadsToAggregate(state, [
      'data: {"responseId":"resp-1","candidates":[{"content":{"parts":[{"text":"hello"}]},"finishReason":"STOP"}]}',
      '',
      'data: [DONE]',
      '',
      '',
    ].join('\n'));

    expect(result.lines).toHaveLength(2);
    expect(result.events).toHaveLength(1);
    expect(result.rest).toBe('');
    expect(serializeAggregateSsePayload(result.state)).toContain('"responseId":"resp-1"');
  });

  it('treats stringified json payloads as json when content type is not sse', () => {
    const payload = JSON.stringify([
      {
        responseId: 'resp-json-string',
        candidates: [
          {
            index: 0,
            finishReason: 'STOP',
            content: {
              parts: [{ text: 'json-string-body' }],
            },
          },
        ],
      },
    ]);

    expect(parseGeminiStreamPayload(payload, 'application/json')).toEqual({
      format: 'json',
      events: [
        {
          responseId: 'resp-json-string',
          candidates: [
            {
              index: 0,
              finishReason: 'STOP',
              content: {
                parts: [{ text: 'json-string-body' }],
              },
            },
          ],
        },
      ],
      rest: '',
    });
  });

  it('aggregates SSE and JSON-array payloads into the same final semantics', () => {
    const requestPayload = {
      systemInstruction: { role: 'system', parts: [{ text: 'system prompt' }] },
      cachedContent: 'cached/abc',
      generationConfig: {
        responseModalities: ['TEXT'],
        responseSchema: { type: 'object' },
        responseMimeType: 'application/json',
      },
      tools: [
        { googleSearch: {} },
        { codeExecution: {} },
      ],
    };

    const chunks = [
      {
        responseId: 'resp-1',
        modelVersion: 'gemini-2.5-pro',
        candidates: [
          {
            index: 0,
            content: {
              parts: [{ text: 'thinking', thought: true, thoughtSignature: 'sig-1' }],
            },
            groundingMetadata: { webSearchQueries: ['cat'] },
            citationMetadata: { citations: [{ uri: 'https://a.example.com' }] },
          },
          {
            index: 1,
            content: {
              parts: [{ text: 'alt-answer' }],
            },
            groundingMetadata: { webSearchQueries: ['dog'] },
            citationMetadata: { citations: [{ uri: 'https://b.example.com' }] },
          },
        ],
      },
      {
        responseId: 'resp-1',
        modelVersion: 'gemini-2.5-pro',
        candidates: [
          {
            index: 0,
            finishReason: 'STOP',
            content: {
              parts: [{ text: 'answer' }],
            },
          },
          {
            index: 1,
            finishReason: 'MAX_TOKENS',
            content: {
              parts: [{ functionCall: { id: 'tool-1', name: 'lookup', args: { q: 'cat' } }, thoughtSignature: 'sig-tool-1' }],
            },
          },
        ],
        usageMetadata: {
          promptTokenCount: 10,
          candidatesTokenCount: 4,
          totalTokenCount: 16,
          cachedContentTokenCount: 3,
          thoughtsTokenCount: 2,
        },
      },
    ];

    const ssePayload = `${chunks
      .map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`)
      .join('')}data: [DONE]\n\n`;

    const sseState = createGeminiGenerateContentAggregateState();
    const sseResult = applySsePayloadsToAggregate(sseState, ssePayload);

    const jsonState = createGeminiGenerateContentAggregateState();
    applyJsonPayloadToAggregate(jsonState, chunks);

    expect(sseResult.rest).toBe('');
    expect(serializeGeminiGenerateContentAggregateResponse(sseResult.state)).toEqual(
      serializeGeminiGenerateContentAggregateResponse(jsonState),
    );
    expect(extractGeminiGenerateContentResponseMetadata(sseResult.state, requestPayload)).toEqual(
      extractGeminiGenerateContentResponseMetadata(jsonState, requestPayload),
    );
    expect(extractGeminiUsage(sseResult.state)).toEqual(
      extractGeminiUsage(jsonState),
    );
    expect(serializeAggregateSsePayload(sseResult.state)).toBe(
      `data: ${JSON.stringify(serializeGeminiGenerateContentAggregateResponse(jsonState))}\n\n`,
    );
  });

  it('keeps trailing rest for partial SSE blocks and ignores done markers', () => {
    const state = createGeminiGenerateContentAggregateState();
    const payload = [
      'data: {"responseId":"resp-1","candidates":[{"content":{"parts":[{"text":"hello"}]}}]}',
      '',
      'data: [DONE]',
      '',
      'data: {"responseId":"resp-1"',
    ].join('\n');

    const result = applySsePayloadsToAggregate(state, payload);

    expect(result.rest).toBe('data: {"responseId":"resp-1"');
    expect(serializeGeminiGenerateContentAggregateResponse(result.state)).toEqual({
      responseId: 'resp-1',
      candidates: [
        {
          index: 0,
          content: {
            role: 'model',
            parts: [{ text: 'hello' }],
          },
        },
      ],
    });
  });

  it('returns raw upstream sse blocks and reads only usage', () => {
    const state = createGeminiGenerateContentAggregateState();
    const firstBlock = 'data: {"promptFeedback":{"blockReason":"BLOCK_REASON_UNSPECIFIED"},"candidates":[{"content":{"parts":[{"functionCall":{"id":"tool-1","name":"lookup","args":{"q":"cat"}},"thoughtSignature":"sig-tool-1"}]}}]}\r\n\r\n';
    const secondBlock = 'data: {"candidates":[{"content":{"parts":[{"text":"answer"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":4,"totalTokenCount":14}}\r\n\r\n';
    const doneBlock = 'data: [DONE]\r\n\r\n';
    const result = consumeUpstreamSseBuffer(
      state,
      `${firstBlock}${secondBlock}${doneBlock}data: {"responseId":"partial"`,
    );

    expect(result.lines).toEqual([firstBlock, secondBlock, doneBlock]);
    expect(result.events).toEqual([
      {
        promptFeedback: { blockReason: 'BLOCK_REASON_UNSPECIFIED' },
        candidates: [
          {
            content: {
              parts: [{ functionCall: { id: 'tool-1', name: 'lookup', args: { q: 'cat' } }, thoughtSignature: 'sig-tool-1' }],
            },
          },
        ],
      },
      {
        candidates: [
          {
            content: {
              parts: [{ text: 'answer' }],
            },
            finishReason: 'STOP',
          },
        ],
        usageMetadata: {
          promptTokenCount: 10,
          candidatesTokenCount: 4,
          totalTokenCount: 14,
        },
      },
    ]);
    expect(result.rest).toBe('data: {"responseId":"partial"');
    expect(state.candidates.size).toBe(0);
    expect(extractGeminiUsage(state)).toEqual({
      promptTokens: 10,
      completionTokens: 4,
      totalTokens: 14,
      cachedTokens: 0,
      cacheReadTokens: 0,
      cacheCreationTokens: 0,
      reasoningTokens: 0,
    });
  });

  it('normalizes object payloads through the JSON-array path', () => {
    const state = createGeminiGenerateContentAggregateState();

    applyJsonPayloadToAggregate(state, {
      responseId: 'resp-2',
      candidates: [
        {
          index: 0,
          finishReason: 'STOP',
          content: {
            parts: [{ text: 'single-object' }],
          },
        },
      ],
    });

    expect(geminiGenerateContentStream.parseJsonArrayPayload({
      responseId: 'resp-2',
    })).toEqual([{ responseId: 'resp-2' }]);
    expect(serializeGeminiGenerateContentAggregateResponse(state)).toEqual({
      responseId: 'resp-2',
      candidates: [
        {
          index: 0,
          finishReason: 'STOP',
          content: {
            role: 'model',
            parts: [{ text: 'single-object' }],
          },
        },
      ],
    });
  });

  it.each([false, true])('整段 JSON 原样返回，单独读取统计，不重新组织候选 (stream=%s)', (stream) => {
    const state = createGeminiGenerateContentAggregateState();
    const payload = {
      createTime: '2026-01-01T00:00:00Z', promptFeedback: { safetyRatings: [] }, extension: 1,
      candidates: [
        { index: 1, safetyRatings: [], avgLogprobs: 0, finishMessage: 'done', extra: true,
          content: { parts: [{ text: 'a' }, { text: 'b' }] } },
        { index: 0, content: { parts: [{ text: 'other' }] } },
      ],
      usageMetadata: { totalTokenCount: 8, promptTokensDetails: [{ modality: 'TEXT', tokenCount: 6 }] },
    };
    expect(serializeUpstreamJsonPayload(state, payload, stream)).toBe(payload);
    expect(state.usage.totalTokenCount).toBe(8);
    expect(state.candidates.size).toBe(0);
  });

  it('内部 JSON 数组只在需要时拆封或包装，分帧统计用量', () => {
    const events = [
      { usageMetadata: { promptTokenCount: 2 }, promptFeedback: { safetyRatings: [] } },
      { usageMetadata: { totalTokenCount: 3 }, extra: true },
    ];
    const wrapped = events.map((response) => ({ response, other: 'kept' }));
    const envelope = { upstream: true, downstream: true };
    const state = createGeminiGenerateContentAggregateState();
    expect(serializeUpstreamJsonPayload(state, wrapped, true, envelope)).toBe(wrapped);
    expect(state.usage).toEqual({ promptTokenCount: 2, totalTokenCount: 3 });
    expect(serializeUpstreamJsonPayload(state, events, true, envelope)).toEqual({ response: events });
    expect(serializeUpstreamJsonPayload(state, events, true, { ...envelope, upstream: false })).toEqual({ response: events });
    expect(serializeUpstreamJsonPayload(state, { response: events }, true, { ...envelope, downstream: false })).toBe(events);
    const result = geminiGenerateContentStream.resolveUpstreamBody({
      state: geminiGenerateContentStream.createStreamState(), envelope, aggregate: true,
      raw: JSON.stringify({ response: events }), contentType: 'application/json',
    });
    expect(result.failure).toContain('finishReason');
  });

  it('SSE 数组帧和尾帧沿用各自上报的用量，忽略工具参数中的同名字段', () => {
    const state = createGeminiGenerateContentAggregateState();
    const frame = [{ usageMetadata: { promptTokenCount: 4 } }, {
      candidates: [{ content: { parts: [{ functionCall: { name: 'count', args: { totalTokens: 999 } } }] } }],
    }];
    consumeUpstreamSseBuffer(state, `data: ${JSON.stringify(frame)}\n\ndata: {"usageMetadata":{"totalTokenCount":9}}\n\n`);
    expect(state.usage).toEqual({ promptTokenCount: 4, totalTokenCount: 9 });
    expect(state.candidates.size).toBe(0);
  });

  it('保留被阻止时的空候选和缺省字段', () => {
    for (const payload of [{ candidates: [] }, { promptFeedback: { blockReason: 'SAFETY' } }]) {
      expect(serializeUpstreamJsonPayload(createGeminiGenerateContentAggregateState(), payload)).toEqual(payload);
    }
  });

  it('keeps json stream chunks raw while still aggregating usage', () => {
    const state = createGeminiGenerateContentAggregateState();
    const payload = [
      {
        promptFeedback: { blockReason: 'BLOCK_REASON_UNSPECIFIED' },
        candidates: [
          {
            content: {
              parts: [{ functionCall: { id: 'tool-1', name: 'lookup', args: { q: 'cat' } } }],
            },
          },
        ],
      },
      {
        serverContent: { modelTurn: { parts: [{ text: 'tool result received' }] } },
        candidates: [
          {
            content: {
              parts: [{ text: 'final answer' }],
            },
            finishReason: 'STOP',
          },
        ],
        usageMetadata: {
          promptTokenCount: 8,
          candidatesTokenCount: 5,
          totalTokenCount: 13,
        },
      },
    ];

    expect(serializeUpstreamJsonPayload(state, payload, true)).toEqual(payload);
    expect(state.candidates.size).toBe(0);
    expect(extractGeminiUsage(state)).toEqual({
      promptTokens: 8,
      completionTokens: 5,
      totalTokens: 13,
      cachedTokens: 0,
      cacheReadTokens: 0,
      cacheCreationTokens: 0,
      reasoningTokens: 0,
    });
  });
});

describe('Gemini 流的结束依据', () => {
  const stream = geminiGenerateContentStream;

  it('连续的单候选帧都缺少 index 时合成第 0 个候选', () => {
    const result = stream.resolveUpstreamBody({
      raw: 'data: {"candidates":[{"content":{"parts":[{"text":"甲"}]}}]}\n\n'
        + 'data: {"candidates":[{"content":{"parts":[{"text":"乙"}]},"finishReason":"STOP"}]}',
      contentType: 'text/event-stream', state: stream.createStreamState(),
      envelope: { upstream: false, downstream: false }, aggregate: true,
    });
    expect(result.failure).toBeUndefined();
    expect(result.payload).toEqual({ candidates: [
      { index: 0, content: { role: 'model', parts: [{ text: '甲乙' }] }, finishReason: 'STOP' },
    ] });
  });

  it('同帧缺少 index 的多个候选分别等待结束，单候选帧只续写第 0 项', () => {
    const first = { candidates: [
      { content: { parts: [{ text: '甲' }] } },
      { content: { parts: [{ text: '乙' }] } },
    ] };
    const next = { candidates: [{ content: { parts: [{ text: '续' }] }, finishReason: 'STOP' }] };
    const resolve = (events: unknown[]) => stream.resolveUpstreamBody({
      raw: JSON.stringify(events), contentType: 'application/json',
      state: stream.createStreamState(), envelope: { upstream: false, downstream: false }, aggregate: true,
    });
    expect(resolve([first, next]).failure).toContain('finishReason');
    const result = resolve([first, next, { candidates: [{ index: 1, finishReason: 'MAX_TOKENS' }] }]);
    expect(result.failure).toBeUndefined();
    expect(result.payload).toEqual({ candidates: [
      { index: 0, content: { role: 'model', parts: [{ text: '甲续' }] }, finishReason: 'STOP' },
      { index: 1, content: { role: 'model', parts: [{ text: '乙' }] }, finishReason: 'MAX_TOKENS' },
    ] });
  });

  it('缺省位置遇到同帧显式 index 时避开已占用的下标，与候选出现顺序无关', () => {
    const implicit = { content: { parts: [{ text: '无下标' }] } };
    const explicit = { index: 0, finishReason: 'STOP', content: { parts: [{ text: '有下标' }] } };
    for (const candidates of [[explicit, implicit], [implicit, explicit]]) {
      const state = stream.createStreamState();
      consumeUpstreamSseBuffer(state, `data: ${JSON.stringify({ candidates })}\n\n`);
      expect(stream.getStreamFailure(state)).toContain('finishReason');
      expect(serializeGeminiGenerateContentAggregateResponse({ candidates }).candidates).toMatchObject([
        { index: 0, content: { parts: [{ text: '有下标' }] } },
        { index: 1, content: { parts: [{ text: '无下标' }] } },
      ]);
    }
  });

  it.each(['STOP', 'MAX_TOKENS', 'SAFETY', 'FUTURE_REASON'])('按索引等待所有候选结束，接受 %s', (finishReason) => {
    const state = stream.createStreamState();
    const feed = (candidates: unknown[]) => consumeUpstreamSseBuffer(state, `data: ${JSON.stringify({ candidates })}\n\n`);
    feed([{}, { index: 3, finishReason }]);
    feed([{ index: 0, finishReason: '  ' }]);
    expect(stream.getStreamFailure(state)).toContain('finishReason');
    feed([{ finishReason }]);
    expect(stream.getStreamFailure(state)).toBeUndefined();
    feed([{ index: 2 }]);
    expect(stream.getStreamFailure(state)).toContain('finishReason');
    feed([{ index: 2, finishReason }]);
    expect(stream.getStreamFailure(state)).toBeUndefined();
  });

  it.each([
    '', ': keepalive\n\n', 'data: [DONE]\n\n', 'data: {"candidates":[',
    'data: {"usageMetadata":{"totalTokenCount":3}}\n\n',
    'data: {"candidates":[],"promptFeedback":{"blockReason":" "}}\n\n',
    'data: {"candidates":[{}],"promptFeedback":{"blockReason":"SAFETY"}}\n\n',
  ])('无结束依据的输入不能成功 %j', (raw) => {
    const state = stream.createStreamState();
    consumeUpstreamSseBuffer(state, raw, undefined, true);
    expect(stream.getStreamFailure(state)).toContain('finishReason');
  });

  it('无候选的阻止反馈有效，内层数组里的错误优先于结束和用量', () => {
    const state = stream.createStreamState();
    consumeUpstreamSseBuffer(state, 'data: {"candidates":[],"promptFeedback":{"blockReason":"SAFETY"}}\n\n');
    expect(stream.getStreamFailure(state)).toBeUndefined();
    consumeUpstreamSseBuffer(state, 'data: {"response":[{"usageMetadata":{"totalTokenCount":3}},{"error":{"message":"failed"}}]}\n\n',
      { upstream: true, downstream: false });
    expect(stream.getStreamFailure(state)).toBe('failed');
    expect(state.usage).toEqual({ totalTokenCount: 3 });
  });

  it('逐字节读取多行和 CRLF，原样保留尾部没有空行的用量', async () => {
    const raw = 'data: {"candidates":[{"content":{"parts":[{"text":"猫"}]},\r\ndata: "finishReason":"STOP"}]}\r\n\r\n'
      + ': ping\n\nevent: heartbeat\n\ndata: {"usageMetadata":{"totalTokenCount":8}}';
    const reader = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const byte of new TextEncoder().encode(raw)) controller.enqueue(Uint8Array.of(byte));
        controller.close();
      },
    }).getReader();
    const state = stream.createStreamState();
    let written = '';
    await stream.readUpstreamSse({ reader, state, envelope: { upstream: false, downstream: false },
      write: (line) => { written += line; } });
    expect(written).toBe(raw);
    expect(state.usage).toEqual({ totalTokenCount: 8 });
    expect(stream.getStreamFailure(state)).toBeUndefined();
  });
});

it('尾帧无效的计数不能覆盖之前的有效用量', () => {
  const state = geminiGenerateContentStream.createStreamState();
  consumeUpstreamSseBuffer(state, 'data: {"usageMetadata":{"promptTokenCount":3}}\n\n'
    + 'data: {"usageMetadata":{"promptTokenCount":-1,"totalTokenCount":4}}\n\n');
  expect(state.usage).toEqual({ promptTokenCount: 3, totalTokenCount: 4 });
});
