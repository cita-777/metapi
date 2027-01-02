import { describe, expect, it } from 'vitest';

import {
  applyGeminiGenerateContentAggregate,
  createGeminiGenerateContentAggregateState,
} from './aggregator.js';
import {
  extractGeminiGenerateContentTransformerMetadata,
  extractGeminiGenerateContentResponseMetadata,
  serializeGeminiGenerateContentAggregateResponse,
} from './responseBridge.js';
import { extractGeminiUsage } from './usage.js';

describe('Gemini aggregate/outbound/usage', () => {
  it('逐候选追加每个解码位置的概率，重复 token 和重复候选列表都保留', () => {
    const a = { token: 'a', tokenId: 1, logProbability: -0.25 };
    const b = { token: 'b', tokenId: 2, logProbability: -0.75 };
    const topA = { candidates: [a] };
    const topB = { candidates: [b] };
    const topBoth = { candidates: [a, b] };
    const first = { candidates: [
      { index: 0, avgLogprobs: -0.25, logprobsResult: { chosenCandidates: [a], topCandidates: [topA], logProbabilitySum: -0.25 } },
      { index: 1, logprobsResult: { chosenCandidates: [b], topCandidates: [topB] } },
    ] };
    const second = { candidates: [
      { index: 1, logprobsResult: { chosenCandidates: [b], topCandidates: [topB] } },
      { index: 0, avgLogprobs: -0.375, logprobsResult: {
        chosenCandidates: [a, a, b], topCandidates: [topA, topBoth, topB], logProbabilitySum: -1.5,
      } },
    ] };
    const original = structuredClone([first, second]);
    const state = createGeminiGenerateContentAggregateState();
    applyGeminiGenerateContentAggregate(state, first);
    applyGeminiGenerateContentAggregate(state, second);
    expect(serializeGeminiGenerateContentAggregateResponse(state)).toEqual({ candidates: [
      { index: 0, avgLogprobs: -0.375, logprobsResult: {
        chosenCandidates: [a, a, a, b], topCandidates: [topA, topA, topBoth, topB], logProbabilitySum: -1.5,
      } },
      { index: 1, logprobsResult: { chosenCandidates: [b, b], topCandidates: [topB, topB] } },
    ] });
    expect([first, second]).toEqual(original);
  });

  it('概率汇总只取上游最近提供的数值，后续空值不覆盖零值', () => {
    const chosenCandidates = [{ token: 'z', logProbability: 0 }];
    const result = serializeGeminiGenerateContentAggregateResponse([
      { candidates: [{ index: 0, avgLogprobs: -1, logprobsResult: { logProbabilitySum: -2 } }] },
      { candidates: [{ index: 0, avgLogprobs: 0, logprobsResult: { logProbabilitySum: 0, chosenCandidates } }] },
      { candidates: [{ index: 0, avgLogprobs: null, logprobsResult: { logProbabilitySum: null, chosenCandidates: null } }] },
      { candidates: [{ index: 0, logprobsResult: null }] },
    ]);
    expect(result.candidates).toEqual([{ index: 0, avgLogprobs: 0, logprobsResult: { logProbabilitySum: 0, chosenCandidates } }]);
  });

  it('同一类别的安全评级取最新整条记录，提示反馈和各个候选独立合并', () => {
    const early = { category: 'HARM_CATEGORY_HARASSMENT', probability: 'HIGH', blocked: true };
    const latest = { category: early.category, probability: 'LOW' };
    const other = { category: 'HARM_CATEGORY_HATE_SPEECH', probability: 'NEGLIGIBLE' };
    const payload = serializeGeminiGenerateContentAggregateResponse([
      { promptFeedback: { safetyRatings: [early, other] }, candidates: [
        { index: 0, safetyRatings: [early, other] }, { index: 1, safetyRatings: [early] },
      ] },
      { promptFeedback: { safetyRatings: [latest] }, candidates: [{ index: 0, safetyRatings: [latest] }] },
    ]);
    expect(payload).toEqual({
      promptFeedback: { safetyRatings: [latest, other] },
      candidates: [{ index: 0, safetyRatings: [latest, other] }, { index: 1, safetyRatings: [early] }],
    });
  });

  it('只合并同一候选中相邻且属性相同的文本，保留其他片段的原始顺序', () => {
    const call = { functionCall: { name: 'lookup', args: {} }, thoughtSignature: 'call' };
    const parts = [
      { text: 'first' }, call, { text: 'last' }, { text: '!', thoughtSignature: 'sig' },
      { text: 'a', thoughtSignature: 's1', thought: true }, { text: 'b', thought: true, thoughtSignature: 's1' },
      { text: 'c', thought: true, thoughtSignature: 's2' },
    ];
    const promptFeedback = { safetyRatings: [] };
    const promptTokensDetails = [{ modality: 'TEXT', tokenCount: 4 }];
    const payload = serializeGeminiGenerateContentAggregateResponse([
      {
        promptFeedback, createTime: '2026-01-01T00:00:00Z', extra: true,
        candidates: [
          { index: 0, content: { parts: parts.slice(0, 5), extra: 1 }, safetyRatings: [{ probability: 'LOW' }] },
          { index: 1, content: { parts: [{ text: 'alt' }] }, avgLogprobs: 0 },
        ],
        usageMetadata: { promptTokensDetails, promptTokenCount: 4 },
      },
      {
        candidates: [{ index: 0, content: { parts: parts.slice(5) }, finishReason: 'STOP', finishMessage: 'done' }],
        usageMetadata: { promptTokenCount: null, totalTokenCount: 6, candidatesTokensDetails: [{ modality: 'TEXT', tokenCount: 2 }] },
      },
    ]);
    expect(payload).toEqual({
      promptFeedback, createTime: '2026-01-01T00:00:00Z', extra: true,
      candidates: [
        {
          index: 0, safetyRatings: [{ probability: 'LOW' }], finishReason: 'STOP', finishMessage: 'done',
          content: { role: 'model', extra: 1, parts: [...parts.slice(0, 4), { ...parts[4], text: 'ab' }, parts[6]] },
        },
        { index: 1, avgLogprobs: 0, content: { role: 'model', parts: [{ text: 'alt' }] } },
      ],
      usageMetadata: {
        promptTokenCount: 4, promptTokensDetails, totalTokenCount: 6,
        candidatesTokensDetails: [{ modality: 'TEXT', tokenCount: 2 }],
      },
    });
  });

  it('只有阻止反馈或空候选时不补候选、标识和结束原因', () => {
    for (const payload of [{ promptFeedback: { blockReason: 'SAFETY' } }, { candidates: [] }]) {
      expect(serializeGeminiGenerateContentAggregateResponse([payload])).toEqual(payload);
    }
  });

  it('coalesces adjacent text and thought parts per candidate while preserving tool thought signatures', () => {
    const state = createGeminiGenerateContentAggregateState();

    applyGeminiGenerateContentAggregate(state, [
      {
        responseId: 'resp-coalesce',
        modelVersion: 'gemini-3.1-pro-preview',
        candidates: [
          {
            index: 0,
            content: {
              parts: [
                { text: 'Think ', thought: true, thoughtSignature: 'sig-think-1' },
                { text: 'Hello ' },
              ],
            },
          },
          {
            index: 1,
            content: {
              parts: [
                { text: 'Alt ', thought: true, thoughtSignature: 'sig-think-2' },
              ],
            },
          },
        ],
      },
      {
        responseId: 'resp-coalesce',
        modelVersion: 'gemini-3.1-pro-preview',
        candidates: [
          {
            index: 0,
            finishReason: 'STOP',
            groundingMetadata: { webSearchQueries: ['cats'] },
            citationMetadata: { citations: [{ uri: 'https://example.com/cats' }] },
            content: {
              parts: [
                { text: 'deeply', thought: true, thoughtSignature: 'sig-think-1' },
                { text: 'world' },
                {
                  functionCall: {
                    id: 'tool-call-1',
                    name: 'lookupDocs',
                    args: { query: 'cats' },
                  },
                  thoughtSignature: 'sig-tool-1',
                },
              ],
            },
          },
          {
            index: 1,
            finishReason: 'MAX_TOKENS',
            groundingMetadata: { webSearchQueries: ['dogs'] },
            citationMetadata: { citations: [{ uri: 'https://example.com/dogs' }] },
            content: {
              parts: [
                { text: 'answer', thought: true, thoughtSignature: 'sig-think-2' },
                { text: 'candidate' },
              ],
            },
          },
        ],
      },
    ]);

    expect(serializeGeminiGenerateContentAggregateResponse(state)).toEqual({
      responseId: 'resp-coalesce',
      modelVersion: 'gemini-3.1-pro-preview',
      candidates: [
        {
          index: 0,
          finishReason: 'STOP',
          content: {
            role: 'model',
            parts: [
              { text: 'Think ', thought: true, thoughtSignature: 'sig-think-1' },
              { text: 'Hello ' },
              { text: 'deeply', thought: true, thoughtSignature: 'sig-think-1' },
              { text: 'world' },
              {
                functionCall: {
                  id: 'tool-call-1',
                  name: 'lookupDocs',
                  args: { query: 'cats' },
                },
                thoughtSignature: 'sig-tool-1',
              },
            ],
          },
          groundingMetadata: { webSearchQueries: ['cats'] },
          citationMetadata: { citations: [{ uri: 'https://example.com/cats' }] },
        },
        {
          index: 1,
          finishReason: 'MAX_TOKENS',
          content: {
            role: 'model',
            parts: [
              { text: 'Alt answer', thought: true, thoughtSignature: 'sig-think-2' },
              { text: 'candidate' },
            ],
          },
          groundingMetadata: { webSearchQueries: ['dogs'] },
          citationMetadata: { citations: [{ uri: 'https://example.com/dogs' }] },
        },
      ],
    });
  });

  it('reflows preserved request metadata alongside aggregated grounding, citation, thought, and usage data', () => {
    const state = createGeminiGenerateContentAggregateState();
    applyGeminiGenerateContentAggregate(state, {
      responseId: 'resp-meta',
      modelVersion: 'gemini-3.1-pro-preview',
      candidates: [
        {
          index: 0,
          finishReason: 'STOP',
          groundingMetadata: { webSearchQueries: ['cats'] },
          citationMetadata: { citations: [{ uri: 'https://example.com/cats' }] },
          content: {
            parts: [
              { text: 'reasoning', thought: true, thoughtSignature: 'sig-think-1' },
              {
                functionCall: {
                  id: 'call_1',
                  name: 'lookupWeather',
                  args: { city: 'Paris' },
                },
                thoughtSignature: 'sig-tool-1',
              },
              { text: 'final answer' },
            ],
          },
        },
      ],
      usageMetadata: {
        promptTokenCount: 15,
        candidatesTokenCount: 5,
        totalTokenCount: 24,
        cachedContentTokenCount: 2,
        thoughtsTokenCount: 4,
      },
    });

    const metadata = extractGeminiGenerateContentResponseMetadata(state, {
      systemInstruction: { role: 'system', parts: [{ text: 'stay concise' }] },
      cachedContent: 'cached/item-1',
      safetySettings: [{ category: 'HARM_CATEGORY_HATE_SPEECH', threshold: 'BLOCK_LOW_AND_ABOVE' }],
      toolConfig: { functionCallingConfig: { mode: 'ANY' } },
      generationConfig: {
        stopSequences: ['END'],
        responseModalities: ['TEXT', 'AUDIO'],
        responseMimeType: 'application/json',
        responseSchema: { type: 'object', properties: { answer: { type: 'string' } } },
        candidateCount: 2,
        temperature: 0.3,
        topP: 0.8,
        topK: 20,
        presencePenalty: 0.1,
        frequencyPenalty: 0.2,
        seed: 42,
        responseLogprobs: true,
        logprobs: 5,
        thinkingConfig: { thinkingLevel: 'high', includeThoughts: true },
        imageConfig: { aspectRatio: '16:9' },
      },
      tools: [
        {
          functionDeclarations: [
            {
              name: 'lookupWeather',
              description: 'Lookup weather',
            },
          ],
        },
        { googleSearch: {} },
        { urlContext: {} },
        { codeExecution: {} },
      ],
    });

    expect(metadata).toEqual({
      systemInstruction: { role: 'system', parts: [{ text: 'stay concise' }] },
      cachedContent: 'cached/item-1',
      safetySettings: [{ category: 'HARM_CATEGORY_HATE_SPEECH', threshold: 'BLOCK_LOW_AND_ABOVE' }],
      toolConfig: { functionCallingConfig: { mode: 'ANY' } },
      stopSequences: ['END'],
      responseModalities: ['TEXT', 'AUDIO'],
      responseMimeType: 'application/json',
      responseSchema: { type: 'object', properties: { answer: { type: 'string' } } },
      candidateCount: 2,
      temperature: 0.3,
      topP: 0.8,
      topK: 20,
      presencePenalty: 0.1,
      frequencyPenalty: 0.2,
      seed: 42,
      responseLogprobs: true,
      logprobs: 5,
      thinkingConfig: { thinkingLevel: 'high', includeThoughts: true },
      imageConfig: { aspectRatio: '16:9' },
      tools: [
        {
          functionDeclarations: [
            {
              name: 'lookupWeather',
              description: 'Lookup weather',
            },
          ],
        },
        { googleSearch: {} },
        { urlContext: {} },
        { codeExecution: {} },
      ],
      citations: [{ citations: [{ uri: 'https://example.com/cats' }] }],
      groundingMetadata: [{ webSearchQueries: ['cats'] }],
      thoughtSignature: 'sig-think-1',
      thoughtSignatures: ['sig-think-1', 'sig-tool-1'],
      usageMetadata: {
        promptTokenCount: 15,
        candidatesTokenCount: 5,
        totalTokenCount: 24,
        cachedContentTokenCount: 2,
        thoughtsTokenCount: 4,
      },
    });
  });

  it('projects Gemini richer metadata into the shared transformer metadata contract', () => {
    const state = createGeminiGenerateContentAggregateState();
    applyGeminiGenerateContentAggregate(state, {
      responseId: 'resp-shared-meta',
      modelVersion: 'gemini-3.1-pro-preview',
      candidates: [
        {
          index: 0,
          finishReason: 'STOP',
          groundingMetadata: { webSearchQueries: ['cats'] },
          citationMetadata: { citations: [{ uri: 'https://example.com/cats' }] },
          content: {
            parts: [
              { text: 'reasoning', thought: true, thoughtSignature: 'sig-final' },
              { text: 'answer' },
            ],
          },
        },
      ],
      usageMetadata: {
        promptTokenCount: 15,
        candidatesTokenCount: 5,
        totalTokenCount: 24,
      },
    });

    const metadata = extractGeminiGenerateContentTransformerMetadata(state, {
      cachedContent: 'cached/item-1',
      safetySettings: [{ category: 'SAFE', threshold: 'BLOCK_NONE' }],
      toolConfig: { functionCallingConfig: { mode: 'ANY' } },
      generationConfig: {
        imageConfig: { aspectRatio: '16:9' },
      },
    });

    expect(metadata).toEqual({
      citations: [{ citations: [{ uri: 'https://example.com/cats' }] }],
      groundingMetadata: [{ webSearchQueries: ['cats'] }],
      thoughtSignature: 'sig-final',
      thoughtSignatures: ['sig-final'],
      usageMetadata: {
        promptTokenCount: 15,
        candidatesTokenCount: 5,
        totalTokenCount: 24,
      },
      geminiSafetySettings: [{ category: 'SAFE', threshold: 'BLOCK_NONE' }],
      geminiImageConfig: { aspectRatio: '16:9' },
      passthrough: {
        cachedContent: 'cached/item-1',
        toolConfig: { functionCallingConfig: { mode: 'ANY' } },
      },
    });
  });

  it('merges split candidate metadata and emits top-level metadata in candidate order', () => {
    const state = createGeminiGenerateContentAggregateState();
    applyGeminiGenerateContentAggregate(state, [
      {
        responseId: 'resp-metadata-merge',
        modelVersion: 'gemini-3.1-pro-preview',
        candidates: [
          {
            index: 1,
            groundingMetadata: {
              webSearchQueries: ['dogs'],
            },
            citationMetadata: {
              citations: [{ uri: 'https://example.com/dogs-1' }],
            },
            content: {
              parts: [{ text: 'candidate-1' }],
            },
          },
          {
            index: 0,
            groundingMetadata: {
              webSearchQueries: ['cats'],
            },
            citationMetadata: {
              citations: [{ uri: 'https://example.com/cats-1' }],
            },
            content: {
              parts: [{ text: 'candidate-0' }],
            },
          },
        ],
      },
      {
        responseId: 'resp-metadata-merge',
        modelVersion: 'gemini-3.1-pro-preview',
        candidates: [
          {
            index: 1,
            finishReason: 'STOP',
            groundingMetadata: {
              groundingChunks: [{ id: 'dogs-chunk' }],
            },
            citationMetadata: {
              citations: [{ uri: 'https://example.com/dogs-2' }],
            },
            content: {
              parts: [{ text: '-done' }],
            },
          },
          {
            index: 0,
            finishReason: 'STOP',
            groundingMetadata: {
              groundingChunks: [{ id: 'cats-chunk' }],
            },
            citationMetadata: {
              citations: [{ uri: 'https://example.com/cats-2' }],
            },
            content: {
              parts: [{ text: '-done' }],
            },
          },
        ],
      },
    ]);

    const response = serializeGeminiGenerateContentAggregateResponse(state);
    const metadata = extractGeminiGenerateContentResponseMetadata(state);

    expect(response.candidates).toEqual([
      {
        index: 0,
        finishReason: 'STOP',
        content: {
          role: 'model',
          parts: [{ text: 'candidate-0-done' }],
        },
        groundingMetadata: {
          webSearchQueries: ['cats'],
          groundingChunks: [{ id: 'cats-chunk' }],
        },
        citationMetadata: {
          citations: [
            { uri: 'https://example.com/cats-1' },
            { uri: 'https://example.com/cats-2' },
          ],
        },
      },
      {
        index: 1,
        finishReason: 'STOP',
        content: {
          role: 'model',
          parts: [{ text: 'candidate-1-done' }],
        },
        groundingMetadata: {
          webSearchQueries: ['dogs'],
          groundingChunks: [{ id: 'dogs-chunk' }],
        },
        citationMetadata: {
          citations: [
            { uri: 'https://example.com/dogs-1' },
            { uri: 'https://example.com/dogs-2' },
          ],
        },
      },
    ]);
    expect(metadata.groundingMetadata).toEqual([
      {
        webSearchQueries: ['cats'],
        groundingChunks: [{ id: 'cats-chunk' }],
      },
      {
        webSearchQueries: ['dogs'],
        groundingChunks: [{ id: 'dogs-chunk' }],
      },
    ]);
    expect(metadata.citations).toEqual([
      {
        citations: [
          { uri: 'https://example.com/cats-1' },
          { uri: 'https://example.com/cats-2' },
        ],
      },
      {
        citations: [
          { uri: 'https://example.com/dogs-1' },
          { uri: 'https://example.com/dogs-2' },
        ],
      },
    ]);
  });

  it('每个候选独立追加新引用，字段清空后可以再次收到相同的来源', () => {
    const state = createGeminiGenerateContentAggregateState();
    const source = { web: { uri: 'https://example.com/cats' } };
    const extra = { web: { uri: 'https://example.com/dogs' } };
    const first = { groundingChunks: [source, source] };
    const incoming = { groundingChunks: [source, extra, extra] };
    for (const groundingMetadata of [first, incoming]) {
      applyGeminiGenerateContentAggregate(state, {
        candidates: [{ index: 1, groundingMetadata }, { index: 0, groundingMetadata }],
      });
    }
    applyGeminiGenerateContentAggregate(state, [
      { candidates: [{ index: 0, groundingMetadata: { groundingChunks: null } }] },
      { candidates: [{ index: 0, groundingMetadata: { groundingChunks: [extra] } }] },
      { candidates: [{ index: 0, groundingMetadata: incoming }] },
    ]);
    expect(first.groundingChunks).toEqual([source, source]);
    expect(incoming.groundingChunks).toEqual([source, extra, extra]);
    expect(serializeGeminiGenerateContentAggregateResponse(state).candidates).toMatchObject([
      { index: 0, groundingMetadata: { groundingChunks: [extra, source] } },
      { index: 1, groundingMetadata: { groundingChunks: [source, source, extra] } },
    ]);
  });

  it('preserves multi-candidate tool thought signatures in serialized Gemini responses', () => {
    const state = createGeminiGenerateContentAggregateState();
    applyGeminiGenerateContentAggregate(state, [
      {
        responseId: 'resp-multi-tools',
        modelVersion: 'gemini-3.1-pro-preview',
        candidates: [
          {
            index: 1,
            finishReason: 'STOP',
            content: {
              parts: [
                {
                  functionCall: {
                    id: 'call_2',
                    name: 'lookupDocs',
                    args: { query: 'transformers' },
                  },
                  thoughtSignature: 'sig-candidate-2',
                },
              ],
            },
            groundingMetadata: { webSearchQueries: ['transformers'] },
          },
        ],
      },
      {
        responseId: 'resp-multi-tools',
        modelVersion: 'gemini-3.1-pro-preview',
        candidates: [
          {
            index: 0,
            finishReason: 'STOP',
            content: {
              parts: [
                { text: 'candidate zero answer', thoughtSignature: 'sig-candidate-1' },
              ],
            },
            citationMetadata: { citations: [{ uri: 'https://example.com/zero' }] },
          },
        ],
      },
    ]);

    expect(serializeGeminiGenerateContentAggregateResponse(state)).toEqual({
      responseId: 'resp-multi-tools',
      modelVersion: 'gemini-3.1-pro-preview',
      candidates: [
        {
          index: 0,
          finishReason: 'STOP',
          content: {
            role: 'model',
            parts: [{ text: 'candidate zero answer', thoughtSignature: 'sig-candidate-1' }],
          },
          citationMetadata: { citations: [{ uri: 'https://example.com/zero' }] },
        },
        {
          index: 1,
          finishReason: 'STOP',
          content: {
            role: 'model',
            parts: [
              {
                functionCall: {
                  id: 'call_2',
                  name: 'lookupDocs',
                  args: { query: 'transformers' },
                },
                thoughtSignature: 'sig-candidate-2',
              },
            ],
          },
          groundingMetadata: { webSearchQueries: ['transformers'] },
        },
      ],
    });
  });

  it('prefers final answer thought signature for scalar metadata while retaining tool signatures in the array', () => {
    const state = createGeminiGenerateContentAggregateState();
    applyGeminiGenerateContentAggregate(state, [
      {
        responseId: 'resp-thought-order',
        modelVersion: 'gemini-3.1-pro-preview',
        candidates: [
          {
            index: 0,
            content: {
              parts: [
                {
                  functionCall: {
                    id: 'call_1',
                    name: 'lookupWeather',
                    args: { city: 'Paris' },
                  },
                  thoughtSignature: 'sig-tool-first',
                },
              ],
            },
          },
        ],
      },
      {
        responseId: 'resp-thought-order',
        modelVersion: 'gemini-3.1-pro-preview',
        candidates: [
          {
            index: 0,
            finishReason: 'STOP',
            content: {
              parts: [
                { text: 'reasoning', thought: true, thoughtSignature: 'sig-answer-final' },
                { text: 'answer' },
              ],
            },
          },
        ],
      },
    ]);

    const metadata = extractGeminiGenerateContentResponseMetadata(state);

    expect(metadata.thoughtSignature).toBe('sig-answer-final');
    expect(metadata.thoughtSignatures).toEqual([
      'sig-tool-first',
      'sig-answer-final',
    ]);
  });

  it('extracts Gemini usage from aggregate state and serialized response consistently', () => {
    const state = createGeminiGenerateContentAggregateState();
    applyGeminiGenerateContentAggregate(state, {
      usageMetadata: {
        promptTokenCount: 20,
        candidatesTokenCount: 7,
        totalTokenCount: 31,
        cachedContentTokenCount: 4,
        thoughtsTokenCount: 4,
      },
    });

    const serialized = serializeGeminiGenerateContentAggregateResponse(state);

    expect(extractGeminiUsage(state)).toEqual({
      promptTokens: 20,
      completionTokens: 11,
      totalTokens: 31,
      cachedTokens: 4,
      cacheReadTokens: 4,
      cacheCreationTokens: 0,
      reasoningTokens: 4,
    });
    expect(extractGeminiUsage(serialized)).toEqual({
      promptTokens: 20,
      completionTokens: 11,
      totalTokens: 31,
      cachedTokens: 4,
      cacheReadTokens: 4,
      cacheCreationTokens: 0,
      reasoningTokens: 4,
    });
  });

  it('合成多帧用量时补齐旧总数，不把补齐的值当作上游快照', () => {
    const state = createGeminiGenerateContentAggregateState();
    applyGeminiGenerateContentAggregate(state, {
      usageMetadata: { promptTokenCount: 19, candidatesTokenCount: 2, totalTokenCount: 21 },
    });
    applyGeminiGenerateContentAggregate(state, { usageMetadata: { candidatesTokenCount: 6 } });
    expect(serializeGeminiGenerateContentAggregateResponse(state).usageMetadata).toEqual({
      promptTokenCount: 19, candidatesTokenCount: 6, totalTokenCount: 25,
    });
    applyGeminiGenerateContentAggregate(state, { usageMetadata: { candidatesTokenCount: 1 } });
    expect(serializeGeminiGenerateContentAggregateResponse(state).usageMetadata).toMatchObject({
      candidatesTokenCount: 1, totalTokenCount: 21,
    });
  });

  it('合并工具提示、思考与缓存的独立快照，兼容下划线和账户响应', () => {
    const usage_metadata = {
      prompt_token_count: 19, cached_content_token_count: 5, tool_use_prompt_token_count: 2,
      candidates_token_count: 6, thoughts_token_count: 3,
    };
    const state = createGeminiGenerateContentAggregateState();
    applyGeminiGenerateContentAggregate(state, [
      { usage_metadata }, { usageMetadata: { thoughtsTokenCount: null, candidatesTokenCount: 6 } },
    ]);
    const serialized = serializeGeminiGenerateContentAggregateResponse(state);
    expect(serialized.usageMetadata).toEqual({
      promptTokenCount: 19, cachedContentTokenCount: 5, toolUsePromptTokenCount: 2, candidatesTokenCount: 6, thoughtsTokenCount: 3,
    });
    for (const payload of [state, serialized, { response: { usage_metadata } }]) {
      expect(extractGeminiUsage(payload)).toMatchObject({
        promptTokens: 21, completionTokens: 9, totalTokens: 30, cacheReadTokens: 5, reasoningTokens: 3,
      });
    }
  });

  it('drops non-finite Gemini usage values instead of leaking NaN or Infinity into normalized usage', () => {
    const usage = extractGeminiUsage({
      usageMetadata: {
        promptTokenCount: Number.NaN,
        candidatesTokenCount: 6,
        totalTokenCount: Number.POSITIVE_INFINITY,
        cachedContentTokenCount: Number.NaN,
        thoughtsTokenCount: Number.NEGATIVE_INFINITY,
      },
    });

    expect(usage).toEqual({
      promptTokens: 0,
      completionTokens: 6,
      totalTokens: 6,
      cachedTokens: 0,
      cacheReadTokens: 0,
      cacheCreationTokens: 0,
      reasoningTokens: 0,
    });
  });

  it('keeps request-preserved metadata stable after serialize -> metadata extraction round-trip', () => {
    const state = createGeminiGenerateContentAggregateState();
    applyGeminiGenerateContentAggregate(state, {
      responseId: 'resp-roundtrip',
      modelVersion: 'gemini-3.1-pro-preview',
      candidates: [
        {
          index: 0,
          finishReason: 'STOP',
          groundingMetadata: { webSearchQueries: ['roundtrip'] },
          citationMetadata: { citations: [{ uri: 'https://example.com/roundtrip' }] },
          content: {
            parts: [
              { text: 'thinking', thought: true, thoughtSignature: 'sig-roundtrip' },
              { text: 'final answer' },
            ],
          },
        },
      ],
      usageMetadata: {
        promptTokenCount: 8,
        candidatesTokenCount: 3,
        totalTokenCount: 13,
        cachedContentTokenCount: 1,
        thoughtsTokenCount: 2,
      },
    });

    const requestPayload = {
      systemInstruction: { role: 'system', parts: [{ text: 'preserve me' }] },
      cachedContent: 'cached/roundtrip',
      generationConfig: {
        responseModalities: ['TEXT', 'AUDIO'],
        responseMimeType: 'application/json',
        responseSchema: { type: 'object' },
        thinkingConfig: { thinkingLevel: 'high', includeThoughts: true },
      },
      tools: [{ googleSearch: {} }, { codeExecution: {} }],
    };

    const fromState = extractGeminiGenerateContentResponseMetadata(state, requestPayload);
    const serialized = serializeGeminiGenerateContentAggregateResponse(state);
    const fromSerialized = extractGeminiGenerateContentResponseMetadata(serialized, requestPayload);

    expect(fromSerialized).toEqual(fromState);
  });
});
