import { withConfig } from '../test-fixtures/withConfig.js';
import { beforeEach, describe, expect, it } from 'vitest';
import { detectProxyFailure } from './proxyFailureJudge.js';

describe('detectProxyFailure (empty content)', () => {
  beforeEach(() => withConfig({ proxyEmptyContentFailEnabled: true }));

  it.each(['message', 'delta'])('识别 %s 中的推理、拒答、音频和转录，不把空值当作内容', (key) => {
    const judge = (fields: object) => detectProxyFailure({
      rawText: JSON.stringify({ choices: [{ [key]: { content: null, ...fields } }] }),
    });
    expect(judge({ reasoning_details: [{ text: '思考' }] })).toBeNull();
    expect(judge({ reasoning_content: '思考' })).toBeNull();
    expect(judge({ reasoning_details: [{ text: ' ' }] })).toMatchObject({ status: 502 });
    expect(judge({ refusal: 'declined' })).toBeNull();
    expect(judge({ audio: { data: 'AQI=' } })).toBeNull();
    expect(judge({ audio: { transcript: 'hi' } })).toBeNull();
    expect(judge({ refusal: ' ', audio: { id: 'a', data: '', transcript: ' ' } })).toMatchObject({ status: 502 });
  });

  it('flags empty assistant content even when total tokens > 0', () => {
    const rawText = JSON.stringify({
      id: 'chatcmpl_empty',
      object: 'chat.completion',
      choices: [{
        index: 0,
        message: { role: 'assistant', content: '' },
        finish_reason: 'stop',
      }],
      usage: { prompt_tokens: 12, completion_tokens: 0, total_tokens: 12 },
    });

    const failure = detectProxyFailure({
      rawText,
      usage: { promptTokens: 12, completionTokens: 0, totalTokens: 12 },
    });

    expect(failure).toMatchObject({ status: 502 });
  });

  it('does not flag when output exists even if usage is missing', () => {
    const rawText = JSON.stringify({
      id: 'chatcmpl_has_output',
      object: 'chat.completion',
      choices: [{
        index: 0,
        message: { role: 'assistant', content: 'hi' },
        finish_reason: 'stop',
      }],
    });

    const failure = detectProxyFailure({
      rawText,
      usage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
    });

    expect(failure).toBeNull();
  });

  it('does not treat tool call payloads as empty content', () => {
    const rawText = JSON.stringify({
      id: 'resp_tool',
      object: 'response',
      status: 'completed',
      output: [{
        type: 'function_call',
        id: 'fc_1',
        call_id: 'call_abc',
        name: 'Glob',
        arguments: '{"pattern":"README*"}',
      }],
      output_text: '',
    });

    const failure = detectProxyFailure({
      rawText,
      usage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
    });

    expect(failure).toBeNull();
  });

  it('flags empty SSE streams that contain no content deltas', () => {
    const rawText = [
      'data: {"id":"evt_1","choices":[{"delta":{}}]}',
      '',
      'data: [DONE]',
      '',
      '',
    ].join('\n');

    const failure = detectProxyFailure({
      rawText,
      usage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
    });

    expect(failure).toMatchObject({ status: 502 });
  });

  it('treats DONE-only SSE as no output and flags failure', () => {
    const rawText = [
      'data: [DONE]',
      '',
      '',
    ].join('\n');

    const failure = detectProxyFailure({
      rawText,
      usage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
    });

    expect(failure).toMatchObject({ status: 502 });
  });

  it('truncates fractional token counts before empty-content detection', () => {
    const rawText = JSON.stringify({
      id: 'chatcmpl_fractional_empty',
      object: 'chat.completion',
      choices: [{
        index: 0,
        message: { role: 'assistant', content: '' },
        finish_reason: 'stop',
      }],
      usage: { prompt_tokens: 3.9, completion_tokens: 0.6, total_tokens: 4.5 },
    });

    const failure = detectProxyFailure({
      rawText,
      usage: { promptTokens: 3.9, completionTokens: 0.6, totalTokens: 4.5 } as any,
    });

    expect(failure).toMatchObject({ status: 502 });
  });
});
