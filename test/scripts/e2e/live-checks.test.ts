import { describe, expect, it } from 'vitest';
import {
  aggregate, checkAccounting, checkResponse, configuration, inferenceRequest, isCooldownAfterLimit, parseLiveEnv, protocols,
} from './live-checks.mjs';

describe('本地 Live E2E 纯检查（不启动服务或读取环境凭据）', () => {
  it('按最差结论聚合，空报告不通过', () => {
    const pass = { verdict: 'pass' };
    const human = { verdict: 'needs a human' };
    const stop = { verdict: 'stop' };
    expect(aggregate([pass, pass])).toBe('pass');
    expect(aggregate([human, pass])).toBe('needs a human');
    expect(aggregate([pass, stop, human])).toBe('stop');
    expect(aggregate([])).toBe('stop');
  });

  it('解析 CRLF、引号、注释、等号和 export，显式空变量覆盖文件并列出所有缺项', () => {
    const env = parseLiveEnv([
      '# synthetic', '', 'export METAPI_LIVE_CHAT_BASE_URL="http://127.0.0.1:9999" # test',
      "METAPI_LIVE_CHAT_API_KEY='fake#=key'", 'METAPI_LIVE_CHAT_MODEL = mock',
    ].join('\r\n'));
    expect(configuration('CHAT', {}, env)).toEqual({ loopback: true, url: 'http://127.0.0.1:9999/', apiKey: 'fake#=key', model: 'mock' });
    expect(configuration('CHAT', { METAPI_LIVE_CHAT_MODEL: ' ', METAPI_LIVE_CHAT_API_KEY: '' }, env))
      .toEqual({ missing: ['METAPI_LIVE_CHAT_API_KEY', 'METAPI_LIVE_CHAT_MODEL'] });
    expect(configuration('GEMINI', env)).toEqual({
      missing: ['METAPI_LIVE_GEMINI_BASE_URL', 'METAPI_LIVE_GEMINI_API_KEY', 'METAPI_LIVE_GEMINI_MODEL'],
    });
  });

  it.each(['bad assignment', 'METAPI_LIVE_CHAT_MODEL="open', 'METAPI_LIVE_X=a\nMETAPI_LIVE_X=b', 'PATH=value'])(
    '拒绝无效文件且错误不引用原行 %#', line => {
      expect(() => parseLiveEnv(line)).toThrow(/^invalid live env file$/);
    },
  );

  it('拒绝带凭据的 URL，拒绝非回环明文地址', () => {
    for (const base of ['http://fake@127.0.0.1', 'https://example.invalid/?key=fake', 'http://example.invalid']) {
      expect(configuration('CHAT', {
        METAPI_LIVE_CHAT_API_KEY: 'fake', METAPI_LIVE_CHAT_BASE_URL: base, METAPI_LIVE_CHAT_MODEL: 'mock',
      })).toEqual({ invalid: 'METAPI_LIVE_CHAT_BASE_URL' });
    }
  });

  it('五次推理都使用极短合成输入并限制输出', () => {
    const cases = protocols.flatMap(protocol => protocol.streams.map(stream => inferenceRequest(protocol, 'mock', stream)));
    expect(cases).toHaveLength(5);
    for (const { body } of cases) {
      expect(JSON.stringify(body)).toContain('Reply only OK');
      expect(body.max_tokens ?? body.max_output_tokens ?? body.generationConfig.maxOutputTokens).toBe(16);
    }
  });

  it('报告只保留错误类别，头部、URL、错误消息和嵌套回显都不出现在截断摘要里', () => {
    const key = 'synthetic/key+value';
    const echo = {
      authorization: 'Bearer ' + key, 'x-api-key': key,
      url: 'http://127.0.0.1/?key=' + encodeURIComponent(key), nested: { message: key.repeat(40) },
    };
    const raw = JSON.stringify({ error: echo });
    const failure = checkResponse('CHAT', false, 500, '', raw);
    const stream = checkResponse('ANTHROPIC', true, 200, 'text/event-stream', 'data: ' + raw + '\n\n');
    const quota = checkResponse('RESPONSES', false, 403, '', raw + ' insufficient_quota');
    expect(failure).toEqual({ verdict: 'stop', reason: '请求失败', errorSummary: '[redacted]' });
    expect(stream).toEqual(failure);
    expect(quota).toMatchObject({ verdict: 'needs a human', errorSummary: 'insufficient_quota' });
    const multiple = checkResponse('CHAT', false, 400, '', raw
      + ' invalid_request_error permission_denied rate_limit_exceeded model_not_found authentication_error server_error');
    expect(multiple?.errorSummary).toHaveLength(80);
    expect(multiple?.errorSummary).not.toContain('synthetic');
    const log = { ...echo, modelRequested: key, isStream: false, status: 'success', httpStatus: 200, totalTokens: 4, estimatedCost: 0 };
    const row = checkAccounting(log, key, false);
    expect(row).toEqual({ verdict: 'pass', totalTokens: 4, estimatedCost: 0 });
    expect(JSON.stringify([failure, stream, quota, row])).not.toMatch(/synthetic|Bearer|127\.0\.0\.1|authorization|nested/i);
  });

  it('流需要非空增量和对应协议的终止事件，正文中的结束标记不算', () => {
    const chat = 'data: {"choices":[{"delta":{"content":"[DONE]"}}]}\r\n\r\n';
    const type = 'text/event-stream';
    expect(checkResponse('CHAT', true, 200, type, chat)?.verdict).toBe('stop');
    expect(checkResponse('CHAT', true, 200, type, chat + 'data: [DONE]\r\n\r\n')).toBeUndefined();
    expect(checkResponse('ANTHROPIC', true, 200, type, 'data: {"type":"message_stop"}\n\n')?.verdict).toBe('stop');
    expect(checkResponse('CHAT', false, 200, '', '{"choices":[]}')?.verdict).toBe('stop');
  });

  it('输出 token 用尽且没有正文，或 Responses 因此未完成时提示换模型，其他未完成状态仍然阻断', () => {
    const type = 'text/event-stream';
    const exhausted = { verdict: 'needs a human', reason: '输出 token 用尽，请换用不推理的模型' };
    const incomplete = (reason: string) => JSON.stringify({
      status: 'incomplete', error: null, incomplete_details: { reason }, output: [{ type: 'reasoning', content: [] }],
    });
    expect(checkResponse('RESPONSES', false, 200, '', incomplete('max_output_tokens'))).toEqual(exhausted);
    expect(checkResponse('RESPONSES', false, 200, '', JSON.stringify({
      ...JSON.parse(incomplete('max_output_tokens')), output_text: 'partial',
    }))).toEqual(exhausted);
    expect(checkResponse('CHAT', false, 200, '', '{"choices":[{"message":{"content":null},"finish_reason":"length"}]}')).toEqual(exhausted);
    expect(checkResponse('CHAT', true, 200, type, 'data: {"choices":[{"delta":{},"finish_reason":"length"}]}\n\ndata: [DONE]\n\n')).toEqual(exhausted);
    expect(checkResponse('ANTHROPIC', true, 200, type,
      'data: {"type":"message_delta","delta":{"stop_reason":"max_tokens"}}\n\ndata: {"type":"message_stop"}\n\n')).toEqual(exhausted);
    expect(checkResponse('GEMINI', false, 200, '', '{"candidates":[{"finishReason":"MAX_TOKENS"}]}')).toEqual(exhausted);

    expect(checkResponse('RESPONSES', false, 200, '', incomplete('content_filter'))?.verdict).toBe('stop');
    expect(checkResponse('RESPONSES', false, 200, '', '{"status":"failed"}')?.verdict).toBe('stop');
    expect(checkResponse('CHAT', false, 200, '', '{"choices":[{"message":{"content":""},"finish_reason":"stop"}]}')?.verdict).toBe('stop');
    expect(checkResponse('CHAT', true, 200, type, 'data: {"choices":[{"delta":{},"finish_reason":"length"}]}\n\n')?.verdict).toBe('stop');
    expect(checkResponse('CHAT', false, 200, '', '{"choices":[{"message":{"content":"OK"},"finish_reason":"length"}]}')).toBeUndefined();
  });

  it('只有紧接着上游 429 且没有代理日志的无渠道响应才算限流冷却', () => {
    const text = '{"error":{"message":"No available channels for this model","type":"server_error"}}';
    const limited = { status: 503, upstreamStatus: 429 };
    expect(isCooldownAfterLimit(limited, 503, text, 0)).toBe(true);
    expect(isCooldownAfterLimit({ status: 429 }, 503, text, 0)).toBe(true);
    expect(isCooldownAfterLimit(undefined, 503, text, 0)).toBe(false);
    expect(isCooldownAfterLimit({ status: 200 }, 503, text, 0)).toBe(false);
    expect(isCooldownAfterLimit({ status: 503, upstreamStatus: 500 }, 503, text, 0)).toBe(false);
    expect(isCooldownAfterLimit(limited, 503, text, 1)).toBe(false);
    expect(isCooldownAfterLimit(limited, 503, text, 2)).toBe(false);
    expect(isCooldownAfterLimit(limited, 500, text, 0)).toBe(false);
    expect(isCooldownAfterLimit(limited, 503, '{"error":{"message":"other"}}', 0)).toBe(false);
    expect(isCooldownAfterLimit(limited, 503, 'not json', 0)).toBe(false);
  });

  it('缺失或不匹配的记录、未知用量及未写金额均阻断', () => {
    const log = { modelRequested: 'mock', isStream: true, status: 'success', httpStatus: 200, totalTokens: 4, estimatedCost: 1 };
    for (const row of [undefined, { ...log, isStream: false }, { ...log, totalTokens: 0 },
      { ...log, usageSource: 'unknown' }, { ...log, estimatedCost: null }]) {
      expect(checkAccounting(row, 'mock', true).verdict).toBe('stop');
    }
  });
});
