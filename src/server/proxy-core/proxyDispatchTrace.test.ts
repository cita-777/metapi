import { describe, expect, it } from 'vitest';
import { fetchMock } from '../test-fixtures/undiciMock.js';
import { parseProxyLogMetadata } from '../../shared/proxyLogMeta.js';
import { composeProxyLogMessage } from '../services/proxyLogMessage.js';
import { antigravityExecutor } from './executors/antigravityExecutor.js';
import { ProxyDispatchTrace } from './proxyDispatchTrace.js';

describe('model dispatch observations', () => {
  it.each([
    ['/v1/chat/completions', '/v1/chat/completions', 'chat', 'chat'],
    ['/v1/chat/completions', '/v1/messages', 'chat', 'messages'],
    ['/v1/messages', '/v1/messages', 'messages', 'messages'],
    ['/v1/messages', '/v1beta/models/example:generateContent?key=private', 'messages', 'gemini'],
    ['/v1/responses', '/responses', 'responses', 'responses'],
    ['/v1/responses', '/v1beta/openai/chat/completions', 'responses', 'chat'],
    ['/v1beta/models/demo:generateContent', '/v1internal:generateContent', 'gemini', 'gemini'],
    ['/v1internal:streamGenerateContent', '/v1/responses', 'gemini', 'responses'],
  ])('observes %s → %s', async (downstreamPath, path, downstreamProtocol, upstreamProtocol) => {
    const trace = new ProxyDispatchTrace();
    await trace.http(path, () => Promise.resolve(Response.json({ message: 'private' })));
    const message = composeProxyLogMessage({
      downstreamPath, upstreamPath: path, protocol: trace.take(downstreamPath, 'http', 'completed'),
    })!;
    expect(message).not.toContain('private');
    expect(parseProxyLogMetadata(message)).toMatchObject({
      messageText: '', protocol: {
        downstreamProtocol, upstreamProtocol, converted: downstreamProtocol !== upstreamProtocol,
        dispatchCount: 1, retryReasons: [], streamEndReason: null,
      },
    });
    expect(trace.take(downstreamPath, 'http', 'completed')?.dispatches).toHaveLength(0);
  });

  it.each([429, 503])('uses the latest Antigravity retry cause after capacity %i then a network failure', async (status) => {
    const trace = new ProxyDispatchTrace();
    fetchMock.mockReset()
      .mockResolvedValueOnce(new Response('No capacity available', { status }))
      .mockRejectedValueOnce(new Error('connection reset'))
      .mockResolvedValueOnce(Response.json({}));
    const result = await antigravityExecutor.dispatch({
      siteUrl: 'https://example.test',
      dispatchTrace: trace,
      request: { endpoint: 'messages', path: '/v1internal:generateContent', headers: {}, body: { model: 'demo' } },
      buildInit: () => ({ method: 'POST' }),
    });
    expect(result.ok).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(trace.take('/v1/messages', 'http', 'completed')?.dispatches.map((send) => send.retryReason))
      .toEqual([undefined, 'capacity', 'address']);
  });

  it('刷新凭据沿用自身或上次的正文处理方式，其他兼容重发仍标记为 retry', async () => {
    const trace = new ProxyDispatchTrace();
    const path = '/v1/responses';
    const send = async () => Response.json({});
    await trace.http(path, send, undefined, 'credentials');
    await trace.http(path, send, 'oauth_refresh');
    await trace.http(path, send, 'oauth_refresh', 'policy');
    await trace.http(path, send, 'body', 'policy');
    expect(trace.take(path, 'http', 'completed')?.dispatches).toMatchObject([
      { requestBody: 'credentials' },
      { retryReason: 'oauth_refresh', requestBody: 'credentials' },
      { retryReason: 'oauth_refresh', requestBody: 'policy' },
      { retryReason: 'body', requestBody: 'retry' },
    ]);
  });

  it('tracks a websocket turn, its retry and fallback without recording the handshake', async () => {
    const trace = new ProxyDispatchTrace();
    trace.websocket('/responses');
    trace.websocket('/responses', 'previous_response');
    await trace.http('/v1/responses', async () => Response.json({}));
    const protocol = trace.take('/v1/responses', 'websocket', 'client_abort');
    const parsed = parseProxyLogMetadata(composeProxyLogMessage({ protocol })!);
    expect(parsed.protocol).toMatchObject({
      downstreamTransport: 'websocket', upstreamTransport: 'http', dispatchCount: 3,
      retryReasons: ['previous_response', 'transport'], streamEndReason: 'client_abort',
    });
    expect(parsed.protocol?.dispatches[0].transport).toBe('websocket');
  });

  it('keeps an HTTP to WebSocket transport change distinct from a protocol change', () => {
    const trace = new ProxyDispatchTrace();
    trace.websocket('/responses');
    const protocol = trace.take('/v1/responses', 'http', 'completed');
    expect(parseProxyLogMetadata(composeProxyLogMessage({ protocol })!).protocol).toMatchObject({
      downstreamTransport: 'http', upstreamTransport: 'websocket', converted: false, dispatchCount: 1,
    });
  });

  it('preserves each endpoint on a compact fallback without recording model or query values', async () => {
    const trace = new ProxyDispatchTrace();
    await trace.http('/v1beta/openai/responses/compact?key=private', async () => new Response(null, { status: 404 }));
    await trace.http('/v1beta/openai/responses', async () => Response.json({}), 'compact');
    const protocol = trace.take('/v1/responses/compact', 'http', 'completed');
    expect(parseProxyLogMetadata(composeProxyLogMessage({ protocol })!).protocol).toMatchObject({
      dispatchCount: 2, converted: false, retryReasons: ['compact'],
      dispatches: [{ endpoint: '/v1beta/openai/responses/compact' }, { endpoint: '/v1beta/openai/responses' }],
    });
  });

  it('does not count a request cancelled before dispatch, or non-model requests', async () => {
    const trace = new ProxyDispatchTrace();
    const signal = AbortSignal.abort();
    fetchMock.mockRejectedValueOnce(signal.reason);
    await expect(trace.fetch('/v1/messages', 'https://example.test/v1/messages', { signal })).rejects.toBe(signal.reason);
    for (const path of ['/v1/models', '/api/pricing', '/api/log/self', '/oauth/token']) {
      await trace.http(path, async () => Response.json({}));
    }
    expect(trace.take('/v1/messages', 'http', 'client_abort')?.dispatches).toEqual([]);
  });

  it('keeps legacy and invalid metadata absent, and ignores a marker inside error text', () => {
    for (const text of ['[downstream:/v1/messages] error', '[wire:invalid]', 'plain [wire:1|chat|http|-]']) {
      expect(parseProxyLogMetadata(text).protocol).toBeUndefined();
    }
  });
});
