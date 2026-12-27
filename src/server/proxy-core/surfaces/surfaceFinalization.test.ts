import { fetchMock } from '../../test-fixtures/undiciMock.js';
import Fastify from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { chatProxyRoute, claudeMessagesProxyRoute } from '../../routes/proxy/chat.js';
import { responsesProxyRoute } from '../../routes/proxy/responses.js';
import { geminiProxyRoute } from './geminiSurface.js';
import { SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';

const mocks = vi.hoisted(() => ({
  select: vi.fn(), failure: vi.fn(), pool: vi.fn(), finalize: vi.fn(), candidates: vi.fn(), refresh: vi.fn(),
}));
vi.mock('../../db/index.js', () => ({ db: {}, schema: {} }));
vi.mock('../../services/tokenRouter.js', () => ({
  tokenRouter: { selectPreferredChannel: mocks.select, recordSuccess: vi.fn(), recordFailure: mocks.failure },
}));
vi.mock('../../services/proxyLogStore.js', () => ({ insertProxyLog: vi.fn() }));
vi.mock('../../services/alertService.js', () => ({ reportProxyAllFailed: vi.fn(), reportTokenExpired: vi.fn() }));
vi.mock('../../services/oauth/quota.js', () => ({ recordOauthQuotaResetHint: async () => {}, recordOauthQuotaHeadersSnapshot: async () => {} }));
vi.mock('../../services/oauth/refreshSingleflight.js', () => ({ refreshOauthAccessTokenSingleflight: mocks.refresh }));
vi.mock('../../services/proxyBilling.js', () => ({ resolveProxyLogBilling: () => ({ estimatedCost: 0, billingDetails: null }) }));
vi.mock('../../services/siteApiEndpointService.js', async (load) => ({
  ...await load<typeof import('../../services/siteApiEndpointService.js')>(), runWithSiteApiEndpointPool: mocks.pool,
}));
vi.mock('../../services/upstreamEndpointDerivation.js', async (load) => ({
  ...await load<typeof import('../../services/upstreamEndpointDerivation.js')>(), resolveUpstreamEndpointCandidates: mocks.candidates,
}));
vi.mock('../../services/proxyDebugTraceStore.js', async (load) => ({
  ...await load<typeof import('../../services/proxyDebugTraceStore.js')>(),
  startProxyDebugTraceSession: () => ({ traceId: 31, options: { captureHeaders: true, captureBodies: true, maxBodyBytes: 2048 } }),
  updateProxyDebugTraceSelection: vi.fn(), updateProxyDebugTraceCandidates: vi.fn(), insertProxyDebugAttempt: vi.fn(),
  updateProxyDebugAttempt: vi.fn(), finalizeProxyDebugTrace: mocks.finalize,
}));

const app = Fastify();
const pinned = { 'x-metapi-tester-request': '1', 'x-metapi-tester-forced-channel-id': '11' };
const selected = {
  channel: { id: 11, routeId: 22 }, account: { id: 33 }, tokenValue: 'test-token', actualModel: 'mapped',
  site: { id: 44, name: 'site', url: 'https://proxy.example', platform: 'openai' },
};
const messages = [{ role: 'user', content: 'hello' }];
const chat = {
  path: '/v1/chat/completions', payload: { model: 'requested', messages }, endpoint: 'chat',
  upstream: { id: 'chat-id', choices: [{ message: { role: 'assistant', content: 'ok' } }] },
  upstreamPath: '/v1/chat/completions', platform: 'openai',
};
const responses = {
  path: '/v1/responses', payload: { model: 'requested', input: 'hello' }, endpoint: 'responses',
  upstream: { id: 'resp_test', object: 'response', status: 'completed', output: [], output_text: 'ok' },
  upstreamPath: '/v1/responses', platform: 'openai',
};
const count = {
  path: '/v1/messages/count_tokens', payload: { model: 'requested', messages }, endpoint: 'messages',
  upstream: { input_tokens: 4 }, upstreamPath: '/v1/messages/count_tokens?beta=true', platform: 'claude',
};
const gemini = [
  { path: '/v1beta/models', payload: undefined, endpoint: '', upstream: { models: [] }, upstreamPath: '/v1beta/models', platform: 'gemini' },
  {
    path: '/v1beta/models/requested:generateContent', payload: { contents: [{ parts: [{ text: 'hello' }] }] }, endpoint: '',
    upstream: { candidates: [{ content: { role: 'model', parts: [{ text: 'ok' }] } }] },
    upstreamPath: '/v1beta/models/mapped:generateContent', platform: 'gemini',
  },
];

function inject({ path, payload }: { path: string; payload?: object }) {
  return app.inject({ url: path, method: payload ? 'POST' : 'GET', headers: pinned, payload });
}

function expectFinal(status: 'failed' | 'success', httpStatus: number, path: string | null, headers: object, body: unknown) {
  expect(mocks.finalize).toHaveBeenCalledExactlyOnceWith(31, {
    finalStatus: status, finalHttpStatus: httpStatus, finalUpstreamPath: path,
    finalResponseHeaders: headers, finalResponseBody: body, maxBodyBytes: 2048,
  });
}

describe('surface 调试收尾、固定通道重试和请求头', () => {
  beforeAll(async () => {
    await app.register(chatProxyRoute);
    await app.register(claudeMessagesProxyRoute);
    await app.register(responsesProxyRoute);
    await app.register(geminiProxyRoute);
  });
  beforeEach(() => {
    vi.resetAllMocks();
    mocks.pool.mockImplementation((site, run) => run({ baseUrl: site.url }));
  });
  afterAll(() => app.close());

  it.each([chat, responses, count, ...gemini])('$path 成功快照保留上游状态、路径、响应头和下游响应体', async (testCase) => {
    mocks.select.mockResolvedValue({ ...selected, site: { ...selected.site, platform: testCase.platform } });
    mocks.candidates.mockResolvedValue([testCase.endpoint]);
    const responseHeaders = { 'content-type': 'application/json', 'x-trace': 'upstream-trace' };
    fetchMock.mockResolvedValue(Response.json(testCase.upstream, { status: 201, headers: responseHeaders }));
    const response = await inject(testCase);
    expect(response.statusCode).toBe(testCase === chat || testCase === responses ? 200 : 201);
    expectFinal('success', 201, testCase.upstreamPath, responseHeaders, response.json());
  });

  it.each([chat, responses, count, ...gemini])('$path 无通道时记录 JSON 响应头和空上游路径', async (testCase) => {
    mocks.select.mockResolvedValue(null);
    const response = await inject(testCase);
    expect(response.statusCode).toBe(503);
    expectFinal('failed', 503, null, { 'content-type': 'application/json' },
      testCase.path === '/v1beta/models' ? 'No available channels for Gemini models' : response.json());
  });

  describe.each([chat, responses, count])('$path 固定通道终止重试', (testCase) => {
    it.each([
      { error: new SiteApiEndpointRequestError('busy', { status: 503, rawErrText: 'original' }), status: 503, message: 'busy' },
      { error: new Error('offline'), status: 502, message: 'Upstream error: offline' },
    ])('$message', async ({ error, status, message }) => {
      mocks.select.mockResolvedValue({ ...selected, site: { ...selected.site, platform: testCase.platform } });
      mocks.candidates.mockResolvedValue([testCase.endpoint]);
      mocks.pool.mockRejectedValue(error);
      const response = await inject(testCase);
      const body = { error: { message, type: 'upstream_error' } };
      expect(response.statusCode).toBe(status);
      expect(response.json()).toEqual(body);
      expectFinal('failed', status, null, { 'content-type': 'application/json' }, body);
      expect(mocks.failure).toHaveBeenCalledExactlyOnceWith(11, error instanceof SiteApiEndpointRequestError
        ? { status, errorText: 'original', modelName: 'mapped' }
        : { errorText: 'offline', modelName: 'mapped' }, 33, undefined);
      expect(mocks.select).toHaveBeenCalledTimes(1);
    });
  });

  it('WebSocket 的 HTTP fallback 保留单终帧响应的 created / incomplete 顺序和原因', async () => {
    mocks.select.mockResolvedValue(selected);
    mocks.candidates.mockResolvedValue(['responses']);
    const terminal = { type: 'response.incomplete', response: {
      id: 'resp_partial', model: 'mapped', status: 'incomplete', output_text: 'partial',
      output: [{ id: 'msg_a', type: 'message', content: [{ type: 'output_text', text: 'partial' }] }],
      incomplete_details: { reason: 'max_output_tokens' }, usage: { input_tokens: 3, output_tokens: 2 },
    } };
    fetchMock.mockResolvedValue(new Response(`event: response.incomplete\ndata: ${JSON.stringify(terminal)}\n\ndata: [DONE]\n\n`, {
      headers: { 'content-type': 'text/event-stream' },
    }));
    const response = await app.inject({ method: 'POST', url: responses.path,
      headers: { ...pinned, 'x-metapi-responses-websocket-transport': '1' }, payload: { ...responses.payload, stream: true } });
    const frames = response.body.split('\n').filter((line) => line.startsWith('data: {')).map((line) => JSON.parse(line.slice(6)));
    expect(frames.map((frame) => frame.type)).toEqual(['response.created', 'response.incomplete']);
    expect(frames[1].response).toMatchObject({ output_text: 'partial', incomplete_details: { reason: 'max_output_tokens' } });
  });

  it('WebSocket 的 HTTP fallback 不必等到终帧才向下游交付首帧', async () => {
    mocks.select.mockResolvedValue(selected);
    mocks.candidates.mockResolvedValue(['responses']);
    const complete = Promise.withResolvers<void>();
    const encoder = new TextEncoder();
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode('event: response.created\ndata: {"type":"response.created","response":{"id":"resp_live","output":[]}}\n\n'));
      },
      async pull(controller) {
        await complete.promise;
        controller.enqueue(encoder.encode('event: response.completed\ndata: {"type":"response.completed","response":{"id":"resp_live","output":[]}}\n\ndata: [DONE]\n\n'));
        controller.close();
      },
    });
    fetchMock.mockResolvedValue(new Response(body, { headers: { 'content-type': 'text/event-stream' } }));
    const response = app.inject({ method: 'POST', url: responses.path,
      headers: { ...pinned, 'x-metapi-responses-websocket-transport': '1' },
      payload: { ...responses.payload, stream: true }, payloadAsStream: true }).then((res) => res);
    let first = '';
    const consume = response.then(async (res) => {
      for await (const chunk of res.stream()) if (!first) first = chunk.toString();
    });
    try {
      await vi.waitFor(() => expect(first).toContain('response.created'));
    } finally {
      complete.resolve();
      await consume;
    }
  });

  it('Gemini 流中断的失败快照保留已发送的上游状态与 SSE 响应头', async () => {
    mocks.select.mockResolvedValue({ ...selected, site: { ...selected.site, platform: 'gemini' } });
    const first = 'data: ' + JSON.stringify({
      candidates: [{ content: { parts: [{ text: 'partial' }] } }],
      usageMetadata: { promptTokenCount: 3, candidatesTokenCount: 2, totalTokenCount: 5 },
    }) + '\n\n';
    const headers = { 'content-type': 'text/event-stream', 'x-trace': 'stream-trace' };
    const stream = new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new TextEncoder().encode(first)); },
      pull(controller) { controller.error(new Error('stream interrupted')); },
    });
    fetchMock.mockResolvedValue(new Response(stream, { status: 201, headers }));
    await expect(inject({ path: '/v1beta/models/requested:streamGenerateContent?alt=sse', payload: gemini[1].payload }))
      .rejects.toThrow('response destroyed before completion');
    await vi.waitFor(() => expectFinal('failed', 201, '/v1beta/models/mapped:streamGenerateContent', headers,
      expect.objectContaining({ stream: true, error: 'stream interrupted', usage: expect.objectContaining({ totalTokens: 5 }) })));
    expect(mocks.failure).toHaveBeenCalledExactlyOnceWith(11, { status: 502, errorText: 'stream interrupted' }, 33, undefined);
  });

  it.each([chat, responses])('$path 在 OAuth 刷新后用新账户信息重新生成 provider headers', async (testCase) => {
    const extraConfig = (accountId: string) => JSON.stringify({ oauth: { provider: 'codex', accountId } });
    mocks.select.mockResolvedValue({ ...selected, account: { ...selected.account, extraConfig: extraConfig('first-id') } });
    mocks.candidates.mockResolvedValue(['responses']);
    mocks.refresh.mockResolvedValue({ accessToken: 'fresh-token', extraConfig: extraConfig('fresh-id') });
    fetchMock.mockResolvedValueOnce(Response.json({ error: 'expired' }, { status: 401 }))
      .mockResolvedValueOnce(Response.json(testCase.upstream));
    expect((await inject(testCase)).statusCode).toBe(200);
    expect(mocks.refresh).toHaveBeenCalledExactlyOnceWith(33, undefined);
    const sent = fetchMock.mock.calls.map(([, options]) => new Headers(options.headers));
    expect(sent.map((headers) => headers.get('chatgpt-account-id'))).toEqual(['first-id', 'fresh-id']);
    expect(sent.map((headers) => headers.get('authorization'))).toEqual(['Bearer test-token', 'Bearer fresh-token']);
  });
});
