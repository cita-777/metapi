import { clientForm, clientPost } from '../../test-fixtures/clientPost.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import { parseProxyLogMetadata } from '../../../shared/proxyLogMeta.js';
import { deferNextFetch, fetchMock } from '../../test-fixtures/undiciMock.js';
import Fastify from 'fastify';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { completionsProxyRoute } from './completions.js';
import { embeddingsProxyRoute } from './embeddings.js';
import { imagesProxyRoute } from './images.js';
import { searchProxyRoute } from './search.js';
import { videosProxyRoute } from './videos.js';
import { geminiProxyRoute } from '../../proxy-core/surfaces/geminiSurface.js';

const mocks = vi.hoisted(() => ({
  select: vi.fn(), success: vi.fn(), failure: vi.fn(),
  log: vi.fn(), resolveUsage: vi.fn(), bill: vi.fn(), estimate: vi.fn(), charge: vi.fn(),
}));
vi.mock('../../services/tokenRouter.js', () => ({
  tokenRouter: { selectChannel: mocks.select, selectNextChannel: mocks.select, selectPreferredChannel: mocks.select, recordSuccess: mocks.success, recordFailure: mocks.failure },
}));
vi.mock('../../services/proxyLogStore.js', () => ({ insertProxyLog: mocks.log }));
vi.mock('../../services/proxyUsageFallbackService.js', () => ({ resolveProxyUsageWithSelfLogFallback: mocks.resolveUsage }));
vi.mock('../../services/proxyBilling.js', () => ({ resolveProxyLogBilling: mocks.bill }));
vi.mock('../../services/modelPricingService.js', () => ({ estimateProxyCost: mocks.estimate }));
vi.mock('../../services/downstreamPolicyService.js', () => ({
  ensureModelAllowedForDownstreamKey: () => true, getDownstreamRoutingPolicy: () => ({}), recordDownstreamCostUsage: mocks.charge,
}));
vi.mock('../../middleware/auth.js', () => ({
  getProxyAuthContext: () => ({ keyId: 41 }), getProxyResourceOwner: () => ({ ownerType: 'managed_key', ownerId: '41' }),
}));
vi.mock('../../services/proxyVideoTaskStore.js', () => ({ saveProxyVideoTask: () => ({ publicId: 'public-id' }) }));
vi.mock('../../services/alertService.js', () => ({ reportProxyAllFailed: vi.fn(), reportTokenExpired: vi.fn() }));
vi.mock('../../services/routeRefreshWorkflow.js', () => ({ refreshModelsAndRebuildRoutes: vi.fn() }));
vi.mock('../../services/siteApiEndpointService.js', async (load) => ({
  ...await load<typeof import('../../services/siteApiEndpointService.js')>(),
  runWithSiteApiEndpointPool: (site: { url: string }, run: (target: { baseUrl: string }) => unknown) => run({ baseUrl: site.url }),
}));
vi.mock('../../services/proxyDebugTraceStore.js', async (load) => ({
  ...await load<typeof import('../../services/proxyDebugTraceStore.js')>(),
  startProxyDebugTraceSession: () => null,
}));
vi.mock('../../db/index.js', () => ({ db: {}, schema: {} }));

const sourceSnapshot = {
  version: 1, siteId: 44, platform: 'gemini', siteName: 'site', credentialType: 'apikey',
  provider: null, accountId: 33, accountIdentityRevision: 7, tokenId: null, tokenRevision: null,
} as const;
const selected = {
  sourceSnapshot,
  channel: { id: 11, routeId: 22 }, account: { id: 33 },
  site: { id: 44, name: 'site', url: 'https://proxy.example', platform: 'gemini' },
  tokenName: 'key', tokenValue: 'test-token', actualModel: 'mapped',
};
const zero = { promptTokens: 0, completionTokens: 0, totalTokens: 0 };
const parsed = {
  promptTokens: 4, completionTokens: 2, totalTokens: 6,
  cacheReadTokens: 0, cacheCreationTokens: 0, promptTokensIncludeCache: null,
  reportedCache: {},
};
const resolved = { promptTokens: 9, completionTokens: 3, totalTokens: 12 };
const billingDetails = { source: 'catalog' };
const geminiPath = '/v1beta/models/requested:generateContent';
const geminiUpstreamPath = '/v1beta/models/mapped:generateContent';
const metered = [
  { scope: 'completions', path: '/v1/completions', cost: 0.75, status: 200 },
  { scope: 'embeddings', path: '/v1/embeddings', cost: 0.75, status: 201 },
] as const;
const cases = [
  ...metered,
  { scope: 'images', sample: 'images', path: '/v1/images/generations', cost: 0.25, status: 201 },
  { scope: 'images', sample: 'imageEdit', path: '/v1/images/edits', cost: 0.25, status: 201 },
  { scope: 'search', path: '/v1/search', cost: 0, status: 201 },
  { scope: 'videos', path: '/v1/videos', cost: 0.25, status: 201 },
  { scope: 'gemini', path: geminiPath, cost: 0.75, status: 201 },
] as const;
const app = Fastify();
const headers = {
  'x-metapi-tester-request': '1', 'x-metapi-tester-forced-channel-id': '11',
  'x-openai-client-user-agent': 'Test Client',
};
const completionChunk = {
  id: 'cmpl-test', object: 'text_completion', created: 1706000000, model: 'mapped',
  choices: [{ index: 0, text: 'ok', finish_reason: null, logprobs: null }],
  usage: { prompt_tokens: 4, completion_tokens: 2, total_tokens: 6 },
};
const geminiBody = {
  candidates: [{ content: { role: 'model', parts: [{ text: 'ok' }] } }],
  usageMetadata: {
    promptTokenCount: 3, toolUsePromptTokenCount: 1, cachedContentTokenCount: 1,
    candidatesTokenCount: 1, thoughtsTokenCount: 1, totalTokenCount: 6,
  },
};

const replies = {
  completions: { ...completionChunk, choices: [{ ...completionChunk.choices[0], finish_reason: 'stop' }] },
  embeddings: {
    object: 'list', model: 'mapped', data: [{ object: 'embedding', index: 0, embedding: [0.5] }],
    usage: { prompt_tokens: 6, total_tokens: 6 },
  },
  images: { created: 1706000000, data: [{ url: 'https://example.com/image.png' }] },
  videos: { id: 'video-id', object: 'video', status: 'queued', model: 'mapped' },
  search: { results: [] },
  gemini: geminiBody,
};

async function inject(path: string, stream = false) {
  const test = cases.find(item => item.path === path);
  if (!test) throw new Error('Unknown accounting path ' + path);
  if (test.scope === 'videos') return app.inject(await clientForm('videos', 'requested', { headers }));
  const name = test.scope === 'images' ? test.sample : test.scope;
  return app.inject(clientPost(stream ? 'completionsStream' : name, 'requested', { headers }));
}

describe('代理接口的日志、用量与路由记账', () => {
  beforeAll(async () => {
    for (const route of [completionsProxyRoute, embeddingsProxyRoute, imagesProxyRoute, searchProxyRoute, videosProxyRoute, geminiProxyRoute]) {
      await app.register(route);
    }
  });
  beforeEach(() => {
    vi.resetAllMocks();
    mocks.select.mockResolvedValue(selected);
    mocks.resolveUsage.mockResolvedValue({ ...resolved, usageSource: 'self-log' });
    mocks.bill.mockResolvedValue({ estimatedCost: 0.75, billingDetails });
    mocks.estimate.mockResolvedValue(0.25);
  });
  afterEach(() => vi.restoreAllMocks());
  afterAll(() => app.close());

  it.each(cases)('$path 成功时记录用量、费用、状态码和客户端字段', async ({ scope, path, cost, status }) => {
    fetchMock.mockResolvedValue(Response.json(replies[scope], { status: 201 }));
    const response = await inject(path);
    expect(response.statusCode).toBe(status);
    expect(mocks.success).toHaveBeenCalledExactlyOnceWith(11, expect.any(Number), cost, 'mapped', 33, sourceSnapshot);
    expect(mocks.failure).not.toHaveBeenCalled();
    const usesBilling = scope === 'completions' || scope === 'embeddings' || scope === 'gemini';
    if (usesBilling) {
      const expectedUsage = scope === 'gemini' ? {
        ...parsed, cacheReadTokens: 1, promptTokensIncludeCache: true,
        reportedCache: { read: 1 }, geminiUsage: geminiBody.usageMetadata,
      } : scope === 'embeddings' ? { ...parsed, promptTokens: 6, completionTokens: 0 } : parsed;
      expect(mocks.resolveUsage).toHaveBeenCalledExactlyOnceWith({
        site: selected.site, account: selected.account, tokenValue: selected.tokenValue, tokenName: selected.tokenName,
        modelName: 'mapped', requestStartedAtMs: expect.any(Number), requestEndedAtMs: expect.any(Number),
        localLatencyMs: mocks.success.mock.calls[0][1], usage: expectedUsage,
        upstreamUsagePresent: true,
      });
      expect(mocks.bill).toHaveBeenCalledExactlyOnceWith({
        site: selected.site, account: selected.account, tokenValue: selected.tokenValue, modelName: 'mapped',
        parsedUsage: expect.objectContaining(expectedUsage), resolvedUsage: { ...resolved, usageSource: 'self-log' },
      });
    } else {
      expect(mocks.resolveUsage).not.toHaveBeenCalled();
      expect(mocks.bill).not.toHaveBeenCalled();
    }
    if (scope === 'images' || scope === 'videos') {
      expect(mocks.estimate).toHaveBeenCalledExactlyOnceWith({ site: selected.site, account: selected.account, tokenValue: selected.tokenValue, modelName: 'mapped', ...zero });
    } else {
      expect(mocks.estimate).not.toHaveBeenCalled();
    }
    expect(mocks.charge).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ url: path }), cost);
    if (scope === 'videos') {
      expect(mocks.log).not.toHaveBeenCalled();
      return;
    }
    expect(parseProxyLogMetadata(mocks.log.mock.calls[0][0].errorMessage).protocol).toMatchObject({
      downstreamProtocol: scope, upstreamProtocol: scope, converted: false, dispatchCount: 1,
    });
    const prefix = '[downstream:' + path + ']';
    expect(mocks.log).toHaveBeenCalledExactlyOnceWith({
      routeId: 22, channelId: 11, accountId: 33, modelRequested: scope === 'search' ? '__search' : 'requested', modelActual: 'mapped',
      downstreamApiKeyId: 41, sourceSnapshot, accessTypeSnapshot: 'account', terminationReason: 'completed',
      status: 'success', httpStatus: status, isStream: false, firstByteLatencyMs: expect.any(Number),
      latencyMs: mocks.success.mock.calls[0][1], retryCount: 0, createdAt: expect.stringMatching(/^\d{4}-\d\d-\d\d /),
      ...(usesBilling ? { ...resolved, billingDetails } : zero), estimatedCost: cost,
      clientFamily: 'generic', clientAppId: 'test client', clientAppName: 'Test Client', clientConfidence: 'exact',
      errorMessage: expect.stringContaining(prefix + (scope === 'gemini' ? ' [upstream:' + geminiUpstreamPath + ']' : '') + (usesBilling ? ' [usage:self-log]' : '')),
    });
  });

  it.each(cases)('$path 保留下游失败响应、失败参数和缺省计费字段', async ({ scope, path }) => {
    mocks.select.mockResolvedValue({ ...selected, actualModel: '' });
    fetchMock.mockResolvedValue(new Response('bad request', { status: 422 }));
    const response = await inject(path);
    expect(response.statusCode).toBe(422);
    if (scope === 'gemini') expect(response.body).toBe('bad request');
    else expect(response.json()).toEqual({ error: { message: 'bad request', type: 'upstream_error' } });
    expect(mocks.failure).toHaveBeenCalledExactlyOnceWith(11, {
      status: 422, errorText: 'bad request', ...(scope === 'gemini' ? {} : { modelName: scope === 'search' ? '__search' : 'requested' }),
    }, 33, sourceSnapshot);
    expect(mocks.bill).not.toHaveBeenCalled();
    expect(mocks.charge).not.toHaveBeenCalled();
    if (scope === 'videos') {
      expect(mocks.log).not.toHaveBeenCalled();
      return;
    }
    const [log] = mocks.log.mock.calls[0];
    expect(log).toMatchObject({
      ...(scope === 'gemini' ? { promptTokens: null, completionTokens: null, totalTokens: null, estimatedCost: null } : { ...zero, estimatedCost: 0 }),
      modelActual: scope === 'search' ? '__search' : 'requested', httpStatus: 422, firstByteLatencyMs: expect.any(Number),
      sourceSnapshot, accessTypeSnapshot: 'account', terminationReason: 'upstream_error',
      status: 'failed', errorMessage: expect.stringContaining('[downstream:' + path + '] ' + (scope === 'gemini' ? '[upstream:' + geminiPath + '] [usage:unknown] ' : '') + 'bad request'),
    });
    if (scope === 'completions' || scope === 'embeddings') expect(log.billingDetails).toBeNull();
    else expect(log).not.toHaveProperty('billingDetails');
  });

  it.each(cases.filter(({ scope }) => scope !== 'gemini'))('$path 网络异常使用接口原有的提示且记账失败只告警', async ({ scope, path }) => {
    fetchMock.mockRejectedValue(new Error());
    const error = new Error('router unavailable');
    mocks.failure.mockRejectedValue(error);
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const response = await inject(path);
    const detail = scope === 'search' ? 'network error' : 'network failure';
    expect(response.statusCode).toBe(502);
    expect(response.json()).toEqual({ error: {
      message: scope === 'images' ? 'Upstream transport error' : 'Upstream error: ' + detail, type: 'upstream_error',
    } });
    expect(mocks.failure).toHaveBeenCalledExactlyOnceWith(11, { status: 0, errorText: detail, modelName: 'mapped' }, 33, sourceSnapshot);
    expect(warn).toHaveBeenCalledWith('[proxy/' + scope + '] failed to record channel failure', error);
    if (scope !== 'videos') {
      expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
        status: 'failed', httpStatus: 0, firstByteLatencyMs: null,
        errorMessage: expect.stringContaining('[downstream:' + path + '] [usage:unknown] ' + detail),
        totalTokens: null, estimatedCost: null,
      }));
    }
  });

  it.each(cases)('$path 成功记账或写日志异常仍保留上游成功结果', async ({ scope, path, status }) => {
    const error = new Error('write failed');
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    mocks.success.mockRejectedValue(error);
    mocks.log.mockRejectedValue(error);
    fetchMock.mockResolvedValue(Response.json(replies[scope], { status: 201 }));
    expect((await inject(path)).statusCode).toBe(status);
    expect(warn).toHaveBeenCalledWith('[proxy/' + scope + '] failed to record channel success', error);
    if (scope !== 'videos') expect(warn).toHaveBeenCalledWith('[proxy/' + scope + '] failed to write proxy log', error);
    expect(mocks.failure).not.toHaveBeenCalled();
  });

  it.each(cases.filter(({ scope }) => scope !== 'videos'))('$path 保持写日志与发送响应的先后关系', async ({ scope, path }) => {
    const started = Promise.withResolvers<void>();
    const pending = Promise.withResolvers<void>();
    mocks.log.mockImplementation(() => {
      started.resolve();
      return pending.promise;
    });
    fetchMock.mockResolvedValue(Response.json(replies[scope]));
    let replied = false;
    const response = inject(path).then(() => { replied = true; });
    try {
      await started.promise;
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(replied).toBe(scope !== 'gemini');
    } finally {
      pending.resolve();
      await response;
    }
  });

  it.each(['/v1/embeddings', '/v1/search', '/v1/completions'])('%s 不把非 JSON 正文记成成功或回显凭据', async (path) => {
    fetchMock.mockResolvedValue(new Response('<html>unavailable ' + selected.tokenValue + '</html>'));
    const response = await inject(path);
    expect(response.statusCode).toBe(502);
    expect(response.json().error.type).toBe('upstream_error');
    expect(response.body).not.toContain('<html>');
    expect(response.body).not.toContain(selected.tokenValue);
    expect(mocks.success).not.toHaveBeenCalled();
    expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      status: 'failed', httpStatus: 502, estimatedCost: null, totalTokens: null,
      errorMessage: expect.not.stringContaining(selected.tokenValue),
    }));
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('嵌入收到成功状态后等待首字节超时，取消读取而不重发', async () => {
    withConfig({ proxyFirstByteTimeoutSec: 1, proxyMaxChannelAttempts: 2 });
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const { started, respond } = deferNextFetch();
      const cancel = vi.fn();
      const pending = app.inject(clientPost('embeddings', 'requested')).then(response => response);
      await started;
      respond(new Response(new ReadableStream({ cancel })));
      await vi.advanceTimersByTimeAsync(1000);
      expect((await pending).statusCode).toBe(408);
      expect(cancel).toHaveBeenCalledOnce();
      expect(fetchMock).toHaveBeenCalledOnce();
      expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
        status: 'failed', terminationReason: 'timeout', firstByteLatencyMs: null, totalTokens: null, estimatedCost: null,
      }));
    } finally {
      vi.useRealTimers();
    }
  });

  it.each(metered)('$path 在选路前拒绝缺失、空白或非字符串模型', async ({ scope }) => {
    for (const model of [undefined, '  ', { id: 'model' }]) {
      const response = await app.inject(clientPost(scope, 'requested', { payload: { model } }));
      expect(response.statusCode).toBe(400);
      expect(response.json().error.type).toBe('invalid_request_error');
    }
    expect(mocks.select).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each(metered)('$path 收到成功响应后结算失败不重复请求', async ({ scope, path }) => {
    withConfig({ proxyMaxChannelAttempts: 2 });
    mocks.bill.mockRejectedValue(new Error('local billing error'));
    fetchMock.mockImplementation(() => Response.json(replies[scope]));
    const response = await inject(path);
    expect(response.statusCode).toBe(502);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(mocks.bill).toHaveBeenCalledOnce();
    expect(response.body).not.toContain('local billing error');
  });

  it.each(metered)('$path 未知用量保留零与来源，计费异常走失败路径', async ({ path }) => {
    mocks.resolveUsage.mockResolvedValue({ ...zero, usageSource: 'unknown' });
    fetchMock.mockImplementation(() => Response.json({ choices: [{ text: 'ok' }] }));
    expect((await inject(path)).statusCode).toBe(200);
    expect(mocks.resolveUsage).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ upstreamUsagePresent: false }));
    // 计价输入保留归一化的零和来源，日志不能把这个零当成上游报告的样本。
    expect(mocks.bill).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      resolvedUsage: { ...zero, usageSource: 'unknown' },
    }));
    expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      promptTokens: null, completionTokens: null, totalTokens: null, estimatedCost: null,
      errorMessage: expect.stringContaining('[downstream:' + path + '] [usage:unknown]'),
    }));
    mocks.bill.mockRejectedValue(new Error('billing unavailable'));
    expect((await inject(path)).statusCode).toBe(502);
    expect(mocks.failure).toHaveBeenCalledExactlyOnceWith(11, { status: 0, errorText: 'billing unavailable', modelName: 'mapped' }, 33, sourceSnapshot);
  });

  it.each([completionChunk.usage, { total_tokens: 0 }])('Completions 流中断后只结算已观察的 usage %j，保留已经发出的响应', async (usage) => {
    const sse = 'data: ' + JSON.stringify({ ...completionChunk, usage }) + '\n\n';
    fetchMock.mockResolvedValue(new Response(new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new TextEncoder().encode(sse)); },
      pull(controller) { controller.error(new Error('stream interrupted')); },
    }), { headers: { 'X-Client-Request-ID': 'interrupted' } }));
    const response = await inject('/v1/completions', true);
    expect(response.statusCode).toBe(200);
    expect(response.body).toBe(sse);
    expect(mocks.resolveUsage).toHaveBeenCalledWith(expect.objectContaining({
      clientRequestId: 'interrupted', streamEnded: true, upstreamUsagePresent: true,
      usage: expect.objectContaining({ totalTokens: usage.total_tokens }),
    }));
    await vi.waitFor(() => expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      ...resolved, status: 'failed', terminationReason: 'upstream_error', isStream: true, httpStatus: 200, estimatedCost: 0.75,
    })));
    expect(parseProxyLogMetadata(mocks.log.mock.calls[0][0].errorMessage).protocol).toMatchObject({
      downstreamTransport: 'sse', streamEndReason: 'upstream_error',
    });
    expect(mocks.success).not.toHaveBeenCalled();
    expect(mocks.charge).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ url: '/v1/completions' }), 0.75);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it.each(['/v1/completions', '/v1/embeddings', '/v1/search'])('%s 不把成功状态中的错误回执转给客户端', async (path) => {
    withConfig({ proxyMaxChannelAttempts: 2 });
    fetchMock.mockImplementation(() => Response.json({ error: { message: 'failure ' + selected.tokenValue } }));
    const response = await inject(path);
    expect(response.statusCode).toBe(502);
    expect(response.body).not.toContain(selected.tokenValue);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(mocks.success).not.toHaveBeenCalled();
    expect(mocks.charge).not.toHaveBeenCalled();
    expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      status: 'failed', estimatedCost: null, totalTokens: null, errorMessage: expect.not.stringContaining(selected.tokenValue),
    }));
  });

  it.each([
    ['/v1/embeddings', { status: 'failed' }],
    ['/v1/completions', { choices: [{ text: 'partial', finish_reason: 'error' }] }],
    ['/v1/completions', { choices: [{ text: 'filtered output' }] }],
  ] as const)('%s 失败回执 %j 有用量时照常结算一次且不重发', async (path, body) => {
    withConfig({ proxyMaxChannelAttempts: 2, proxyErrorKeywords: ['filtered output'] });
    fetchMock.mockImplementation(() => Response.json({ ...body, usage: completionChunk.usage }));
    const response = await inject(path);
    expect(response.statusCode).toBe(502);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(mocks.success).not.toHaveBeenCalled();
    expect(mocks.failure).toHaveBeenCalledOnce();
    expect(mocks.bill).toHaveBeenCalledOnce();
    expect(mocks.charge).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ url: path }), 0.75);
    expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      status: 'failed', terminationReason: 'upstream_error', ...resolved, estimatedCost: 0.75,
    }));
  });

  it.each(metered)('$path 只结算回执的用量，不采纳返回内容里同名的大数字', async ({ path }) => {
    fetchMock.mockResolvedValue(Response.json({
      ...completionChunk, data: [{ metadata: { total_tokens: 9999 } }], usage: { ...completionChunk.usage, extra: { total_tokens: 999 } },
    }));
    expect((await inject(path)).statusCode).toBe(200);
    expect(mocks.resolveUsage).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      usage: expect.objectContaining({ totalTokens: 6 }), upstreamUsagePresent: true,
    }));
    expect(mocks.charge).toHaveBeenCalledOnce();
  });

  it('旧版补全流保留单独发送的用量别名，不采纳候选中的扩展字段', async () => {
    const frame = { choices: [{ text: 'ok', metadata: { total_tokens: 9999 } }] };
    const sse = 'data: ' + JSON.stringify(frame) + '\n\nevent: usage\ndata: ' + JSON.stringify({ token_usage: completionChunk.usage }) + '\n\ndata: [DONE]\n\n';
    fetchMock.mockResolvedValue(new Response(sse));
    expect((await inject('/v1/completions', true)).body).toBe(sse);
    await vi.waitFor(() => expect(mocks.resolveUsage).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      usage: expect.objectContaining({ totalTokens: 6 }), upstreamUsagePresent: true,
    })));
    expect(mocks.charge).toHaveBeenCalledOnce();
  });

  it('旧版补全只隐藏错误帧回显的凭据，跨块也不能泄漏到日志或响应', async () => {
    const token = selected.tokenValue;
    const answer = 'data: ' + JSON.stringify({ choices: [{ text: '示例 ' + token }] }) + '\r\n\r\n';
    const error = 'event: error\r\ndata: ' + JSON.stringify({ error: { message: 'invalid ' + token } }) + '\r\n\r\n';
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const byte of new TextEncoder().encode(answer + error)) controller.enqueue(Uint8Array.of(byte));
        controller.close();
      },
    });
    fetchMock.mockResolvedValue(new Response(body));
    const response = await inject('/v1/completions', true);
    expect(response.body).toBe(answer + error.replace(token, '***'));
    await vi.waitFor(() => expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      status: 'failed', errorMessage: expect.not.stringContaining(token), totalTokens: null, estimatedCost: null,
    })));
    expect(mocks.charge).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it.each([
    'data: {"error":{"message":"test-\\u0074oken"}}\n\n',
    '{"error":{"message":"test-\\u0074oken"}}',
    'event: response.failed\n\ndata: [DONE]\n\n',
  ])('旧版补全流隐藏转义凭据，错误回执不能记为成功 %s', async (body) => {
    fetchMock.mockResolvedValue(new Response(body));
    const result = await inject('/v1/completions', true);
    expect(result.body.replaceAll('\\u0074', 't')).not.toContain(selected.tokenValue);
    await vi.waitFor(() => expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      status: 'failed', terminationReason: 'upstream_error',
    })));
    expect(mocks.charge).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('HTTP 拒绝时脱敏 JSON 转义的凭据，保留错误码和错误说明', async () => {
    fetchMock.mockResolvedValue(new Response('{"error":{"message":"invalid test-\\u0074oken"}}', { status: 400 }));
    const response = await inject('/v1/embeddings');
    expect(response.statusCode).toBe(400);
    expect(response.json().error.message).toContain('invalid ***');
    expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      status: 'failed', errorMessage: expect.stringContaining('invalid ***'),
    }));
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  const done = 'data: [DONE]\n\n';
  const finish = (index: number) => 'data: ' + JSON.stringify({ choices: [{ index, finish_reason: 'stop' }] }) + '\n\n';
  it.each([
    { name: '正常读完但没有终帧', tail: '', status: 'failed' },
    { name: '错误后有 DONE', tail: 'event: error\ndata: {}\n\n' + done, status: 'failed' },
    { name: '两个候选只结束一个', n: 2, tail: finish(0) + done, status: 'failed' },
    { name: '所有候选都已结束', n: 2, tail: finish(0) + finish(1), status: 'success' },
    { name: '完整终帧之后断开', cut: true, tail: done, status: 'success' },
    { name: '终帧没有分隔符就断开', cut: true, tail: done.trimEnd(), status: 'failed' },
  ])('旧版补全流 $name，原样返回且只结算一次', async ({ tail, n = 1, cut, status }) => {
    const sse = 'data: ' + JSON.stringify(completionChunk) + '\n\n' + tail;
    fetchMock.mockResolvedValue(new Response(new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new TextEncoder().encode(sse)); },
      pull(controller) {
        if (cut) controller.error(new Error('stream interrupted'));
        else controller.close();
      },
    })));
    const response = await app.inject(clientPost('completionsStream', 'requested', { headers, payload: { n } }));
    expect(response.body).toBe(sse);
    await vi.waitFor(() => expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      status, terminationReason: status === 'success' ? 'completed' : 'upstream_error', estimatedCost: 0.75,
    })));
    expect(mocks.success).toHaveBeenCalledTimes(status === 'success' ? 1 : 0);
    expect(mocks.failure).toHaveBeenCalledTimes(status === 'failed' ? 1 : 0);
    expect(mocks.bill).toHaveBeenCalledOnce();
    expect(mocks.charge).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ url: '/v1/completions' }), 0.75);
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('流式 Completions 从 SSE 提取用量并固定成功状态码', async () => {
    const sse = 'data: ' + JSON.stringify(completionChunk) + '\n\ndata: [DONE]\n\n';
    fetchMock.mockResolvedValue(new Response(sse, { status: 201 }));
    const response = await inject('/v1/completions', true);
    expect(response.body).toBe(sse);
    await vi.waitFor(() => expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      ...resolved, httpStatus: 200, isStream: true, firstByteLatencyMs: expect.any(Number), estimatedCost: 0.75,
    })));
    expect(parseProxyLogMetadata(mocks.log.mock.calls[0][0].errorMessage).protocol).toMatchObject({
      downstreamTransport: 'sse', streamEndReason: 'completed',
    });
    expect(mocks.resolveUsage).toHaveBeenCalledWith(expect.objectContaining({ usage: parsed, upstreamUsagePresent: true }));
  });

  it.each(cases.filter(({ scope }) => scope === 'images' || scope === 'videos'))('$path 估价异常遵循各自的失败策略', async ({ scope, path }) => {
    const error = new Error('cost unavailable');
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    mocks.estimate.mockRejectedValue(error);
    fetchMock.mockResolvedValue(Response.json(replies[scope]));
    if (scope === 'videos') {
      expect((await inject(path)).statusCode).toBe(502);
      expect(mocks.failure).toHaveBeenCalledExactlyOnceWith(11, { status: 0, errorText: error.message, modelName: 'mapped' }, 33, sourceSnapshot);
    } else {
      mocks.charge.mockImplementation(() => { throw error; });
      expect((await inject(path)).statusCode).toBe(200);
      expect(warn).toHaveBeenCalledWith('[proxy/images] failed to estimate proxy cost', error);
      expect(warn).toHaveBeenCalledWith('[proxy/images] failed to record downstream cost usage', error);
      expect(mocks.success).toHaveBeenCalledExactlyOnceWith(11, expect.any(Number), 0, 'mapped', 33, sourceSnapshot);
      expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ estimatedCost: 0 }));
    }
  });

  it.each(['/v1/images/generations', '/v1/images/edits'])('%s 畸形成功响应记为 502', async (path) => {
    const error = new Error('write failed');
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    mocks.failure.mockRejectedValue(error);
    fetchMock.mockResolvedValue(Response.json({ data: [] }));
    const response = await inject(path);
    const detail = 'Upstream image response did not include data';
    expect(response.statusCode).toBe(502);
    expect(response.json().error.message).toBe(detail);
    expect(mocks.failure).toHaveBeenCalledExactlyOnceWith(11, { status: 502, errorText: detail, modelName: 'mapped' }, 33, sourceSnapshot);
    expect(warn).toHaveBeenCalledWith('[proxy/images] failed to record malformed upstream response', error);
    expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      promptTokens: null, completionTokens: null, totalTokens: null, httpStatus: 502, estimatedCost: null,
      errorMessage: expect.stringContaining('[usage:unknown]'),
    }));
  });
});
