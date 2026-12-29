import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { parseProxyLogMetadata } from '../../../shared/proxyLogMeta.js';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { chatProxyRoute, claudeMessagesProxyRoute } from '../../routes/proxy/chat.js';
import { responsesProxyRoute } from '../../routes/proxy/responses.js';
import { rerankProxyRoute } from '../../routes/proxy/rerank.js';
import { completionsProxyRoute } from '../../routes/proxy/completions.js';
import { embeddingsProxyRoute } from '../../routes/proxy/embeddings.js';
import { imagesProxyRoute } from '../../routes/proxy/images.js';
import { searchProxyRoute } from '../../routes/proxy/search.js';
import { videosProxyRoute } from '../../routes/proxy/videos.js';
import { geminiProxyRoute } from './geminiSurface.js';
import { proxyChannelCoordinator } from '../../services/proxyChannelCoordinator.js';

const mocks = vi.hoisted(() => ({
  selectChannel: vi.fn(),
  selectNextChannel: vi.fn(),
  selectPreferredChannel: vi.fn(),
  recordSuccess: vi.fn(),
  recordFailure: vi.fn(),
  insertProxyLog: vi.fn(),
  reportProxyAllFailed: vi.fn(),
  reportTokenExpired: vi.fn(),
  recordDownstreamCostUsage: vi.fn(),
  recordManagedKeyCostUsage: vi.fn(),
  refreshModelsAndRebuildRoutes: vi.fn(),
  resolveUpstreamEndpointCandidates: vi.fn(),
  acquireSiteSlot: vi.fn(),
}));

vi.mock('../../db/index.js', () => ({ db: {}, schema: {} }));
vi.mock('../../services/tokenRouter.js', () => ({
  tokenRouter: {
    getAvailableModels: async () => [],
    selectChannel: (...args: unknown[]) => mocks.selectChannel(...args),
    selectNextChannel: (...args: unknown[]) => mocks.selectNextChannel(...args),
    selectPreferredChannel: (...args: unknown[]) => mocks.selectPreferredChannel(...args),
    recordSuccess: (...args: unknown[]) => mocks.recordSuccess(...args),
    recordFailure: (...args: unknown[]) => mocks.recordFailure(...args),
  },
}));
vi.mock('../../services/proxyLogStore.js', () => ({
  insertProxyLog: (...args: unknown[]) => mocks.insertProxyLog(...args),
}));
vi.mock('../../services/alertService.js', () => ({
  reportProxyAllFailed: (...args: unknown[]) => mocks.reportProxyAllFailed(...args),
  reportTokenExpired: (...args: unknown[]) => mocks.reportTokenExpired(...args),
}));
vi.mock('../../services/downstreamPolicyService.js', () => ({
  ensureModelAllowedForDownstreamKey: async () => true,
  getDownstreamRoutingPolicy: () => ({ supportedModels: [], allowedRouteIds: [] }),
  recordDownstreamCostUsage: (...args: unknown[]) => mocks.recordDownstreamCostUsage(...args),
}));
vi.mock('../../services/downstreamApiKeyService.js', () => ({
  createModelPermissionChecker: () => async () => true,
  isModelAllowedByPolicyOrAllowedRoutes: async () => true,
  recordManagedKeyCostUsage: (...args: unknown[]) => mocks.recordManagedKeyCostUsage(...args),
}));
vi.mock('../../middleware/auth.js', () => ({
  getProxyAuthContext: () => ({
    token: 'sk-downstream-test',
    source: 'managed',
    keyId: 73,
    keyName: '回归密钥',
    policy: { supportedModels: [], allowedRouteIds: [] },
  }),
  getProxyResourceOwner: () => ({ ownerType: 'managed_key', ownerId: '73' }),
}));
vi.mock('../../services/routeRefreshWorkflow.js', () => ({
  refreshModelsAndRebuildRoutes: (...args: unknown[]) => mocks.refreshModelsAndRebuildRoutes(...args),
}));
vi.mock('../../services/proxyChannelRetry.js', () => ({
  getProxyMaxChannelRetries: () => 2,
  canRetryProxyChannel: (retryCount: number) => retryCount < 2,
}));
vi.mock('../../services/siteApiEndpointService.js', async (load) => ({
  ...await load<typeof import('../../services/siteApiEndpointService.js')>(),
  runWithSiteApiEndpointPool: async (site: { url: string }, run: (target: { baseUrl: string }) => unknown) => {
    await mocks.acquireSiteSlot();
    return run({ baseUrl: site.url });
  },
}));
vi.mock('../../services/upstreamEndpointDerivation.js', async (load) => ({
  ...await load<typeof import('../../services/upstreamEndpointDerivation.js')>(),
  resolveUpstreamEndpointCandidates: (...args: unknown[]) => mocks.resolveUpstreamEndpointCandidates(...args),
}));
vi.mock('../../services/proxyDebugTraceStore.js', async (load) => ({
  ...await load<typeof import('../../services/proxyDebugTraceStore.js')>(),
  startProxyDebugTraceSession: () => null,
}));
vi.mock('../../services/oauth/quota.js', () => ({
  recordOauthQuotaResetHint: async () => {},
  recordOauthQuotaHeadersSnapshot: async () => {},
}));
vi.mock('../../services/proxyBilling.js', () => ({
  resolveProxyLogBilling: async () => ({ estimatedCost: 0, billingDetails: null }),
}));

type EntryCase = {
  name: string;
  scope: string;
  path: string;
  downstreamPath: string;
  requestedModel: string;
  isStream: boolean;
  platform: string;
  endpointCandidate: string;
  plainTextNoChannel?: boolean;
  logsAttemptFailure: boolean;
  /** 换通道后没有可用通道时，返回最近一次上游失败，而不是通用的 503。 */
  returnsUpstreamFailure?: boolean;
  payload: Record<string, unknown>;
};

const entryCases: EntryCase[] = [
  {
    name: 'OpenAI Chat 非流式',
    scope: 'chat',
    path: '/v1/chat/completions',
    downstreamPath: '/v1/chat/completions',
    requestedModel: 'missing-chat-model',
    isStream: false,
    platform: 'openai',
    endpointCandidate: 'chat',
    logsAttemptFailure: true,
    returnsUpstreamFailure: true,
    payload: { model: 'missing-chat-model', messages: [{ role: 'user', content: 'hi' }] },
  },
  {
    name: 'OpenAI Chat 流式',
    scope: 'chat',
    path: '/v1/chat/completions',
    downstreamPath: '/v1/chat/completions',
    requestedModel: 'missing-chat-stream',
    isStream: true,
    platform: 'openai',
    endpointCandidate: 'chat',
    logsAttemptFailure: true,
    returnsUpstreamFailure: true,
    payload: { model: 'missing-chat-stream', stream: true, messages: [{ role: 'user', content: 'hi' }] },
  },
  {
    name: 'Claude Messages',
    scope: 'chat',
    path: '/v1/messages',
    downstreamPath: '/v1/messages',
    requestedModel: 'missing-claude-model',
    isStream: false,
    platform: 'claude',
    endpointCandidate: 'messages',
    logsAttemptFailure: true,
    returnsUpstreamFailure: true,
    payload: { model: 'missing-claude-model', max_tokens: 16, messages: [{ role: 'user', content: 'hi' }] },
  },
  {
    name: 'Claude Count Tokens',
    scope: 'chat',
    path: '/v1/messages/count_tokens',
    downstreamPath: '/v1/messages/count_tokens',
    requestedModel: 'missing-claude-count',
    isStream: false,
    platform: 'claude',
    endpointCandidate: 'messages',
    logsAttemptFailure: true,
    payload: { model: 'missing-claude-count', messages: [{ role: 'user', content: 'hi' }] },
  },
  {
    name: 'OpenAI Responses',
    scope: 'responses',
    path: '/v1/responses',
    downstreamPath: '/v1/responses',
    requestedModel: 'missing-responses-model',
    isStream: false,
    platform: 'openai',
    endpointCandidate: 'responses',
    logsAttemptFailure: true,
    returnsUpstreamFailure: true,
    payload: { model: 'missing-responses-model', input: 'hi' },
  },
  {
    name: 'OpenAI Responses Compact',
    scope: 'responses',
    path: '/v1/responses/compact',
    downstreamPath: '/v1/responses/compact',
    requestedModel: 'missing-compact-model',
    isStream: false,
    platform: 'openai',
    endpointCandidate: 'responses',
    logsAttemptFailure: true,
    returnsUpstreamFailure: true,
    payload: { model: 'missing-compact-model', input: 'hi' },
  },
  {
    name: 'Rerank',
    scope: 'rerank',
    path: '/v1/rerank',
    downstreamPath: '/v1/rerank',
    requestedModel: 'missing-rerank-model',
    isStream: false,
    platform: 'openai',
    endpointCandidate: 'chat',
    logsAttemptFailure: true,
    payload: { model: 'missing-rerank-model', query: 'hello', documents: ['a'] },
  },
  {
    name: 'Gemini generateContent',
    scope: 'gemini',
    path: '/v1beta/models/missing-gemini-model:generateContent',
    downstreamPath: '/v1beta/models/missing-gemini-model:generateContent',
    requestedModel: 'missing-gemini-model',
    isStream: false,
    platform: 'gemini',
    endpointCandidate: 'chat',
    plainTextNoChannel: true,
    logsAttemptFailure: true,
    payload: { contents: [{ role: 'user', parts: [{ text: 'hi' }] }] },
  },
  {
    name: 'Gemini streamGenerateContent',
    scope: 'gemini',
    path: '/v1beta/models/missing-gemini-stream:streamGenerateContent?alt=sse',
    downstreamPath: '/v1beta/models/missing-gemini-stream:streamGenerateContent',
    requestedModel: 'missing-gemini-stream',
    isStream: true,
    platform: 'gemini',
    endpointCandidate: 'chat',
    plainTextNoChannel: true,
    logsAttemptFailure: true,
    payload: { contents: [{ role: 'user', parts: [{ text: 'hi' }] }] },
  },
  {
    name: 'Completions',
    scope: 'completions',
    path: '/v1/completions',
    downstreamPath: '/v1/completions',
    requestedModel: 'missing-completions-model',
    isStream: false,
    platform: 'openai',
    endpointCandidate: 'chat',
    logsAttemptFailure: true,
    payload: { model: 'missing-completions-model', prompt: 'hi' },
  },
  {
    name: 'Embeddings',
    scope: 'embeddings',
    path: '/v1/embeddings',
    downstreamPath: '/v1/embeddings',
    requestedModel: 'missing-embeddings-model',
    isStream: false,
    platform: 'openai',
    endpointCandidate: 'chat',
    logsAttemptFailure: true,
    payload: { model: 'missing-embeddings-model', input: 'hi' },
  },
  {
    name: 'Images Generations',
    scope: 'images',
    path: '/v1/images/generations',
    downstreamPath: '/v1/images/generations',
    requestedModel: 'missing-image-gen',
    isStream: false,
    platform: 'openai',
    endpointCandidate: 'chat',
    logsAttemptFailure: true,
    payload: { model: 'missing-image-gen', prompt: 'a mountain' },
  },
  {
    name: 'Images Edits',
    scope: 'images',
    path: '/v1/images/edits',
    downstreamPath: '/v1/images/edits',
    requestedModel: 'missing-image-edit',
    isStream: false,
    platform: 'openai',
    endpointCandidate: 'chat',
    logsAttemptFailure: true,
    payload: { model: 'missing-image-edit', prompt: 'edit sky' },
  },
  {
    name: 'Search',
    scope: 'search',
    path: '/v1/search',
    downstreamPath: '/v1/search',
    requestedModel: 'missing-search-model',
    isStream: false,
    platform: 'openai',
    endpointCandidate: 'chat',
    logsAttemptFailure: true,
    payload: { model: 'missing-search-model', query: 'metapi' },
  },
  {
    name: 'Videos',
    scope: 'videos',
    path: '/v1/videos',
    downstreamPath: '/v1/videos',
    requestedModel: 'missing-video-model',
    isStream: false,
    platform: 'openai',
    endpointCandidate: 'chat',
    logsAttemptFailure: false,
    payload: { model: 'missing-video-model', prompt: 'ocean wave' },
  },
];

const headers = {
  'x-openai-client-user-agent': 'Regression Client',
};

describe('无可用通道的代理请求日志记录', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = Fastify();
    for (const route of [
      chatProxyRoute,
      claudeMessagesProxyRoute,
      responsesProxyRoute,
      rerankProxyRoute,
      completionsProxyRoute,
      embeddingsProxyRoute,
      imagesProxyRoute,
      searchProxyRoute,
      videosProxyRoute,
      geminiProxyRoute,
    ]) {
      await app.register(route);
    }
  });

  beforeEach(() => {
    vi.resetAllMocks();
    mocks.selectChannel.mockResolvedValue(null);
    mocks.selectNextChannel.mockResolvedValue(null);
    mocks.selectPreferredChannel.mockResolvedValue(null);
    mocks.insertProxyLog.mockResolvedValue(undefined);
    mocks.reportProxyAllFailed.mockResolvedValue(undefined);
    mocks.reportTokenExpired.mockResolvedValue(undefined);
    mocks.refreshModelsAndRebuildRoutes.mockResolvedValue(undefined);
    mocks.resolveUpstreamEndpointCandidates.mockResolvedValue(['chat']);
  });

  afterAll(async () => {
    await app.close();
  });

  const noChannelCases = entryCases.flatMap((entry) =>
    ['/v1/messages', '/v1/responses', '/v1/completions'].includes(entry.path)
      ? [entry, { ...entry, name: entry.name + ' 流式', isStream: true, payload: { ...entry.payload, stream: true } }]
      : [entry]);
  it.each(noChannelCases)('$name 无可用通道时保持 503 响应并写入一条无通道失败日志', async (entry) => {
    const response = await app.inject({
      method: 'POST',
      url: entry.path,
      headers,
      payload: entry.payload,
    });

    expect(response.statusCode).toBe(503);
    if (entry.plainTextNoChannel) {
      expect(response.body).toBe('No available channels for this model');
    } else {
      expect(response.json()).toEqual({
        error: { message: 'No available channels for this model', type: 'server_error' },
      });
    }

    expect(mocks.recordFailure).not.toHaveBeenCalled();
    expect(mocks.recordDownstreamCostUsage).not.toHaveBeenCalled();
    expect(mocks.recordManagedKeyCostUsage).not.toHaveBeenCalled();
    expect(mocks.insertProxyLog).toHaveBeenCalledTimes(1);
    expect(mocks.insertProxyLog).toHaveBeenCalledWith({
      routeId: null,
      channelId: null,
      accountId: null,
      sourceSnapshot: null,
      accessTypeSnapshot: null,
      terminationReason: 'upstream_error',
      downstreamApiKeyId: 73,
      modelRequested: entry.requestedModel,
      modelActual: null,
      status: 'failed',
      httpStatus: 503,
      isStream: entry.isStream,
      firstByteLatencyMs: null,
      latencyMs: expect.any(Number),
      promptTokens: 0,
      completionTokens: 0,
      totalTokens: 0,
      estimatedCost: 0,
      billingDetails: null,
      clientFamily: 'generic',
      clientAppId: 'regression client',
      clientAppName: 'Regression Client',
      clientConfidence: 'exact',
      errorMessage: expect.stringContaining(`[downstream:${entry.downstreamPath}] No available channels for this model`),
      retryCount: 0,
      createdAt: expect.stringMatching(/^\d{4}-\d\d-\d\d /),
    });
    expect(mocks.insertProxyLog.mock.calls[0]?.[0]?.latencyMs).toBeGreaterThanOrEqual(0);
    expect(parseProxyLogMetadata(mocks.insertProxyLog.mock.calls[0][0].errorMessage)).toMatchObject({
      messageText: 'No available channels for this model',
      protocol: {
        dispatchCount: 0, upstreamProtocol: null, upstreamTransport: null, converted: null,
        downstreamTransport: 'http', streamEndReason: null,
      },
    });
  });

  function selectOneChannel(entry: EntryCase) {
    const selected = {
      channel: { id: 11, routeId: 22 },
      account: { id: 33, username: 'tester' },
      site: { id: 44, name: 'demo-site', url: 'https://upstream.example.test', platform: entry.platform },
      tokenName: 'default',
      tokenValue: 'sk-upstream-test',
      actualModel: entry.requestedModel,
    };
    mocks.selectChannel.mockResolvedValueOnce(selected);
    mocks.selectNextChannel.mockResolvedValue(null);
    mocks.resolveUpstreamEndpointCandidates.mockResolvedValue([entry.endpointCandidate]);
  }

  it.each(entryCases.filter(entry => entry.scope === 'images'))('$name 收到 502 时保留失败，不再选通道或假定免费', async (entry) => {
    selectOneChannel(entry);
    fetchMock.mockResolvedValueOnce(new Response('upstream gateway error', { status: 502 }));
    const response = await app.inject({ method: 'POST', url: entry.path, headers, payload: entry.payload });
    expect(response.statusCode).toBe(502);
    expect(response.body).toContain('upstream gateway error');
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(mocks.selectNextChannel).not.toHaveBeenCalled();
    expect(mocks.recordFailure).toHaveBeenCalledOnce();
    expect(mocks.insertProxyLog).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      channelId: 11, accountId: 33, status: 'failed', httpStatus: 502, retryCount: 0, totalTokens: null, estimatedCost: null,
    }));
  });

  it.each(entryCases)('$name 尝试过通道失败后重试又无通道时只留一条失败日志', async (entry) => {
    selectOneChannel(entry);
    // 图片和视频只有在上游明确拒绝时才能换通道。
    const media = entry.scope === 'images' || entry.scope === 'videos';
    const status = media ? 429 : 502;
    fetchMock.mockResolvedValueOnce(new Response(media ? 'rate limit' : 'upstream gateway error', { status }));

    const response = await app.inject({
      method: 'POST',
      url: entry.path,
      headers,
      payload: entry.payload,
    });

    expect(response.statusCode).toBe(entry.plainTextNoChannel || entry.returnsUpstreamFailure ? 502 : 503);
    if (entry.returnsUpstreamFailure) expect(response.body).toContain('upstream gateway error');
    expect(mocks.recordFailure).toHaveBeenCalledTimes(1);
    if (media) expect(mocks.selectNextChannel).toHaveBeenCalledOnce();
    if (entry.logsAttemptFailure) {
      expect(mocks.insertProxyLog).toHaveBeenCalledTimes(1);
      expect(mocks.insertProxyLog).toHaveBeenCalledWith(expect.objectContaining({
        channelId: 11,
        accountId: 33,
        status: 'failed',
        httpStatus: status,
      }));
    } else {
      // 视频的失败尝试不写日志，由无通道日志补上这次请求。
      expect(mocks.insertProxyLog).toHaveBeenCalledTimes(1);
      expect(mocks.insertProxyLog).toHaveBeenCalledWith(expect.objectContaining({
        channelId: null,
        accountId: null,
        modelActual: null,
        status: 'failed',
        httpStatus: 503,
        retryCount: 1,
      }));
    }
  });

  describe('换通道后没有得到结果时的返回和告警', () => {
    const upstream = (id: number) => ({
      channel: { id, routeId: 22 },
      account: { id: 33, username: 'tester' },
      site: { id: 44, name: 'demo-site', url: 'https://upstream.example.test', platform: 'openai' },
      tokenName: 'default',
      tokenValue: 'sk-upstream-test',
      actualModel: 'upstream-model',
    });
    const siteBusy = Object.assign(new Error('Site busy'), {
      name: 'SiteApiEndpointRequestError', status: 503, rawErrText: 'Site busy', siteConcurrencyTimeout: true,
    });
    const requests = entryCases.filter((entry) => ['OpenAI Chat 非流式', 'OpenAI Responses'].includes(entry.name));
    const cases = requests.flatMap((entry) => (['通道', '站点'] as const).flatMap((busy) => [
      { ...entry, busy, end: '再没有可用通道', channels: 1 },
      { ...entry, busy, end: '重试次数用完', channels: 2 },
    ]));
    const makeBusy = (busy: string, lease: MockInstance<typeof proxyChannelCoordinator.acquireChannelLease>) => (
      busy === '通道'
        ? lease.mockResolvedValue({ status: 'timeout', waitMs: 0 })
        : mocks.acquireSiteSlot.mockRejectedValue(siteBusy)
    );

    it.each(cases.filter((entry) => entry.channels === 1))('$name：只遇到$busy繁忙、没有请求过上游时，告警写明繁忙', async (entry) => {
      mocks.selectChannel.mockResolvedValueOnce(upstream(11));
      mocks.resolveUpstreamEndpointCandidates.mockResolvedValue([entry.endpointCandidate]);
      const lease = vi.spyOn(proxyChannelCoordinator, 'acquireChannelLease');
      makeBusy(entry.busy, lease);

      try {
        const response = await app.inject({ method: 'POST', url: entry.path, headers, payload: entry.payload });

        const message = entry.busy === '通道' ? 'Channel busy: no session slot available' : 'Site busy';
        expect(response.statusCode).toBe(503);
        expect(response.json().error.message).toBe(message);
        expect(fetchMock).not.toHaveBeenCalled();
        expect(mocks.reportProxyAllFailed).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ reason: message }));
        expect(mocks.insertProxyLog).toHaveBeenCalledTimes(1);
      } finally {
        lease.mockRestore();
      }
    });

    it.each(requests)('$name：请求没有到达上游时，告警写明连接失败的原因', async (entry) => {
      mocks.selectChannel.mockResolvedValueOnce(upstream(11));
      mocks.resolveUpstreamEndpointCandidates.mockResolvedValue([entry.endpointCandidate]);
      fetchMock.mockRejectedValueOnce(new Error('connect ECONNREFUSED'));

      const response = await app.inject({ method: 'POST', url: entry.path, headers, payload: entry.payload });

      expect(response.statusCode).toBe(502);
      expect(response.json().error.message).toContain('connect ECONNREFUSED');
      expect(mocks.reportProxyAllFailed).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
        reason: expect.stringContaining('connect ECONNREFUSED'),
      }));
    });

    it.each(cases)('$name：$busy繁忙，$end时返回上游的真实错误', async (entry) => {
      mocks.selectChannel.mockResolvedValueOnce(upstream(11));
      for (let id = 12; id < 12 + entry.channels; id += 1) mocks.selectNextChannel.mockResolvedValueOnce(upstream(id));
      mocks.resolveUpstreamEndpointCandidates.mockResolvedValue([entry.endpointCandidate]);
      fetchMock.mockResolvedValueOnce(new Response('upstream gateway error', { status: 502 }));
      const lease = vi.spyOn(proxyChannelCoordinator, 'acquireChannelLease');
      if (entry.busy === '通道') {
        lease.mockResolvedValueOnce(await proxyChannelCoordinator.acquireChannelLease({ channelId: 0 }));
      } else {
        mocks.acquireSiteSlot.mockResolvedValueOnce(undefined);
      }
      makeBusy(entry.busy, lease);

      try {
        const response = await app.inject({ method: 'POST', url: entry.path, headers, payload: entry.payload });

        expect(response.statusCode).toBe(502);
        expect(response.body).toContain('upstream gateway error');
        expect(fetchMock).toHaveBeenCalledTimes(1);
        // 每次尝试各留一条日志，繁忙的原因仍能在日志里看到。
        expect(mocks.insertProxyLog.mock.calls.map(([log]) => log.httpStatus)).toEqual([502, ...Array(entry.channels).fill(503)]);
      } finally {
        lease.mockRestore();
      }
    });
  });

  describe('换通道前没有写过日志的尝试', () => {
    const countTokens = { path: '/v1/messages/count_tokens', payload: { model: 'missing-claude-model', messages: [{ role: 'user', content: 'hi' }] } };
    const channel = (id: number, platform: string) => ({
      channel: { id, routeId: 22 },
      account: { id: 33, username: 'tester' },
      site: { id: 44, name: 'demo-site', url: 'https://upstream.example.test', platform },
      tokenName: 'default',
      tokenValue: 'sk-upstream-test',
      actualModel: 'upstream-model',
    });

    it('没有可用端点的 count_tokens 重试后无通道时补记一条', async () => {
      mocks.selectChannel.mockResolvedValueOnce(channel(11, 'gemini'));
      mocks.resolveUpstreamEndpointCandidates.mockResolvedValue([]);

      await app.inject({ method: 'POST', url: countTokens.path, headers, payload: countTokens.payload });

      expect(mocks.selectNextChannel).toHaveBeenCalledTimes(1);
      expect(fetchMock).not.toHaveBeenCalled();
      expect(mocks.insertProxyLog).toHaveBeenCalledTimes(1);
      expect(mocks.insertProxyLog).toHaveBeenCalledWith(expect.objectContaining({
        channelId: null, accountId: null, status: 'failed', httpStatus: 503, retryCount: 1,
      }));
    });

    it('之后的尝试写过日志时不再补记', async () => {
      mocks.selectChannel.mockResolvedValueOnce(channel(11, 'gemini'));
      mocks.selectNextChannel.mockResolvedValueOnce(channel(12, 'claude')).mockResolvedValue(null);
      mocks.resolveUpstreamEndpointCandidates.mockResolvedValueOnce([]).mockResolvedValue(['messages']);
      fetchMock.mockResolvedValueOnce(new Response('upstream gateway error', { status: 502 }));

      await app.inject({ method: 'POST', url: countTokens.path, headers, payload: countTokens.payload });

      expect(mocks.selectNextChannel).toHaveBeenCalledTimes(2);
      expect(mocks.insertProxyLog).toHaveBeenCalledTimes(1);
      expect(mocks.insertProxyLog).toHaveBeenCalledWith(expect.objectContaining({ channelId: 12, httpStatus: 502 }));
    });
  });

  it('写无通道日志抛错时不影响客户端收到 503 响应', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const writeError = new Error('sqlite busy');
    mocks.insertProxyLog.mockRejectedValueOnce(writeError);

    try {
      const response = await app.inject({
        method: 'POST',
        url: '/v1/chat/completions',
        headers,
        payload: { model: 'missing-chat-model', messages: [{ role: 'user', content: 'hi' }] },
      });

      expect(response.statusCode).toBe(503);
      expect(response.json()).toEqual({
        error: { message: 'No available channels for this model', type: 'server_error' },
      });
      expect(warn).toHaveBeenCalledWith('[proxy/chat] failed to write proxy log', writeError);
    } finally {
      warn.mockRestore();
    }
  });

  it('固定通道不可用时把固定通道错误原因写入无通道日志', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/v1/chat/completions',
      headers: {
        ...headers,
        'x-metapi-tester-request': '1',
        'x-metapi-tester-forced-channel-id': '88',
      },
      payload: { model: 'missing-forced-model', messages: [{ role: 'user', content: 'hi' }] },
    });

    const expectedReason = '指定通道 #88 当前不可用，固定通道模式不会自动切换其他通道';
    expect(response.statusCode).toBe(503);
    expect(response.json()).toEqual({
      error: { message: expectedReason, type: 'server_error' },
    });
    expect(mocks.insertProxyLog).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      routeId: null,
      channelId: null,
      accountId: null,
      modelRequested: 'missing-forced-model',
      status: 'failed',
      httpStatus: 503,
      estimatedCost: 0,
      errorMessage: expect.stringContaining(`[downstream:/v1/chat/completions] ${expectedReason}`),
    }));
  });

  it('Gemini 模型列表无可用通道时保持 503 且不写入使用日志', async () => {
    const response = await app.inject({
      method: 'GET',
      url: '/v1beta/models',
      headers,
    });

    expect(response.statusCode).toBe(503);
    expect(response.json()).toEqual({ error: { message: 'No available channels for Gemini models', type: 'server_error' } });
    expect(mocks.insertProxyLog).not.toHaveBeenCalled();
  });
});
