import { withConfig } from '../../test-fixtures/withConfig.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const selectChannelMock = vi.fn();
const selectNextChannelMock = vi.fn();
const recordSuccessMock = vi.fn();
const recordFailureMock = vi.fn();
const refreshModelsAndRebuildRoutesMock = vi.fn();
const reportProxyAllFailedMock = vi.fn();
const reportTokenExpiredMock = vi.fn();
const estimateProxyCostMock = vi.fn(async () => 0);
const shouldRetryProxyRequestMock = vi.fn();
const saveProxyVideoTaskMock = vi.fn();
const getProxyVideoTaskByPublicIdForOwnerMock = vi.fn();
const deleteProxyVideoTaskByPublicIdForOwnerMock = vi.fn();
const refreshProxyVideoTaskSnapshotMock = vi.fn();
const resolveProxyVideoTaskSiteMock = vi.fn();
const getProxyResourceOwnerMock = vi.fn();
const TEST_OWNER = { ownerType: 'managed_key', ownerId: '7' } as const;
let siteApiEndpointRows: Array<Record<string, unknown>> = [];

vi.mock('../../services/tokenRouter.js', () => ({
  tokenRouter: {
    selectChannel: (...args: unknown[]) => selectChannelMock(...args),
    selectNextChannel: (...args: unknown[]) => selectNextChannelMock(...args),
    recordSuccess: (...args: unknown[]) => recordSuccessMock(...args),
    recordFailure: (...args: unknown[]) => recordFailureMock(...args),
  },
}));

vi.mock('../../services/modelService.js', () => ({
  refreshModelsAndRebuildRoutes: (...args: unknown[]) => refreshModelsAndRebuildRoutesMock(...args),
}));

vi.mock('../../services/alertService.js', () => ({
  reportProxyAllFailed: (...args: unknown[]) => reportProxyAllFailedMock(...args),
  reportTokenExpired: (...args: unknown[]) => reportTokenExpiredMock(...args),
}));

vi.mock('../../services/alertRules.js', () => ({
  isTokenExpiredError: () => false,
}));

vi.mock('../../services/modelPricingService.js', () => ({
  estimateProxyCost: estimateProxyCostMock,
}));

vi.mock('../../services/proxyRetryPolicy.js', () => ({
  shouldAbortSameSiteEndpointFallback: () => false,
  shouldRetryProxyRequest: (...args: unknown[]) => shouldRetryProxyRequestMock(...args),
  RETRYABLE_TIMEOUT_PATTERNS: [/(request timed out|connection timed out|read timeout|\btimed out\b)/i],
}));

vi.mock('../../middleware/auth.js', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../middleware/auth.js')>(),
  getProxyResourceOwner: (...args: unknown[]) => getProxyResourceOwnerMock(...args),
}));

vi.mock('../../services/proxyVideoTaskStore.js', () => ({
  saveProxyVideoTask: (...args: unknown[]) => saveProxyVideoTaskMock(...args),
  getProxyVideoTaskByPublicIdForOwner: (...args: unknown[]) => getProxyVideoTaskByPublicIdForOwnerMock(...args),
  deleteProxyVideoTaskByPublicIdForOwner: (...args: unknown[]) => deleteProxyVideoTaskByPublicIdForOwnerMock(...args),
  refreshProxyVideoTaskSnapshot: (...args: unknown[]) => refreshProxyVideoTaskSnapshotMock(...args),
  resolveProxyVideoTaskSite: (...args: unknown[]) => resolveProxyVideoTaskSiteMock(...args),
}));

vi.mock('../../db/index.js', () => ({
  db: {
    select: () => ({
      from: () => ({
        where: () => ({
          orderBy: () => ({
            all: async () => siteApiEndpointRows,
          }),
        }),
      }),
    }),
    update: () => ({
      set: () => ({
        where: () => ({
          run: async () => undefined,
        }),
      }),
    }),
  },
  schema: {
    siteApiEndpoints: {
      id: {},
      siteId: {},
      sortOrder: {},
    },
  },
}));

describe('/v1/videos routes', () => {
  let app: FastifyInstance;

  const buildMultipartBody = (boundary: string) => Buffer.from(
    `--${boundary}\r\n`
      + `Content-Disposition: form-data; name="model"\r\n\r\n`
      + `sora-2\r\n`
      + `--${boundary}\r\n`
      + `Content-Disposition: form-data; name="prompt"\r\n\r\n`
      + `a cat walking\r\n`
      + `--${boundary}\r\n`
      + `Content-Disposition: form-data; name="input_reference"; filename="cat.png"\r\n`
      + `Content-Type: image/png\r\n\r\n`
      + `pngdata\r\n`
      + `--${boundary}--\r\n`,
  );

  beforeAll(async () => {
    const { videosProxyRoute } = await import('./videos.js');
    app = Fastify();
    await app.register(videosProxyRoute);
  });

  beforeEach(() => {
    fetchMock.mockReset();
    selectChannelMock.mockReset();
    selectNextChannelMock.mockReset();
    recordSuccessMock.mockReset();
    recordFailureMock.mockReset();
    refreshModelsAndRebuildRoutesMock.mockReset();
    reportProxyAllFailedMock.mockReset();
    reportTokenExpiredMock.mockReset();
    estimateProxyCostMock.mockClear();
    shouldRetryProxyRequestMock.mockReset();
    saveProxyVideoTaskMock.mockReset();
    getProxyVideoTaskByPublicIdForOwnerMock.mockReset();
    deleteProxyVideoTaskByPublicIdForOwnerMock.mockReset();
    refreshProxyVideoTaskSnapshotMock.mockReset();
    resolveProxyVideoTaskSiteMock.mockReset();
    getProxyResourceOwnerMock.mockReset();
    getProxyResourceOwnerMock.mockReturnValue(TEST_OWNER);
    siteApiEndpointRows = [];
    shouldRetryProxyRequestMock.mockReturnValue(false);

    selectChannelMock.mockReturnValue({
      channel: { id: 11, routeId: 22 },
      site: { id: 44, name: 'demo-site', url: 'https://upstream.example.com', platform: 'openai' },
      account: { id: 33, username: 'demo-user' },
      tokenName: 'default',
      tokenValue: 'sk-demo',
      actualModel: 'sora-2',
    });
    selectNextChannelMock.mockReturnValue(null);
  });

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  it('creates an upstream video task and stores a local public id mapping', async () => {
    saveProxyVideoTaskMock.mockResolvedValue({
      publicId: 'vid_local_123',
      upstreamVideoId: 'vid_upstream_123',
    });
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      id: 'vid_upstream_123',
      object: 'video',
      status: 'queued',
      model: 'sora-2',
      prompt: 'a cat walking',
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/v1/videos',
      payload: {
        model: 'sora-2',
        prompt: 'a cat walking',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(saveProxyVideoTaskMock).toHaveBeenCalledWith(expect.objectContaining({
      ownerType: 'managed_key',
      ownerId: '7',
      upstreamVideoId: 'vid_upstream_123',
      requestedModel: 'sora-2',
      actualModel: 'sora-2',
      lastUpstreamStatus: 200,
      statusSnapshot: expect.objectContaining({
        id: 'vid_upstream_123',
        status: 'queued',
      }),
    }));
    expect(response.json()).toMatchObject({
      id: 'vid_local_123',
      object: 'video',
      status: 'queued',
    });
  });

  it.each(['断开连接', '服务端错误', '映射保存失败', '回执正文中断'])('视频创建结果不确定时不向其他地址或通道重复提交（%s）', async (reason) => {
    withConfig({ proxyMaxChannelAttempts: 2 });
    siteApiEndpointRows = [1, 2].map(id => ({
      id, siteId: 44, url: `https://video-${id}.example.com`, enabled: true, sortOrder: id,
    }));
    shouldRetryProxyRequestMock.mockReturnValue(true);
    selectNextChannelMock.mockImplementation(() => ({
      ...selectChannelMock(), channel: { id: 12, routeId: 22 },
    }));
    fetchMock.mockImplementation(async () => {
      if (reason === '断开连接') throw new Error('connection reset');
      if (reason === '服务端错误') return new Response('unconfirmed', { status: 502 });
      if (reason === '回执正文中断') return new Response(new ReadableStream({
        start(controller) { controller.error(new Error('interrupted')); },
      }));
      return Response.json({ id: 'upstream-task', status: 'queued' });
    });
    saveProxyVideoTaskMock.mockRejectedValue(new Error('storage error with private fields'));
    const response = await app.inject({ method: 'POST', url: '/v1/videos', payload: { model: 'sora-2' } });
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(selectNextChannelMock).not.toHaveBeenCalled();
    expect(response.statusCode).toBe(502);
    expect(response.body).not.toContain('private fields');
    expect(JSON.stringify(recordFailureMock.mock.calls)).not.toContain('private fields');
    expect(saveProxyVideoTaskMock).toHaveBeenCalledTimes(reason === '映射保存失败' ? 1 : 0);
  });

  it.each(['POST', 'DELETE'] as const)('视频 %s 不跟随会重放写入的重定向', async (method) => {
    await using upstream = Fastify({ forceCloseConnections: true });
    const received: string[] = [];
    upstream.all('/*', async (request, reply) => {
      received.push(request.url);
      if (request.url === '/again') return { id: 'duplicate' };
      return reply.redirect('/again', 307);
    });
    const url = await upstream.listen({ port: 0, host: '127.0.0.1' });
    fetchMock.mockImplementation((await vi.importActual<typeof import('undici')>('undici')).fetch);
    const site = { ...selectChannelMock().site, url };
    selectChannelMock.mockReturnValue({ ...selectChannelMock(), site });
    resolveProxyVideoTaskSiteMock.mockResolvedValue(site);
    getProxyVideoTaskByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'local', upstreamVideoId: 'upstream', siteUrl: url, tokenValue: 'demo', accountId: 33,
    });
    shouldRetryProxyRequestMock.mockReturnValue(true);

    const response = method === 'POST'
      ? await app.inject({ method, url: '/v1/videos', payload: { model: 'sora-2' } })
      : await app.inject({ method, url: '/v1/videos/local' });

    expect(received).toEqual([method === 'POST' ? '/v1/videos' : '/v1/videos/upstream']);
    expect(response.statusCode).toBe(502);
    expect(selectNextChannelMock).not.toHaveBeenCalled();
    expect(saveProxyVideoTaskMock).not.toHaveBeenCalled();
    expect(deleteProxyVideoTaskByPublicIdForOwnerMock).not.toHaveBeenCalled();
  });

  it.each(['POST', 'GET', 'DELETE'] as const)('视频 %s 的错误回执不向客户端、通道或告警回显凭据', async (method) => {
    const tokenValue = 'private-video-credential';
    selectChannelMock.mockReturnValue({ ...selectChannelMock(), tokenValue });
    getProxyVideoTaskByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'local', upstreamVideoId: 'upstream', siteUrl: 'https://video.example.com', tokenValue, accountId: 33,
    });
    for (const status of [400, 502]) {
      fetchMock.mockResolvedValueOnce(new Response(`video rejected: ${tokenValue}`, { status }));
      const response = method === 'POST'
        ? await app.inject({ method, url: '/v1/videos', payload: { model: 'sora-2' } })
        : await app.inject({ method, url: '/v1/videos/local' });
      expect(response.statusCode).toBe(status);
      expect(response.body).toContain('video rejected');
      expect(response.body).not.toContain(tokenValue);
      expect(JSON.stringify(recordFailureMock.mock.calls)).not.toContain(tokenValue);
      expect(JSON.stringify(reportProxyAllFailedMock.mock.calls)).not.toContain(tokenValue);
    }
  });

  it('视频创建被明确限流时仍可换通道，只保存已受理的任务', async () => {
    withConfig({ proxyMaxChannelAttempts: 2 });
    shouldRetryProxyRequestMock.mockReturnValue(true);
    selectNextChannelMock.mockReturnValue({ ...selectChannelMock(), channel: { id: 12, routeId: 22 } });
    fetchMock.mockResolvedValueOnce(new Response('rate limit', { status: 429 }))
      .mockResolvedValueOnce(Response.json({ id: 'accepted' }));
    saveProxyVideoTaskMock.mockResolvedValueOnce({ publicId: 'public' });
    const response = await app.inject({ method: 'POST', url: '/v1/videos', payload: { model: 'sora-2' } });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(saveProxyVideoTaskMock).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ channelId: 12, upstreamVideoId: 'accepted' }));
    expect(response.json()).toEqual({ id: 'public' });
  });

  it('accepts multipart video create requests', async () => {
    saveProxyVideoTaskMock.mockResolvedValue({
      publicId: 'vid_local_456',
      upstreamVideoId: 'vid_upstream_456',
    });
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      id: 'vid_upstream_456',
      object: 'video',
      status: 'queued',
      model: 'sora-2',
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const boundary = 'metapi-video-boundary';
    const response = await app.inject({
      method: 'POST',
      url: '/v1/videos',
      headers: {
        'content-type': `multipart/form-data; boundary=${boundary}`,
      },
      payload: buildMultipartBody(boundary),
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      id: 'vid_local_456',
      object: 'video',
      status: 'queued',
    });
  });

  it('stores the selected api endpoint base url for split-host video tasks', async () => {
    siteApiEndpointRows = [
      {
        id: 91,
        siteId: 44,
        url: 'https://api-videos.example.com',
        enabled: true,
        sortOrder: 0,
      },
    ];
    selectChannelMock.mockReturnValue({
      channel: { id: 11, routeId: 22 },
      site: { id: 44, name: 'demo-site', url: 'https://panel.example.com', platform: 'openai' },
      account: { id: 33, username: 'demo-user' },
      tokenName: 'default',
      tokenValue: 'sk-demo',
      actualModel: 'sora-2',
    });
    saveProxyVideoTaskMock.mockResolvedValue({
      publicId: 'vid_local_split',
      upstreamVideoId: 'vid_upstream_split',
    });
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      id: 'vid_upstream_split',
      object: 'video',
      status: 'queued',
      model: 'sora-2',
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/v1/videos',
      payload: {
        model: 'sora-2',
        prompt: 'split-host create',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(saveProxyVideoTaskMock).toHaveBeenCalledWith(expect.objectContaining({
      siteUrl: 'https://api-videos.example.com',
    }));
  });

  it.each([false, true])('查询视频任务始终返回本地 ID（保存快照失败 %s）', async (failSnapshot) => {
    if (failSnapshot) refreshProxyVideoTaskSnapshotMock.mockRejectedValueOnce(new Error('snapshot failed'));
    resolveProxyVideoTaskSiteMock.mockResolvedValue(null);
    getProxyVideoTaskByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'vid_local_123',
      upstreamVideoId: 'vid_upstream_123',
      siteUrl: 'https://upstream.example.com',
      tokenValue: 'sk-demo',
    });
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      id: 'vid_upstream_123',
      object: 'video',
      status: 'running',
      model: 'sora-2',
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'GET',
      url: '/v1/videos/vid_local_123',
    });

    expect(response.statusCode).toBe(200);
    expect(getProxyVideoTaskByPublicIdForOwnerMock).toHaveBeenCalledWith('vid_local_123', TEST_OWNER);
    const [targetUrl] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(targetUrl).toBe('https://upstream.example.com/v1/videos/vid_upstream_123');
    expect(refreshProxyVideoTaskSnapshotMock).toHaveBeenCalledWith('vid_local_123', TEST_OWNER, expect.objectContaining({
      lastUpstreamStatus: 200,
      statusSnapshot: expect.objectContaining({
        id: 'vid_upstream_123',
        status: 'running',
      }),
    }));
    expect(response.json()).toMatchObject({
      id: 'vid_local_123',
      object: 'video',
      status: 'running',
    });
  });

  it('re-resolves account-backed video tasks through the site api endpoint pool on GET', async () => {
    siteApiEndpointRows = [
      {
        id: 91,
        siteId: 44,
        url: 'https://api-videos.example.com',
        enabled: true,
        sortOrder: 0,
      },
    ];
    resolveProxyVideoTaskSiteMock.mockResolvedValue({
      id: 44,
      name: 'demo-site',
      url: 'https://panel.example.com',
      platform: 'openai',
    });
    getProxyVideoTaskByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'vid_local_456',
      upstreamVideoId: 'vid_upstream_456',
      siteUrl: 'https://panel.example.com',
      tokenValue: 'sk-demo',
      accountId: 33,
    });
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      id: 'vid_upstream_456',
      object: 'video',
      status: 'queued',
      model: 'sora-2',
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'GET',
      url: '/v1/videos/vid_local_456',
    });

    expect(response.statusCode).toBe(200);
    const [targetUrl] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(targetUrl).toBe('https://api-videos.example.com/v1/videos/vid_upstream_456');
  });

  it('uses the persisted api base url when the backing site can no longer be resolved', async () => {
    resolveProxyVideoTaskSiteMock.mockResolvedValue(null);
    getProxyVideoTaskByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'vid_local_fallback',
      upstreamVideoId: 'vid_upstream_fallback',
      siteUrl: 'https://api-fallback.example.com',
      tokenValue: 'sk-demo',
      accountId: 33,
    });
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      id: 'vid_upstream_fallback',
      object: 'video',
      status: 'running',
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'GET',
      url: '/v1/videos/vid_local_fallback',
    });

    expect(response.statusCode).toBe(200);
    const [targetUrl] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(targetUrl).toBe('https://api-fallback.example.com/v1/videos/vid_upstream_fallback');
  });

  it('preserves retryable upstream failures after mapped GET retries exhaust', async () => {
    shouldRetryProxyRequestMock.mockReturnValue(true);
    siteApiEndpointRows = [
      {
        id: 91,
        siteId: 44,
        url: 'https://api-videos.example.com',
        enabled: true,
        sortOrder: 0,
      },
    ];
    resolveProxyVideoTaskSiteMock.mockResolvedValue({
      id: 44,
      name: 'demo-site',
      url: 'https://panel.example.com',
      platform: 'openai',
    });
    getProxyVideoTaskByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'vid_local_retry_get',
      upstreamVideoId: 'vid_upstream_retry_get',
      siteUrl: 'https://api-videos.example.com',
      tokenValue: 'sk-demo',
      accountId: 33,
    });
    fetchMock.mockResolvedValue(new Response('temporary unavailable', {
      status: 502,
      headers: { 'content-type': 'text/plain' },
    }));

    const response = await app.inject({
      method: 'GET',
      url: '/v1/videos/vid_local_retry_get',
    });

    expect(response.statusCode).toBe(502);
    expect(response.headers['content-type']).toContain('text/plain');
    expect(response.body).toBe('temporary unavailable');
  });

  it('deletes the upstream task and local mapping on DELETE', async () => {
    getProxyVideoTaskByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'vid_local_123',
      upstreamVideoId: 'vid_upstream_123',
      siteUrl: 'https://upstream.example.com',
      tokenValue: 'sk-demo',
    });
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));

    const response = await app.inject({
      method: 'DELETE',
      url: '/v1/videos/vid_local_123',
    });

    expect(response.statusCode).toBe(204);
    expect(deleteProxyVideoTaskByPublicIdForOwnerMock).toHaveBeenCalledWith('vid_local_123', TEST_OWNER);
  });

  it.each(['断开连接', '上游错误'])('删除任务结果不确定时保留映射，避免重复删除（%s）', async (reason) => {
    shouldRetryProxyRequestMock.mockReturnValue(true);
    siteApiEndpointRows = [1, 2].map(id => ({
      id, siteId: 44, url: `https://video-${id}.example.com`, enabled: true, sortOrder: id,
    }));
    resolveProxyVideoTaskSiteMock.mockResolvedValue(selectChannelMock().site);
    getProxyVideoTaskByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'local', upstreamVideoId: 'upstream', siteUrl: 'https://video.example.com', tokenValue: 'demo', accountId: 33,
    });
    if (reason === '断开连接') fetchMock.mockRejectedValue(new Error('connection reset'));
    else fetchMock.mockImplementation(() => new Response('unknown', { status: 502 }));

    const response = await app.inject({ method: 'DELETE', url: '/v1/videos/local' });
    expect(response.statusCode).toBe(502);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(deleteProxyVideoTaskByPublicIdForOwnerMock).not.toHaveBeenCalled();
  });

  it('preserves the upstream failure after a mapped DELETE', async () => {
    shouldRetryProxyRequestMock.mockReturnValue(true);
    siteApiEndpointRows = [
      {
        id: 91,
        siteId: 44,
        url: 'https://api-videos.example.com',
        enabled: true,
        sortOrder: 0,
      },
    ];
    resolveProxyVideoTaskSiteMock.mockResolvedValue({
      id: 44,
      name: 'demo-site',
      url: 'https://panel.example.com',
      platform: 'openai',
    });
    getProxyVideoTaskByPublicIdForOwnerMock.mockResolvedValue({
      publicId: 'vid_local_retry_delete',
      upstreamVideoId: 'vid_upstream_retry_delete',
      siteUrl: 'https://api-videos.example.com',
      tokenValue: 'sk-demo',
      accountId: 33,
    });
    fetchMock.mockResolvedValue(new Response('temporary unavailable', {
      status: 502,
      headers: { 'content-type': 'text/plain' },
    }));

    const response = await app.inject({
      method: 'DELETE',
      url: '/v1/videos/vid_local_retry_delete',
    });

    expect(response.statusCode).toBe(502);
    expect(response.headers['content-type']).toContain('text/plain');
    expect(response.body).toBe('temporary unavailable');
  });

  it.each(['GET', 'DELETE'] as const)(
    'returns 404 for %s on a video task owned by another key without contacting upstream',
    async (method) => {
      getProxyVideoTaskByPublicIdForOwnerMock.mockResolvedValue(null);

      const response = await app.inject({
        method,
        url: '/v1/videos/vid_other_owner',
      });

      expect(response.statusCode).toBe(404);
      expect(response.json()).toMatchObject({
        error: { message: 'Video task not found', type: 'not_found_error' },
      });
      expect(getProxyVideoTaskByPublicIdForOwnerMock).toHaveBeenCalledWith('vid_other_owner', TEST_OWNER);
      expect(fetchMock).not.toHaveBeenCalled();
      expect(resolveProxyVideoTaskSiteMock).not.toHaveBeenCalled();
      expect(refreshProxyVideoTaskSnapshotMock).not.toHaveBeenCalled();
      expect(deleteProxyVideoTaskByPublicIdForOwnerMock).not.toHaveBeenCalled();
    },
  );

  it.each([
    { method: 'POST', url: '/v1/videos' },
    { method: 'GET', url: '/v1/videos/vid_local_123' },
    { method: 'DELETE', url: '/v1/videos/vid_local_123' },
  ] as const)('rejects $method $url without a proxy auth context', async ({ method, url }) => {
    getProxyResourceOwnerMock.mockReturnValue(null);

    const response = await app.inject({
      method,
      url,
      ...(method === 'POST' ? { payload: { model: 'sora-2', prompt: 'a cat walking' } } : {}),
    });

    expect(response.statusCode).toBe(401);
    expect(response.json()).toMatchObject({
      error: { type: 'authentication_error' },
    });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(saveProxyVideoTaskMock).not.toHaveBeenCalled();
    expect(getProxyVideoTaskByPublicIdForOwnerMock).not.toHaveBeenCalled();
    expect(deleteProxyVideoTaskByPublicIdForOwnerMock).not.toHaveBeenCalled();
  });
});
