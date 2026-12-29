import { withConfig } from '../../test-fixtures/withConfig.js';
import { fetchMock, postedJson } from '../../test-fixtures/undiciMock.js';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const selectChannelMock = vi.fn();
const selectNextChannelMock = vi.fn();
const recordSuccessMock = vi.fn();
const recordFailureMock = vi.fn();
const refreshModelsAndRebuildRoutesMock = vi.fn();
const reportProxyAllFailedMock = vi.fn();
const reportTokenExpiredMock = vi.fn();
const estimateProxyCostMock = vi.fn<typeof import('../../services/modelPricingService.js').estimateProxyCost>(async () => 0);
const insertProxyLog = vi.fn<typeof import('../../services/proxyLogStore.js').insertProxyLog>();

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

vi.mock(import('../../services/modelPricingService.js'), () => ({ estimateProxyCost: estimateProxyCostMock }));
vi.mock(import('../../services/proxyLogStore.js'), () => ({ insertProxyLog }));

vi.mock('../../db/index.js', () => ({
  db: {
    select: () => ({
      from: () => ({
        where: () => ({
          orderBy: () => ({
            all: async () => [],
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

function buildMultipartBody(boundary: string) {
  return Buffer.from(
    `--${boundary}\r\n`
      + `Content-Disposition: form-data; name="model"\r\n\r\n`
      + `gpt-image-1\r\n`
      + `--${boundary}\r\n`
      + `Content-Disposition: form-data; name="prompt"\r\n\r\n`
      + `edit this\r\n`
      + `--${boundary}\r\n`
      + `Content-Disposition: form-data; name="image"; filename="cat.png"\r\n`
      + `Content-Type: image/png\r\n\r\n`
      + `pngdata\r\n`
      + `--${boundary}--\r\n`,
  );
}

describe('/v1/images/edits route', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    const { imagesProxyRoute } = await import('./images.js');
    app = Fastify();
    await app.register(imagesProxyRoute);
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
    estimateProxyCostMock.mockReset();
    insertProxyLog.mockClear();

    selectChannelMock.mockReturnValue({
      channel: { id: 11, routeId: 22 },
      site: { id: 44, name: 'demo-site', url: 'https://upstream.example.com', platform: 'openai' },
      account: { id: 33, username: 'demo-user' },
      tokenName: 'default',
      tokenValue: 'sk-demo',
      actualModel: 'upstream-gpt-image',
    });
    selectNextChannelMock.mockReturnValue(null);
  });

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  it('accepts multipart image edit requests and forwards them to /v1/images/edits', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      created: 1,
      data: [{ b64_json: 'iVBORw0KGgo=' }],
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const boundary = 'metapi-boundary';
    const response = await app.inject({
      method: 'POST',
      url: '/v1/images/edits',
      headers: {
        authorization: 'Bearer sk-demo',
        'content-type': `multipart/form-data; boundary=${boundary}`,
      },
      payload: buildMultipartBody(boundary),
    });

    expect(response.statusCode).toBe(200);
    expect(fetchMock).toHaveBeenCalledWith('https://upstream.example.com/v1/images/edits', expect.objectContaining({ method: 'POST' }));
  });

  it('forwards a normalized OpenAI image generation request and returns image data', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      created: 1,
      data: [{ url: 'https://cdn.example.com/cat.png', revised_prompt: 'a cat' }],
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/v1/images/generations',
      headers: {
        authorization: 'Bearer sk-demo',
      },
      payload: {
        model: '  gpt-image-1  ',
        prompt: '  draw a cat  ',
        size: '1024x1024',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      created: 1,
      data: [{ url: 'https://cdn.example.com/cat.png', revised_prompt: 'a cat' }],
    });
    expect(postedJson().body).toEqual({
      model: 'upstream-gpt-image',
      prompt: 'draw a cat',
      size: '1024x1024',
    });
  });

  it('rejects image generation requests without a prompt before selecting a channel', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/v1/images/generations',
      headers: {
        authorization: 'Bearer sk-demo',
      },
      payload: { model: 'gpt-image-1' },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({
      error: {
        message: 'prompt is required',
        type: 'invalid_request_error',
      },
    });
    expect(selectChannelMock).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects an explicitly empty image model before selecting a channel', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/v1/images/generations',
      headers: {
        authorization: 'Bearer sk-demo',
      },
      payload: {
        model: '   ',
        prompt: 'draw a cat',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({
      error: {
        message: 'model must not be empty',
        type: 'invalid_request_error',
      },
    });
    expect(selectChannelMock).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  function allowBackup() {
    withConfig({ proxyMaxChannelAttempts: 2 });
    selectNextChannelMock.mockReturnValueOnce({
      channel: { id: 12, routeId: 23 },
      site: { id: 45, name: 'fallback-site', url: 'https://fallback.example.com', platform: 'openai' },
      account: { id: 34, username: 'fallback-user' },
      tokenName: 'fallback',
      tokenValue: 'sk-fallback',
      actualModel: 'fallback-gpt-image',
    });
  }

  function requestImage(kind: string) {
    return app.inject({
      method: 'POST', url: `/v1/images/${kind}`,
      headers: { authorization: 'Bearer sk-demo' },
      payload: { model: 'gpt-image-1', prompt: 'draw a cat', image: 'fixture' },
    });
  }

  it.each(['generations', 'edits'])('%s 上游明确限流仍可换通道，并且只结算成功的一次', async (kind) => {
    allowBackup();
    const image = { created: 2, data: [{ b64_json: 'ZmFsbGJhY2s=' }] };
    fetchMock.mockResolvedValueOnce(new Response('rate limit', { status: 429 }))
      .mockResolvedValueOnce(Response.json(image));
    const response = await requestImage(kind);
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual(image);
    expect(selectNextChannelMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(postedJson(1).body.model).toBe('fallback-gpt-image');
    expect(estimateProxyCostMock).toHaveBeenCalledOnce();
    expect(insertProxyLog.mock.calls.map(([row]) => [row.httpStatus, row.retryCount])).toEqual([[429, 0], [200, 1]]);
  });

  it.each([
    ['not-json', 'Upstream returned malformed JSON'],
    ['not-json Bearer sk-demo', 'Upstream returned malformed JSON'],
    [JSON.stringify({ created: 1, data: [] }), 'Upstream image response did not include data'],
    [JSON.stringify({ data: [{ url: '  ' }] }), 'Upstream image response did not include an image'],
  ])('图像成功响应缺少可用结果，不重发或透传错误正文 %#', async (body, message) => {
    allowBackup();
    fetchMock.mockResolvedValueOnce(new Response(body, { headers: { 'content-type': 'application/json' } }))
      .mockResolvedValueOnce(Response.json({ created: 2, data: [{ b64_json: 'ZmFsbGJhY2s=' }] }));
    const response = await requestImage('generations');
    expect(response.statusCode).toBe(502);
    expect(response.json()).toEqual({ error: { type: 'upstream_error', message } });
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(selectNextChannelMock).not.toHaveBeenCalled();
    expect(estimateProxyCostMock).not.toHaveBeenCalled();
    expect(insertProxyLog).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      status: 'failed', estimatedCost: null, totalTokens: null, errorMessage: expect.stringContaining('[usage:unknown]'),
    }));
    expect(JSON.stringify([insertProxyLog.mock.calls, recordFailureMock.mock.calls])).not.toContain('sk-demo');
  });

  it.each([408, 502, 503])('图像编辑 HTTP %i 回执不明，不换通道重发', async (status) => {
    allowBackup();
    fetchMock.mockResolvedValueOnce(new Response('error Bearer sk-demo', { status }));
    const response = await requestImage('edits');
    expect(response.statusCode).toBe(status);
    expect(response.body).not.toContain('sk-demo');
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(selectNextChannelMock).not.toHaveBeenCalled();
    expect(insertProxyLog).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      status: 'failed', httpStatus: status, estimatedCost: null, totalTokens: null,
    }));
  });

  it('keeps returning a successful image edit response when post-success accounting fails', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      created: 1,
      data: [{ b64_json: 'iVBORw0KGgo=' }],
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));
    estimateProxyCostMock.mockRejectedValueOnce(new Error('cost failed'));

    const boundary = 'metapi-boundary-accounting';
    const response = await app.inject({
      method: 'POST',
      url: '/v1/images/edits',
      headers: {
        authorization: 'Bearer sk-demo',
        'content-type': `multipart/form-data; boundary=${boundary}`,
      },
      payload: buildMultipartBody(boundary),
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      created: 1,
      data: [{ b64_json: 'iVBORw0KGgo=' }],
    });
    expect(selectNextChannelMock).not.toHaveBeenCalled();
    expect(recordFailureMock).not.toHaveBeenCalled();
  });

  it.each(['generations', 'edits'])('%s 读取成功正文中断时隐去内部错误，有备用通道也不能重发', async (kind) => {
    const failure = () => ({ ok: true, status: 200, headers: new Headers(), text: async () => { throw new Error('internal socket fixture details'); } });
    withConfig({ proxyMaxChannelAttempts: 1 });
    fetchMock.mockResolvedValue(failure());
    const rejected = await requestImage(kind);
    expect(rejected.statusCode).toBe(502);
    expect(rejected.json()).toEqual({ error: { message: 'Upstream transport error', type: 'upstream_error' } });
    allowBackup();
    fetchMock.mockReset().mockResolvedValueOnce(failure()).mockResolvedValueOnce(Response.json({ data: [{ b64_json: 'fixture' }] }));
    const second = await requestImage(kind);
    expect(second.statusCode).toBe(502);
    expect(second.json()).toEqual(rejected.json());
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(selectNextChannelMock).not.toHaveBeenCalled();
    expect(insertProxyLog).toHaveBeenCalledTimes(2);
    expect(JSON.stringify(insertProxyLog.mock.calls)).not.toContain('internal socket fixture details');
  });

  it('returns explicit not-supported error for /v1/images/variations', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/v1/images/variations',
      payload: {
        model: 'gpt-image-1',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({
      error: {
        message: 'Image variations are not supported',
        type: 'invalid_request_error',
      },
    });
  });
});
