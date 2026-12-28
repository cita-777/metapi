import { getEventListeners } from 'node:events';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const resolveUpstreamEndpointCandidatesMock = vi.fn();
const buildUpstreamEndpointRequestMock = vi.fn();
const dispatchRuntimeRequestMock = vi.fn();
const resolveChannelProxyUrlMock = vi.fn();
const withSiteRecordProxyRequestInitMock = vi.fn();
const getOauthInfoFromAccountMock = vi.fn();
const buildOauthProviderHeadersMock = vi.fn();

vi.mock('./upstreamEndpointDerivation.js', () => ({
  resolveUpstreamEndpointCandidates: (...args: unknown[]) => resolveUpstreamEndpointCandidatesMock(...args),
}));

vi.mock('./upstreamRequestBuilder.js', () => ({
  buildUpstreamEndpointRequest: (...args: unknown[]) => buildUpstreamEndpointRequestMock(...args),
}));

vi.mock('../proxy-core/executors/runtimeExecutor.js', () => ({
  dispatchRuntimeRequest: (...args: unknown[]) => dispatchRuntimeRequestMock(...args),
}));

vi.mock('./siteProxy.js', () => ({
  resolveChannelProxyUrl: (...args: unknown[]) => resolveChannelProxyUrlMock(...args),
  withSiteRecordProxyRequestInit: (...args: unknown[]) => withSiteRecordProxyRequestInitMock(...args),
}));

vi.mock('./oauth/oauthAccount.js', () => ({
  getOauthInfoFromAccount: (...args: unknown[]) => getOauthInfoFromAccountMock(...args),
}));

vi.mock('./oauth/service.js', () => ({
  buildOauthProviderHeaders: (...args: unknown[]) => buildOauthProviderHeadersMock(...args),
}));

describe('probeRuntimeModel', () => {
  const site = {
    id: 1,
    name: 'probe-site',
    url: 'https://probe.example.com',
    platform: 'new-api',
    status: 'active',
  } as any;

  const account = {
    id: 1,
    siteId: 1,
    username: 'probe-user',
    accessToken: '',
    apiToken: 'sk-probe',
    status: 'active',
    extraConfig: null,
  } as any;

  beforeEach(() => {
    vi.resetModules();
    resolveUpstreamEndpointCandidatesMock.mockReset();
    buildUpstreamEndpointRequestMock.mockReset();
    dispatchRuntimeRequestMock.mockReset();
    resolveChannelProxyUrlMock.mockReset();
    withSiteRecordProxyRequestInitMock.mockReset();
    getOauthInfoFromAccountMock.mockReset();
    buildOauthProviderHeadersMock.mockReset();

    getOauthInfoFromAccountMock.mockReturnValue(null);
    buildOauthProviderHeadersMock.mockReturnValue({});
    buildUpstreamEndpointRequestMock.mockReturnValue({
      path: '/v1/chat/completions',
      headers: { 'content-type': 'application/json' },
      body: { model: 'gpt-5.4' },
      runtime: {
        executor: 'default',
        modelName: 'gpt-5.4',
        stream: false,
      },
    });
    resolveChannelProxyUrlMock.mockReturnValue(null);
    withSiteRecordProxyRequestInitMock.mockImplementation(async (_site: unknown, init: RequestInit) => init);
  });

  afterEach(() => { vi.useRealTimers(); });

  it('OpenRouter 直接探测在构建模型请求前拒绝非回环 HTTP 地址', async () => {
    const { probeRuntimeModel } = await import('./runtimeModelProbe.js');
    const result = await probeRuntimeModel({
      site: { ...site, platform: 'openrouter', url: 'http://probe.example.org/api/v1' },
      account, modelName: 'openai/gpt-x:free', timeoutMs: 1000,
    });
    expect(result).toMatchObject({ status: 'inconclusive', reason: 'OpenRouter 地址必须使用 HTTPS' });
    expect(buildUpstreamEndpointRequestMock).not.toHaveBeenCalled();
    expect(dispatchRuntimeRequestMock).not.toHaveBeenCalled();
  });

  it('端点解析失败时只返回固定提示，不回显站点密钥或错误详情', async () => {
    const apiKey = 'private-site-key';
    resolveUpstreamEndpointCandidatesMock.mockRejectedValue(new Error(`resolution failed: ${apiKey}`));

    const { probeRuntimeModel } = await import('./runtimeModelProbe.js');
    const result = await probeRuntimeModel({
      site: { ...site, apiKey },
      account,
      modelName: 'gpt-5.4',
      timeoutMs: 1000,
    });

    expect(result).toMatchObject({ status: 'inconclusive', failure: 'upstream' });
    expect(result.reason).toBe('探测失败');
    expect(JSON.stringify(result)).not.toContain(apiKey);
    expect(result.latencyMs).not.toBeNull();
  });

  it('解析异常、上游正文和请求错误中的凭据不进入探测提示', async () => {
    const { probeRuntimeModel } = await import('./runtimeModelProbe.js');
    const input = { site, account, modelName: 'gpt-5.4', timeoutMs: 1000, tokenValue: 'private-token' };
    resolveUpstreamEndpointCandidatesMock.mockRejectedValueOnce(new Error(account.apiToken)).mockResolvedValue(['chat']);
    dispatchRuntimeRequestMock.mockResolvedValueOnce(new Response('unknown model: private-token', { status: 404 }))
      .mockRejectedValueOnce(new Error('private-token'));
    expect(await probeRuntimeModel(input)).toMatchObject({ failure: 'upstream', reason: '探测失败' });
    expect(await probeRuntimeModel(input)).toMatchObject({ status: 'unsupported', reason: '探测失败（HTTP 404）' });
    expect(await probeRuntimeModel(input)).toMatchObject({ failure: 'upstream', reason: '探测失败' });
  });

  it('uses the remaining timeout budget for the runtime request phase', async () => {
    resolveUpstreamEndpointCandidatesMock.mockImplementation(async () => {
      await new Promise((resolve) => setTimeout(resolve, 15));
      return ['chat'];
    });
    dispatchRuntimeRequestMock.mockImplementation(async (input: {
      buildInit: (requestUrl: string, request: Record<string, unknown>) => Promise<RequestInit>;
      request: Record<string, unknown>;
      targetUrl?: string;
    }) => {
      const init = await input.buildInit(input.targetUrl || 'https://probe.example.com/v1/chat/completions', input.request);
      const signal = init.signal as AbortSignal | undefined;
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(resolve, 40);
        signal?.addEventListener('abort', () => {
          clearTimeout(timer);
          reject(signal.reason ?? new Error('aborted'));
        }, { once: true });
      });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    const { probeRuntimeModel } = await import('./runtimeModelProbe.js');
    vi.useFakeTimers();
    const pending = probeRuntimeModel({
      site,
      account,
      modelName: 'gpt-5.4',
      timeoutMs: 30,
    });
    await vi.advanceTimersByTimeAsync(30);
    expect(await pending).toMatchObject({ status: 'inconclusive', failure: 'timeout', latencyMs: 30 });
    expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('启动前已取消时不解析端点，等候共享目录时取消也不会发出模型请求', async () => {
    const { probeRuntimeModel } = await import('./runtimeModelProbe.js');
    vi.useFakeTimers();
    const input = { site, account, modelName: 'gpt-5.4', timeoutMs: 1000 };
    const cancelled = { status: 'inconclusive', failure: 'cancelled' };
    expect(await probeRuntimeModel({ ...input, signal: AbortSignal.abort() })).toMatchObject(cancelled);
    expect(resolveUpstreamEndpointCandidatesMock).not.toHaveBeenCalled();

    const catalog = Promise.withResolvers<string[]>();
    const started = Promise.withResolvers<void>();
    resolveUpstreamEndpointCandidatesMock.mockImplementation(() => {
      started.resolve();
      return catalog.promise;
    });
    const controller = new AbortController();
    const pending = probeRuntimeModel({ ...input, signal: controller.signal });
    await started.promise;
    controller.abort();
    expect(await pending).toMatchObject(cancelled);
    catalog.resolve(['chat']);
    expect(dispatchRuntimeRequestMock).not.toHaveBeenCalled();
    expect(getEventListeners(controller.signal, 'abort')).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each(['cancelled', 'timeout', 'infrastructure'] as const)('请求前复核期间发生 %s 时不派发请求也不泄露错误详情', async (failure) => {
    const { probeRuntimeModel } = await import('./runtimeModelProbe.js');
    vi.useFakeTimers();
    const controller = new AbortController();
    const checking = Promise.withResolvers<void>();
    const eligible = Promise.withResolvers<boolean>();
    resolveUpstreamEndpointCandidatesMock.mockResolvedValue(['chat']);
    const pending = probeRuntimeModel({
      site, account, modelName: 'gpt-5.4', timeoutMs: 30, signal: controller.signal,
      beforeRequest: () => {
        checking.resolve();
        return eligible.promise;
      },
    });
    await checking.promise;
    if (failure === 'cancelled') controller.abort();
    if (failure === 'timeout') await vi.advanceTimersByTimeAsync(30);
    if (failure === 'infrastructure') eligible.reject(new Error('private-database-detail'));
    else eligible.resolve(true);
    const result = await pending;
    expect(result).toMatchObject({ status: 'inconclusive', failure });
    expect(JSON.stringify(result)).not.toContain('private-database-detail');
    expect(dispatchRuntimeRequestMock).not.toHaveBeenCalled();
    expect(getEventListeners(controller.signal, 'abort')).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('请求前的资格查询超时后才报错，整批仍按基础设施故障停止派发', async () => {
    const { createModelProbeExecutor } = await import('./modelAvailabilityProbeExecutor.js');
    const { probeRuntimeModel } = await import('./runtimeModelProbe.js');
    vi.useFakeTimers();
    resolveUpstreamEndpointCandidatesMock.mockResolvedValue(['chat']);
    const started = Promise.withResolvers<void>();
    const check = Promise.withResolvers<boolean>();
    const beforeRequest = vi.fn().mockResolvedValue(true).mockImplementationOnce(() => {
      started.resolve();
      return check.promise;
    });
    const release = vi.fn();
    const executor = createModelProbeExecutor({
      listAccountIds: async () => [account.id],
      loadAccount: async () => ({
        siteId: site.id,
        loadTargets: async () => [1, 2].map((rowId) => ({
          kind: 'account' as const, rowId, modelName: `gpt-${rowId}`, lastKnownAvailable: false,
        })),
      }),
      claim: () => release,
      isCurrent: async () => true,
      probe: ({ modelName }, signal) => probeRuntimeModel({ site, account, modelName, signal, timeoutMs: 30, beforeRequest }),
      write: vi.fn(),
      rebuildRoutes: vi.fn(),
    });
    const pending = executor.execute({ concurrency: 1 });
    await started.promise;
    await vi.advanceTimersByTimeAsync(31);
    expect(release).not.toHaveBeenCalled();
    check.reject(new Error('private-database-detail'));
    const result = await pending;
    expect(result).toMatchObject({
      outcome: 'infrastructure_error', summary: { failed: 1, updatedRows: 0 },
      results: [{ items: [{ status: 'failed' }, { status: 'not_started' }] }],
    });
    expect(beforeRequest).toHaveBeenCalledTimes(1);
    expect(resolveUpstreamEndpointCandidatesMock).toHaveBeenCalledTimes(1);
    expect(dispatchRuntimeRequestMock).not.toHaveBeenCalled();
    expect(JSON.stringify(result)).not.toContain('private-database-detail');
    expect(release).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each(['cancelled', 'timeout'] as const)('底层延迟响应时保留最先发生的中止原因 %s', async (first) => {
    const { probeRuntimeModel } = await import('./runtimeModelProbe.js');
    vi.useFakeTimers();
    const controller = new AbortController();
    const entered = Promise.withResolvers<AbortSignal>();
    const finish = Promise.withResolvers<Response>();
    resolveUpstreamEndpointCandidatesMock.mockResolvedValue(['chat']);
    dispatchRuntimeRequestMock.mockImplementation(({ signal }) => {
      entered.resolve(signal);
      return finish.promise;
    });
    const pending = probeRuntimeModel({ site, account, modelName: 'gpt-5.4', timeoutMs: 30, signal: controller.signal });
    const signal = await entered.promise;
    if (first === 'cancelled') controller.abort(new Error('private cancel detail'));
    await vi.advanceTimersByTimeAsync(30);
    expect(signal.aborted).toBe(true);
    controller.abort();
    finish.resolve(new Response('late success'));
    const result = await pending;
    expect(result).toMatchObject({ status: 'inconclusive', failure: first });
    expect(result.reason).not.toContain('private cancel detail');
    expect(getEventListeners(controller.signal, 'abort')).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('批量探测成功响应正文未读完时仍受超时约束，读完即清理计时器和外部监听', async () => {
    const { probeRuntimeModel } = await import('./runtimeModelProbe.js');
    vi.useFakeTimers();
    const controller = new AbortController();
    const input = { site, account, modelName: 'gpt-5.4', timeoutMs: 30, signal: controller.signal, strictBodyCompletion: true };
    resolveUpstreamEndpointCandidatesMock.mockResolvedValue(['chat']);
    dispatchRuntimeRequestMock.mockImplementationOnce(({ signal }) => new Response(new ReadableStream({
      start(stream) {
        stream.enqueue(new Uint8Array([1]));
        signal.addEventListener('abort', () => stream.error(signal.reason), { once: true });
      },
    })));
    const pending = probeRuntimeModel(input);
    await vi.advanceTimersByTimeAsync(30);
    expect(await pending).toMatchObject({ status: 'inconclusive', failure: 'timeout' });
    dispatchRuntimeRequestMock.mockResolvedValueOnce(new Response('OK'));
    expect(await probeRuntimeModel(input)).toMatchObject({ status: 'supported' });
    expect(getEventListeners(controller.signal, 'abort')).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
  });
});
