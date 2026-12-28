import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { createServer, type ServerResponse } from 'node:http';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq, sql } from 'drizzle-orm';

const resolveUpstreamEndpointCandidatesMock = vi.fn();
const buildUpstreamEndpointRequestMock = vi.fn();
const dispatchRuntimeRequestMock = vi.fn();
const resolveChannelProxyUrlMock = vi.fn();
const withSiteRecordProxyRequestInitMock = vi.fn();
const rebuildRoutesOnlyMock = vi.fn();
const sendNotificationMock = vi.fn();

vi.mock('./upstreamEndpointDerivation.js', () => ({
  resolveUpstreamEndpointCandidates: (...args: unknown[]) => resolveUpstreamEndpointCandidatesMock(...args),
}));

vi.mock('./upstreamRequestBuilder.js', () => ({
  buildUpstreamEndpointRequest: (...args: unknown[]) => buildUpstreamEndpointRequestMock(...args),
}));

vi.mock('../proxy-core/executors/runtimeExecutor.js', () => ({
  dispatchRuntimeRequest: (...args: unknown[]) => dispatchRuntimeRequestMock(...args),
}));

vi.mock('./siteProxy.js', async (importOriginal) => ({
  ...await importOriginal<typeof import('./siteProxy.js')>(),
  resolveChannelProxyUrl: (...args: unknown[]) => resolveChannelProxyUrlMock(...args),
  withSiteRecordProxyRequestInit: (...args: unknown[]) => withSiteRecordProxyRequestInitMock(...args),
}));

vi.mock('./routeRefreshWorkflow.js', () => ({
  rebuildRoutesOnly: (...args: unknown[]) => rebuildRoutesOnlyMock(...args),
}));

vi.mock('./notifyService.js', () => ({
  sendNotification: (...args: unknown[]) => sendNotificationMock(...args),
}));

type DbModule = typeof import('../db/index.js');
type ProbeModule = typeof import('./modelAvailabilityProbeService.js');

describe('modelAvailabilityProbeService', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let probeModule: ProbeModule;
  let tasks: typeof import('./backgroundTaskService.js');
  let app: Awaited<ReturnType<typeof createRouteApp>>;
  let executeModelAvailabilityProbe: ProbeModule['executeModelAvailabilityProbe'];
  let resetProbeExecutionState: ProbeModule['__resetModelAvailabilityProbeExecutionStateForTests'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    probeModule = await import('./modelAvailabilityProbeService.js');
    tasks = await import('./backgroundTaskService.js');
    app = await createRouteApp((await import('../routes/api/stats.js')).statsRoutes);

    executeModelAvailabilityProbe = probeModule.executeModelAvailabilityProbe;
    resetProbeExecutionState = probeModule.__resetModelAvailabilityProbeExecutionStateForTests;
  });

  afterEach(() => {
    probeModule.stopModelAvailabilityProbeScheduler();
    vi.useRealTimers();
    tasks.__resetBackgroundTasksForTests();
    vi.restoreAllMocks();
  });

  beforeEach(async () => {
    resolveUpstreamEndpointCandidatesMock.mockReset();
    buildUpstreamEndpointRequestMock.mockReset();
    dispatchRuntimeRequestMock.mockReset();
    resolveChannelProxyUrlMock.mockReset();
    withSiteRecordProxyRequestInitMock.mockReset();
    rebuildRoutesOnlyMock.mockReset();
    rebuildRoutesOnlyMock.mockResolvedValue(undefined);
    sendNotificationMock.mockReset().mockResolvedValue({ failed: 0 });
    resetProbeExecutionState();

    resolveUpstreamEndpointCandidatesMock.mockResolvedValue(['chat']);
    buildUpstreamEndpointRequestMock.mockImplementation((input: { modelName?: string; endpoint?: string }) => ({
      path: '/v1/chat/completions',
      headers: {
        'content-type': 'application/json',
      },
      body: {
        model: input.modelName || 'unknown-model',
        endpoint: input.endpoint || 'chat',
      },
      runtime: {
        executor: 'default',
        modelName: input.modelName || 'unknown-model',
        stream: false,
      },
    }));
    dispatchRuntimeRequestMock.mockImplementation(async (input: { request?: { body?: { model?: string } } }) => {
      const modelName = String(input?.request?.body?.model || '');
      if (modelName === 'gpt-ghost') {
        return new Response(JSON.stringify({
          error: {
            message: 'The model `gpt-ghost` does not exist',
          },
        }), {
          status: 404,
          headers: {
            'content-type': 'application/json',
          },
        });
      }
      return new Response(JSON.stringify({
        id: 'resp_probe',
        model: modelName,
        choices: [
          {
            message: {
              role: 'assistant',
              content: 'OK',
            },
          },
        ],
      }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
        },
      });
    });
    resolveChannelProxyUrlMock.mockReturnValue(null);
    withSiteRecordProxyRequestInitMock.mockImplementation((_site: unknown, init: unknown) => init);

    await db.delete(schema.events).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.siteDisabledModels).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  async function seedAccount(models = ['gpt-main'], name = 'batch') {
    const site = await db.insert(schema.sites).values({
      name, url: `https://${name}.example.test`, platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: '', apiToken: 'private-account-token',
    }).returning().get();
    await db.insert(schema.modelAvailability).values(models.map((modelName) => ({
      accountId: account.id, modelName, available: false, checkedAt: null,
    }))).run();
    return account.id;
  }

  it('并发提交复用同一任务，退订不取消，单项失败仍保留其余写入和重建结果', async () => {
    const accountId = await seedAccount(['gpt-1', 'gpt-2', 'gpt-3', 'gpt-4']);
    withConfig({ modelAvailabilityProbeConcurrency: 2 });
    const release = Promise.withResolvers<void>();
    const second = Promise.withResolvers<void>();
    dispatchRuntimeRequestMock.mockImplementation(async ({ request }) => {
      if (request.body.model === 'gpt-1') await release.promise;
      if (request.body.model === 'gpt-2') {
        second.resolve();
        throw new Error('private-account-token');
      }
      return new Response('OK');
    });
    try {
      const first = probeModule.queueModelAvailabilityProbeTask({ accountId });
      const duplicate = probeModule.queueModelAvailabilityProbeTask({ accountId });
      expect(first.reused).toBe(false);
      expect(duplicate).toMatchObject({ reused: true, task: { id: first.task.id } });
      const unsubscribe = tasks.subscribeToBackgroundTaskLogs(first.task.id, vi.fn());
      await second.promise;
      unsubscribe();
      release.resolve();
      const task = await tasks.waitForBackgroundTaskCompletion(first.task.id);
      expect(task).toMatchObject({
        status: 'succeeded',
        message: expect.stringContaining('存在部分失败'),
        result: {
          outcome: 'completed', rebuild: 'completed',
          summary: { scanned: 4, updatedRows: 3, failed: 1, rebuiltRoutes: true },
          results: [{ accountId, items: [
            { modelName: 'gpt-1', status: 'supported' },
            { modelName: 'gpt-2', status: 'failed' },
            { modelName: 'gpt-3', status: 'supported' },
            { modelName: 'gpt-4', status: 'supported' },
          ] }],
        },
      });
      expect(JSON.stringify(task)).not.toContain('private-account-token');
      expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(4);
      expect(rebuildRoutesOnlyMock).toHaveBeenCalledTimes(1);
      const rows = await db.select().from(schema.modelAvailability).orderBy(schema.modelAvailability.id).all();
      expect(rows.map((row) => row.available)).toEqual([true, false, true, true]);
      expect(rows[1].checkedAt).toBeNull();
    } finally {
      release.resolve();
    }
  });

  function manualProbe(accountId: number) {
    return app.inject({ method: 'POST', url: '/api/models/probe', payload: { accountId, wait: true } });
  }

  // 观察同一次执行的拒绝和对外状态，不为读取错误回执重跑探测。
  function observeProbeFailure() {
    const start = tasks.startBackgroundTask;
    let execution: Promise<unknown> | undefined;
    vi.spyOn(tasks, 'startBackgroundTask').mockImplementationOnce((options, run) => start(options, () => {
      execution = run();
      return execution;
    }));
    return async () => {
      await expect(execution).rejects.toBeInstanceOf(probeModule.ModelAvailabilityProbeBatchError);
      const error = await execution?.catch((reason) => reason);
      expect(Object.getOwnPropertyDescriptor(error, 'taskResult')?.value).toBe(error.result);
      return error;
    };
  }

  it('等待探测写入成功但重建失败时保留 500 和已提交回执，只提示单独重建', async () => {
    const accountId = await seedAccount();
    const failure = observeProbeFailure();
    rebuildRoutesOnlyMock.mockRejectedValueOnce(new Error('private-database-detail'));
    const response = await manualProbe(accountId);
    expect(response.statusCode).toBe(500);
    expect(response.json()).toMatchObject({
      status: 'failed', success: false, message: expect.stringMatching(/已确认写入 1 项.*路由重建失败.*单独重建/),
    });
    const error = await failure();
    expect(error.taskResult).toMatchObject({
      outcome: 'completed', rebuild: 'failed',
      summary: { updatedRows: 1, rebuiltRoutes: false },
      results: [{ accountId, items: [{ status: 'supported' }] }],
    });
    expect(JSON.stringify([error, response.json()])).not.toContain('private-');
    expect((await db.select().from(schema.modelAvailability).get()).available).toBe(true);
    expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(1);
    expect(rebuildRoutesOnlyMock).toHaveBeenCalledTimes(1);
  });

  function holdFirstRequest() {
    const entered = Promise.withResolvers<AbortSignal>();
    const finish = Promise.withResolvers<Response>();
    dispatchRuntimeRequestMock.mockImplementationOnce(({ signal }) => {
      entered.resolve(signal);
      return finish.promise;
    });
    return { started: entered.promise, finish: () => finish.resolve(new Response('OK')) };
  }

  it('关闭定时探测后不再提交周期任务', async () => {
    withConfig({ modelAvailabilityProbeEnabled: true });
    vi.useFakeTimers();
    probeModule.startModelAvailabilityProbeScheduler(60_000);
    expect(vi.getTimerCount()).toBe(1);
    probeModule.stopModelAvailabilityProbeScheduler();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(vi.getTimerCount()).toBe(0);
    expect(tasks.listBackgroundTasks()).toEqual([]);
  });

  it.each([true, false])('定时探测从 %s 保存为关闭时，进行中和新提交的手动探测都能完成', async (enabled) => {
    const { saveRuntimeSettings } = await import('./runtimeSettingsService.js');
    withConfig({ modelAvailabilityProbeEnabled: enabled, modelAvailabilityProbeConcurrency: 1 });
    probeModule.startModelAvailabilityProbeScheduler();
    const accountId = await seedAccount(['gpt-1', 'gpt-2']);
    const other = await seedAccount(['gpt-3'], 'other');
    const first = holdFirstRequest();
    const { task } = probeModule.queueModelAvailabilityProbeTask({ accountId });
    const signal = await first.started;
    try {
      const settings = await saveRuntimeSettings({ modelAvailabilityProbeEnabled: false }, '');
      expect(settings).toMatchObject({ success: true, modelAvailabilityProbeEnabled: false });
      const response = await manualProbe(other);
      expect(response.statusCode).toBe(200);
      expect(response.json()).toMatchObject({ outcome: 'completed', summary: { updatedRows: 1 } });
      expect(signal.aborted).toBe(false);
    } finally {
      first.finish();
      await tasks.waitForBackgroundTaskCompletion(task.id);
    }
    expect(tasks.getBackgroundTask(task.id)).toMatchObject({
      status: 'succeeded', result: { outcome: 'completed', summary: { updatedRows: 2 } },
    });
    expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(3);
  });

  it('关停服务时等待底层真正退出，其他有效账号收到明确的关停错误', async () => {
    const accountId = await seedAccount();
    const other = await seedAccount(['gpt-2'], 'other');
    const first = holdFirstRequest();
    const pending = executeModelAvailabilityProbe({ accountId });
    const signal = await first.started;
    const stopped = vi.fn();
    const stopping = probeModule.shutdownModelAvailabilityProbeService().then(stopped);
    try {
      expect(signal.aborted).toBe(true);
      await expect(executeModelAvailabilityProbe({ accountId: other })).rejects.toMatchObject({ statusCode: 503 });
      const response = await manualProbe(other);
      expect(response.statusCode).toBe(503);
      expect(response.json().message).toContain('模型探测服务正在关闭');
      expect(stopped).not.toHaveBeenCalled();
    } finally {
      first.finish();
      await stopping;
    }
    expect(await pending).toMatchObject({ outcome: 'cancelled', summary: { updatedRows: 0 } });
    expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(1);
    expect((await db.select().from(schema.modelAvailability).get()).available).toBe(false);
    expect((await executeModelAvailabilityProbe({ accountId })).summary.updatedRows).toBe(1);
  });

  it('服务关停中断后台探测时，已取得账号的任务也不能报告成功', async () => {
    const accountId = await seedAccount(['gpt-1', 'gpt-2']);
    withConfig({ modelAvailabilityProbeConcurrency: 1 });
    const first = holdFirstRequest();
    const { task } = probeModule.queueModelAvailabilityProbeTask({ accountId });
    await first.started;
    const stopping = probeModule.shutdownModelAvailabilityProbeService();
    first.finish();
    await stopping;
    expect(await tasks.waitForBackgroundTaskCompletion(task.id)).toMatchObject({
      status: 'failed', error: expect.stringContaining('已取消'),
    });
    expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(1);
    expect(rebuildRoutesOnlyMock).not.toHaveBeenCalled();
  });

  it('慢请求已超时后才取消批次，保留先到的超时并停止后续派发', async () => {
    const accountId = await seedAccount(['gpt-1', 'gpt-2']);
    withConfig({ modelAvailabilityProbeTimeoutMs: 15_000, modelAvailabilityProbeConcurrency: 1 });
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
    const first = holdFirstRequest();
    const controller = new AbortController();
    const pending = executeModelAvailabilityProbe({ accountId, signal: controller.signal });
    const signal = await first.started;
    await vi.advanceTimersByTimeAsync(15_000);
    expect(signal.aborted).toBe(true);
    controller.abort();
    first.finish();
    expect(await pending).toMatchObject({
      outcome: 'cancelled', summary: { updatedRows: 0, inconclusive: 1 },
      results: [{ items: [{ status: 'timeout' }, { status: 'not_started' }] }],
    });
    expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(1);
  });

  it('账号换绑后丢弃旧身份的迟到探测，不计为已写入或触发重建', async () => {
    const accountId = await seedAccount();
    dispatchRuntimeRequestMock.mockImplementationOnce(async () => {
      await db.update(schema.accounts).set({ identityRevision: 2 }).where(eq(schema.accounts.id, accountId)).run();
      return new Response('OK');
    });
    const result = await executeModelAvailabilityProbe({ accountId });
    expect(result.summary).toMatchObject({ updatedRows: 0, skippedModels: 1 });
    expect((await db.select().from(schema.modelAvailability).get()).available).toBe(false);
    expect(rebuildRoutesOnlyMock).not.toHaveBeenCalled();
  });

  it('首项请求期间停用账号时不写回，不再为后续两项请求上游', async () => {
    withConfig({ modelAvailabilityProbeConcurrency: 1 });
    const accountId = await seedAccount(['gpt-1', 'gpt-2', 'gpt-3']);
    dispatchRuntimeRequestMock.mockImplementationOnce(async () => {
      await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, accountId)).run();
      return new Response('OK');
    });
    const result = await executeModelAvailabilityProbe({ accountId });
    expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(1);
    expect(result.summary).toMatchObject({ success: 0, skipped: 1, updatedRows: 0, skippedModels: 3 });
    expect(rebuildRoutesOnlyMock).not.toHaveBeenCalled();
  });

  it.each(['停用账号', '更换凭据'])('并发两项等待目录期间%s，三项均跳过且没有上游模型请求', async (change) => {
    withConfig({ modelAvailabilityProbeConcurrency: 2 });
    const accountId = await seedAccount(['gpt-1', 'gpt-2', 'gpt-3']);
    const bothWaiting = Promise.withResolvers<void>();
    const catalog = Promise.withResolvers<string[]>();
    resolveUpstreamEndpointCandidatesMock.mockImplementation(() => {
      if (resolveUpstreamEndpointCandidatesMock.mock.calls.length === 2) bothWaiting.resolve();
      return catalog.promise;
    });
    const pending = executeModelAvailabilityProbe({ accountId });
    await bothWaiting.promise;
    try {
      expect(dispatchRuntimeRequestMock).not.toHaveBeenCalled();
      await db.update(schema.accounts)
        .set(change === '停用账号' ? { status: 'disabled' } : { apiToken: 'replacement-token' })
        .where(eq(schema.accounts.id, accountId)).run();
    } finally {
      catalog.resolve(['chat']);
    }
    const result = await pending;
    expect(dispatchRuntimeRequestMock).not.toHaveBeenCalled();
    expect(resolveUpstreamEndpointCandidatesMock).toHaveBeenCalledTimes(2);
    expect(result).toMatchObject({
      outcome: 'completed', rebuild: 'unchanged',
      results: [{ status: 'skipped', items: [{ status: 'skipped' }, { status: 'skipped' }, { status: 'skipped' }] }],
      summary: { success: 0, skipped: 1, skippedModels: 3, updatedRows: 0 },
    });
    expect(rebuildRoutesOnlyMock).not.toHaveBeenCalled();
  });

  it('切换默认令牌但账号身份版本未变时，拒绝旧凭据的探测结果', async () => {
    const { setDefaultToken } = await import('./accountTokenService.js');
    const accountId = await seedAccount();
    const account = await db.select().from(schema.accounts).get();
    const token = await db.insert(schema.accountTokens).values({
      accountId, name: 'replacement', token: account.apiToken.toUpperCase(), enabled: true, valueStatus: 'ready',
    }).returning().get();
    dispatchRuntimeRequestMock.mockImplementationOnce(async () => {
      await setDefaultToken(token.id);
      return new Response('OK');
    });
    const result = await executeModelAvailabilityProbe({ accountId });
    expect(await db.select().from(schema.accounts).get()).toMatchObject({
      identityRevision: account.identityRevision, apiToken: token.token,
    });
    expect(result.summary).toMatchObject({ skippedModels: 1, updatedRows: 0 });
    expect(await db.select().from(schema.modelAvailability).get()).toMatchObject({ available: false, checkedAt: null });
    expect(rebuildRoutesOnlyMock).not.toHaveBeenCalled();
  });

  it('显式令牌值变更但版本相同时，拒绝旧令牌的迟到结果', async () => {
    const accountId = await seedAccount();
    await db.delete(schema.modelAvailability).run();
    const token = await db.insert(schema.accountTokens).values({
      accountId, name: 'explicit', token: ' token-A ', enabled: true, valueStatus: 'ready',
    }).returning().get();
    await db.insert(schema.tokenModelAvailability).values({
      tokenId: token.id, modelName: 'gpt-1', available: null, checkedAt: null,
    }).run();
    dispatchRuntimeRequestMock.mockImplementationOnce(async () => {
      await db.update(schema.accountTokens).set({ token: ' token-a ' }).where(eq(schema.accountTokens.id, token.id)).run();
      return new Response('OK');
    });
    const result = await executeModelAvailabilityProbe({ accountId });
    expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(1);
    expect(result.summary).toMatchObject({ skippedModels: 1, updatedRows: 0 });
    expect(await db.select().from(schema.tokenModelAvailability).get()).toMatchObject({ available: null, checkedAt: null });
    expect(rebuildRoutesOnlyMock).not.toHaveBeenCalled();
  });

  it('探测期间从站点禁用列表移除的模型不会被迟到的不可用结果覆盖', async () => {
    const { replaceSiteDisabledModels } = await import('./siteConfigurationService.js');
    const accountId = await seedAccount(['gpt-ghost']);
    const { siteId } = await db.select().from(schema.accounts).get();
    await db.insert(schema.siteDisabledModels).values({ siteId, modelName: 'gpt-ghost' }).run();
    dispatchRuntimeRequestMock.mockImplementationOnce(async () => {
      await replaceSiteDisabledModels(siteId, [], false);
      return new Response('unknown model', { status: 404 });
    });
    const result = await executeModelAvailabilityProbe({ accountId });
    expect(await db.select().from(schema.siteDisabledModels).all()).toEqual([]);
    expect(await db.select().from(schema.modelAvailability).get()).toMatchObject({ available: true, checkedAt: null });
    expect(result.summary).toMatchObject({ skippedModels: 1, updatedRows: 0 });
    expect(rebuildRoutesOnlyMock).not.toHaveBeenCalled();
  });

  it('HTTP 200 首块成功后正文中断时，站点探测保留模型，批量探测不写入', async () => {
    const { probeSiteModels } = await import('./modelService.js');
    const accountId = await seedAccount();
    const { siteId } = await db.select().from(schema.accounts).get();
    await db.update(schema.modelAvailability).set({ available: true }).run();
    dispatchRuntimeRequestMock.mockImplementation(async () => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"choices":[{"message":{"content":"OK"}}]}'));
      },
      pull(controller) { controller.error(new Error('interrupted body')); },
    })));
    expect(await probeSiteModels(siteId, { accountId, scope: 'all' })).toMatchObject({
      success: true, probed: 1, unsupported: 0, details: [{ status: 'supported' }],
    });
    expect(await db.select().from(schema.siteDisabledModels).all()).toEqual([]);
    expect(await executeModelAvailabilityProbe({ accountId })).toMatchObject({
      summary: { updatedRows: 0 }, results: [{ items: [{ status: 'failed' }] }],
    });
    expect(await db.select().from(schema.modelAvailability).get()).toMatchObject({ available: true, checkedAt: null });
  });

  it('回环 HTTP 200 已返回有效首块，尾部超过 15 秒才结束时站点探测仍保留模型', async () => {
    const { probeSiteModels } = await import('./modelService.js');
    const runtime = await import('../proxy-core/executors/types.js');
    const accountId = await seedAccount();
    const { siteId } = await db.select().from(schema.accounts).get();
    await db.update(schema.modelAvailability).set({ available: true }).run();
    withConfig({ modelAvailabilityProbeTimeoutMs: 15_000 });
    const draining = Promise.withResolvers<void>();
    const readBody = runtime.readRuntimeResponseText;
    vi.spyOn(runtime, 'readRuntimeResponseText').mockImplementation((...args) => {
      draining.resolve();
      return readBody(...args);
    });
    const sent = Promise.withResolvers<ServerResponse>();
    const upstream = createServer((_request, response) => {
      response.write('{"choices":[{"message":{"content":"OK"}}]}');
      sent.resolve(response);
    });
    await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
    try {
      const address = upstream.address();
      if (!address || typeof address === 'string') throw new Error('无法启动回环测试服务');
      dispatchRuntimeRequestMock.mockImplementationOnce(({ signal }) =>
        fetch(`http://127.0.0.1:${address.port}/probe`, { method: 'POST', signal }));
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
      const pending = probeSiteModels(siteId, { accountId, scope: 'all' });
      const response = await sent.promise;
      await draining.promise;
      await vi.advanceTimersByTimeAsync(15_000);
      response.end();
      expect(await pending).toMatchObject({
        success: true, probed: 1, unsupported: 0, details: [{ status: 'supported' }],
      });
      expect(dispatchRuntimeRequestMock.mock.calls[0][0].signal.aborted).toBe(false);
      expect(await db.select().from(schema.siteDisabledModels).all()).toEqual([]);
      expect(await db.select().from(schema.modelAvailability).get()).toMatchObject({ available: true, checkedAt: null });
    } finally {
      vi.useRealTimers();
      upstream.closeAllConnections();
      await new Promise<void>((resolve) => upstream.close(() => resolve()));
    }
  });

  it('站点探测的端点解析异常不把站点密钥或其他凭据带入详情和进度', async () => {
    const { probeSiteModels } = await import('./modelService.js');
    const accountId = await seedAccount();
    const { siteId } = await db.select().from(schema.accounts).get();
    const apiKey = 'private-site-key';
    await db.update(schema.sites).set({ apiKey }).run();
    await db.update(schema.modelAvailability).set({ available: true }).run();
    resolveUpstreamEndpointCandidatesMock.mockRejectedValueOnce(new Error(`${apiKey} private-other-credential`));
    const progress = vi.fn();
    const result = await probeSiteModels(siteId, { accountId }, progress);
    expect(JSON.stringify([result, progress.mock.calls])).not.toContain('private-');
    expect(result.details).toMatchObject([{ status: 'inconclusive', reason: '探测失败' }]);
    expect(progress).toHaveBeenCalledWith(expect.objectContaining({ type: 'model', reason: '探测失败' }));
    expect(dispatchRuntimeRequestMock).not.toHaveBeenCalled();
  });

  it.each([1, 2])('第 %i 次写入失败时错误携带回执，任务失败并通知一次，等待接口返回 500', async (failAt) => {
    const accountId = await seedAccount(['gpt-1', 'gpt-2', 'gpt-3']);
    withConfig({ modelAvailabilityProbeConcurrency: 1 });
    const model = failAt === 1 ? sql`'gpt-1'` : sql`'gpt-2'`;
    await db.run(sql`CREATE TRIGGER reject_probe BEFORE UPDATE ON model_availability
      WHEN NEW.model_name = ${model} BEGIN SELECT RAISE(ABORT, 'private-database-detail'); END`);
    try {
      const failure = observeProbeFailure();
      const response = await manualProbe(accountId);
      const receipt = response.json();
      expect(response.statusCode).toBe(500);
      expect(receipt).toMatchObject({
        success: false, status: 'failed', message: expect.stringMatching(/请核实.*路由/),
      });
      const finished = tasks.getBackgroundTask(receipt.jobId);
      expect(finished).toMatchObject({ status: 'failed', message: expect.stringMatching(/失败.*请核实.*路由/) });
      expect(sendNotificationMock).toHaveBeenCalledTimes(1);
      expect(sendNotificationMock).toHaveBeenCalledWith(expect.stringContaining('失败'), finished?.message, 'error');
      const events = await db.select().from(schema.events).where(eq(schema.events.level, 'error')).all();
      expect(events).toMatchObject([{ relatedType: 'task', message: finished?.message }]);
      const statuses = failAt === 1
        ? ['write_unconfirmed', 'not_started', 'not_started']
        : ['supported', 'write_unconfirmed', 'not_started'];
      const error = await failure();
      expect(error).toMatchObject({
        result: {
          outcome: 'infrastructure_error', rebuild: failAt === 1 ? 'needs_verification' : 'completed',
          summary: { failed: 1, updatedRows: failAt - 1, scanned: failAt, rebuiltRoutes: failAt === 2 },
          results: [{ accountId, status: 'failed', items: statuses.map((status) => ({ status })) }],
        },
      });
      expect(JSON.stringify([error, finished, receipt, events, sendNotificationMock.mock.calls])).not.toContain('private-');
      expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(failAt);
      expect(rebuildRoutesOnlyMock).toHaveBeenCalledTimes(failAt - 1);
      const rows = await db.select().from(schema.modelAvailability).orderBy(schema.modelAvailability.id).all();
      expect(rows.map((row) => row.available)).toEqual([failAt === 2, false, false]);
    } finally {
      await db.run(sql`DROP TRIGGER reject_probe`);
    }
  });

  it('marks supported rows true and unsupported rows false after probing', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'probe-site',
      url: 'https://probe.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'probe-user',
      accessToken: '',
      apiToken: 'sk-account-probe',
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'apikey',
      }),
    }).returning().get();

    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-token-probe',
      enabled: true,
      isDefault: true,
      valueStatus: 'ready',
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      {
        accountId: account.id,
        modelName: 'gpt-real',
        available: true,
        checkedAt: '2026-03-20T00:00:00.000Z',
      },
    ]).run();

    await db.insert(schema.tokenModelAvailability).values([
      {
        tokenId: token.id,
        modelName: 'gpt-ghost',
        available: true,
        checkedAt: '2026-03-20T00:00:00.000Z',
      },
    ]).run();

    const result = await executeModelAvailabilityProbe({
      accountId: account.id,
      rebuildRoutes: false,
    });

    expect(result.summary).toMatchObject({
      totalAccounts: 1,
      scanned: 2,
      supported: 1,
      unsupported: 1,
      inconclusive: 0,
      skippedModels: 0,
      updatedRows: 2,
      rebuiltRoutes: false,
    });

    const accountRows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    expect(accountRows).toHaveLength(1);
    expect(accountRows[0]?.available).toBe(true);

    const tokenRows = await db.select().from(schema.tokenModelAvailability)
      .where(eq(schema.tokenModelAvailability.tokenId, token.id))
      .all();
    expect(tokenRows).toHaveLength(1);
    expect(tokenRows[0]?.available).toBe(false);
  });

  it('skips probing obvious non-conversation models', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'probe-site',
      url: 'https://probe.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'probe-user',
      accessToken: '',
      apiToken: 'sk-account-probe',
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'apikey',
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      {
        accountId: account.id,
        modelName: 'text-embedding-3-large',
        available: true,
        checkedAt: '2026-03-20T00:00:00.000Z',
      },
    ]).run();

    const result = await executeModelAvailabilityProbe({
      accountId: account.id,
      rebuildRoutes: false,
    });

    expect(result.summary).toMatchObject({
      totalAccounts: 1,
      scanned: 1,
      supported: 0,
      unsupported: 0,
      inconclusive: 0,
      skippedModels: 1,
      updatedRows: 0,
    });
    expect(dispatchRuntimeRequestMock).not.toHaveBeenCalled();
  });

  it('does not mark a model unavailable when probe result is inconclusive', async () => {
    dispatchRuntimeRequestMock.mockImplementation(async (input: { request?: { body?: { model?: string } } }) => {
      const modelName = String(input?.request?.body?.model || '');
      if (modelName === 'gpt-flaky') {
        return new Response(JSON.stringify({
          error: {
            message: 'upstream temporary failure',
          },
        }), {
          status: 502,
          headers: {
            'content-type': 'application/json',
          },
        });
      }
      return new Response(JSON.stringify({
        id: 'resp_probe',
        model: modelName,
        choices: [
          {
            message: {
              role: 'assistant',
              content: 'OK',
            },
          },
        ],
      }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
        },
      });
    });

    const site = await db.insert(schema.sites).values({
      name: 'probe-site',
      url: 'https://probe.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'probe-user',
      accessToken: '',
      apiToken: 'sk-account-probe',
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'apikey',
      }),
    }).returning().get();

    const checkedAt = '2026-03-20T00:00:00.000Z';
    await db.insert(schema.modelAvailability).values([
      {
        accountId: account.id,
        modelName: 'gpt-flaky',
        available: true,
        checkedAt,
      },
    ]).run();

    const result = await executeModelAvailabilityProbe({
      accountId: account.id,
      rebuildRoutes: false,
    });

    expect(result.summary).toMatchObject({
      totalAccounts: 1,
      scanned: 1,
      supported: 0,
      unsupported: 0,
      inconclusive: 1,
      skippedModels: 0,
      updatedRows: 0,
    });

    const accountRows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    expect(accountRows).toHaveLength(1);
    expect(accountRows[0]?.available).toBe(true);
    expect(accountRows[0]?.checkedAt).toBe(checkedAt);
  });

  it('does not rebuild routes when probe only refreshes checkedAt and latency', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'stable-site',
      url: 'https://stable.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'stable-user',
      accessToken: '',
      apiToken: 'sk-stable',
      status: 'active',
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-stable',
      available: true,
      checkedAt: '2026-03-20T00:00:00.000Z',
      latencyMs: 123,
    }).run();

    const result = await executeModelAvailabilityProbe({
      accountId: account.id,
      rebuildRoutes: true,
    });

    expect(result.summary.updatedRows).toBe(1);
    expect(result.summary.rebuiltRoutes).toBe(false);
    expect(rebuildRoutesOnlyMock).not.toHaveBeenCalled();
  });

  it('rebuilds routes when probe flips availability state', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'changed-site',
      url: 'https://changed.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'changed-user',
      accessToken: '',
      apiToken: 'sk-changed',
      status: 'active',
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-changed',
      available: false,
      checkedAt: '2026-03-20T00:00:00.000Z',
    }).run();

    const result = await executeModelAvailabilityProbe({
      accountId: account.id,
      rebuildRoutes: true,
    });

    expect(result.summary.updatedRows).toBe(1);
    expect(result.summary.rebuiltRoutes).toBe(true);
    expect(rebuildRoutesOnlyMock).toHaveBeenCalledTimes(1);
  });

  it('does not count inactive accounts in probe results', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'inactive-site',
      url: 'https://inactive.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'inactive-user',
      accessToken: '',
      apiToken: 'sk-inactive',
      status: 'disabled',
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-inactive',
      available: true,
      checkedAt: '2026-03-20T00:00:00.000Z',
    }).run();

    const result = await executeModelAvailabilityProbe({
      accountId: account.id,
      rebuildRoutes: false,
    });

    expect(result.summary.totalAccounts).toBe(0);
    expect(result.results).toEqual([]);
    expect(dispatchRuntimeRequestMock).not.toHaveBeenCalled();
  });

  it('skips an account when another probe already holds the execution lease', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'leased-site',
      url: 'https://leased.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'leased-user',
      accessToken: '',
      apiToken: 'sk-leased',
      status: 'active',
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-leased',
      available: true,
      checkedAt: '2026-03-20T00:00:00.000Z',
    }).run();

    let releaseFirstProbe: (() => void) | null = null;
    const firstProbeStarted = new Promise<void>((resolve) => {
      dispatchRuntimeRequestMock.mockImplementationOnce(async () => {
        resolve();
        await new Promise<void>((release) => {
          releaseFirstProbe = release;
        });
        return new Response(JSON.stringify({
          id: 'resp_probe',
          choices: [{ message: { role: 'assistant', content: 'OK' } }],
        }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      });
    });

    const firstProbe = executeModelAvailabilityProbe({
      accountId: account.id,
      rebuildRoutes: false,
    });
    await firstProbeStarted;

    const overlappingProbe = await executeModelAvailabilityProbe({
      accountId: account.id,
      rebuildRoutes: false,
    });

    releaseFirstProbe?.();
    await firstProbe;

    expect(overlappingProbe.summary).toMatchObject({
      totalAccounts: 1,
      skipped: 1,
      scanned: 0,
    });
    expect(overlappingProbe.results[0]).toMatchObject({
      accountId: account.id,
      siteId: site.id,
      status: 'skipped',
      message: '该连接的模型可用性探测正在进行中',
    });
  });
});
