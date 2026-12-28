import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq, sql } from 'drizzle-orm';

const resolveUpstreamEndpointCandidatesMock = vi.fn();
const buildUpstreamEndpointRequestMock = vi.fn();
const dispatchRuntimeRequestMock = vi.fn();
const resolveChannelProxyUrlMock = vi.fn();
const withSiteRecordProxyRequestInitMock = vi.fn();
const rebuildRoutesOnlyMock = vi.fn();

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

vi.mock('./routeRefreshWorkflow.js', () => ({
  rebuildRoutesOnly: (...args: unknown[]) => rebuildRoutesOnlyMock(...args),
}));

type DbModule = typeof import('../db/index.js');
type ProbeModule = typeof import('./modelAvailabilityProbeService.js');

describe('modelAvailabilityProbeService', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let probeModule: ProbeModule;
  let tasks: typeof import('./backgroundTaskService.js');
  let executeModelAvailabilityProbe: ProbeModule['executeModelAvailabilityProbe'];
  let resetProbeExecutionState: ProbeModule['__resetModelAvailabilityProbeExecutionStateForTests'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    probeModule = await import('./modelAvailabilityProbeService.js');
    tasks = await import('./backgroundTaskService.js');

    executeModelAvailabilityProbe = probeModule.executeModelAvailabilityProbe;
    resetProbeExecutionState = probeModule.__resetModelAvailabilityProbeExecutionStateForTests;
  });

  afterEach(() => {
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

    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  async function seedAccount(models = ['gpt-main']) {
    const site = await db.insert(schema.sites).values({
      name: 'batch', url: 'https://batch.example.test', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: '', apiToken: 'private-account-token',
    }).returning().get();
    await db.insert(schema.modelAvailability).values(models.map((modelName) => ({
      accountId: account.id, modelName, available: false, checkedAt: null,
    }))).run();
    return account.id;
  }

  it('并发提交复用同一任务，退订不取消，重建失败仍保留逐项写入结果', async () => {
    const accountId = await seedAccount(['gpt-1', 'gpt-2', 'gpt-3', 'gpt-4']);
    const { config } = await import('../config.js');
    const concurrency = config.modelAvailabilityProbeConcurrency;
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
    rebuildRoutesOnlyMock.mockRejectedValue(new Error('private-account-token'));
    config.modelAvailabilityProbeConcurrency = 2;
    try {
      const first = probeModule.queueModelAvailabilityProbeTask({ accountId });
      const duplicate = probeModule.queueModelAvailabilityProbeTask({ accountId });
      expect(first.reused).toBe(false);
      expect(duplicate).toMatchObject({ reused: true, task: { id: first.task.id } });
      const unsubscribe = tasks.subscribeToBackgroundTaskLogs(first.task.id, vi.fn());
      await second.promise;
      unsubscribe();
      release.resolve();
      await vi.waitFor(() => expect(tasks.getBackgroundTask(first.task.id)?.status).toBe('succeeded'));
      const task = tasks.getBackgroundTask(first.task.id);
      expect(task).toMatchObject({
        message: expect.stringContaining('路由重建失败'),
        result: {
          outcome: 'completed', rebuild: 'failed',
          summary: { scanned: 4, updatedRows: 3, failed: 1, rebuiltRoutes: false },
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
      config.modelAvailabilityProbeConcurrency = concurrency;
    }
  });

  it('停止服务会传递取消信号，底层真正退出前保留账号占用', async () => {
    const accountId = await seedAccount();
    const entered = Promise.withResolvers<AbortSignal>();
    const finish = Promise.withResolvers<Response>();
    dispatchRuntimeRequestMock.mockImplementationOnce(({ signal }) => {
      entered.resolve(signal);
      return finish.promise;
    });
    const pending = executeModelAvailabilityProbe({ accountId });
    const signal = await entered.promise;
    const stopped = vi.fn();
    const stopping = probeModule.stopModelAvailabilityProbeScheduler().then(stopped);
    expect(signal.aborted).toBe(true);
    expect((await executeModelAvailabilityProbe({ accountId })).outcome).toBe('cancelled');
    expect(stopped).not.toHaveBeenCalled();
    finish.resolve(new Response('OK'));
    await stopping;
    expect(await pending).toMatchObject({ outcome: 'cancelled', summary: { updatedRows: 0 } });
    expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(1);
    expect((await db.select().from(schema.modelAvailability).get()).available).toBe(false);
    expect((await executeModelAvailabilityProbe({ accountId })).summary.updatedRows).toBe(1);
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

  it('第二次数据库写入出错时保留第一次提交，第三项不派发，任务提示核实结果', async () => {
    const accountId = await seedAccount(['gpt-1', 'gpt-2', 'gpt-3']);
    const { config } = await import('../config.js');
    const concurrency = config.modelAvailabilityProbeConcurrency;
    await db.run(sql`CREATE TRIGGER reject_probe BEFORE UPDATE ON model_availability
      WHEN NEW.model_name = 'gpt-2' BEGIN SELECT RAISE(ABORT, 'private-database-detail'); END`);
    config.modelAvailabilityProbeConcurrency = 1;
    try {
      const { task } = probeModule.queueModelAvailabilityProbeTask({ accountId });
      await vi.waitFor(() => expect(tasks.getBackgroundTask(task.id)?.finishedAt).toBeTruthy());
      const finished = tasks.getBackgroundTask(task.id);
      expect(finished).toMatchObject({
        message: expect.stringContaining('请核实'),
        result: {
          outcome: 'infrastructure_error', rebuild: 'deferred',
          summary: { updatedRows: 1, scanned: 2 },
          results: [{ items: [{ status: 'supported' }, { status: 'write_unconfirmed' }, { status: 'not_started' }] }],
        },
      });
      expect(JSON.stringify(finished)).not.toContain('private-database-detail');
      expect(dispatchRuntimeRequestMock).toHaveBeenCalledTimes(2);
      expect(rebuildRoutesOnlyMock).not.toHaveBeenCalled();
      const rows = await db.select().from(schema.modelAvailability).orderBy(schema.modelAvailability.id).all();
      expect(rows.map((row) => row.available)).toEqual([true, false, false]);
    } finally {
      config.modelAvailabilityProbeConcurrency = concurrency;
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
