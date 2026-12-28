import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { waitForBackgroundTaskToReachTerminalState } from '../../test-fixtures/backgroundTaskTestUtils.js';

const verifyTokenMock = vi.fn();
const getApiTokensMock = vi.fn();
const refreshBalanceMock = vi.fn();
const refreshModelsForAccountMock = vi.fn();
const rebuildTokenRoutesFromAvailabilityMock = vi.fn();
const ensureDefaultTokenForAccountMock = vi.fn();
const syncTokensFromUpstreamMock = vi.fn();

vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: () => ({
    verifyToken: (...args: unknown[]) => verifyTokenMock(...args),
    getApiTokens: (...args: unknown[]) => getApiTokensMock(...args),
  }),
}));

vi.mock('../../services/balanceService.js', () => ({
  refreshBalance: (...args: unknown[]) => refreshBalanceMock(...args),
}));

vi.mock('../../services/modelService.js', () => ({
  refreshModelsForAccount: (...args: unknown[]) => refreshModelsForAccountMock(...args),
  rebuildTokenRoutesFromAvailability: (...args: unknown[]) => rebuildTokenRoutesFromAvailabilityMock(...args),
}));

vi.mock('../../services/accountTokenService.js', () => ({
  withAccountTokenSyncLock: (_accountId: number, operation: () => Promise<unknown>) => operation(),
  ensureDefaultTokenForAccount: (...args: unknown[]) => ensureDefaultTokenForAccountMock(...args),
  syncTokensFromUpstream: (...args: unknown[]) => syncTokensFromUpstreamMock(...args),
  getPreferredAccountToken: async () => null,
}));

type DbModule = typeof import('../../db/index.js');

describe('accounts background initialization', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let resetBackgroundTasks: (() => void) | null = null;
  let getBackgroundTask: ((taskId: string) => { status: string } | null) | null = null;

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./accounts.js');
    const backgroundTaskModule = await import('../../services/backgroundTaskService.js');
    resetBackgroundTasks = backgroundTaskModule.__resetBackgroundTasksForTests;
    getBackgroundTask = backgroundTaskModule.getBackgroundTask;

    app = await createRouteApp(routesModule.accountsRoutes);
  });

  beforeEach(async () => {
    verifyTokenMock.mockReset();
    getApiTokensMock.mockReset();
    refreshBalanceMock.mockReset();
    refreshModelsForAccountMock.mockReset();
    rebuildTokenRoutesFromAvailabilityMock.mockReset();
    ensureDefaultTokenForAccountMock.mockReset();
    syncTokensFromUpstreamMock.mockReset();
    resetBackgroundTasks?.();

    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.events).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it('returns immediately and queues background initialization when token sync is slow', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Session Site',
      url: 'https://session.example.com',
      platform: 'new-api',
    }).returning().get();

    verifyTokenMock.mockResolvedValue({
      tokenType: 'session',
      userInfo: { username: 'demo-user' },
      apiToken: 'sk-demo',
    });
    ensureDefaultTokenForAccountMock.mockResolvedValue(undefined);
    refreshBalanceMock.mockResolvedValue({ balance: 1, used: 0, quota: 1 });
    refreshModelsForAccountMock.mockResolvedValue(undefined);
    rebuildTokenRoutesFromAvailabilityMock.mockResolvedValue(undefined);
    syncTokensFromUpstreamMock.mockResolvedValue(undefined);

    let releaseTokens: ((value: Array<{ name: string; value: string }>) => void) | null = null;
    const pendingTokens = new Promise<Array<{ name: string; value: string }>>((resolve) => {
      releaseTokens = resolve;
    });
    getApiTokensMock.mockReturnValue(pendingTokens);

    const responsePromise = app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: {
        siteId: site.id,
        accessToken: 'session-token',
      },
    });

    try {
      const raceResult = await Promise.race([
        responsePromise.then(() => 'response'),
        new Promise<'timeout'>((resolve) => setTimeout(() => resolve('timeout'), 25)),
      ]);

      expect(raceResult).toBe('response');

      const response = await responsePromise;
      expect(response.statusCode).toBe(200);

      const body = response.json() as {
        id: number;
        queued?: boolean;
        jobId?: string;
        usernameDetected?: boolean;
        apiTokenFound?: boolean;
      };

      expect(body).toMatchObject({
        queued: true,
        usernameDetected: true,
        apiTokenFound: true,
      });
      expect(body.jobId).toBeTruthy();

      const insertedAccounts = await db.select().from(schema.accounts).all();
      expect(insertedAccounts).toHaveLength(1);
      expect(getBackgroundTask?.(body.jobId!)).toMatchObject({
        status: expect.stringMatching(/pending|running/),
      });

      releaseTokens?.([{ name: 'default', value: 'sk-demo' }]);

      const task = await waitForBackgroundTaskToReachTerminalState(
        (taskId) => getBackgroundTask?.(taskId) ?? null,
        body.jobId!,
      );

      expect(syncTokensFromUpstreamMock).toHaveBeenCalledTimes(1);
      expect(refreshBalanceMock).toHaveBeenCalledTimes(1);
      expect(refreshModelsForAccountMock).toHaveBeenCalledTimes(1);
      expect(rebuildTokenRoutesFromAvailabilityMock).toHaveBeenCalledTimes(1);
      expect(task).toMatchObject({ status: 'succeeded' });
    } finally {
      releaseTokens?.([]);
      await responsePromise.catch(() => undefined);
    }
  });

  it.each([
    { source: '验证', balance: true },
    { source: '验证', balance: false },
    { source: '后台清单', balance: true },
  ])('仅在$source取得打码 Key，任务和事件提示在原连接上恢复（余额已刷新 $balance）', async ({ source, balance }) => {
    const site = await db.insert(schema.sites).values({
      name: 'Session Site', url: 'http://127.0.0.1:8000', platform: 'new-api',
    }).returning().get();
    const key = 'sk-masked-secret***tail';
    verifyTokenMock.mockResolvedValue({ tokenType: 'session', ...(source === '验证' && { apiToken: key }) });
    getApiTokensMock.mockResolvedValue(source === '验证' ? [] : [{ name: 'default', key }]);
    syncTokensFromUpstreamMock.mockResolvedValue({ maskedPending: 1, defaultTokenId: null });
    if (balance) refreshBalanceMock.mockResolvedValue({ balance: 1 });
    else refreshBalanceMock.mockRejectedValue(new Error('balance-secret'));
    const response = await app.inject({
      method: 'POST', url: '/api/accounts',
      payload: { siteId: site.id, accessToken: 'session-secret', skipModelFetch: true },
    });
    const { id, jobId } = response.json();
    const task = await waitForBackgroundTaskToReachTerminalState((taskId) => getBackgroundTask?.(taskId) ?? null, jobId);
    expect(task).toMatchObject({
      status: 'succeeded', result: { initialization: { status: 'failed', failedSteps: balance ? ['tokens'] : ['tokens', 'balance'] } },
      warning: expect.stringContaining('拿到可用 Key 后，请刷新此连接的令牌和模型，无需重新创建'),
    });
    expect(task?.message).toBe(task?.warning);
    expect(task?.message.includes('余额刷新失败')).toBe(!balance);
    expect(JSON.stringify(task)).not.toContain('secret');
    await vi.waitFor(async () => {
      expect(await db.select().from(schema.events).all()).toContainEqual(expect.objectContaining({
        title: `初始化连接 #${id} 部分完成`, level: 'warning', message: task?.message,
      }));
    });
    expect(await db.select().from(schema.accounts).all()).toMatchObject([{ id, apiToken: null }]);
  });

  it('连接已创建但模型发现失败时，后台任务结果带上失败原因', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Discovery Site', url: 'https://discovery.example.com', platform: 'new-api',
    }).returning().get();
    verifyTokenMock.mockResolvedValue({ tokenType: 'session', userInfo: { username: 'demo-user' } });
    getApiTokensMock.mockResolvedValue([]);
    const discovery = { accountId: 1, refreshed: true, status: 'failed', errorMessage: '模型获取失败（请求超时）' };
    refreshModelsForAccountMock.mockResolvedValue(discovery);
    rebuildTokenRoutesFromAvailabilityMock.mockResolvedValue({ createdRoutes: 0, createdChannels: 0 });

    const response = await app.inject({
      method: 'POST', url: '/api/accounts?view=management',
      payload: { siteId: site.id, accessToken: 'session-token' },
    });
    const task = await waitForBackgroundTaskToReachTerminalState(
      (taskId) => getBackgroundTask?.(taskId) ?? null,
      response.json().jobId,
    );

    expect(task).toMatchObject({
      status: 'succeeded',
      result: { coverageRefresh: { refresh: [discovery], rebuild: null } },
    });
  });
});
