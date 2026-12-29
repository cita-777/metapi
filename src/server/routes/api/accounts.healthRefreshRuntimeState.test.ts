import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { sql } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const refreshBalanceMock = vi.fn();

vi.mock('../../services/balanceService.js', () => ({
  refreshBalance: (...args: unknown[]) => refreshBalanceMock(...args),
}));

type DbModule = typeof import('../../db/index.js');

describe('accounts health refresh runtime state', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let resetBackgroundTasks: (() => void) | null = null;
  let getBackgroundTask: ((taskId: string) => { status: string; result: unknown; finishedAt: string | null } | null) | null = null;

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');
    const backgroundTaskModule = await import('../../services/backgroundTaskService.js');
    resetBackgroundTasks = backgroundTaskModule.__resetBackgroundTasksForTests;
    getBackgroundTask = backgroundTaskModule.getBackgroundTask;

    app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    refreshBalanceMock.mockReset();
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

  it('keeps degraded runtime state for unsupported checkin after health refresh', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Wind Hub',
      url: 'https://windhub.cc',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'ld6jl3djexjf',
      accessToken: 'token',
      status: 'active',
      extraConfig: JSON.stringify({
        runtimeHealth: {
          state: 'degraded',
          reason: '站点不支持签到接口',
          source: 'checkin',
          checkedAt: '2026-02-25T18:00:00.000Z',
        },
      }),
    }).returning().get();

    refreshBalanceMock.mockResolvedValueOnce({ balance: 100, used: 0, quota: 100 });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.refreshHealth',
      payload: { accountId: account.id, wait: true },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as {
      success: boolean;
      summary: {
        healthy: number;
        degraded: number;
        failed: number;
      };
      results: Array<{ state: string; status: string; message: string }>;
    };

    expect(body.summary.degraded).toBe(1);
    expect(body.summary.healthy).toBe(0);
    expect(body.summary.failed).toBe(0);
    expect(body.results[0]).toMatchObject({
      state: 'degraded',
      status: 'success',
      message: '站点不支持签到接口',
    });
  });

  it('余额已刷新但读取健康状态前换绑，不将新连接的状态报为检查结果', async () => {
    const site = await db.insert(schema.sites).values({
      name: '测试站', url: 'https://panel.example.test', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'fixture-session' }).returning().get();
    refreshBalanceMock.mockImplementationOnce(async () => {
      await db.update(schema.accounts).set({ identityRevision: account.identityRevision + 1, status: 'expired' }).run();
      return { balance: 8, used: 0, quota: 8 };
    });
    const response = await app.inject({
      method: 'POST', url: '/api/trpc/accounts.refreshHealth', payload: { accountId: account.id, wait: true },
    });
    expect(response.json().result.data.results).toMatchObject([{ status: 'skipped', state: 'unknown', reason: 'identity_changed' }]);
  });

  it('健康检查捕获余额异常时不把上游正文重新写回健康原因', async () => {
    const site = await db.insert(schema.sites).values({
      name: '测试站', url: 'https://panel.example.test', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'demo', accessToken: 'example-session', status: 'active',
    }).returning().get();
    refreshBalanceMock.mockRejectedValueOnce(new Error('HTTP 503: example-session private-body'));
    const response = await app.inject({
      method: 'POST', url: '/api/trpc/accounts.refreshHealth', payload: { accountId: account.id, wait: true },
    });
    expect(response.json().result.data.results[0].message).toContain('HTTP 503');
    const saved = await db.select().from(schema.accounts).get();
    expect(saved.extraConfig).toContain('HTTP 503');
    expect(response.body + saved.extraConfig).not.toMatch(/example-session|private-body/);
  });

  it('rejects non-boolean wait payload when refreshing health', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.refreshHealth',
      payload: { wait: 'true' },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });

  it('rejects non-number accountId payload when refreshing health', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.refreshHealth',
      payload: { accountId: '1', wait: true },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });

  it('returns readable task messages when starting a background refresh for all accounts', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Wind Hub',
      url: 'https://windhub.cc',
      platform: 'new-api',
    }).returning().get();

    await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'tester',
      accessToken: 'token',
      status: 'active',
    }).returning().get();

    refreshBalanceMock.mockImplementation(() => new Promise(() => {}));

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.refreshHealth',
      payload: {},
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      taskId: expect.any(String), reused: false,
    });

    for (let i = 0; i < 10; i += 1) {
      const events = await db.select().from(schema.events).all();
      if (events.length > 0) {
        expect(events[0]).toMatchObject({
          title: '刷新全部账号运行健康状态已开始',
          message: '刷新全部账号运行健康状态 已开始执行',
          level: 'info',
          type: 'status',
        });
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 10));
    }

    throw new Error('expected a background task event to be recorded');
  });

  it.each(['超时', '失败'])('健康检查期间变更站点，%s后跳过且保留原健康记录', async (failure) => {
    vi.useFakeTimers();
    try {
      const site = await db.insert(schema.sites).values({
        name: '面板', url: 'https://panel.example.test', platform: 'new-api',
      }).returning().get();
      const account = await db.insert(schema.accounts).values({
        siteId: site.id, accessToken: 'fixture-session', balance: 9,
        extraConfig: JSON.stringify({ runtimeHealth: { state: 'degraded', reason: '原状态' } }),
      }).returning().get();
      const pending = Promise.withResolvers<{ balance: number }>();
      refreshBalanceMock.mockReturnValueOnce(pending.promise);
      const request = app.inject({
        method: 'POST', url: '/api/trpc/accounts.refreshHealth', payload: { accountId: account.id, wait: true },
      });
      await vi.advanceTimersByTimeAsync(0);
      expect(refreshBalanceMock).toHaveBeenCalledOnce();
      if (failure === '超时') {
        await db.update(schema.sites).set({ url: 'https://changed.example.test' }).run();
        await vi.advanceTimersByTimeAsync(10_001);
      } else {
        await db.update(schema.sites).set({ platform: 'openai' }).run();
        pending.reject(new Error('HTTP 503'));
      }
      const response = await request;
      pending.resolve({ balance: 10 });
      expect(response.statusCode).toBe(200);
      expect(response.json().result.data).toMatchObject({
        summary: { skipped: 1, success: 0, failed: 0, unknown: 1 },
        results: [{
          status: 'skipped', state: 'unknown', reason: 'identity_changed', message: '连接或站点设置已变更，请重新刷新',
        }],
      });
      expect(await db.select().from(schema.accounts).get()).toEqual(account);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each(['身份变更', '账号删除', '写入异常', '同代次写入未命中'])('健康检查失败时%s，仅连接变更计为跳过', async (change) => {
    const site = await db.insert(schema.sites).values({
      name: '面板', url: 'https://panel.example.test', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'fixture-session' }).returning().get();
    refreshBalanceMock.mockImplementationOnce(async () => {
      if (change === '身份变更') await db.update(schema.accounts).set({ identityRevision: account.identityRevision + 1 }).run();
      if (change === '账号删除') await db.delete(schema.accounts).run();
      if (change === '写入异常') await db.run(sql`CREATE TRIGGER reject_health BEFORE UPDATE OF extra_config ON accounts
        BEGIN SELECT RAISE(ABORT, 'health write failed'); END`);
      if (change === '同代次写入未命中') await db.run(sql`CREATE TRIGGER reject_health BEFORE UPDATE OF extra_config ON accounts
        BEGIN SELECT RAISE(IGNORE); END`);
      throw new Error('HTTP 503');
    });
    try {
      const response = await app.inject({
        method: 'POST', url: '/api/trpc/accounts.refreshHealth', payload: { accountId: account.id, wait: true },
      });
      if (change === '写入异常' || change === '同代次写入未命中') {
        expect(response.statusCode).toBe(500);
      } else {
        expect(response.statusCode).toBe(200);
        expect(response.json().result.data).toMatchObject({
          summary: { skipped: 1, failed: 0, unhealthy: 0, unknown: 1 },
          results: [{ status: 'skipped', state: 'unknown', reason: 'identity_changed' }],
        });
      }
      const saved = await db.select().from(schema.accounts).get();
      if (change === '账号删除') expect(saved).toBeUndefined();
      else expect(saved.extraConfig).toBe(account.extraConfig);
    } finally {
      await db.run(sql`DROP TRIGGER IF EXISTS reject_health`);
    }
  });

  it('fails a single-account health refresh after 10 seconds when the site never responds', async () => {
    vi.useFakeTimers();
    try {
      const site = await db.insert(schema.sites).values({
        name: 'Slow Site',
        url: 'https://slow.example.com',
        platform: 'new-api',
      }).returning().get();

      const account = await db.insert(schema.accounts).values({
        siteId: site.id,
        username: 'slow-user',
        accessToken: 'token',
        status: 'active',
      }).returning().get();

      refreshBalanceMock.mockImplementation(() => new Promise(() => {}));

      const responsePromise = app.inject({
        method: 'POST',
        url: '/api/trpc/accounts.refreshHealth',
        payload: { accountId: account.id, wait: true },
      });

      await vi.advanceTimersByTimeAsync(10_001);

      const response = await responsePromise;
      expect(response.statusCode).toBe(200);

      const body = response.json().result.data as {
        success: boolean;
        summary: {
          total: number;
          failed: number;
        };
        results: Array<{ status: string; state: string; message: string }>;
      };

        expect(body.summary).toMatchObject({
        total: 1,
        failed: 1,
      });
      expect(body.results[0]).toMatchObject({
        status: 'failed',
        state: 'unhealthy',
        message: '站点健康检查超时（10s）',
      });
    } finally {
      vi.useRealTimers();
    }
  }, 1000);

  it('skips runtime refresh for proxy-only accounts', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Proxy Site',
      url: 'https://proxy.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: null,
      accessToken: 'api-key-token',
      status: 'expired',
      extraConfig: JSON.stringify({
        credentialMode: 'apikey',
      }),
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.refreshHealth',
      payload: { accountId: account.id, wait: true },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as {
      success: boolean;
      summary: {
        total: number;
        skipped: number;
        failed: number;
      };
      results: Array<{ status: string; state: string; message: string }>;
    };

    expect(body.summary).toMatchObject({
      total: 1,
      skipped: 1,
      failed: 0,
    });
    expect(body.results[0]).toMatchObject({
      status: 'skipped',
      state: 'unknown',
    });
    expect(refreshBalanceMock).not.toHaveBeenCalled();
  });

  it('finishes the background refresh-all task after the 10 second site timeout instead of staying in progress', async () => {
    vi.useFakeTimers();
    try {
      const site = await db.insert(schema.sites).values({
        name: 'Slow Site',
        url: 'https://slow.example.com',
        platform: 'new-api',
      }).returning().get();

      await db.insert(schema.accounts).values({
        siteId: site.id,
        username: 'slow-user',
        accessToken: 'token',
        status: 'active',
      }).returning().get();

      refreshBalanceMock.mockImplementation(() => new Promise(() => {}));

      const responsePromise = app.inject({
        method: 'POST',
        url: '/api/trpc/accounts.refreshHealth',
        payload: {},
      });
      await vi.advanceTimersByTimeAsync(0);
      const response = await responsePromise;

      expect(response.statusCode).toBe(200);
      const body = response.json().result.data as { taskId: string };

      await vi.advanceTimersByTimeAsync(10_001);

      const task = getBackgroundTask?.(body.taskId);
      expect(task).toMatchObject({
        status: 'succeeded',
        result: {
          summary: {
            total: 1,
            failed: 1,
          },
        },
      });
      expect(task?.finishedAt).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  }, 3000);
});
