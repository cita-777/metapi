import { once } from 'node:events';
import { createServer } from 'node:http';
import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';

const probeRuntimeModelMock = vi.fn();

vi.mock('./runtimeModelProbe.js', () => ({
  probeRuntimeModel: (...args: unknown[]) => probeRuntimeModelMock(...args),
}));

type DbModule = typeof import('../db/index.js');
type RecoveryModule = typeof import('./channelRecoveryProbeService.js');
type CoordinatorModule = typeof import('./proxyChannelCoordinator.js');
type TokenRouterModule = typeof import('./tokenRouter.js');

describe('channelRecoveryProbeService', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let runChannelRecoveryProbeSweep: RecoveryModule['runChannelRecoveryProbeSweep'];
  let resetChannelRecoveryProbeState: RecoveryModule['resetChannelRecoveryProbeState'];
  let proxyChannelCoordinator: CoordinatorModule['proxyChannelCoordinator'];
  let resetProxyChannelCoordinatorState: CoordinatorModule['resetProxyChannelCoordinatorState'];
  let invalidateTokenRouterCache: TokenRouterModule['invalidateTokenRouterCache'];
  let resetSiteRuntimeHealthState: TokenRouterModule['resetSiteRuntimeHealthState'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const recoveryModule = await import('./channelRecoveryProbeService.js');
    const coordinatorModule = await import('./proxyChannelCoordinator.js');
    const tokenRouterModule = await import('./tokenRouter.js');

    runChannelRecoveryProbeSweep = recoveryModule.runChannelRecoveryProbeSweep;
    resetChannelRecoveryProbeState = recoveryModule.resetChannelRecoveryProbeState;
    proxyChannelCoordinator = coordinatorModule.proxyChannelCoordinator;
    resetProxyChannelCoordinatorState = coordinatorModule.resetProxyChannelCoordinatorState;
    invalidateTokenRouterCache = tokenRouterModule.invalidateTokenRouterCache;
    resetSiteRuntimeHealthState = tokenRouterModule.resetSiteRuntimeHealthState;
  });

  beforeEach(async () => {
    probeRuntimeModelMock.mockReset();
    probeRuntimeModelMock.mockResolvedValue({
      status: 'supported',
      latencyMs: 320,
      reason: 'probe succeeded',
    });
    withConfig({ proxySessionChannelConcurrencyLimit: 1 });
    resetChannelRecoveryProbeState();
    resetProxyChannelCoordinatorState();
    invalidateTokenRouterCache();
    resetSiteRuntimeHealthState();

    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.settings).run();
    await db.delete(schema.oauthRouteUnitMembers).run();
    await db.delete(schema.oauthRouteUnits).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  afterAll(() => {
    resetChannelRecoveryProbeState();
    resetProxyChannelCoordinatorState();
    invalidateTokenRouterCache();
    resetSiteRuntimeHealthState();
  });

  async function createCoolingChannel(url: string) {
    const site = await db.insert(schema.sites).values({
      name: 'recovery-site',
      url,
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'recovery-user',
      accessToken: 'access-recovery',
      apiToken: 'sk-recovery',
      status: 'active',
    }).returning().get();

    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-recovery-token',
      enabled: true,
      isDefault: true,
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.4',
      enabled: true,
    }).returning().get();

    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: token.id,
      enabled: true,
      cooldownUntil: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
      lastFailAt: new Date().toISOString(),
      consecutiveFailCount: 2,
      cooldownLevel: 1,
    }).returning().get();

    return { account, channel };
  }

  it.each(['disabled', 'truncated', 'redirect', 'success'])('只在完整读到一次成功响应后恢复通道（%s）', async (outcome) => {
    const requests: string[] = [];
    await using server = createServer((request, response) => {
      requests.push(request.url ?? '');
      request.resume();
      if (outcome === 'truncated') {
        response.writeHead(200, { 'Content-Length': 100, Connection: 'close' });
        response.write('{"partial":', () => response.socket?.end());
        return;
      }
      if (outcome === 'redirect' && requests.length === 1) {
        response.writeHead(307, { Location: '/changed' }).end();
        return;
      }
      response.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: 'OK' }, finish_reason: 'stop' }] }));
    });
    await once(server.listen(0, '127.0.0.1'), 'listening');
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('回环服务未启动');
    const { channel } = await createCoolingChannel(`http://127.0.0.1:${address.port}`);
    using endpoints = vi.spyOn(await import('./upstreamEndpointDerivation.js'), 'resolveUpstreamEndpointCandidates');
    endpoints.mockImplementation(async () => {
      if (outcome === 'disabled') await db.update(schema.tokenRoutes).set({ enabled: false }).run();
      return ['chat', 'responses'];
    });
    const runtime = await vi.importActual<typeof import('./runtimeModelProbe.js')>('./runtimeModelProbe.js');
    probeRuntimeModelMock.mockImplementation(runtime.probeRuntimeModel);

    await runChannelRecoveryProbeSweep();

    expect(endpoints).toHaveBeenCalledOnce();
    expect(requests).toEqual(outcome === 'disabled' ? [] : ['/v1/chat/completions']);
    const refreshed = await db.select().from(schema.routeChannels).get();
    expect(refreshed?.cooldownUntil).toBe(outcome === 'success' ? null : channel.cooldownUntil);
    expect(refreshed?.successCount).toBe(0);
  });

  it.each(['unchanged', 'rebound', 'new cooldown'])('applies a successful probe only to the same failure and identity (%s)', async (change) => {
    const { account, channel } = await createCoolingChannel('https://example.com');
    const newer = new Date(Date.now() + 20 * 60_000).toISOString();
    probeRuntimeModelMock.mockImplementationOnce(async () => {
      if (change === 'rebound') {
        await db.update(schema.accounts).set({ identityRevision: account.identityRevision + 1 }).run();
      }
      if (change === 'new cooldown') {
        await db.update(schema.routeChannels).set({ cooldownUntil: newer, consecutiveFailCount: 0, cooldownLevel: 0 }).run();
      }
      return { status: 'supported', latencyMs: 320 };
    });
    await runChannelRecoveryProbeSweep();

    expect(probeRuntimeModelMock).toHaveBeenCalledTimes(1);
    expect(probeRuntimeModelMock.mock.calls[0]?.[0]).toMatchObject({
      modelName: 'gpt-5.4',
      tokenValue: 'sk-recovery-token',
    });

    const refreshed = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.id, channel.id))
      .get();
    if (change !== 'unchanged') {
      expect(refreshed?.cooldownUntil).toBe(change === 'rebound' ? channel.cooldownUntil : newer);
      return;
    }
    expect(refreshed?.cooldownUntil).toBeNull();
    expect(refreshed?.lastFailAt).toBeNull();
    expect(refreshed?.consecutiveFailCount).toBe(0);
    expect(refreshed?.cooldownLevel).toBe(0);
  });

  it('also probes active leased channels in the background', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'active-site',
      url: 'https://active-site.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'active-user',
      accessToken: 'access-active',
      apiToken: 'sk-active',
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
      }),
    }).returning().get();

    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-active-token',
      enabled: true,
      isDefault: true,
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.2',
      enabled: true,
    }).returning().get();

    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: token.id,
      enabled: true,
    }).returning().get();

    const lease = await proxyChannelCoordinator.acquireChannelLease({
      channelId: channel.id,
      accountExtraConfig: account.extraConfig,
    });
    expect(lease.status).toBe('acquired');
    if (lease.status !== 'acquired') return;

    try {
      await db.update(schema.tokenRoutes).set({ enabled: false }).where(eq(schema.tokenRoutes.id, route.id)).run();
      await runChannelRecoveryProbeSweep();
      expect(probeRuntimeModelMock).not.toHaveBeenCalled();
      await db.update(schema.tokenRoutes).set({ enabled: true }).where(eq(schema.tokenRoutes.id, route.id)).run();
      await db.update(schema.accountTokens).set({ modelAllowlist: '["another-model"]' }).run();
      await runChannelRecoveryProbeSweep();
      expect(probeRuntimeModelMock).not.toHaveBeenCalled();
      await db.update(schema.accountTokens).set({ modelAllowlist: '["gpt-5.2"]' }).run();
      await runChannelRecoveryProbeSweep();

      expect(probeRuntimeModelMock).toHaveBeenCalledTimes(1);
      expect(probeRuntimeModelMock.mock.calls[0]?.[0]).toMatchObject({
        modelName: 'gpt-5.2',
        tokenValue: 'sk-active-token',
      });
    } finally {
      lease.lease.release();
    }
  });

  it('skips provider-directed quota cooldown channels during recovery sweeps', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'quota-site',
      url: 'https://quota-site.example.com',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'quota-user',
      accessToken: 'access-quota',
      apiToken: 'sk-quota',
      status: 'active',
    }).returning().get();

    const quotaToken = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'quota-token',
      token: 'sk-quota-token',
      enabled: true,
      isDefault: false,
    }).returning().get();

    const retryToken = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'retry-token',
      token: 'sk-retry-token',
      enabled: true,
      isDefault: false,
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.4',
      enabled: true,
    }).returning().get();

    const [quotaChannel] = await db.insert(schema.routeChannels).values([
      {
        routeId: route.id,
        accountId: account.id,
        tokenId: quotaToken.id,
        enabled: true,
        cooldownUntil: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
        lastFailAt: new Date().toISOString(),
        failCount: 0,
        consecutiveFailCount: 0,
        cooldownLevel: 0,
      },
      {
        routeId: route.id,
        accountId: account.id,
        tokenId: retryToken.id,
        enabled: true,
        cooldownUntil: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
        lastFailAt: new Date().toISOString(),
        failCount: 2,
        consecutiveFailCount: 0,
        cooldownLevel: 0,
      },
    ]).returning().all();

    const lease = await proxyChannelCoordinator.acquireChannelLease({
      channelId: quotaChannel.id, accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    });
    if (lease.status !== 'acquired') throw new Error('未获得通道租约');
    try {
      await runChannelRecoveryProbeSweep();
    } finally {
      lease.lease.release();
    }

    expect(probeRuntimeModelMock).toHaveBeenCalledTimes(1);
    expect(probeRuntimeModelMock.mock.calls[0]?.[0]).toMatchObject({
      tokenValue: 'sk-retry-token',
      modelName: 'gpt-5.4',
    });
  });

  it('租约换手后只探测正在使用的池成员，并跳过上游指定的冷却和已停用的池', async () => {
    const { acquireSurfaceChannelLease } = await import('../proxy-core/surfaces/sharedSurface.js');
    const { tokenRouter } = await import('./tokenRouter.js');
    const site = await db.insert(schema.sites).values({
      name: 'Pool', url: 'https://example.com', platform: 'codex',
    }).returning().get();
    const [first, second] = await db.insert(schema.accounts).values(['one', 'two'].map(name => ({
      siteId: site.id, username: name, oauthProvider: 'codex', oauthAccountKey: name, accessToken: name,
    }))).returning().all();
    const unit = await db.insert(schema.oauthRouteUnits).values({
      siteId: site.id, provider: 'codex', name: 'Pool',
    }).returning().get();
    await db.insert(schema.oauthRouteUnitMembers).values([first, second].map(account => ({
      unitId: unit.id, accountId: account.id,
    }))).run();
    const route = await db.insert(schema.tokenRoutes).values({ modelPattern: 'test-model' }).returning().get();
    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id, accountId: first.id, oauthRouteUnitId: unit.id,
    }).returning().get();
    const selected = await tokenRouter.selectPreferredChannel(route.modelPattern, channel.id, undefined, [], {
      pinnedAccountId: second.id,
    });
    if (!selected) throw new Error('未选中池成员');
    withConfig({ proxySessionChannelQueueWaitMs: 1_000 });
    const held = await proxyChannelCoordinator.acquireChannelLease({ channelId: channel.id, accountOauthProvider: 'codex' });
    if (held.status !== 'acquired') throw new Error('未获得初始租约');
    const waiting = acquireSurfaceChannelLease({ selected, stickySessionKey: 'test' });
    held.lease.release();
    const active = await waiting;
    if (active.status !== 'acquired') throw new Error('等待的租约未生效');
    try {
      const now = Date.now();
      await runChannelRecoveryProbeSweep(now);
      expect(probeRuntimeModelMock).toHaveBeenCalledOnce();
      expect(probeRuntimeModelMock.mock.calls[0]?.[0].account.id).toBe(second.id);
      await db.update(schema.oauthRouteUnitMembers).set({ cooldownUntil: new Date(now + 600_000).toISOString() })
        .where(eq(schema.oauthRouteUnitMembers.accountId, second.id)).run();
      await runChannelRecoveryProbeSweep(now + 300_000);
      await db.update(schema.oauthRouteUnits).set({ enabled: false }).run();
      await runChannelRecoveryProbeSweep(now + 600_000);
      expect(probeRuntimeModelMock).toHaveBeenCalledOnce();
    } finally {
      active.lease.release();
    }
  });

  it('prioritizes never-probed active channels before reprobing recently started ones', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'priority-site',
      url: 'https://priority-site.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const leases: Array<{ release: () => void }> = [];
    try {
      for (let index = 1; index <= 5; index += 1) {
        const account = await db.insert(schema.accounts).values({
          siteId: site.id,
          username: `priority-user-${index}`,
          accessToken: `access-priority-${index}`,
          apiToken: `sk-priority-${index}`,
          status: 'active',
          extraConfig: JSON.stringify({
            credentialMode: 'session',
          }),
        }).returning().get();

        const token = await db.insert(schema.accountTokens).values({
          accountId: account.id,
          name: `token-${index}`,
          token: `sk-priority-token-${index}`,
          enabled: true,
          isDefault: true,
        }).returning().get();

        const route = await db.insert(schema.tokenRoutes).values({
          modelPattern: `gpt-5.4-${index}`,
          enabled: true,
        }).returning().get();

        const channel = await db.insert(schema.routeChannels).values({
          routeId: route.id,
          accountId: account.id,
          tokenId: token.id,
          enabled: true,
        }).returning().get();

        const lease = await proxyChannelCoordinator.acquireChannelLease({
          channelId: channel.id,
          accountExtraConfig: account.extraConfig,
        });
        expect(lease.status).toBe('acquired');
        if (lease.status === 'acquired') {
          leases.push(lease.lease);
        }
      }

      const startedAt = Date.UTC(2026, 3, 1, 0, 0, 0);
      await runChannelRecoveryProbeSweep(startedAt);

      expect(probeRuntimeModelMock).toHaveBeenCalledTimes(4);
      expect(probeRuntimeModelMock.mock.calls.map((call) => call[0]?.tokenValue)).not.toContain('sk-priority-token-5');

      probeRuntimeModelMock.mockClear();

      await runChannelRecoveryProbeSweep(startedAt + 5 * 60 * 1000);

      expect(probeRuntimeModelMock).toHaveBeenCalledTimes(4);
      const secondSweepTokens = probeRuntimeModelMock.mock.calls.map((call) => call[0]?.tokenValue);
      expect(secondSweepTokens).toContain('sk-priority-token-5');
    } finally {
      for (const lease of leases) {
        lease.release();
      }
    }
  });
});
