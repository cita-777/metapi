import { migrateTestDb } from '../../test-fixtures/tempDb.js';
import { createServer, type ServerResponse } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { eq } from 'drizzle-orm';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

let database: typeof import('../../db/index.js');
let quota: typeof import('./quota.js');
beforeAll(async () => {
  database = await migrateTestDb();
  quota = await import('./quota.js');
});

function buildJwt(payload: Record<string, unknown>) {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value))
    .toString('base64url');
  return `${encode({ alg: 'none', typ: 'JWT' })}.${encode(payload)}.signature`;
}

describe('oauth quota snapshot helpers', () => {
  it('仅放行本地额度提示，不回传附在已知文案后的上游诊断', () => {
    const message = 'Codex 用量接口暂时不可用（HTTP 503），请稍后重试';
    expect(quota.publicQuotaFailure(message)).toBe(message);
    expect(quota.publicQuotaFailure('读取 Codex 额度超时')).toBe('读取 Codex 额度超时');
    expect(quota.publicQuotaFailure(message + ' upstream payload')).toBe('刷新 OAuth 额度失败');
  });

  it('builds a codex quota snapshot from stored id_token claims and reset hint', () => {
    const snapshot = quota.buildQuotaSnapshotFromOauthInfo({
      provider: 'codex',
      planType: 'plus',
      idToken: buildJwt({
        email: 'codex-user@example.com',
        'https://api.openai.com/auth': {
          chatgpt_account_id: 'chatgpt-account-123',
          chatgpt_plan_type: 'plus',
          chatgpt_subscription_active_start: '2026-03-01T00:00:00.000Z',
          chatgpt_subscription_active_until: '2026-04-01T00:00:00.000Z',
        },
      }),
      quota: {
        status: 'supported',
        source: 'reverse_engineered',
        lastSyncAt: '2026-03-18T01:00:00.000Z',
        lastLimitResetAt: '2026-03-18T05:00:00.000Z',
        providerMessage: 'current codex oauth signals do not expose stable 5h/7d remaining values',
        windows: {
          fiveHour: {
            supported: false,
            message: 'official 5h quota window is not exposed by current codex oauth artifacts',
          },
          sevenDay: {
            supported: false,
            message: 'official 7d quota window is not exposed by current codex oauth artifacts',
          },
        },
      },
    });

    expect(snapshot).toEqual({
      status: 'supported',
      source: 'reverse_engineered',
      lastSyncAt: '2026-03-18T01:00:00.000Z',
      lastLimitResetAt: '2026-03-18T05:00:00.000Z',
      providerMessage: 'current codex oauth signals do not expose stable 5h/7d remaining values',
      subscription: {
        planType: 'plus',
        activeStart: '2026-03-01T00:00:00.000Z',
        activeUntil: '2026-04-01T00:00:00.000Z',
      },
      windows: {
        fiveHour: {
          supported: false,
          message: 'official 5h quota window is not exposed by current codex oauth artifacts',
        },
        sevenDay: {
          supported: false,
          message: 'official 7d quota window is not exposed by current codex oauth artifacts',
        },
      },
    });
  });

  it('returns unsupported snapshots for non-codex providers', () => {
    const snapshot = quota.buildQuotaSnapshotFromOauthInfo({
      provider: 'antigravity',
      planType: 'pro',
    });

    expect(snapshot).toEqual({
      status: 'unsupported',
      source: 'official',
      providerMessage: '当前 antigravity OAuth 未提供官方额度窗口',
      windows: {
        fiveHour: {
          supported: false,
          message: '该提供方不支持官方 5h 额度窗口',
        },
        sevenDay: {
          supported: false,
          message: '该提供方不支持官方 7d 额度窗口',
        },
      },
    });
  });

  it('parses codex usage_limit_reached reset hints', () => {
    const reset = quota.parseCodexQuotaResetHint(429, JSON.stringify({
      error: {
        type: 'usage_limit_reached',
        resets_at: 1773800400,
      },
    }));

    expect(reset).toEqual({
      resetAt: '2026-03-18T02:20:00.000Z',
      message: '已从上游获取 Codex 限额重置时间提示',
    });
  });
});

describe('Codex 主动读取额度', () => {
  const servers: ReturnType<typeof createServer>[] = [];
  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    for (const server of servers.splice(0)) {
      server.closeAllConnections();
      server.close();
    }
    // 系统可能把端口分给下一个用例，临时站点和它的账号、地址也要随服务一起清理。
    await database.db.delete(database.schema.sites).run();
  });

  async function listen(server: ReturnType<typeof createServer>) {
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return (server.address() as AddressInfo).port;
  }

  async function fixture(reply: (res: ServerResponse) => void, path = '', proxy = false) {
    const { db, schema } = database;
    const requests: unknown[] = [];
    const upstream = await listen(createServer((req, res) => {
      requests.push([req.method, req.url, req.headers.authorization, req.headers['chatgpt-account-id']]);
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Connection', 'close');
      reply(res);
    }));
    const tunnels: string[] = [];
    let proxyUrl: string | undefined;
    if (proxy) {
      const server = createServer();
      server.on('connect', (req, socket) => {
        tunnels.push(req.url!);
        const target = connect(upstream, '127.0.0.1', () => {
          socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          socket.pipe(target).pipe(socket);
        });
      });
      proxyUrl = `http://127.0.0.1:${await listen(server)}`;
    }
    const url = `http://127.0.0.1:${upstream}${path}`;
    const site = await db.insert(schema.sites).values({
      name: 'fixture', platform: 'codex', url: proxy ? url + '/panel' : url,
    }).returning().get();
    if (proxy) await db.insert(schema.siteApiEndpoints).values({ siteId: site.id, url }).run();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture', status: 'active', oauthProvider: 'codex', oauthAccountKey: 'account',
      extraConfig: JSON.stringify({ proxyUrl, oauth: { planType: 'plus' } }),
    }).returning().get();
    const saved = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    return { account, requests, tunnels, upstream, saved, refresh: () => quota.refreshOauthQuotaSnapshot(account.id) };
  }

  async function endpoints(siteId: number, ports: number[]) {
    const { db, schema } = database;
    await db.insert(schema.siteApiEndpoints).values(ports.map((port, sortOrder) => ({
      siteId, url: `http://127.0.0.1:${port}`, sortOrder,
      lastFailureReason: '推理故障', lastFailedAt: '2025-01-01T00:00:00.000Z',
      cooldownUntil: '2025-01-01T00:05:00.000Z',
    }))).run();
    const read = () => db.select().from(schema.siteApiEndpoints).where(eq(schema.siteApiEndpoints.siteId, siteId)).all();
    const original = await read();
    return async () => expect(await read()).toEqual(original);
  }

  async function withRefreshToken(id: number, status = 'expired') {
    const { db, schema } = database;
    await db.update(schema.accounts).set({
      status, extraConfig: JSON.stringify({ oauth: { refreshToken: 'original' } }),
    }).where(eq(schema.accounts.id, id)).run();
    const { codexOauthProvider } = await import('./codexProvider.js');
    return vi.spyOn(codexOauthProvider, 'refreshAccessToken').mockResolvedValue({
      accessToken: 'renewed', accountKey: 'account', refreshToken: 'rotated',
    });
  }

  const usage = JSON.stringify({ rate_limit: { primary_window: { limit_window_seconds: 18000, used_percent: 10 } } });

  it.each(['首个可用', '第二个可用', '都不可用'])('额度只在连接失败时切换地址，每个地址只试一次且不改推理状态（%s）', async (mode) => {
    const attempts: number[] = [];
    const first = await listen(createServer((_req, res) => {
      attempts.push(1);
      if (mode === '首个可用') res.end(usage);
      else res.destroy();
    }));
    const { refresh, account, upstream } = await fixture((res) => {
      attempts.push(2);
      if (mode === '都不可用') res.destroy();
      else res.end(usage);
    });
    const unchanged = await endpoints(account.siteId, [first, upstream]);
    const result = await refresh();
    expect(attempts).toEqual(mode === '首个可用' ? [1] : [1, 2]);
    expect(result.status).toBe(mode === '都不可用' ? 'error' : 'supported');
    await unchanged();
  });

  it.each([
    ['换新成功', 'active'],
    ['换新成功', 'expired'],
    ['换新失败', 'expired'],
    ['换新主体不一致', 'active'],
    ['连接键相同但换新账号不同', 'active'],
    ['换新后仍被拒绝', 'expired'],
    ['不换新', 'disabled'],
  ])('读取额度被拒绝时按账号状态决定是否换新（%s，%s）', async (mode, status) => {
    let reads = 0;
    const { account, refresh, requests, saved, upstream } = await fixture((res) => {
      if (++reads === 1 || mode === '换新后仍被拒绝') res.writeHead(401).end('private-body');
      else res.end(usage);
    });
    let attempts = 0;
    const unreachable = await listen(createServer((_req, res) => { attempts++; res.destroy(); }));
    const other = await listen(createServer((_req, res) => res.end(usage)));
    const unchanged = await endpoints(account.siteId, [unreachable, upstream, other]);
    const renew = await withRefreshToken(account.id, status);
    if (mode === '换新失败') renew.mockRejectedValueOnce(new Error('private-token-response'));
    if (mode === '换新主体不一致') renew.mockResolvedValueOnce({
      accessToken: 'foreign-access', accountKey: 'other', refreshToken: 'foreign-refresh',
    });
    if (mode === '连接键相同但换新账号不同') renew.mockResolvedValueOnce({
      accessToken: 'foreign-access', accountKey: 'account', accountId: 'other', refreshToken: 'foreign-refresh',
    });
    const result = await refresh();
    expect(attempts).toBe(1);
    expect(renew).toHaveBeenCalledTimes(status === 'disabled' ? 0 : 1);
    const rotated = mode === '换新成功' || mode === '换新后仍被拒绝';
    expect(requests).toHaveLength(rotated ? 2 : 1);
    if (rotated) expect(requests[1]).toEqual(['GET', '/api/codex/usage', 'Bearer renewed', 'account']);
    if (mode === '换新成功') expect(result.windows.fiveHour.remaining).toBe(90);
    else expect(result.lastError).toBe('读取 Codex 额度时登录被拒绝（HTTP 401），如果调用也失败，请重新授权');
    const current = await saved();
    expect(current).toMatchObject({
      status, accessToken: rotated ? 'renewed' : 'fixture', oauthAccountKey: 'account', identityRevision: account.identityRevision,
    });
    expect(current!.extraConfig).not.toContain('private-');
    expect(JSON.parse(current!.extraConfig!).oauth).toMatchObject({
      refreshToken: rotated ? 'rotated' : 'original', quota: { status: result.status },
    });
    await unchanged();
  });

  it.each([
    ['active', 'disabled'], ['disabled', 'active'],
  ])('额度请求期间连接从 %s 变为 %s，收到 401 时按最新状态决定是否换新', async (initial, status) => {
    const { db, schema } = database;
    const firstRead = Promise.withResolvers<ServerResponse>();
    const { account, refresh, saved, requests } = await fixture((res) => {
      if (requests.length === 1) firstRead.resolve(res);
      else res.end(usage);
    });
    const renew = await withRefreshToken(account.id, initial);
    const pending = refresh();
    const res = await firstRead.promise;
    await db.update(schema.accounts).set({ status }).where(eq(schema.accounts.id, account.id)).run();
    res.writeHead(401).end();
    const result = await pending;
    const enabled = status === 'active';
    expect(renew).toHaveBeenCalledTimes(enabled ? 1 : 0);
    expect(requests).toHaveLength(enabled ? 2 : 1);
    if (enabled) expect(result.windows.fiveHour.remaining).toBe(90);
    else expect(result.lastError).toContain('HTTP 401');
    expect(await saved()).toMatchObject({ status, accessToken: enabled ? 'renewed' : 'fixture' });
  });

  it('切换地址、换新和重读共用 10 秒，超时不再访问其他地址', async () => {
    const connected = Promise.withResolvers<ServerResponse>();
    const first = await listen(createServer((_req, res) => connected.resolve(res)));
    const { account, refresh, upstream, requests, saved } = await fixture((res) => res.writeHead(401).end());
    const { db, schema } = database;
    await db.update(schema.sites).set({ maxConcurrency: 1 }).where(eq(schema.sites.id, account.siteId)).run();
    const { proxyChannelCoordinator } = await import('../proxyChannelCoordinator.js');
    const unchanged = await endpoints(account.siteId, [first, upstream]);
    const renewing = Promise.withResolvers<void>();
    const finish = Promise.withResolvers<{ accessToken: string }>();
    const renew = await withRefreshToken(account.id);
    renew.mockImplementationOnce(() => { renewing.resolve(); return finish.promise; });
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const pending = refresh();
    const response = await connected.promise;
    await vi.advanceTimersByTimeAsync(6_000);
    response.destroy();
    await Promise.race([renewing.promise, pending]);
    try {
      expect(renew).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(4_000);
      expect(await pending).toMatchObject({ status: 'error', lastError: '读取 Codex 额度超时' });
      expect(proxyChannelCoordinator.getSiteLoadSnapshot({ siteId: account.siteId }).activeLeaseCount).toBe(0);
    } finally {
      finish.resolve({ accessToken: 'rotated' });
    }
    await vi.waitFor(async () => expect((await saved())?.accessToken).toBe('rotated'));
    expect(renew).toHaveBeenCalledTimes(1);
    expect(requests).toHaveLength(1);
    await unchanged();
  });

  it.each([
    ['/tenant/backend-api/codex/', '/tenant/backend-api/wham/usage'],
    ['/backend-api', '/backend-api/wham/usage'],
    ['', '/api/codex/usage'],
    ['/api/codex', '/api/codex/usage'],
  ])('在地址池选中 %s 时只通过账号代理读取一次 %s', async (base, path) => {
    const { refresh, saved, requests, tunnels, upstream } = await fixture((res) => res.end(JSON.stringify({
      plan_type: 'future_plan',
      rate_limit: {
        primary_window: { limit_window_seconds: 18000, used_percent: 12.345, reset_at: 1773800400, reset_after_seconds: 3 },
        secondary_window: { limit_window_seconds: 604800, used_percent: 101, reset_after_seconds: 120 },
      },
    })), base, true);
    const result = await refresh();
    expect(requests).toEqual([['GET', path, 'Bearer fixture', 'account']]);
    expect(tunnels).toEqual([`127.0.0.1:${upstream}`]);
    expect(result).toMatchObject({
      status: 'supported', source: 'official', subscription: { planType: 'future_plan' },
      windows: {
        fiveHour: { used: 12.35, remaining: 87.65, resetAt: '2026-03-18T02:20:00.000Z' },
        sevenDay: { used: 100, remaining: 0, resetAt: new Date(Date.parse(result.lastSyncAt!) + 120000).toISOString() },
      },
    });
    expect(quota.buildQuotaSnapshotFromOauthInfo({ provider: 'codex', planType: 'plus', quota: JSON.parse((await saved())!.extraConfig!).oauth.quota }))
      .toMatchObject({ subscription: { planType: 'future_plan' }, windows: result.windows });
  });

  it('无法从模型请求地址确定用量接口时不发出请求', async () => {
    const { refresh, requests } = await fixture((res) => res.end(), '/backend-api/codex/responses');
    expect(await refresh()).toMatchObject({ status: 'unsupported', lastError: expect.stringContaining('暂不支持读取') });
    expect(requests).toEqual([]);
  });

  it('仅返回一个周窗口时不补小时值，只有重置时间时不补百分比', async () => {
    const { refresh } = await fixture((res) => res.end(JSON.stringify({
      rate_limit: { primary_window: null, secondary_window: { limit_window_seconds: 604800, used_percent: null, reset_after_seconds: 45 } },
    })));
    const { windows } = await refresh();
    expect(windows.fiveHour.supported).toBe(false);
    expect(windows.sevenDay).toMatchObject({ supported: true, resetAt: expect.any(String) });
    expect(windows.sevenDay.used).toBeUndefined();
    expect(windows.sevenDay.remaining).toBeUndefined();
  });

  it.each([
    [401, '登录被拒绝', 'private-body'],
    [403, '权限', 'private-body'],
    [404, '未找到', 'private-body'],
    [429, '频繁', '{"error":{"type":"usage_limit_reached","resets_at":1773800400,"message":"private-body"}}'],
    [503, '暂时不可用', 'private-body'],
    [200, 'JSON', '<html>private-body</html>'],
    [200, '窗口', '{"rate_limit":{"primary_window":{},"secondary_window":null}}'],
    [200, '窗口', '{"error":"private-body"}'],
    [200, '过大', 'oversized'],
  ] as const)('HTTP %s 或无效响应提示“%s”，保留最近成功结果且不影响账号', async (status, hint, body) => {
    const { refresh, account, saved, upstream } = await fixture((res) => {
      res.writeHead(status);
      res.end(body === 'oversized' ? 'x'.repeat(1024 * 1024) : body);
    });
    const other = await listen(createServer((_req, res) => res.end(usage)));
    const unchanged = await endpoints(account.siteId, [upstream, other]);
    const previous = await quota.recordOauthQuotaHeadersSnapshot({
      accountId: account.id,
      headers: { 'x-codex-primary-window-minutes': '300', 'x-codex-primary-used-percent': '23' },
    });
    const result = await refresh();
    expect(result).toMatchObject({
      status: 'error', source: 'reverse_engineered', lastError: expect.stringContaining(hint),
      windows: previous!.windows, lastSyncAt: previous!.lastSyncAt,
    });
    if (status >= 400) expect(result.lastError).toContain(`HTTP ${status}`);
    if (status === 429) expect(result.lastLimitResetAt).toBe('2026-03-18T02:20:00.000Z');
    const current = await saved();
    expect(current).toMatchObject({ status: 'active', accessToken: 'fixture', identityRevision: account.identityRevision });
    expect(current!.extraConfig).not.toContain('private-body');
    expect(JSON.parse(current!.extraConfig!)).toMatchObject({ oauth: { quota: { lastError: result.lastError } } });
    await unchanged();
  });

  it('10 秒时限包含响应体读取，保留等待期间从实际请求收到的窗口', async () => {
    const started = Promise.withResolvers<ServerResponse>();
    const { refresh, account } = await fixture((res) => {
      res.write('{');
      started.resolve(res);
    });
    const runtime = await import('../../proxy-core/executors/types.js');
    const reader = vi.spyOn(runtime, 'getRuntimeResponseReader');
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const pending = refresh();
    const response = await started.promise;
    await vi.waitFor(() => expect(reader.mock.calls[0]?.[0].bodyUsed).toBe(true));
    const latest = await quota.recordOauthQuotaHeadersSnapshot({
      accountId: account.id,
      headers: { 'x-codex-secondary-window-minutes': '300', 'x-codex-secondary-used-percent': '38' },
    });
    await vi.advanceTimersByTimeAsync(10_000);
    response.end('}');
    expect(await pending).toMatchObject({
      status: 'error', lastError: expect.stringContaining('超时'), lastSyncAt: latest!.lastSyncAt,
      windows: { fiveHour: { used: 38 } },
    });
  });

  it('更换身份后丢弃迟到的用量响应', async () => {
    const started = Promise.withResolvers<ServerResponse>();
    const { refresh, account, saved } = await fixture((res) => started.resolve(res));
    const pending = refresh();
    const response = await started.promise;
    const { db, schema } = database;
    await db.update(schema.accounts).set({ identityRevision: 2, extraConfig: '{}' }).where(eq(schema.accounts.id, account.id)).run();
    response.end('{"rate_limit":{"primary_window":{"used_percent":1,"limit_window_seconds":18000}}}');
    await expect(pending).rejects.toThrow('账号身份已变更');
    expect((await saved())!.extraConfig).toBe('{}');
  });

  it('真实请求的 429 提示保留用量接口已读到的窗口及来源', async () => {
    const { account, refresh } = await fixture((res) => res.end(JSON.stringify({
      rate_limit: { primary_window: { used_percent: -1, limit_window_seconds: 18000 } },
    })));
    const latest = await refresh();
    expect(latest.windows.fiveHour).toMatchObject({ used: 0, remaining: 100 });
    const hint = await quota.recordOauthQuotaResetHint({
      accountId: account.id, statusCode: 429, errorText: '{"error":{"type":"usage_limit_reached","resets_at":1773800400}}',
    });
    expect(hint).toMatchObject({
      windows: latest.windows, source: 'official', lastLimitResetAt: '2026-03-18T02:20:00.000Z', lastSyncAt: latest.lastSyncAt,
    });
  });
});
