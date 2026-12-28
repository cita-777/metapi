import { dataDir, openTestDb } from '../test-fixtures/tempDb.js';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

// 加载真正的入口，保留注册顺序、管理鉴权、代理鉴权和静态资源回退。
// 只接管 listen 和静态文件目录，所有请求都用 inject 送入同一个实例。
let app: FastifyInstance;
vi.mock('fastify', async (importOriginal) => {
  const original = await importOriginal<typeof import('fastify')>();
  return {
    ...original,
    default: () => {
      app = original.default({ logger: false });
      vi.spyOn(app, 'listen').mockImplementation(async () => { await app.ready(); return ''; });
      return app;
    },
  };
});
vi.mock('@fastify/static', async (importOriginal) => {
  const { default: registerStatic } = await importOriginal<typeof import('@fastify/static')>();
  return { default: new Proxy(registerStatic, {
    apply(target, receiver, [instance, options, done]) {
      return Reflect.apply(target, receiver, [instance, { ...options, root: join(dataDir, 'web') }, done]);
    },
  }) };
});

const admin = { authorization: 'Bearer fixture-admin' };
const proxy = { authorization: 'Bearer sk-fixture-downstream' };
const callback = vi.fn();
const upstream = vi.fn();

beforeAll(async () => {
  vi.stubEnv('METAPI_RELEASE_VERSION', '2.1.0');
  vi.stubEnv('UPDATE_CENTER_RUNTIME_DIR', join(dataDir, 'runtime'));
  vi.stubGlobal('fetch', upstream);
  mkdirSync(join(dataDir, 'web'));
  writeFileSync(join(dataDir, 'web/index.html'), '<html>fixture SPA</html>');
  await openTestDb();
  const { config } = await import('../config.js');
  Object.assign(config, { authToken: 'fixture-admin', proxyToken: 'sk-fixture-downstream', adminIpAllowlist: [] });
  vi.spyOn(await import('./oauth/service.js'), 'handleOauthCallback').mockImplementation(callback);
  vi.spyOn(await import('./oauth/localCallbackServer.js'), 'startOAuthLoopbackCallbackServers').mockResolvedValue([]);
  vi.spyOn(await import('./checkinScheduler.js'), 'startScheduler').mockResolvedValue();
  const stopped = { enabled: false, intervalMs: 0 };
  vi.spyOn(await import('./siteAnnouncementPollingService.js'), 'startSiteAnnouncementPolling').mockReturnValue(stopped);
  vi.spyOn(await import('./modelAvailabilityProbeService.js'), 'startModelAvailabilityProbeScheduler').mockReturnValue(stopped);
  vi.spyOn(await import('./channelRecoveryProbeService.js'), 'startChannelRecoveryProbeScheduler').mockReturnValue(stopped);
  vi.spyOn(await import('./sub2apiRefreshScheduler.js'), 'startSub2ApiManagedRefreshScheduler').mockReturnValue(stopped);
  vi.spyOn(await import('./updateCenterPollingService.js'), 'startUpdateCenterPolling').mockReturnValue(stopped);
  vi.spyOn(await import('./adminSnapshotWarmService.js'), 'startAdminSnapshotWarmScheduler').mockReturnValue();
  vi.spyOn(await import('./usageAggregationService.js'), 'startUsageAggregationProjectorScheduler').mockReturnValue();
  vi.spyOn(await import('./proxyFileRetentionService.js'), 'startProxyFileRetentionService').mockReturnValue();
  vi.spyOn(console, 'log').mockImplementation(() => {});
  await import('../index.js');
});

afterAll(async () => {
  await app?.close();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe('专用协议与管理端边界', () => {
  it('桌面探针公开且响应独立，Runner 始终看到当前进程启动时的版本', async () => {
    const desktop = await app.inject('/api/desktop/health?probe=desktop');
    expect(desktop.statusCode).toBe(200);
    expect(desktop.json()).toEqual({ ok: true });
    vi.stubEnv('METAPI_RELEASE_VERSION', '2.2.0');
    const health = await app.inject('/healthz');
    expect(health.statusCode).toBe(200);
    expect(health.json()).toEqual({ status: 'ok', ready: true, version: '2.1.0' });
  });

  it('提供方回调无需管理凭据，成功和失败页均不泄露授权参数', async () => {
    const url = '/api/oauth/callback/codex?code=opaque-code&state=opaque-state';
    const success = await app.inject({ url, headers: { 'accept-language': 'en' } });
    expect(callback).toHaveBeenCalledWith(expect.objectContaining({ provider: 'codex', state: 'opaque-state', code: 'opaque-code' }));
    expect(success.headers['content-type']).toMatch(/^text\/html/);
    expect(success.body).toContain('OAuth authorization succeeded');
    callback.mockRejectedValueOnce(new Error('private-callback-error'));
    const failure = await app.inject(url);
    expect(failure.body).toContain('OAuth 授权失败');
    for (const response of [success, failure]) {
      expect(response.statusCode).toBe(200);
      expect(response.body).not.toMatch(/opaque-|private-callback-error|fixture SPA/);
    }
  });

  it.each(['/api/desktop/health/extra', '/api/oauth/providers', '/api/oauth/callbacks/codex', '/api/unmapped'])(
    '未登录访问 %s 仍受管理鉴权保护', async (url) => {
      const response = await app.inject(url);
      expect(response.statusCode).toBe(401);
      expect(response.headers['content-type']).toMatch(/^application\/json/);
    },
  );

  it('SPA 深链正常，未命中管理与下游路径的读写均返回 JSON 404', async () => {
    expect((await app.inject('/settings/deep/link')).body).toContain('fixture SPA');
    for (const url of ['/api', '/api/missing?view=management', '/%61pi/missing', '/v1/missing', '/v1beta/missing']) {
      for (const method of ['GET', 'POST'] as const) {
        const response = await app.inject({ url, method, headers: { ...admin, accept: 'text/html' } });
        expect(response.statusCode, url).toBe(404);
        expect(response.headers['content-type']).toMatch(/^application\/json/);
        expect(response.json()).toHaveProperty('error');
      }
    }
  });

  it('监控根路径及子资源只接受监控会话，上游只能收到已保存的 Cookie', async () => {
    for (const url of ['/monitor-proxy/ldoh', '/monitor-proxy/ldoh/', '/monitor-proxy/ldoh/api/status']) {
      expect((await app.inject({ url, headers: admin })).statusCode).toBe(401);
    }
    expect(upstream).not.toHaveBeenCalled();
    const headers = { ...admin, cookie: 'meta_monitor_auth=fixture-admin; private=local-only' };
    expect((await app.inject({ url: '/monitor-proxy/ldoh', headers })).statusCode).toBe(400);
    const { upsertSetting } = await import('../db/upsertSetting.js');
    await upsertSetting('monitor_ldoh_cookie', 'ld_auth_session=monitor-upstream');
    upstream.mockResolvedValueOnce(new Response('<img src="/logo.png">', {
      status: 302, headers: { location: '/next', 'content-type': 'text/html', 'set-cookie': 'private=upstream-only' },
    }));
    const response = await app.inject({ url: '/monitor-proxy/ldoh/api/status?limit=2', headers });
    expect(response.statusCode).toBe(302);
    expect(response.headers.location).toBe('/monitor-proxy/ldoh/next');
    expect(response.headers['set-cookie']).toBeUndefined();
    expect(response.body).toContain('src="/monitor-proxy/ldoh/logo.png"');
    const [target, init] = upstream.mock.calls[0];
    expect(target.pathname + target.search).toBe('/api/status?limit=2');
    expect(init.redirect).toBe('manual');
    expect(init.headers.cookie).toBe('ld_auth_session=monitor-upstream');
    expect(init.headers).not.toHaveProperty('authorization');
    expect(JSON.stringify(init)).not.toMatch(/fixture-admin|local-only/);
  });

  it('管理令牌和下游密钥不可混用，下游模型列表不需要管理会话', async () => {
    expect((await app.inject({ url: '/api/oauth/providers', headers: proxy })).statusCode).toBe(403);
    for (const url of ['/v1/chat/completions', '/v1/messages', '/v1/responses', '/v1beta/models/fixture:generateContent']) {
      const denied = await app.inject({ method: 'POST', url, headers: admin, payload: {} });
      expect(denied.statusCode, url).toBe(401);
      expect(denied.json()).toHaveProperty('error');
    }
    const models = await app.inject({ url: '/v1/models', headers: proxy });
    expect(models.statusCode).toBe(200);
    expect(models.json()).toMatchObject({ object: 'list', data: expect.any(Array) });
  });
});
