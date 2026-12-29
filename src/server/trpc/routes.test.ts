import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { isPublicApiRoute } from '../desktop.js';
import { createAdminAuthHook } from '../middleware/apiPath.js';
import { spaFallback } from '../middleware/spaFallback.js';
import { resetRequestRateLimitStore } from '../middleware/requestRateLimit.js';

describe('管理端路由默认预设', () => {
  let app: FastifyInstance;
  const headers = { authorization: 'Bearer test-admin' };
  const url = '/api/trpc/routes.defaults';

  beforeAll(async () => {
    await migrateTestDb();
    const { config } = await import('../config.js');
    config.authToken = 'test-admin';
    const { authMiddleware } = await import('../middleware/auth.js');
    const { registerAdminRpc } = await import('./index.js');
    app = await createRouteApp();
    app.addHook('onRequest', createAdminAuthHook(authMiddleware, isPublicApiRoute));
    await app.register(registerAdminRpc);
    app.setNotFoundHandler(spaFallback);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetRequestRateLimitStore();
  });

  it.each(['cost', 'stable', 'balanced'])('按当前设置读取 %s', async (preset) => {
    const { upsertSetting } = await import('../db/upsertSetting.js');
    await upsertSetting('default_route_preset', preset);
    const response = await app.inject({ url, headers });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ result: { data: { preset } } });
  });

  it('未配置或留空时才使用 balanced，拒绝数据库中的无效预设', async () => {
    const { db, schema } = await import('../db/index.js');
    const { upsertSetting } = await import('../db/upsertSetting.js');
    const key = 'default_route_preset';
    await db.delete(schema.settings).where(eq(schema.settings.key, key)).run();
    for (const value of [undefined, null, '', '  ']) {
      if (value !== undefined) await upsertSetting(key, value);
      const response = await app.inject({ url, headers });
      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual({ result: { data: { preset: 'balanced' } } });
    }
    for (const value of ['invalid', false, 0]) {
      await upsertSetting(key, value);
      const response = await app.inject({ url, headers });
      expect(response.statusCode).toBe(500);
      expect(response.json().error.data).toEqual({ code: 'INTERNAL_SERVER_ERROR', httpStatus: 500 });
      expect(response.body).not.toMatch(/invalid|balanced|stack/);
    }
  });

  it('沿用管理鉴权的 401、403 和失败限频', async () => {
    expect((await app.inject({ url })).statusCode).toBe(401);
    for (let i = 0; i < 60; i++) {
      const result = await app.inject({ url, headers: { authorization: 'Bearer expired' } });
      expect(result.statusCode).toBe(403);
    }
    const limited = await app.inject({ url, headers });
    expect(limited.statusCode).toBe(429);
    expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
  });

  it.each([
    ...['/defaults', '/routing-defaults', '/match-models', '/lite', '/summary', '/1/channels', '', '/decision']
      .map(path => ['GET', '/api/routes' + path] as const),
    ...['/preview', '/1/copy', '/1/cooldown/clear', '/1/channels/batch', '/decision/batch',
      '/decision/by-route/batch', '/decision/route-wide/batch', '/decision/refresh', '', '/batch',
      '/1/channels', '/rebuild'].map(path => ['POST', '/api/routes' + path] as const),
    ['PUT', '/api/routes/1'], ['DELETE', '/api/routes/1'], ['PUT', '/api/channels/batch'],
    ['PUT', '/api/channels/1'], ['DELETE', '/api/channels/1'],
  ] as const)('旧地址 %s %s 不返回 SPA', async (method, path) => {
    const response = await app.inject({ method, url: path, headers });
    expect(response.statusCode).toBe(404);
    expect(response.headers['content-type']).toContain('application/json');
    expect(response.json()).toEqual({ error: '接口不存在' });
  });

  it('拒绝多余输入，错误细项不回显原文', async () => {
    const response = await app.inject({ url, headers, query: { input: JSON.stringify({ secret: 'sentinel' }) } });
    expect(response.statusCode).toBe(400);
    expect(response.json().error).toMatchObject({
      message: '请求参数无效（HTTP 400）',
      data: { code: 'BAD_REQUEST', httpStatus: 400, details: ['invalid_type'] },
    });
    expect(response.body).not.toMatch(/sentinel|stack|secret/);
  });

  it('拒绝服务返回的无效预设，错误不暴露异常和凭据', async () => {
    const service = await import('../services/routeRoutingPreset.js');
    const read = vi.spyOn(service, 'readRouteDefaults');
    read.mockResolvedValueOnce({ preset: 'invalid' } as never).mockRejectedValueOnce(new Error('sentinel'));
    for (let i = 0; i < 2; i++) {
      const response = await app.inject({ url, headers });
      expect(response.statusCode).toBe(500);
      expect(response.json().error).toMatchObject({
        message: '服务器内部错误（HTTP 500），请稍后重试',
        data: { code: 'INTERNAL_SERVER_ERROR', httpStatus: 500 },
      });
      expect(response.body).not.toMatch(/invalid|sentinel|stack/);
    }
  });
});
