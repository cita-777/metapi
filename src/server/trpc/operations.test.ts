import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { resetRequestRateLimitStore } from '../middleware/requestRateLimit.js';
import { createAdminAuthHook } from '../middleware/apiPath.js';
import { isPublicApiRoute } from '../desktop.js';
import { spaFallback } from '../middleware/spaFallback.js';
import { config } from '../config.js';

let app: FastifyInstance;
const token = 'example-session-original';
const replacement = 'example-session-updated';
const headers = { authorization: 'Bearer ' + token };

function call(name: string, payload?: object, auth = headers) {
  return app.inject({ url: '/api/trpc/' + name, headers: auth, method: payload ? 'POST' : 'GET', payload });
}

beforeAll(async () => {
  await migrateTestDb();
  const { registerAdminRpc } = await import('./index.js');
  const { authMiddleware } = await import('../middleware/auth.js');
  app = await createRouteApp();
  app.addHook('onRequest', createAdminAuthHook(authMiddleware, isPublicApiRoute));
  await app.register(registerAdminRpc);
  app.setNotFoundHandler(spaFallback);
});
beforeEach(() => {
  vi.restoreAllMocks();
  config.authToken = token;
  resetRequestRateLimitStore();
});
afterAll(async () => app?.close());

describe('运维过程', () => {
  it('沿用管理员身份，旧值错误、输入错误都计入同一限频窗口', async () => {
    expect((await app.inject('/api/trpc/credentials.info')).statusCode).toBe(401);
    expect((await call('credentials.info')).body).not.toContain(token);
    const input = { oldToken: 'example-mismatch', newToken: replacement };
    const mismatch = await call('credentials.rotate', input);
    expect(mismatch.statusCode).toBe(403);
    expect(mismatch.json().error.data.reason).toBe('OLD_TOKEN_MISMATCH');
    for (const invalid of [{ ...input, extra: 'example-private' }, { ...input, newToken: 'a' }]) {
      const response = await call('credentials.rotate', invalid);
      expect(response.statusCode).toBe(400);
      expect(response.body).not.toMatch(/example-|stack/);
    }
    const limited = await call('credentials.rotate', { oldToken: token, newToken: replacement });
    expect(limited.statusCode).toBe(429);
    expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
    expect(config.authToken).toBe(token);
  });

  it('轮换后立即关闭旧会话，只允许用新令牌重新读取', async () => {
    const { adminSessionSignal } = await import('../services/adminCredentialService.js');
    const previous = adminSessionSignal();
    const rotated = await call('credentials.rotate', { oldToken: token, newToken: replacement });
    expect(rotated.json()).toEqual({ result: { data: { success: true, session: 'refresh' } } });
    expect(previous.aborted).toBe(true);
    expect((await call('credentials.info')).statusCode).toBe(403);
    const updated = await call('credentials.info', undefined, { authorization: 'Bearer ' + replacement });
    expect(updated.statusCode).toBe(200);
    expect(updated.json().result.data.masked).toContain('****');
    expect(updated.body).not.toContain(replacement);
  });

  it('写设置只返回提交与应用结果，读取时没有额外投影和明文密钥', async () => {
    const patch = { workspaceName: '运维测试', smtpPass: 'example-password' };
    const saved = await call('settings.save', patch);
    expect(saved.json().result.data).toMatchObject({
      success: true, application: { state: 'applied' }, persistedFields: expect.arrayContaining(['workspaceName', 'smtpPass']),
    });
    expect(saved.body).not.toMatch(/example-password|persistedValues|effectiveValues/);
    const read = await call('settings.read');
    expect(read.statusCode).toBe(200);
    expect(read.json().result.data.workspaceName).toBe('运维测试');
    expect(read.body).not.toMatch(/example-password|persistedValues|effectiveValues/);
    expect((await call('settings.workspace')).json().result.data).toEqual({ workspaceName: '运维测试' });
    expect((await call('settings.save', { ...patch, view: 'management' })).statusCode).toBe(400);
    expect((await call('settings.applyPending', {})).json().result.data.success).toBe(true);
  });

  it('维护操作必须确认，拒绝缺省和未知字段', async () => {
    for (const action of ['factory-reset', 'clear-usage', 'clear-cache']) {
      expect((await call('settings.maintain', { action })).statusCode).toBe(400);
      expect((await call('settings.maintain', { action, confirmed: true, extra: true })).statusCode).toBe(400);
    }
  });

  it('只在监控专用 Cookie 设置会话，不在正文返回凭据', async () => {
    const result = await call('monitor.session', {});
    expect(result.statusCode).toBe(200);
    expect(result.headers['set-cookie']).toContain('Path=/monitor-proxy/ldoh; HttpOnly; SameSite=Lax');
    expect(result.json().result.data.expiresAt).toEqual(expect.any(String));
    expect(result.body).not.toContain(token);
    const cookie = 'example-ldoh-cookie';
    const written = await call('monitor.save', { ldohCookie: cookie });
    expect(written.body).not.toContain(cookie);
    expect(written.json().result.data.ldohCookieConfigured).toBe(true);
    expect((await call('monitor.settings')).json()).toEqual(written.json());
    expect((await call('monitor.save', { ldohCookie: null })).json().result.data.ldohCookieConfigured).toBe(false);
  });
});
