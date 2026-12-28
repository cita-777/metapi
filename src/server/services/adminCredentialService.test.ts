import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { sql } from 'drizzle-orm';
import { afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { config } from '../config.js';
import { resetRequestRateLimitStore } from '../middleware/requestRateLimit.js';

let database: Awaited<ReturnType<typeof migrateTestDb>>;
let auth: typeof import('./adminCredentialService.js');
let monitor: typeof import('./adminMonitorService.js');
const client = '127.0.0.1';
const command = { oldToken: 'fixture-old-token', newToken: 'fixture-new-token' };

beforeAll(async () => {
  database = await migrateTestDb();
  auth = await import('./adminCredentialService.js');
  monitor = await import('./adminMonitorService.js');
});
beforeEach(async () => {
  resetRequestRateLimitStore();
  withConfig({ authToken: command.oldToken });
  await database.db.delete(database.schema.settings).run();
  await database.db.delete(database.schema.events).run();
});
afterEach(() => vi.useRealTimers());

it('共享旧入口的限频窗口，连无效参数也计数，旧值错误不改会话', async () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  const session = auth.adminSessionSignal();
  const { authRoutes } = await import('../routes/api/auth.js');
  const app = await createRouteApp(authRoutes);
  const bad = { ...command, oldToken: 'wrong' };
  const response = await app.inject({ method: 'POST', url: '/api/settings/auth/change', payload: bad });
  expect(response.statusCode).toBe(403);
  await expect(auth.rotateAdminCredential({ ...command, extra: true }, client)).rejects.toMatchObject({ statusCode: 400 });
  await expect(auth.rotateAdminCredential(bad, client)).rejects.toMatchObject({ code: 'OLD_TOKEN_MISMATCH', statusCode: 403 });
  await expect(auth.rotateAdminCredential(command, client)).rejects.toMatchObject({ statusCode: 429, retryAfterSec: 60 });
  expect(session.aborted).toBe(false);
  expect(config.authToken).toBe(command.oldToken);
  vi.advanceTimersByTime(60_000);
  await expect(auth.rotateAdminCredential(command, client)).resolves.toEqual({ success: true, session: 'refresh' });
});

it('并发轮换只提交一次。提交后中止旧订阅，管理鉴权只接受新凭据', async () => {
  const { db, schema } = database;
  await db.insert(schema.settings).values({ key: 'auth_token', value: JSON.stringify(command.oldToken) }).run();
  const { authMiddleware } = await import('../middleware/auth.js');
  const app = await createRouteApp(async (instance) => {
    instance.addHook('onRequest', authMiddleware);
    instance.get('/', async () => auth.readAdminCredential());
  });
  const session = auth.adminSessionSignal();
  const changes = await Promise.allSettled([
    auth.rotateAdminCredential(command, client),
    auth.rotateAdminCredential({ ...command, newToken: 'another-new-token' }, client),
  ]);
  expect(changes).toMatchObject([{ status: 'fulfilled' }, { status: 'rejected', reason: { statusCode: 403 } }]);
  expect(session.aborted).toBe(true);
  expect(auth.adminSessionSignal().aborted).toBe(false);
  expect((await db.select().from(schema.settings).get())?.value).toBe(JSON.stringify(command.newToken));
  const events = await db.select().from(schema.events).all();
  expect(events).toHaveLength(1);
  const read = (token: string) => app.inject({ url: '/', headers: { authorization: 'Bearer ' + token } });
  expect((await read(command.oldToken)).statusCode).toBe(403);
  const updated = await read(command.newToken);
  expect(updated.statusCode).toBe(200);
  expect(updated.json().masked).toContain('****');
  expect(JSON.stringify([events, changes, updated.json()])).not.toMatch(/fixture-(old|new)-token/);
});

it('写库失败时屏蔽驱动错误并保留会话，事件失败不撤销已提交的凭据', async () => {
  const { db } = database;
  const session = auth.adminSessionSignal();
  await db.run(sql`CREATE TRIGGER fail_token BEFORE INSERT ON settings BEGIN SELECT RAISE(ABORT, 'fixture-new-token'); END`);
  try {
    await expect(auth.rotateAdminCredential(command, client)).rejects.toMatchObject({
      statusCode: 500, message: expect.not.stringContaining('fixture-new-token'),
    });
    expect(config.authToken).toBe(command.oldToken);
    expect(session.aborted).toBe(false);
  } finally {
    await db.run(sql`DROP TRIGGER fail_token`);
  }
  await db.run(sql`CREATE TRIGGER fail_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'event'); END`);
  try {
    await expect(auth.rotateAdminCredential(command, client)).resolves.toHaveProperty('session', 'refresh');
    expect(config.authToken).toBe(command.newToken);
  } finally {
    await db.run(sql`DROP TRIGGER fail_event`);
  }
});

it('监控配置只保存会话键，回读脱敏，必须显式清除', async () => {
  const raw = 'monitor-private-value';
  const saved = await monitor.saveMonitorSettings({ ldohCookie: 'ld_auth_session=' + raw + '; Path=/' }, client);
  expect(saved.ldohCookieConfigured).toBe(true);
  expect(JSON.stringify(saved)).not.toContain(raw);
  await expect(monitor.saveMonitorSettings({}, client)).rejects.toMatchObject({ statusCode: 400 });
  await expect(monitor.saveMonitorSettings({ ldohCookie: raw + '; extra=1' }, client)).rejects.toMatchObject({ statusCode: 400 });
  expect(await monitor.readMonitorSettings(client)).toEqual(saved);
  expect(await monitor.saveMonitorSettings({ ldohCookie: null }, client)).toMatchObject({ ldohCookieConfigured: false });
});

it('监控授权仅写 HttpOnly 响应头并保留限频', () => {
  const setCookie = vi.fn();
  for (let i = 0; i < 10; i++) {
    const result = monitor.issueMonitorSession({}, client, setCookie);
    expect(JSON.stringify(result)).not.toContain(command.oldToken);
  }
  expect(setCookie).toHaveBeenCalledWith(expect.stringContaining('HttpOnly; SameSite=Lax; Max-Age=7200'));
  expect(() => monitor.issueMonitorSession({}, client, setCookie)).toThrow(expect.objectContaining({ statusCode: 429 }));
  expect(setCookie).toHaveBeenCalledTimes(10);
});
