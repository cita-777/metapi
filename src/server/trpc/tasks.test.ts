import { createServer, request as forward, type ServerResponse } from 'node:http';
import { once } from 'node:events';
import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { afterEach, beforeAll, expect, it, vi } from 'vitest';
import { isPublicApiRoute } from '../desktop.js';
import { createAdminAuthHook } from '../middleware/apiPath.js';
import { responseCompressionHook } from '../middleware/responseCompression.js';
import { spaFallback } from '../middleware/spaFallback.js';
import { backgroundTaskEventSchema, type BackgroundTaskEvent } from '../../shared/backgroundTaskEvents.js';

vi.mock('../services/notifyService.js', () => ({ sendNotification: vi.fn() }));

const headers = { authorization: 'Bearer fixture-admin', accept: 'text/event-stream', 'accept-encoding': 'br, gzip' };
const path = (taskId: string, cursor = {}) =>
  '/api/trpc/tasks.watch?input=' + encodeURIComponent(JSON.stringify({ taskId, ...cursor }));
let tasks: typeof import('../services/backgroundTaskService.js');

beforeAll(async () => {
  await migrateTestDb();
  tasks = await import('../services/backgroundTaskService.js');
});

async function server() {
  const { config } = await import('../config.js');
  config.authToken = 'fixture-admin';
  const { authMiddleware } = await import('../middleware/auth.js');
  const { registerAdminRpc } = await import('./index.js');
  const app = await createRouteApp();
  app.addHook('onSend', responseCompressionHook);
  app.addHook('onRequest', createAdminAuthHook(authMiddleware, isPublicApiRoute));
  await app.register(registerAdminRpc);
  await app.register((await import('../routes/health.js')).healthRoute);
  app.setNotFoundHandler(spaFallback);
  return app;
}

afterEach(() => {
  tasks.__resetBackgroundTasksForTests();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it('拒绝未授权或无效的订阅，三个旧入口都不再提供数据', async () => {
  const app = await server();
  const url = path('missing');
  expect((await app.inject({ url })).statusCode).toBe(401);
  expect((await app.inject({ url, headers: { authorization: 'Bearer denied' } })).statusCode).toBe(403);
  for (const legacy of ['/api/tasks', '/api/tasks/missing', '/api/update-center/tasks/missing/stream']) {
    expect((await app.inject({ url: legacy, headers })).statusCode).toBe(404);
  }
  const invalid = await app.inject({ url: path('missing', { sinceRevision: -1, secret: 'sentinel' }), headers });
  expect(invalid.body).toContain('BAD_REQUEST');
  expect(invalid.body).not.toMatch(/sentinel|secret|stack/);
  const missing = await app.inject({ url, headers });
  expect(missing.body).toContain('{"type":"not_found","taskId":"missing"}');
  expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(0);
});

it('晚订阅按两个游标独立补齐日志，压缩钩子不会缓冲事件', async () => {
  const app = await server();
  const gate = Promise.withResolvers<void>();
  const { task } = tasks.startBackgroundTask({ title: 'test', type: 'test', dedupeKey: 'internal' }, () => gate.promise);
  for (let i = 1; i <= 204; i++) tasks.appendBackgroundTaskLog(task.id, 'log ' + i);
  tasks.appendBackgroundTaskLog(task.id, 'Authorization: Bearer credential-sentinel');
  gate.resolve();
  const terminal = await tasks.waitForBackgroundTaskCompletion(task.id);
  for (const sinceLogSeq of [2, 204, 205]) {
    const response = await app.inject({ url: path(task.id, { sinceRevision: terminal!.revision, sinceLogSeq }), headers });
    expect(response.headers['content-type']).toContain('text/event-stream');
    expect(response.headers['content-encoding']).toBeUndefined();
    expect(response.headers['x-accel-buffering']).toBe('no');
    expect(response.headers['cache-control']).toContain('no-transform');
    expect(response.body).not.toMatch(/dedupeKey|expiresAtMs|credential-sentinel/);
    if (sinceLogSeq < 205) expect(response.body).toContain('敏感内容已隐藏');
    const events = response.body.split('\n').filter(line => line.startsWith('data: {"type"'))
      .map(line => backgroundTaskEventSchema.parse(JSON.parse(line.slice(6))));
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ type: 'snapshot', snapshot: { status: 'succeeded' }, logGap: sinceLogSeq < 5 });
    if (events[0].type === 'snapshot') expect(events[0].logs).toHaveLength(Math.min(200, 205 - sinceLogSeq));
  }
  expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(0);
});

it('读端暂停时合并进度，恢复后窗口截断和最后一个终态均只送一次', async () => {
  const { appRouter } = await import('./router.js');
  const caller = appRouter.createCaller({
    sites: (await import('./index.js')).siteServices,
    accounts: (await import('./accountServices.js')).accountServices,
    get accountTokens(): never { throw new Error('任务观察不访问账号令牌'); },
    get downstreamKeys(): never { throw new Error('任务观察不访问下游密钥'); },
    get checkin(): never { throw new Error('unexpected check-in'); },
    get oauth(): never { throw new Error('unexpected OAuth call'); },
    get operations(): never { throw new Error('任务观察不执行运维操作'); },
    get playground(): never { throw new Error('任务观察不访问测试台'); },
    requestId: 'test', clientIp: '127.0.0.1',
    routes: (await import('./routeHandlers.js')).routeHandlers,
    get data(): never { throw new Error('订阅测试不应读取管理数据'); },
    readRouteDefaults: async () => ({ preset: 'balanced' }),
    canObserveTasks: () => true,
    subscribeToBackgroundTask: tasks.subscribeToBackgroundTask,
  });
  const gate = Promise.withResolvers<void>();
  const { task } = tasks.startBackgroundTask({ title: 'test', type: 'test' }, () => gate.promise);
  const stream = await caller.tasks.watch({ taskId: task.id });
  const reader = stream[Symbol.asyncIterator]();
  expect((await reader.next()).value).toMatchObject({ snapshot: { status: 'running' } });
  for (let i = 1; i <= 205; i++) tasks.appendBackgroundTaskLog(task.id, 'log ' + i);
  gate.resolve();
  await tasks.waitForBackgroundTaskCompletion(task.id);

  const events: BackgroundTaskEvent[] = [];
  for await (const event of stream) events.push(event);
  expect(events.length).toBeLessThanOrEqual(3);
  expect(events.filter(event => event.type === 'snapshot' && event.logGap)).toHaveLength(1);
  expect(events.filter(event => event.type === 'snapshot' && event.snapshot.status === 'succeeded')).toHaveLength(1);
  expect(events.at(-1)).toMatchObject({ snapshot: { status: 'succeeded', lastLogSeq: 205 } });
  expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(0);
});

it('通过遵守缓冲头的回环代理，网页在任务结束前就能读到进度和日志', async () => {
  const app = await server();
  const origin = await app.listen({ port: 0, host: '127.0.0.1' });
  const gate = Promise.withResolvers<void>();
  const run = vi.fn(() => gate.promise);
  const { task } = tasks.startBackgroundTask({ type: 'test', title: 'test' }, run);
  const requests: string[] = [];
  const proxy = createServer((req, res) => {
    requests.push(req.method + ' ' + req.url?.split('?')[0]);
    const upstream = forward(origin + req.url, { headers: req.headers }, response => {
      res.writeHead(response.statusCode!, response.headers);
      const buffered: Buffer[] = [];
      response.on('data', (chunk: Buffer) => {
        if (response.headers['x-accel-buffering'] !== 'no') buffered.push(chunk);
        else for (const byte of chunk) res.write(Buffer.of(byte));
      });
      response.on('end', () => res.end(Buffer.concat(buffered)));
    });
    res.on('close', () => upstream.destroy());
    upstream.end();
  });
  proxy.listen(0, '127.0.0.1');
  await once(proxy, 'listening');
  const address = proxy.address();
  if (!address || typeof address === 'string') throw new Error('missing address');
  const values = new Map<string, string>();
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value),
    removeItem: (key: string) => values.delete(key),
  });
  const fetchLocal = globalThis.fetch;
  vi.stubGlobal('fetch', (url: string, init: RequestInit) => fetchLocal('http://127.0.0.1:' + address.port + url, init));
  const { api } = await import('../../web/api.js');
  const { persistAuthSession } = await import('../../web/authSession.js');
  persistAuthSession(undefined, 'fixture-admin');
  const progress = Promise.withResolvers<void>();
  const log = Promise.withResolvers<string>();
  const controller = new AbortController();
  try {
    const completion = api.watchTask(task.id, {
      signal: controller.signal,
      onSnapshot: snapshot => { if (snapshot.status === 'running') progress.resolve(); },
      onLogs: logs => log.resolve(logs[0].message),
    });
    await progress.promise;
    tasks.appendBackgroundTaskLog(task.id, '下载中');
    expect(await log.promise).toBe('下载中');
    expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(1);
    gate.resolve();
    await expect(completion).resolves.toMatchObject({ id: task.id, status: 'succeeded' });
    expect(requests).toEqual(['GET /api/trpc/tasks.watch']);
    expect(run).toHaveBeenCalledOnce();
    await vi.waitFor(() => expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(0));
  } finally {
    gate.resolve();
    controller.abort();
    proxy.close();
    proxy.closeAllConnections();
    await app.close();
  }
});

it.each(['disconnect', 'revoke', 'shutdown'])('清理外部订阅，内部等待仍可取得真实终态（%s）', async reason => {
  const app = await server();
  const origin = await app.listen({ port: 0, host: '127.0.0.1' });
  const gate = Promise.withResolvers<void>();
  const { task } = tasks.startBackgroundTask({ type: 'test', title: 'test' }, () => gate.promise);
  const response = await fetch(origin + path(task.id), { headers });
  await vi.waitFor(() => expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(1));
  const waiting = tasks.waitForBackgroundTaskCompletion(task.id, { timeoutMs: 60_000 });
  expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(2);
  if (reason === 'disconnect') {
    await response.body!.cancel();
  } else if (reason === 'revoke') {
    const { config } = await import('../config.js');
    config.authToken = 'changed';
    tasks.appendBackgroundTaskLog(task.id, 'must-not-arrive');
    const body = await response.text();
    expect(body).not.toContain('must-not-arrive');
    expect(body).toContain('FORBIDDEN');
  } else {
    const body = response.text().catch(() => '');
    await app.close();
    expect(await body).not.toContain('succeeded');
  }
  await vi.waitFor(() => expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(1));
  gate.resolve();
  await expect(waiting).resolves.toMatchObject({ id: task.id, status: 'succeeded' });
  expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(0);
});

it('关闭写阻塞的实例时，另一实例的订阅和内部等待仍能收到同一任务的终态', async () => {
  const first = await server();
  const other = await server();
  const gate = Promise.withResolvers<void>();
  const { task } = tasks.startBackgroundTask({ type: 'test', title: 'test' }, () => gate.promise);
  const url = path(task.id);
  const a = await first.listen({ port: 0, host: '127.0.0.1' });
  const b = await other.listen({ port: 0, host: '127.0.0.1' });
  const outgoing = once(first.server, 'request');
  const slow = await fetch(a + url, { headers });
  const response: ServerResponse = (await outgoing)[1];
  const fast = await fetch(b + url, { headers });
  const waiting = tasks.waitForBackgroundTaskCompletion(task.id);
  const closed = slow.text().catch(() => '');
  try {
    await vi.waitFor(() => expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(3));
    response.cork();
    tasks.appendBackgroundTaskLog(task.id, 'x'.repeat(response.writableHighWaterMark + 1));
    await vi.waitFor(() => expect(response.writableNeedDrain).toBe(true));
    await first.close();
    expect(await closed).not.toContain('succeeded');
    await vi.waitFor(() => expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(2));
    gate.resolve();
    await expect(waiting).resolves.toMatchObject({ id: task.id, status: 'succeeded' });
    expect(await fast.text()).toContain('"status":"succeeded"');
    expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(0);
  } finally {
    gate.resolve();
    await other.close();
  }
});

it('OAuth 回环订阅要求管理鉴权，断开立即释放，晚订阅只补发不含凭据的终态', async () => {
  const app = await server();
  const store = await import('../services/oauth/sessionStore.js');
  const session = store.createOauthSession({ provider: 'codex', redirectUri: 'http://localhost/callback' });
  const url = '/api/trpc/oauth.watch?input=' + encodeURIComponent(JSON.stringify({ sessionId: session.sessionId }));
  const controller = new AbortController();
  try {
    expect((await app.inject({ url })).statusCode).toBe(401);
    expect((await app.inject({ url, headers: { authorization: 'Bearer denied' } })).statusCode).toBe(403);
    const address = await app.listen({ host: '127.0.0.1', port: 0 });
    const response = await fetch(address + url, { headers, signal: controller.signal });
    expect(response.headers.get('content-type')).toContain('text/event-stream');
    expect(response.headers.get('x-accel-buffering')).toBe('no');
    const reader = response.body!.getReader();
    let text = '';
    while (!text.includes('"pending"')) {
      const chunk = await reader.read();
      if (chunk.done) break;
      text += new TextDecoder().decode(chunk.value);
    }
    expect(text).toContain('"pending"');
    expect(text).not.toContain(session.state);
    expect(text).not.toContain(session.codeVerifier);
    controller.abort();
    await vi.waitFor(() => expect(store.getOauthSessionStats()).toMatchObject({ listeners: 0, timers: 0 }));
    store.markOauthSessionError(session.state, 'private-upstream-body');
    const result = await app.inject({ url, headers });
    expect(result.body).toContain('"code":"authorization_failed"');
    expect(result.body).not.toContain(session.state);
    expect(result.body).not.toMatch(/private-upstream|codeVerifier|authorizationUrl/);
    expect(store.getOauthSessionStats()).toMatchObject({ listeners: 0, timers: 0 });
  } finally {
    controller.abort();
    store.shutdownOauthSessions();
    await app.close();
  }
});
