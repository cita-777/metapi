import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { sql } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { isPublicApiRoute } from '../desktop.js';
import { createAdminAuthHook } from '../middleware/apiPath.js';
import { responseCompressionHook } from '../middleware/responseCompression.js';
import { spaFallback } from '../middleware/spaFallback.js';
import { backgroundTaskEventSchema } from '../../shared/backgroundTaskEvents.js';

vi.mock('../services/notifyService.js', () => ({ sendNotification: async () => ({ failed: 0 }) }));
vi.mock('../services/upstreamEndpointDerivation.js', () => ({ resolveUpstreamEndpointCandidates: async () => ['chat'] }));

const headers = { authorization: 'Bearer probe-admin' };
const url = '/api/trpc/models.probe';
const cancelUrl = '/api/trpc/models.cancelProbe';
let tasks: typeof import('../services/backgroundTaskService.js');
let probes: typeof import('../services/modelAvailabilityProbeService.js');
let runtime: typeof import('../services/runtimeModelProbe.js');
let routes: typeof import('../services/routeRefreshWorkflow.js');
let app: FastifyInstance;
let origin: string;
let upstream: string;
let database: Awaited<ReturnType<typeof migrateTestDb>>;
const handleModel = vi.fn(async (_model: string) => ({ choices: [{ message: { content: 'OK' } }] }));

beforeAll(async () => {
  database = await migrateTestDb();
  routes = await import('../services/routeRefreshWorkflow.js');
  runtime = await import('../services/runtimeModelProbe.js');
  probes = await import('../services/modelAvailabilityProbeService.js');
  tasks = await import('../services/backgroundTaskService.js');
  const { authMiddleware } = await import('../middleware/auth.js');
  const { registerAdminRpc } = await import('./index.js');
  const { registerModelProbeCommands } = await import('./models.js');
  registerModelProbeCommands(probes);
  app = await createRouteApp();
  app.addHook('onRequest', createAdminAuthHook(authMiddleware, isPublicApiRoute));
  app.addHook('onSend', responseCompressionHook);
  await app.register(registerAdminRpc);
  await app.register((await import('../routes/api/stats.js')).statsRoutes);
  app.setNotFoundHandler(spaFallback);
  origin = await app.listen({ host: '127.0.0.1', port: 0 });

  const fake = await createRouteApp();
  fake.post<{ Body: { model: string } }>('/v1/chat/completions', req => handleModel(req.body.model));
  upstream = await fake.listen({ host: '127.0.0.1', port: 0 });
});

beforeEach(async () => {
  withConfig({ authToken: 'probe-admin', modelAvailabilityProbeConcurrency: 1 });
  vi.spyOn(routes, 'rebuildRoutesOnly').mockResolvedValue({
    models: 0, createdRoutes: 0, removedRoutes: 0, createdChannels: 0, removedChannels: 0,
    rebuiltPatternRoutes: 0, patternRouteCreatedChannels: 0, patternRouteRemovedChannels: 0,
  });
  const { db, schema } = database;
  await db.delete(schema.modelAvailability).run();
  await db.delete(schema.accounts).run();
  await db.delete(schema.sites).run();
  handleModel.mockClear();
  probes.__resetModelAvailabilityProbeExecutionStateForTests();
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  tasks.__resetBackgroundTasksForTests();
});

async function seed(models: string[], status = 'active'): Promise<number> {
  const { db, schema } = database;
  const site = await db.select().from(schema.sites).get()
    ?? await db.insert(schema.sites).values({ name: 'probe', url: upstream, platform: 'openai' }).returning().get();
  const account = await db.insert(schema.accounts).values({
    siteId: site.id, status, accessToken: '', apiToken: 'private-credential',
  }).returning().get();
  await db.insert(schema.modelAvailability).values(models.map(modelName => ({
    modelName, accountId: account.id, available: false, checkedAt: null,
  }))).run();
  return account.id;
}

async function submit(payload: { accountId?: number }) {
  const response = await fetch(origin + url, {
    method: 'POST', headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify(payload),
  });
  expect(response.status).toBe(200);
  const body = await response.json();
  expect(body).toEqual({ result: { data: { taskId: expect.any(String), reused: expect.any(Boolean) } } });
  return body.result.data as { taskId: string; reused: boolean };
}

async function receipt(taskId: string) {
  const response = await app.inject({
    url: '/api/trpc/tasks.watch', query: { input: JSON.stringify({ taskId }) }, headers: { ...headers, accept: 'text/event-stream' },
  });
  expect(response.headers['content-type']).toContain('text/event-stream');
  expect(response.body).not.toMatch(/private-|stack|dedupeKey|expiresAtMs/);
  const terminal = response.body.split('\n').filter(line => line.startsWith('data: {"type"'))
    .map(line => backgroundTaskEventSchema.parse(JSON.parse(line.slice(6))))
    .filter(event => event.type === 'snapshot' && event.snapshot.status !== 'running');
  expect(terminal).toHaveLength(1);
  expect(terminal[0]).toMatchObject({ snapshot: { id: taskId, type: 'model-probe' } });
  if (terminal[0].type !== 'snapshot') throw new Error('缺少任务回执');
  return terminal[0].snapshot;
}

it('仅允许管理身份提交和取消，无旧路径、等待开关或宽松的全量回退', async () => {
  for (const path of [url, cancelUrl]) {
    expect((await app.inject({ method: 'POST', url: path, payload: {} })).statusCode).toBe(401);
    expect((await app.inject({ method: 'POST', url: path, headers: { authorization: 'Bearer denied' }, payload: {} })).statusCode).toBe(403);
    expect((await app.inject({ url: path, headers })).statusCode).toBe(405);
  }
  const old = await app.inject({ method: 'POST', url: '/api/models/probe', headers, payload: { accountId: 7, wait: true } });
  expect(old.statusCode).toBe(404);
  expect(old.json()).toEqual({ error: '接口不存在' });
  for (const input of [null, [], 'oops', { wait: false }, { wait: true, accountId: 1 }, { 'private-field': 1 },
    ...[null, '', '7', '1e2', true, [], 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1].map(accountId => ({ accountId }))]) {
    const response = await app.inject({
      method: 'POST', url, headers: { ...headers, 'content-type': 'application/json' }, payload: JSON.stringify(input),
    });
    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(response.body).not.toMatch(/private-|stack/);
  }
  expect((await app.inject({ method: 'POST', url: cancelUrl, headers, payload: { taskId: 'invalid' } })).statusCode).toBe(400);
  expect(tasks.listBackgroundTasks()).toEqual([]);
});

it('提交异常或错误的任务引用都不给出成功回执，不披露内部内容或重放命令', async () => {
  const submitProbe = vi.spyOn(probes, 'queueModelAvailabilityProbeTask')
    .mockImplementationOnce(() => { throw new Error('private-detail'); })
    .mockReturnValueOnce({ taskId: 'private-id', reused: false })
    .mockReturnValueOnce({ taskId: crypto.randomUUID(), reused: false, token: 'private-token' } as never);
  for (let i = 0; i < 3; i++) {
    const response = await app.inject({ method: 'POST', url, headers, payload: {} });
    expect(response.statusCode).toBe(500);
    expect(response.body).not.toMatch(/private-|stack/);
  }
  expect(submitProbe).toHaveBeenCalledTimes(3);
});

it('关闭后提交明确返回 503，不重开调度或丢失旧任务状态', async () => {
  const { taskId } = await submit({});
  const result = await receipt(taskId);
  await probes.shutdownModelAvailabilityProbeService();
  const response = await app.inject({ method: 'POST', url, headers, payload: {} });
  expect(response.statusCode).toBe(503);
  expect(response.json().error.data).toEqual({ code: 'SERVICE_UNAVAILABLE', httpStatus: 503 });
  expect(tasks.listBackgroundTasks()).toHaveLength(1);
  expect(await receipt(taskId)).toEqual(result);
});

it('已写入但回执字段异常时只提示核实，不透出内部错误或重做探测', async () => {
  const accountId = await seed(['gpt-1']);
  const { db, schema } = database;
  await db.run(sql`UPDATE model_availability SET id = -1`);
  const { taskId } = await submit({ accountId });
  const result = await receipt(taskId);
  expect(result).toMatchObject({ status: 'failed', error: '模型探测结果未确认，请核实已保存的结果', result: null });
  expect(await receipt(taskId)).toEqual(result);
  expect((await db.select().from(schema.modelAvailability).get())?.available).toBe(true);
  expect(handleModel).toHaveBeenCalledTimes(1);
  expect(routes.rebuildRoutesOnly).toHaveBeenCalledTimes(1);
});

it('回环上游执行一次，离开页面只退订，重新观察同一任务收到进度、部分失败和唯一终态', async () => {
  const accountId = await seed(['gpt-1', 'gpt-2', 'gpt-3', 'gpt-4']);
  const gate = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const started = Promise.withResolvers<void>();
  handleModel.mockImplementationOnce(async () => {
    started.resolve();
    await gate.promise;
    return { choices: [{ message: { content: 'OK' } }] };
  });
  const run = runtime.probeRuntimeModel;
  const read = vi.spyOn(runtime, 'probeRuntimeModel').mockImplementation(async input => {
    if (input.modelName === 'gpt-2') throw new Error('private-upstream');
    if (input.modelName === 'gpt-3') await resume.promise;
    return run(input);
  });
  const first = await submit({ accountId });
  const values = new Map<string, string>();
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value),
    removeItem: (key: string) => values.delete(key),
  });
  const fetchLocal = globalThis.fetch;
  const requests: string[] = [];
  vi.stubGlobal('fetch', (path: string, init: RequestInit) => {
    if (!path.startsWith('/')) return fetchLocal(path, init);
    requests.push(init.method + ' ' + path.split('?')[0]);
    return fetchLocal(origin + path, init);
  });
  const { api } = await import('../../web/api.js');
  const { persistAuthSession } = await import('../../web/authSession.js');
  persistAuthSession(undefined, 'probe-admin');
  try {
    expect(first.reused).toBe(false);
    await started.promise;
    const duplicate = await app.inject({ method: 'POST', url, headers, payload: { accountId } });
    expect(duplicate.json()).toEqual({ result: { data: { taskId: first.taskId, reused: true } } });
    const page = new AbortController();
    await expect(api.watchTask(first.taskId, {
      signal: page.signal, onSnapshot: snapshot => { if (snapshot.status === 'running') page.abort(); },
    })).rejects.toMatchObject({ name: 'AbortError' });
    await vi.waitFor(() => expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(0));
    expect(read.mock.calls[0][0].signal?.aborted).toBe(false);
    const progress: string[] = [];
    const terminal = api.watchTask(first.taskId, {
      onSnapshot: snapshot => { if (snapshot.status === 'running') gate.resolve(); },
      onLogs: logs => progress.push(...logs.map(log => log.message)),
    });
    await vi.waitFor(() => expect(progress).toHaveLength(2));
    expect(tasks.getBackgroundTask(first.taskId)?.status).toBe('running');
    expect(progress[0]).toContain('1/4');
    resume.resolve();
    const result = await terminal;
    expect(progress).toHaveLength(4);
    expect(result).toMatchObject({
      status: 'succeeded', warning: expect.stringContaining('部分失败'),
      result: {
        outcome: 'completed', rebuild: 'completed', summary: { scanned: 4, failed: 1, updatedRows: 3 },
        results: [{ accountId, items: [{ status: 'supported' }, { status: 'failed' }, { status: 'supported' }, { status: 'supported' }] }],
      },
    });
    expect(await receipt(first.taskId)).toEqual(result);
    expect(JSON.stringify({ result, progress })).not.toContain('private-');
    expect(requests).toEqual(['GET /api/trpc/tasks.watch', 'GET /api/trpc/tasks.watch']);
    expect(read).toHaveBeenCalledTimes(4);
    expect(handleModel.mock.calls.flat()).toEqual(['gpt-1', 'gpt-3', 'gpt-4']);
    expect(routes.rebuildRoutesOnly).toHaveBeenCalledTimes(1);
  } finally {
    gate.resolve();
    resume.resolve();
  }
});

it('全量命令只探测启用的账号，单独指定停用账号不会误报已完成', async () => {
  const active = await seed(['gpt-main']);
  const disabled = await seed(['gpt-disabled'], 'disabled');
  const all = await submit({});
  expect(await receipt(all.taskId)).toMatchObject({
    status: 'succeeded', warning: null,
    result: { outcome: 'completed', results: [{ accountId: active }], summary: { totalAccounts: 1, updatedRows: 1 } },
  });
  const unavailable = await submit({ accountId: disabled });
  expect(await receipt(unavailable.taskId)).toMatchObject({ status: 'failed', result: { summary: { totalAccounts: 0 } } });
  expect(handleModel.mock.calls.flat()).toEqual(['gpt-main']);
});

it('明确取消只中断指定探测，迟到读取结束后才交付取消回执，不能取消别的任务', async () => {
  const accountId = await seed(['gpt-main', 'gpt-next']);
  const read = Promise.withResolvers<void>();
  const entered = Promise.withResolvers<AbortSignal>();
  vi.spyOn(runtime, 'probeRuntimeModel').mockImplementationOnce(async input => {
    entered.resolve(input.signal!);
    await read.promise;
    return { status: 'supported', reason: 'OK', latencyMs: 1 };
  });
  const cancel = (taskId: string) => app.inject({ method: 'POST', url: cancelUrl, headers, payload: { taskId } });
  const { taskId } = await submit({ accountId });
  try {
    const signal = await entered.promise;
    const other = tasks.startBackgroundTask({ type: 'other', title: 'other' }, () => read.promise);
    expect((await cancel(other.task.id)).statusCode).toBe(404);
    expect(signal.aborted).toBe(false);
    expect((await cancel(taskId)).json()).toEqual({ result: { data: { taskId, cancellationRequested: true } } });
    expect(signal.aborted).toBe(true);
    expect(await submit({ accountId })).toEqual({ taskId, reused: true });
    expect(tasks.getBackgroundTask(taskId)?.status).toBe('running');
  } finally {
    read.resolve();
  }
  expect(await receipt(taskId)).toMatchObject({
    status: 'failed', error: expect.stringMatching(/^模型探测已取消/),
    result: { outcome: 'cancelled', summary: { updatedRows: 0 }, results: [{ items: [{ status: 'cancelled' }, { status: 'not_started' }] }] },
  });
  expect((await cancel(taskId)).statusCode).toBe(404);
  expect(runtime.probeRuntimeModel).toHaveBeenCalledTimes(1);
  expect(routes.rebuildRoutesOnly).not.toHaveBeenCalled();
});

it.each(['write', 'rebuild'])('%s 失败通过订阅交付脱敏回执，重订阅不重放已完成的写入', async failure => {
  const accountId = await seed(['gpt-1', 'gpt-2', 'gpt-3']);
  const { db } = database;
  if (failure === 'write') {
    await db.run(sql`CREATE TRIGGER reject_second BEFORE UPDATE ON model_availability
      WHEN NEW.model_name = 'gpt-2' BEGIN SELECT RAISE(ABORT, 'private-database-error'); END`);
  } else {
    vi.mocked(routes.rebuildRoutesOnly).mockRejectedValueOnce(new Error('private-rebuild-error'));
  }
  try {
    const { taskId } = await submit({ accountId });
    const result = await receipt(taskId);
    expect(result).toMatchObject({
      status: 'failed', error: expect.stringContaining(failure === 'write' ? '请核实' : '请单独重建路由'),
      result: failure === 'write'
        ? { outcome: 'infrastructure_error', rebuild: 'completed', summary: { updatedRows: 1 },
            results: [{ items: [{ status: 'supported' }, { status: 'write_unconfirmed' }, { status: 'not_started' }] }] }
        : { outcome: 'completed', rebuild: 'failed', summary: { updatedRows: 3 } },
    });
    expect(await receipt(taskId)).toEqual(result);
    expect(handleModel).toHaveBeenCalledTimes(failure === 'write' ? 2 : 3);
    expect(routes.rebuildRoutesOnly).toHaveBeenCalledTimes(1);
  } finally {
    await db.run(sql`DROP TRIGGER IF EXISTS reject_second`);
  }
});
