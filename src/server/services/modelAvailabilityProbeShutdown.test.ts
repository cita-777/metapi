import { dataDir, openTestDb } from '../test-fixtures/tempDb.js';
import { join } from 'node:path';
import { once } from 'node:events';
import WebSocket from 'ws';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, expect, it, vi } from 'vitest';
import type { ModelProbeTarget, ProbeOperations } from './modelAvailabilityProbeExecutor.js';

let app: FastifyInstance;
const writing = Promise.withResolvers<void>();
const finishWrite = Promise.withResolvers<void>();
const finishRead = Promise.withResolvers<void>();
const events: string[] = [];

vi.mock('fastify', async importOriginal => {
  const original = await importOriginal<typeof import('fastify')>();
  return { ...original, default: () => (app = original.default({ logger: false })) };
});

vi.mock('./modelAvailabilityProbeExecutor.js', async importOriginal => {
  const original = await importOriginal<typeof import('./modelAvailabilityProbeExecutor.js')>();
  return {
    ...original,
    createModelProbeExecutor<T extends ModelProbeTarget>(ops: ProbeOperations<T>) {
      return original.createModelProbeExecutor<T>({
        ...ops,
        claim(id) {
          const release = ops.claim(id);
          return release && (() => { release(); events.push('released'); });
        },
        async write(...args) {
          writing.resolve();
          await finishWrite.promise;
          const result = await ops.write(...args);
          events.push('committed');
          return result;
        },
      });
    },
  };
});

const signals = ['SIGTERM', 'SIGINT'] as const;
const originalHandlers = new Set(signals.flatMap(signal => process.listeners(signal)));

beforeAll(async () => {
  vi.stubEnv('UPDATE_CENTER_RUNTIME_DIR', join(dataDir, 'runtime'));
  await openTestDb();
  const { config } = await import('../config.js');
  Object.assign(config, {
    authToken: 'fixture-admin', proxyToken: 'fixture-downstream', adminIpAllowlist: [], listenHost: '127.0.0.1', port: 0,
    modelAvailabilityProbeEnabled: true, modelAvailabilityProbeConcurrency: 2, notifyEnabled: false,
  });
  vi.spyOn(await import('./oauth/localCallbackServer.js'), 'startOAuthLoopbackCallbackServers').mockResolvedValue([]);
  vi.spyOn(await import('./checkinScheduler.js'), 'startScheduler').mockResolvedValue();
  const stopped = { enabled: false, intervalMs: 0 };
  vi.spyOn(await import('./siteAnnouncementPollingService.js'), 'startSiteAnnouncementPolling').mockReturnValue(stopped);
  vi.spyOn(await import('./channelRecoveryProbeService.js'), 'startChannelRecoveryProbeScheduler').mockReturnValue(stopped);
  vi.spyOn(await import('./sub2apiRefreshScheduler.js'), 'startSub2ApiManagedRefreshScheduler').mockReturnValue(stopped);
  vi.spyOn(await import('./updateCenterPollingService.js'), 'startUpdateCenterPolling').mockReturnValue(stopped);
  vi.spyOn(await import('./adminSnapshotWarmService.js'), 'startAdminSnapshotWarmScheduler').mockReturnValue();
  vi.spyOn(await import('./usageAggregationService.js'), 'startUsageAggregationProjectorScheduler').mockReturnValue();
  vi.spyOn(await import('./proxyFileRetentionService.js'), 'startProxyFileRetentionService').mockReturnValue();
  await import('../index.js');
});

afterAll(async () => {
  finishRead.resolve();
  finishWrite.resolve();
  await app?.close();
  for (const signal of signals) {
    for (const handler of process.listeners(signal)) {
      if (!originalHandlers.has(handler)) process.off(signal, handler);
    }
  }
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

it('服务退出时先解除 SSE，等迟到读取和已开始写入都结束才释放账号并关闭依赖', async () => {
  const database = await import('../db/index.js');
  const { db, schema } = database;
  const probes = await import('./modelAvailabilityProbeService.js');
  const tasks = await import('./backgroundTaskService.js');
  const site = await db.insert(schema.sites).values({
    name: 'shutdown', url: 'https://shutdown.example.test', platform: 'openai',
  }).returning().get();
  const account = await db.insert(schema.accounts).values({
    siteId: site.id, accessToken: '', apiToken: 'private-credential',
  }).returning().get();
  await db.insert(schema.modelAvailability).values(['write', 'read', 'next'].map(modelName => ({
    accountId: account.id, modelName, available: false, checkedAt: null,
  }))).run();
  const reading = Promise.withResolvers<AbortSignal>();
  const probe = vi.spyOn(await import('./runtimeModelProbe.js'), 'probeRuntimeModel').mockImplementation(async input => {
    if (input.modelName === 'read') {
      reading.resolve(input.signal!);
      await finishRead.promise;
      events.push('read finished');
    }
    return { status: 'supported', reason: 'OK', latencyMs: 1 };
  });
  vi.spyOn(await import('./siteAnnouncementPollingService.js'), 'stopSiteAnnouncementPolling')
    .mockImplementation(() => { events.push('dependencies closed'); });
  const headers = { authorization: 'Bearer fixture-admin' };
  const response = await app.inject({
    method: 'POST', url: '/api/trpc/models.probe', headers, payload: { accountId: account.id },
  });
  expect(response.statusCode).toBe(200);
  const { taskId } = response.json().result.data;
  const [signal] = await Promise.all([reading.promise, writing.promise]);
  const subscription = await fetch(app.listeningOrigin + '/api/trpc/tasks.watch?input=' + encodeURIComponent(JSON.stringify({ taskId })), {
    headers: { ...headers, accept: 'text/event-stream' },
  });
  const body = subscription.text().catch(() => '');
  await vi.waitFor(() => expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(1));
  const socket = new WebSocket(app.listeningOrigin.replace('http:', 'ws:') + '/v1/responses', {
    headers: { authorization: 'Bearer fixture-downstream' },
  });
  await once(socket, 'open');
  const aborted = once(signal, 'abort');
  const closing = app.close();
  try {
    await aborted;
    expect(await body).not.toContain('succeeded');
    await vi.waitFor(() => expect(socket.readyState).toBe(WebSocket.CLOSED));
    await vi.waitFor(() => expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(0));
    expect(() => probes.queueModelAvailabilityProbeTask({})).toThrow('模型探测服务正在关闭');
    expect(probes.startModelAvailabilityProbeScheduler().enabled).toBe(false);
    expect(events).toEqual([]);
    finishRead.resolve();
    await vi.waitFor(() => expect(events).toEqual(['read finished']));
    expect(tasks.getBackgroundTask(taskId)?.status).toBe('running');
  } finally {
    socket.terminate();
    finishRead.resolve();
    finishWrite.resolve();
    await closing;
  }
  expect(events).toEqual(['read finished', 'committed', 'released', 'dependencies closed']);
  expect(probe).toHaveBeenCalledTimes(2);
  expect(tasks.getBackgroundTask(taskId)).toMatchObject({
    status: 'failed', error: expect.stringContaining('服务关闭'),
    result: {
      outcome: 'cancelled', rebuild: 'deferred', summary: { updatedRows: 1 },
      results: [{ items: [{ status: 'supported' }, { status: 'cancelled' }, { status: 'not_started' }] }],
    },
  });
  const rows = await db.select().from(schema.modelAvailability).orderBy(schema.modelAvailability.id).all();
  expect(rows.map(row => row.available)).toEqual([true, false, false]);
});
