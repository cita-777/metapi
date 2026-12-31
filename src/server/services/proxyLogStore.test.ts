import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

describe('代理日志持久化', () => {
  let database: Awaited<ReturnType<typeof migrateTestDb>>;
  let store: typeof import('./proxyLogStore.js');

  beforeAll(async () => {
    database = await migrateTestDb();
    store = await import('./proxyLogStore.js');
  });

  beforeEach(async () => {
    await database.db.delete(database.schema.proxyLogs).run();
  });

  it('保留计费、客户端和流式字段，区分未知用量与明确的零', async () => {
    const { db, schema: { proxyLogs } } = database;
    await store.insertProxyLog({
      status: 'failed', promptTokens: null, completionTokens: null, totalTokens: null, estimatedCost: null,
    });
    await store.insertProxyLog({
      status: 'success', promptTokens: 0, completionTokens: 0, totalTokens: 0, estimatedCost: 0,
      billingDetails: { total: 0 }, downstreamApiKeyId: 12, isStream: true, firstByteLatencyMs: 0,
      clientFamily: 'codex', clientAppId: 'example', clientAppName: 'Example', clientConfidence: 'exact',
    });
    const rows = await db.select().from(proxyLogs).orderBy(proxyLogs.id).all();
    expect(rows).toMatchObject([
      { status: 'failed', promptTokens: null, completionTokens: null, totalTokens: null, estimatedCost: null, billingDetails: null },
      {
        status: 'success', promptTokens: 0, completionTokens: 0, totalTokens: 0, estimatedCost: 0,
        downstreamApiKeyId: 12, isStream: true, firstByteLatencyMs: 0,
        clientFamily: 'codex', clientAppId: 'example', clientAppName: 'Example', clientConfidence: 'exact',
      },
    ]);
    expect(store.parseProxyLogBillingDetails(rows[1].billingDetails)).toEqual({ total: 0 });
    expect(store.parseProxyLogBillingDetails({ total: 0 })).toEqual({ total: 0 });
  });

  it('只在时间缺失时采用当前 UTC 时间', async ({ onTestFinished }) => {
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2012-03-04T05:06:07.890Z') });
    onTestFinished(() => { vi.useRealTimers(); });
    const { db, schema: { proxyLogs } } = database;

    for (const createdAt of [undefined, null, '', '2011-02-03 04:05:06']) {
      await store.insertProxyLog({ createdAt });
    }
    const rows = await db.select({ createdAt: proxyLogs.createdAt }).from(proxyLogs).orderBy(proxyLogs.id).all();
    expect(rows.map(row => row.createdAt)).toEqual([
      '2012-03-04 05:06:07', '2012-03-04 05:06:07', '2012-03-04 05:06:07', '2011-02-03 04:05:06',
    ]);
  });
});
