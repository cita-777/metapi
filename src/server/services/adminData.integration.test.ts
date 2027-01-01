import { createRouteApp, getRequiredRow, migrateTestDb } from '../test-fixtures/tempDb.js';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq, sql } from 'drizzle-orm';
import { captureProxySourceSnapshot } from './proxySourceSnapshot.js';

let database: typeof import('../db/index.js');
let logs: typeof import('./proxyLogQueryService.js');
let messages: typeof import('./messageRecordService.js');
let search: typeof import('./globalSearchService.js');
const reads = vi.fn();
const afterBegin = vi.fn();
const beforeModelScan = vi.fn();
const beforeCommit = vi.fn();
const afterCommit = vi.fn();
// 不替代真实驱动。记录查询的发起次数，验证慢消费者和中止都不会触发预取。
vi.mock('../db/index.js', async importOriginal => {
  const actual = await importOriginal<typeof import('../db/index.js')>();
  return {
    ...actual,
    get runtimeDbDialect() { return actual.runtimeDbDialect; },
    withReadSnapshot: (read: Parameters<typeof actual.withReadSnapshot>[0]) => actual.withReadSnapshot(async tx => {
      await beforeModelScan();
      return read(tx);
    }),
    db: new Proxy(actual.db, {
      get(target, key) {
        if (key === 'transaction') {
          return async (operation: (tx: typeof actual.db) => Promise<unknown>, options?: Parameters<typeof target.transaction>[1]) => {
            const committed = await target.transaction(async (tx: typeof actual.db) => {
              await afterBegin();
              const result = await operation(tx);
              beforeCommit();
              return result;
            }, options);
            afterCommit();
            return committed;
          };
        }
        if (key !== 'select') return Reflect.get(target, key);
        return (...args: Parameters<typeof target.select>) => {
          reads();
          return target.select(...args);
        };
      },
    }),
  };
});
const getAnnouncements = vi.fn();
const notify = vi.fn();
vi.mock('./platforms/index.js', () => ({ getAdapter: () => ({ getSiteAnnouncements: getAnnouncements }) }));
vi.mock('./notifyService.js', () => ({ sendNotification: notify }));

beforeAll(async () => {
  database = await migrateTestDb();
  logs = await import('./proxyLogQueryService.js');
  messages = await import('./messageRecordService.js');
  search = await import('./globalSearchService.js');
});

const window = { from: '2026-03-08T00:00:00-08:00', to: '2026-03-09T00:00:00-07:00', timezone: 'America/Los_Angeles' };
const createdAt = '2026-03-08 08:00:00';
const sourceSnapshot = captureProxySourceSnapshot({
  account: { id: 1 }, token: null, site: { id: 1, platform: 'new-api', name: 'Frozen site' },
});
const source = JSON.stringify(sourceSnapshot);
const log = {
  accountId: 1, sourceSnapshot: source, createdAt, status: 'failed', accessTypeSnapshot: 'account',
  downstreamApiKeyId: 7, clientFamily: 'codex', terminationReason: 'upstream_error', modelRequested: 'alpha',
} as const;

async function collect(csv: AsyncIterable<string>) {
  const parts: string[] = [];
  for await (const part of csv) parts.push(part);
  return parts;
}

function holdNextModelScan() {
  const entered = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  beforeModelScan.mockImplementationOnce(() => {
    entered.resolve();
    return release.promise;
  });
  return { started: entered.promise, resume: release.resolve };
}

for (const [dialect, url] of [
  ['sqlite', ''], ['mysql', process.env.DB_PARITY_MYSQL_URL], ['postgres', process.env.DB_PARITY_POSTGRES_URL],
] as const) {
  if (dialect !== 'sqlite' && !url) continue;
  describe(`${dialect} 管理端日志和消息`, () => {
    beforeAll(async () => {
      if (dialect !== 'sqlite') await database.switchRuntimeDatabase(dialect, url!, false);
    });
    beforeEach(async () => {
      vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-03-10T00:00:00Z'));
      afterBegin.mockReset();
      beforeModelScan.mockReset();
      beforeCommit.mockReset();
      afterCommit.mockReset();
      getAnnouncements.mockReset();
      notify.mockReset();
      const { db, schema: s } = database;
      for (const table of [s.events, s.proxyLogs, s.sites]) await db.delete(table).run();
      await db.insert(s.sites).values({ id: 1, name: 'Target', url: 'https://panel.invalid', platform: 'new-api' }).run();
      await db.insert(s.accounts).values({ id: 1, siteId: 1, username: 'alice', accessToken: 'private-account' }).run();
    });

    afterEach(() => { vi.restoreAllMocks(); });

    it('空快照即使后来有数据也保持为空，越界页保留原汇总', async () => {
      const { db, schema: s } = database;
      const empty = await logs.queryUsageLogs(window);
      expect(empty).toMatchObject({ items: [], total: 0, snapshot: { maxId: 0 },
        statusCounts: { successCount: 0, failedCount: 0, retriedCount: 0, clientAbortCount: 0 } });
      await db.insert(s.proxyLogs).values(log).run();
      expect((await logs.queryUsageLogs(empty.snapshot)).items).toEqual([]);
      const file = await logs.prepareUsageLogExport(empty.snapshot);
      expect(file.count).toBe(0);
      expect(await collect(file.csv)).toHaveLength(1);
      const beyond = await logs.queryUsageLogs({ ...window, offset: 1 });
      expect(beyond).toMatchObject({ items: [], total: 1, summary: {
        totalTokens: null, estimatedCost: null, knownTokens: null, knownCostUsd: null,
        unknownTokenCount: 1, unknownCostCount: 1,
      } });
    });

    it('夏令时跨日、同秒分页、插入回填、切换筛选和导出共享快照', async () => {
      const { db, schema: s } = database;
      await db.insert(s.proxyLogs).values([
        { ...log, id: 1, createdAt: '2026-03-08 07:59:59' },
        { ...log, id: 2, totalTokens: 3_000_000_000, estimatedCost: 123456.000001 },
        { ...log, id: 3, totalTokens: 0, estimatedCost: 0 },
        { ...log, id: 4, createdAt: '2026-03-09 06:59:59' },
        { ...log, id: 5, createdAt: '2026-03-09 07:00:00' },
        { ...log, id: 6, status: 'success', totalTokens: 0, estimatedCost: 0 },
        { ...log, id: 7, clientFamily: 'other' },
      ]).run();
      const filter = { ...window, status: 'failed', accountId: 1, siteId: 1, accessType: 'account',
        downstreamApiKeyId: 7, clientFamily: 'codex', terminationReason: 'upstream_error', search: 'alice' } as const;
      const first = await logs.queryUsageLogs({ ...filter, limit: 2 });
      expect(first.items.map(row => row.id)).toEqual([4, 3]);
      expect(first.statusCounts).toEqual({ successCount: 1, failedCount: 3, retriedCount: 0, clientAbortCount: 0 });
      expect(first.summary).toMatchObject({
        currency: 'USD', totalCount: 3, failedCount: 3, tokenSamples: 2, costSamples: 2,
        totalTokens: null, estimatedCost: null, knownTokens: 3_000_000_000, knownCostUsd: 123456.000001,
        unknownTokenCount: 1, unknownCostCount: 1,
      });
      await db.insert(s.proxyLogs).values({ ...log, id: 8, estimatedCost: 1, totalTokens: 11 }).run();
      const last = await logs.queryUsageLogs({ ...first.snapshot, offset: 2, limit: 2 });
      expect(last.items.map(row => row.id)).toEqual([2]);
      expect(last.summary).toEqual(first.summary);
      expect(last.statusCounts).toEqual(first.statusCounts);
      expect((await logs.summarizeUsageLogs(first.snapshot)).summary).toEqual(first.summary);
      expect((await logs.summarizeUsageLogs(filter)).summary.totalCount).toBe(4);
      const success = await logs.queryUsageLogs({ ...filter, status: 'success' });
      expect(success.summary).toMatchObject({ totalCount: 1, totalTokens: 0, estimatedCost: 0, unknownCostCount: 0 });
      expect(success.statusCounts).toEqual({ ...first.statusCounts, failedCount: 4 });
      await expect(logs.prepareUsageLogExport({ ...first.snapshot, limit: 2 })).rejects.toThrow('2');
      const file = await logs.prepareUsageLogExport({ ...first.snapshot, limit: 3 });
      expect(file).toMatchObject({ maxId: 7, count: 3, limit: 3, timezone: window.timezone, currency: 'USD' });
      const [, ...rows] = await collect(file.csv);
      expect(rows.map(row => Number(row.split(',')[0].replaceAll('"', '')))).toEqual([2, 3, 4]);
      expect(rows[0]).toContain('"2026-03-08T00:00:00-08:00"');
      expect(rows[2]).toContain('"2026-03-08T23:59:59-07:00"');
      expect(rows.map(row => row.split(',').slice(13, 15))).toEqual([
        ['"3000000000"', '"123456.000001"'], ['"0"', '"0.000000"'], ['""', '""'],
      ]);
    });

    it('状态栏只移除状态和终止原因，客户端断开可与各状态重叠，汇总与导出仍限于选中记录', async () => {
      const { db, schema: s } = database;
      const row = { ...log, clientAppId: 'fixture', terminationReason: 'client_abort' } as const;
      await db.insert(s.proxyLogs).values([
        { ...row, id: 1 },
        { ...row, id: 2, status: 'success', estimatedCost: 0, totalTokens: 0 },
        { ...row, id: 3, status: 'retried', estimatedCost: 5, totalTokens: 100 },
        { ...row, id: 4, terminationReason: null },
        { ...row, id: 5, clientAppId: 'other' },
        { ...row, id: 6, downstreamApiKeyId: 8 },
        { ...row, id: 7, accessTypeSnapshot: 'oauth' },
        { ...row, id: 8, sourceSnapshot: JSON.stringify({ ...sourceSnapshot, accountId: 2 }) },
        { ...row, id: 9, sourceSnapshot: JSON.stringify({ ...sourceSnapshot, siteId: 2 }) },
        { ...row, id: 10, modelRequested: 'other' },
        { ...row, id: 11, status: null },
      ]).run();
      const scope = { ...window, accountId: 1, siteId: 1, downstreamApiKeyId: 7, clientFamily: 'codex',
        clientAppId: 'fixture', accessType: 'account', search: 'alpha' } as const;
      const counts = { successCount: 1, failedCount: 2, retriedCount: 1, clientAbortCount: 4 };
      const page = await logs.queryUsageLogs({ ...scope, status: 'failed', terminationReason: 'client_abort' });
      expect(page).toMatchObject({ items: [{ id: 1 }], total: 1, statusCounts: counts, summary: {
        failedCount: 1, clientAbortCount: 1, successCount: 0, retriedCount: 0,
        estimatedCost: null, totalTokens: null, unknownTokenCount: 1, unknownCostCount: 1,
      } });
      expect(await logs.summarizeUsageLogs(page.snapshot)).toEqual({ snapshot: page.snapshot, summary: page.summary });
      const file = await logs.prepareUsageLogExport(page.snapshot);
      expect(file.count).toBe(1);
      expect((await collect(file.csv)).slice(1).map(line => line.split(',')[0])).toEqual(['"1"']);
      expect(await logs.queryUsageLogs({ ...scope, terminationReason: 'client_abort' })).toMatchObject({ total: 4, statusCounts: counts });
      expect(await logs.queryUsageLogs({ ...scope, status: 'all', terminationReason: 'unknown' }))
        .toMatchObject({ items: [{ id: 4 }], total: 1, statusCounts: counts });
    });

    it('夏令时回拨后同名的本地时间能从 CSV 单独还原为不同的绝对时刻', async () => {
      const { db, schema: s } = database;
      const times = ['2025-11-02 08:30:00', '2025-11-02 09:30:00'];
      await db.insert(s.proxyLogs).values(times.map(createdAt => ({ ...log, createdAt }))).run();
      const range = { from: '2025-11-02T08:00:00Z', to: '2025-11-02T10:00:00Z' };
      const file = await logs.prepareUsageLogExport({ ...range, timezone: window.timezone });
      const [, ...rows] = await collect(file.csv);
      const stamps = rows.map(row => row.split(',')[1].slice(1, -1));
      expect(stamps).toEqual(['2025-11-02T01:30:00-07:00', '2025-11-02T01:30:00-08:00']);
      expect(stamps.map(Date.parse)).toEqual(times.map(time => Date.parse(time.replace(' ', 'T') + 'Z')));
      const utc = await logs.prepareUsageLogExport(range);
      expect((await collect(utc.csv))[1]).toContain('"2025-11-02T08:30:00+00:00"');
    });

    it('小于一微美元的费用在汇总、明细和 CSV 中保持一致', async () => {
      const { db, schema: s } = database;
      const estimatedCost = 0.0000001;
      await db.insert(s.proxyLogs).values({ ...log, estimatedCost }).run();
      const page = await logs.queryUsageLogs(window);
      expect(page.items[0].estimatedCost).toBe(estimatedCost);
      expect(page.summary).toMatchObject({ knownCostUsd: estimatedCost, estimatedCost, costSamples: 1 });
      expect((await logs.summarizeUsageLogs(page.snapshot)).summary).toEqual(page.summary);
      const [, row] = await collect((await logs.prepareUsageLogExport(page.snapshot)).csv);
      expect(Number(row.split(',')[14].slice(1, -1))).toBe(estimatedCost);
      await db.insert(s.proxyLogs).values({ ...log, estimatedCost: null }).run();
      expect((await logs.summarizeUsageLogs(window)).summary).toMatchObject({
        knownCostUsd: estimatedCost, estimatedCost: null, unknownCostCount: 1,
      });
    });

    it('日志导出按原始时间范围校验，查询和快照只在比较记录时取整', async () => {
      const { db, schema: s } = database;
      const range = { from: '2026-01-01T00:00:00.0001Z', to: '2026-02-01T00:00:00.0001Z' };
      await db.insert(s.proxyLogs).values([
        { ...log, id: 1, createdAt: '2026-01-01 00:00:00' },
        { ...log, id: 2, createdAt: '2026-02-01 00:00:00' },
      ]).run();
      const page = await logs.queryUsageLogs(range);
      expect(page.items.map(row => row.id)).toEqual([2]);
      for (const filter of [range, page.snapshot]) {
        const file = await logs.prepareUsageLogExport(filter);
        expect(file.count).toBe(1);
        expect((await collect(file.csv))[1]).toMatch(/^"2",/);
      }
      const short = { from: '2026-02-01T00:00:00Z', to: range.to };
      expect((await logs.prepareUsageLogExport(short)).count).toBe(1);
      expect((await logs.prepareUsageLogExport({ ...short, from: '2026-02-01T00:00:00.00001Z' })).count).toBe(0);
    });

    it('独立核算缺失的费用和用量，跨秒边界不丢记录，安全整数越界时报错', async () => {
      const { db, schema: s } = database;
      await db.insert(s.proxyLogs).values([
        { ...log, id: 1, totalTokens: null, estimatedCost: 0.1 },
        { ...log, id: 2, totalTokens: 5, estimatedCost: 0.2, createdAt: '2026-03-08 08:00:01' },
        { ...log, id: 3, totalTokens: 10, estimatedCost: null, createdAt: '2026-03-08 08:00:02' },
      ]).run();
      const before = await logs.queryUsageLogs({ to: '2026-03-08T08:00:01.500Z' });
      const boundary = await logs.queryUsageLogs({ to: '2026-03-08T08:00:01.0001Z' });
      expect(boundary.summary.totalCount).toBe(2);
      expect((await logs.prepareUsageLogExport(boundary.snapshot)).count).toBe(2);
      expect((await logs.prepareUsageLogExport({ to: '2026-03-08T08:00:00.0001Z' })).count).toBe(1);
      expect(before.summary).toMatchObject({
        totalCount: 2, tokenSamples: 1, totalTokens: null, knownTokens: 5, estimatedCost: 0.1 + 0.2, unknownCostCount: 0,
      });
      const after = await logs.queryUsageLogs({ from: '2026-03-08T08:00:00.500Z', timezone: '+05:45' });
      expect(after.summary).toMatchObject({
        totalCount: 2, totalTokens: 15, knownCostUsd: 0.2, estimatedCost: null, unknownCostCount: 1,
      });
      const parts = await collect((await logs.prepareUsageLogExport(after.snapshot)).csv);
      expect(parts).toHaveLength(3);
      expect(parts[1]).toContain('2026-03-08T13:45:01+05:45');
      await db.update(s.proxyLogs).set({ totalTokens: Number.MAX_SAFE_INTEGER }).where(eq(s.proxyLogs.id, 2)).run();
      await expect(logs.summarizeUsageLogs(window)).rejects.toMatchObject({ code: 'READ_FAILED' });
    });

    it('保留可核对的协议和计费信息，隐藏请求凭据并防止表格公式执行', async () => {
      const { db, schema: s } = database;
      await db.insert(s.proxyLogs).values({
        ...log, id: 1, modelRequested: ' =HYPERLINK("bad")', modelActual: 'sk-test-private-model',
        errorMessage: '[wire:1|chat|http||/v1/messages,http,] [session:private-session] [usage:upstream] HTTP 401 Bearer private-bearer https://example.invalid/?key=private-url\nCookie: sid=private-cookie\n{"access_token":"private-token"}'
          + '\n{\\"access_token\\":\\"private-escaped\\"} session_token=private-environment {"sessionToken":"private-json"}'
          + '\nAuthorization: Token private-authorization\nmax_tokens: 4096',
        sourceSnapshot: source.replace('Frozen site', 'private_key=private-site'),
        billingDetails: JSON.stringify({ usage: { totalTokens: 1, secret: 'private-usage' }, request: { authorization: 'private-request' } }),
      }).run();
      const page = await logs.queryUsageLogs(window);
      const detail = await logs.getInsightLogDetail(1);
      expect(detail).toMatchObject({ billingDetails: { usage: { totalTokens: 1 } }, protocol: { upstreamProtocol: 'messages' } });
      expect(detail?.errorMessage).toContain('HTTP 401');
      expect(detail?.errorMessage).toContain('max_tokens: 4096');
      expect(detail?.errorMessage).toMatch(/\[session:[a-f0-9]+\]/);
      expect(page.items[0].errorMessage).toBe(detail?.errorMessage);
      expect(page.items[0]).not.toHaveProperty('billingDetails');
      const csv = (await collect((await logs.prepareUsageLogExport(page.snapshot)).csv)).join('');
      expect(csv).toContain("' =HYPERLINK(\"\"bad\"\")");
      expect(JSON.stringify({ page, detail, csv })).not.toContain('private-');
    });

    it('上限内完整交付 10000 行，同秒新增一条后旧快照仍可下载，新请求拒绝超限', async () => {
      const { db, schema: s } = database;
      const size = 500;
      for (let start = 0; start < 10_000; start += size) {
        await db.insert(s.proxyLogs).values(Array.from({ length: size }, (_, i) => ({
          id: start + i + 1, createdAt, totalTokens: 1, estimatedCost: 0.000001,
        }))).run();
      }
      const page = await logs.queryUsageLogs({ ...window, offset: 9999 });
      expect(page.items.map(row => row.id)).toEqual([1]);
      // 各方言累加浮点数的末位可能不同，服务须原样保留数据库的合计。
      const sum = await getRequiredRow(db.select({ cost: sql`sum(${s.proxyLogs.estimatedCost})` }).from(s.proxyLogs));
      expect(page.summary).toMatchObject({ totalCount: 10_000, totalTokens: 10_000, estimatedCost: Number(sum.cost) });
      expect(page.summary.estimatedCost).toBeCloseTo(0.01, 14);
      await db.insert(s.proxyLogs).values({ id: 10_001, createdAt }).run();
      await expect(logs.prepareUsageLogExport(window)).rejects.toThrow('10000');
      const file = await logs.prepareUsageLogExport(page.snapshot);
      expect(file).toMatchObject({ count: 10_000, limit: 10_000, maxId: 10_000 });
      reads.mockClear();
      let index = 0;
      let ordered = true;
      for await (const line of file.csv) {
        if (index && !line.startsWith(`"${index}",`)) ordered = false;
        index++;
      }
      expect({ ordered, index }).toEqual({ ordered: true, index: 10_001 });
      expect(reads).toHaveBeenCalledTimes(10);
    });

    it('中止后不再读取下一块，且可以立即继续写入', async () => {
      const { db, schema: s } = database;
      await db.insert(s.proxyLogs).values(Array.from({ length: 1001 }, (_, i) => ({ ...log, id: i + 1 }))).run();
      const controller = new AbortController();
      const file = await logs.prepareUsageLogExport(window, controller.signal);
      reads.mockClear();
      await file.csv.next();
      expect(reads).not.toHaveBeenCalled();
      await file.csv.next();
      expect(reads).toHaveBeenCalledTimes(1);
      controller.abort();
      await expect(file.csv.next()).rejects.toMatchObject({ name: 'AbortError' });
      expect((await file.csv.next()).done).toBe(true);
      await expect(logs.prepareUsageLogExport(window, controller.signal)).rejects.toMatchObject({ name: 'AbortError' });
      expect(reads).toHaveBeenCalledTimes(1);
      await db.insert(s.proxyLogs).values({ ...log, id: 1002 }).run();
      expect((await logs.summarizeUsageLogs(window)).summary.totalCount).toBe(1002);
    });

    it('导出计数后才可见的低 ID 记录不能挤掉尾行，空结果也检查新增匹配项', async () => {
      const { db, schema: s } = database;
      await db.insert(s.proxyLogs).values(Array.from({ length: 1001 }, (_, index) => ({
        id: index === 1000 ? 1002 : index + 1, createdAt,
      }))).run();
      const file = await logs.prepareUsageLogExport({ ...window, limit: 1001 });
      const empty = await logs.prepareUsageLogExport({ ...window, search: 'late' });
      expect([file.count, empty.count]).toEqual([1001, 0]);
      await empty.csv.next();
      await file.csv.next();
      for (let index = 0; index < 1000; index++) await file.csv.next();
      await db.insert(s.proxyLogs).values({ ...log, id: 1001, modelRequested: 'late' }).run();
      for (const { csv } of [file, empty]) {
        await expect(csv.next()).rejects.toMatchObject({
          name: 'InsightLogExportError', message: '日志已变动，请重新查询后导出',
        });
        expect((await csv.next()).done).toBe(true);
      }
    });

    it('分页导出遇到清理后不能提前报告成功，消费端提前结束时释放监听', async () => {
      const { db, schema: s } = database;
      await db.insert(s.proxyLogs).values(log).run();
      const controller = new AbortController();
      const remove = vi.spyOn(controller.signal, 'removeEventListener');
      const early = await logs.prepareUsageLogExport(window, controller.signal);
      await early.csv.next();
      await early.csv.next();
      await early.csv.return();
      expect(remove).toHaveBeenCalledWith('abort', expect.any(Function));

      const interrupted = await logs.prepareUsageLogExport(window);
      await interrupted.csv.next();
      await db.delete(s.proxyLogs).run();
      await expect(interrupted.csv.next()).rejects.toMatchObject({ code: 'EXPORT_REJECTED' });
    });

    it('事件按实际时间排序、分页和筛选，保留旧后台任务的毫秒边界', async () => {
      const { db, schema: s } = database;
      const { repairStoredCreatedAtValues } = await import('./storedTimestampRepairService.js');
      const { insertEvent } = await import('./eventStore.js');
      await db.insert(s.events).values(['2026-03-08 09:00:00', '2026-03-08T08:00:00.200Z'].map((createdAt, i) => ({
        id: i + 1, type: 'status', title: 'fixture', createdAt,
      }))).run();
      await repairStoredCreatedAtValues();
      await insertEvent(db, { id: 3, type: 'status', title: 'task', createdAt: '2026-03-08T08:00:00.500Z' });
      await insertEvent(db, { id: 4, type: 'token', title: 'sync', createdAt: new Date('2026-03-08T08:00:00Z') });
      const first = await messages.listEvents({ limit: 2 });
      expect(first.items.map(row => row.id)).toEqual([1, 3]);
      const second = await messages.listEvents({ limit: 2, offset: 2 });
      expect(second.items.map(row => row.id)).toEqual([2, 4]);
      expect(await messages.listEvents({
        from: '2026-03-08T16:00:00.200+08:00', to: '2026-03-08T08:00:00.500Z',
      })).toMatchObject({ total: 1, items: [{ id: 2, createdAt: '2026-03-08 08:00:00.200' }] });
      const between = '2026-03-08T16:00:00.2001+08:00';
      expect((await messages.listEvents({ from: between })).items.map(row => row.id)).toEqual([1, 3]);
      expect((await messages.listEvents({ to: between })).items.map(row => row.id)).toEqual([2, 4]);
      expect((await messages.listEvents({ to: '2026-03-08T08:00:00.2000Z' })).items.map(row => row.id)).toEqual([4]);
      expect((await messages.listEvents({ from: '2026-03-08T08:00:00.2Z', to: between })).items.map(row => row.id)).toEqual([2]);
      const { cleanupProgramLogs } = await import('./logCleanupService.js');
      const cleanup = await cleanupProgramLogs(7, Date.parse('2026-03-15T09:00:00Z'));
      expect(cleanup.deleted).toBe(3);
      expect(await messages.listEvents({})).toMatchObject({ total: 1, items: [{ id: 1 }] });
    });

    for (const kind of ['events', 'announcements'] as const) {
      it(`${kind} 重复、缺失、并发已读和清空不误报变更或影响另一类消息`, async () => {
        const { db, schema: s } = database;
        for (const id of [1, 2, 3]) {
          await db.insert(s.events).values({ id, type: 'status', title: 'fixture', createdAt }).run();
          await db.insert(s.siteAnnouncements).values({
            id, siteId: 1, platform: 'anyrouter', sourceKey: 'announcement:' + id, title: 'fixture',
            firstSeenAt: createdAt, content: 'fixture', rawPayload: '{"token":"private-body"}',
          }).run();
        }
        const page = () => kind === 'events' ? messages.listEvents({ read: false, limit: 1, ...window })
          : messages.listAnnouncements({ read: false, limit: 1, platform: 'new-api', ...window });
        expect(await page()).toMatchObject({ total: 3, globalUnread: 3, items: [{ id: 3 }] });
        if (kind === 'announcements') {
          const result = await messages.listAnnouncements({ to: '2026-03-08T08:00:00.000001Z' });
          expect(result.total).toBe(3);
        }
        const batch = await messages.markRecordsRead(kind, { ids: [2, 2, 99] });
        expect(batch).toEqual({ affected: 1, globalUnread: 2, items: [{ id: 2, status: 'marked' }, { id: 99, status: 'missing' }] });
        const before = await messages.readAnnouncement(2);
        expect(before).not.toHaveProperty('rawPayload');
        const both = await Promise.all([1, 2].map(() => messages.markRecordsRead(kind, { ids: [2, 1] })));
        expect(both.map(result => result.affected).sort()).toEqual([0, 1]);
        for (const result of both) {
          expect(result.globalUnread).toBe(1);
          expect(result.items[0]).toEqual({ id: 2, status: 'alreadyRead' });
        }
        expect(await messages.readAnnouncement(2)).toEqual(before);
        expect(await page()).toMatchObject({ total: 1, globalUnread: 1, items: [{ id: 3 }] });
        expect(await messages.markAllRecordsRead(kind)).toEqual({ affected: 1, globalUnread: 0 });
        expect(await messages.clearRecords(kind)).toEqual({ affected: 3, globalUnread: 0 });
        expect(await messages.clearRecords(kind)).toEqual({ affected: 0, globalUnread: 0 });
        expect(await messages.readUnreadCounts()).toEqual(kind === 'events'
          ? { events: 0, announcements: 3 } : { events: 3, announcements: 0 });
      });
    }

    it('轮询与手动同步同时发现新公告时只写一对公告和事件，只通知一次', async () => {
      const { syncSiteAnnouncements } = await import('./siteAnnouncementService.js');
      getAnnouncements.mockResolvedValue([{ sourceKey: 'notice:1', title: 'Notice', level: 'info', content: 'News' }]);
      if (dialect !== 'sqlite') {
        // 两条真实连接都进入事务后才开始查询。SQLite 的顶层事务由驱动串行执行。
        let release: () => void;
        const ready = new Promise<void>(resolve => { release = resolve; });
        afterBegin.mockImplementationOnce(() => ready).mockImplementationOnce(() => release());
      }
      const results = await Promise.all([syncSiteAnnouncements(), messages.syncAnnouncements({ siteId: 1 })]);
      expect(results).toEqual(expect.arrayContaining([
        expect.objectContaining({ inserted: 1, updated: 0, events: 1, notifications: 1, failed: 0 }),
        expect.objectContaining({ inserted: 0, updated: 1, events: 0, notifications: 0, failed: 0 }),
      ]));
      expect(notify).toHaveBeenCalledTimes(1);
      const saved = await messages.listAnnouncements({});
      expect(saved).toMatchObject({ total: 1, globalUnread: 1, items: [{ sourceKey: 'notice:1' }] });
      expect(await messages.listEvents({})).toMatchObject({
        total: 1, globalUnread: 1, items: [{ relatedId: saved.items[0].id, relatedType: 'site_announcement' }],
      });
    });

    it('同步只发送一次通知，部分失败和同步后的未读数可以核对', async () => {
      const { db, schema: s } = database;
      await db.insert(s.sites).values({ id: 2, name: 'Other', url: 'https://other.invalid', platform: 'new-api' }).run();
      getAnnouncements.mockImplementation(async (url: string) => {
        if (url.includes('other')) throw new Error('SQL private-failure');
        return [{ sourceKey: 'notice:a', title: 'Title', level: 'info', content: 'Bearer private-note' }];
      });
      const result = await messages.syncAnnouncements({});
      expect(result).toMatchObject({ inserted: 1, failed: 1, unread: { announcements: 1, events: 1 } });
      await messages.markAllRecordsRead('announcements');
      expect(await messages.syncAnnouncements({ siteId: 1 })).toMatchObject({ updated: 1, unread: { announcements: 0, events: 1 } });
      expect(notify).toHaveBeenCalledTimes(1);
      expect(JSON.stringify([result, notify.mock.calls, await messages.listEvents({}), await messages.listAnnouncements({})])).not.toContain('private-');
    });

    it('通知异常不撤销公告和事件，下次同步也不会重复通知', async () => {
      getAnnouncements.mockResolvedValue([{ sourceKey: 'announcement:4', title: 'Notice', level: 'info', content: 'News' }]);
      notify.mockRejectedValue(new Error('private-failure'));
      const result = await messages.syncAnnouncements({ siteId: 1 });
      expect(result).toMatchObject({
        inserted: 1, events: 1, failed: 0, notificationFailures: 1, unread: { announcements: 1, events: 1 },
        warning: expect.stringContaining('通知'),
      });
      expect(result).not.toHaveProperty('summary');
      expect(JSON.stringify(result)).not.toContain('private-failure');
      const next = await messages.syncAnnouncements({ siteId: 1 });
      expect(next).toMatchObject({ updated: 1, inserted: 0, notificationFailures: 0 });
      expect(next).not.toHaveProperty('warning');
      expect(notify).toHaveBeenCalledTimes(1);
    });

    it('搜索结果能定位记录，禁用站点不提供可用模型，不返回凭据', async () => {
      const { db, schema: s } = database;
      await db.insert(s.accountTokens).values({ id: 1, accountId: 1, name: 'Target token', token: 'private-token' }).run();
      await db.insert(s.tokenModelAvailability).values({ tokenId: 1, modelName: 'Target model', available: true }).run();
      await db.insert(s.checkinLogs).values({ id: 1, accountId: 1, status: 'failed', message: 'Target Bearer private-checkin' }).run();
      await db.insert(s.proxyLogs).values({ ...log, id: 1, modelRequested: 'Target model' }).run();
      const result = await search.queryGlobalSearch({ query: 'target' });
      expect(result).toMatchObject({
        sites: [{ id: 1 }], accounts: [{ id: 1 }], accountTokens: [{ id: 1, accountId: 1 }],
        proxyLogs: [{ id: 1 }], checkinLogs: [{ id: 1, accountId: 1 }], models: [{ name: 'Target model' }],
      });
      expect(JSON.stringify(result)).not.toContain('private-');
      expect(await logs.getInsightLogDetail(result.proxyLogs[0].id)).toMatchObject({ modelRequested: 'Target model' });
      await db.update(s.sites).set({ status: 'disabled' }).where(eq(s.sites.id, 1)).run();
      expect((await search.queryGlobalSearch({ query: 'target' })).models).toEqual([]);
    });

    it('模型搜索跨页合并同名令牌和直连来源，只按可用账号和令牌数排序、截取', async () => {
      const { db, schema: s } = database;
      await db.insert(s.sites).values({ id: 2, name: 'Other', url: 'https://other.invalid', platform: 'new-api' }).run();
      await db.insert(s.accounts).values([
        { id: 2, siteId: 1, accessToken: '', apiToken: 'private-direct' },
        { id: 3, siteId: 2, accessToken: 'private-oauth', oauthProvider: 'codex' },
        { id: 4, siteId: 2, accessToken: '', apiToken: 'private-disabled', status: 'disabled' },
      ]).run();
      const tokens = Array.from({ length: 260 }, (_, i) => ({ id: i + 1, accountId: 1, name: 'main', token: 'fixture-' + i }));
      const other = { accountId: 2, name: 'other', token: 'fixture' };
      await db.insert(s.accountTokens).values([
        ...tokens, { ...other, id: 301 }, { ...other, id: 302, enabled: false },
        { ...other, id: 303, accountIdentityRevision: 2 }, { ...other, id: 304, identityStatus: 'quarantined' },
        { ...other, id: 305, valueStatus: 'masked_pending' },
        { ...other, id: 306, modelAllowlist: JSON.stringify(['sk-other']) },
      ]).run();
      await db.insert(s.tokenModelAvailability).values([
        ...tokens.map(({ id }) => ({ tokenId: id, modelName: 'sk-many-tokens', available: true })),
        ...[1, 301, 302, 303, 304, 305, 306].map(tokenId => ({ tokenId, modelName: 'sk-shared', available: true })),
        { tokenId: 2, modelName: 'sk-shared', available: false },
        { tokenId: 3, modelName: 'sk-Shared', available: true },
      ]).run();
      await db.insert(s.modelAvailability).values([
        // 让同一账号的 sk-shared 直连和令牌分散在不同批次。
        ...Array.from({ length: 246 }, (_, i) => ({ accountId: 2, modelName: 'sk-' + String(i).padStart(24, '0'), available: true })),
        ...[1, 2, 3, 4].map(accountId => ({ accountId, modelName: 'sk-shared', available: true })),
        { accountId: 1, modelName: 'sk-session', available: true },
        { accountId: 3, modelName: 'sk-direct', available: true },
      ]).run();
      const shared = { name: 'sk-shared', accountCount: 3, tokenCount: 2, siteCount: 2 };
      expect((await search.queryGlobalSearch({ query: 'sk-', limit: 6 })).models).toEqual([shared]);
      expect((await search.queryGlobalSearch({ query: 'sk-', limit: 60 })).models).toEqual([
        shared,
        { name: 'sk-many-tokens', accountCount: 1, tokenCount: tokens.length, siteCount: 1 },
        { name: 'sk-Shared', accountCount: 1, tokenCount: 1, siteCount: 1 },
        { name: 'sk-direct', accountCount: 1, tokenCount: 0, siteCount: 1 },
      ]);
    });

    it('同名模型跨页去重大量账号和站点，账号数和令牌数相同时按名称取前几项', async () => {
      const { db, schema: s } = database;
      await db.insert(s.sites).values([2, 3, 4].map(id => ({
        id, name: 'Site ' + id, url: 'https://site-' + id + '.invalid', platform: 'new-api',
      }))).run();
      const accounts = Array.from({ length: 257 }, (_, i) => ({
        id: i + 2, siteId: i % 4 + 1, accessToken: '', apiToken: 'fixture',
      }));
      await db.insert(s.accounts).values(accounts).run();
      await db.insert(s.accountTokens).values([2, 3, 6, 258].map(id => ({
        id, accountId: id, name: 'main', token: 'fixture-' + id,
      }))).run();
      const tokens = (modelName: string, ...ids: number[]) => ids.map(tokenId => ({ tokenId, modelName, available: true }));
      await db.insert(s.tokenModelAvailability).values([
        ...tokens('bulk-b', 2, 3), ...tokens('bulk-shared', 2, 258), ...tokens('bulk-a', 2, 6),
      ]).run();
      // 首尾两个直连账号也有令牌，最后一条在下一页。
      await db.insert(s.modelAvailability).values(accounts.map(({ id }) => ({
        accountId: id, modelName: 'bulk-shared', available: true,
      }))).run();

      expect((await search.queryGlobalSearch({ query: 'bulk-', limit: 12 })).models).toEqual([
        { name: 'bulk-shared', accountCount: accounts.length, tokenCount: 2, siteCount: 4 },
        { name: 'bulk-a', accountCount: 2, tokenCount: 2, siteCount: 1 },
      ]);
    });

    it('搜索等待有上限且可取消，正在取消的搜索退出快照后才放行下一条', async () => {
      const { db, schema: s } = database;
      const scan = holdNextModelScan();
      const active = new AbortController();
      const waiting = new AbortController();
      const input = { query: 'target' };
      const first = search.queryGlobalSearch(input, active.signal);
      await scan.started;
      reads.mockClear();
      const queued = Promise.allSettled(Array.from({ length: 16 }, () => search.queryGlobalSearch(input, waiting.signal)));
      try {
        await expect(search.queryGlobalSearch(input)).rejects.toMatchObject({ code: 'READ_FAILED' });
        waiting.abort();
        for (const result of await queued) expect(result).toMatchObject({ status: 'rejected', reason: { name: 'AbortError' } });
        active.abort();
        const next = search.queryGlobalSearch(input);
        expect(reads).not.toHaveBeenCalled();
        expect(await db.select({ id: s.sites.id }).from(s.sites).get()).toEqual({ id: 1 });
        expect(beforeModelScan).toHaveBeenCalledTimes(1);
        scan.resume();
        await expect(first).rejects.toMatchObject({ name: 'AbortError' });
        await expect(next).resolves.toMatchObject({ sites: [{ id: 1 }] });
      } finally {
        waiting.abort();
        scan.resume();
      }
      beforeModelScan.mockRejectedValueOnce(new Error('private-error'));
      await expect(search.queryGlobalSearch(input)).rejects.toMatchObject({
        code: 'READ_FAILED', message: expect.not.stringContaining('private-error'),
      });
      await expect(search.queryGlobalSearch(input)).resolves.toMatchObject({ sites: [{ id: 1 }] });
    });

    if (dialect === 'sqlite') it('搜索排队到上限时 tRPC 提示繁忙，断开的请求让出队位', async () => {
      const app = await createRouteApp((await import('../trpc/index.js')).registerAdminRpc);
      const origin = await app.listen({ host: '127.0.0.1', port: 0 });
      const url = '/api/trpc/search';
      const input = { query: 'target' };
      const scan = holdNextModelScan();
      const first = search.queryGlobalSearch(input);
      await scan.started;
      const waiting = new AbortController();
      const queued = Promise.allSettled(Array.from({ length: 15 }, () => search.queryGlobalSearch(input, waiting.signal)));
      const client = new AbortController();
      const run = vi.spyOn(search, 'queryGlobalSearch');
      const pending = fetch(origin + url, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input), signal: client.signal,
      }).catch(error => error);
      try {
        await vi.waitFor(() => expect(run).toHaveBeenCalledOnce());
        const signal = run.mock.calls[0]![1];
        expect(signal?.aborted).toBe(false);
        const busy = await app.inject({ method: 'POST', url, payload: { query: 'private-input' } });
        expect(busy.statusCode).toBe(503);
        expect(busy.json().error).toMatchObject({
          message: '搜索繁忙，请稍后重试', data: { code: 'SERVICE_UNAVAILABLE', reason: 'READ_FAILED' },
        });
        expect(busy.body).not.toContain('private-input');
        client.abort();
        expect(await pending).toMatchObject({ name: 'AbortError' });
        await vi.waitFor(() => expect(signal?.aborted).toBe(true));
        const next = app.inject({ method: 'POST', url, payload: input });
        await vi.waitFor(() => expect(run).toHaveBeenCalledTimes(3));
        waiting.abort();
        scan.resume();
        expect((await next).json().result.data.sites).toMatchObject([{ id: 1 }]);
      } finally {
        client.abort();
        waiting.abort();
        scan.resume();
        await Promise.allSettled([first, queued, pending]);
      }
    });

    if (dialect === 'sqlite') it('切换运行库时，扫描中和排队中的搜索都不能跟到新连接', async () => {
      const scan = holdNextModelScan();
      const query = () => search.queryGlobalSearch({ query: 'target' });
      const pending = Promise.allSettled([query(), query()]);
      await scan.started;
      try {
        await database.switchRuntimeDatabase('sqlite', '');
      } finally {
        scan.resume();
      }
      for (const result of await pending) expect(result).toMatchObject({ status: 'rejected', reason: { code: 'READ_FAILED' } });
      await expect(query()).resolves.toMatchObject({ sites: [{ id: 1 }] });
    });

    if (dialect === 'sqlite') it('目标库就绪前不接收搜索，初始化失败后原库可重新搜索', async () => {
      const runtime = await import('../runtimeDatabaseBootstrap.js');
      const query = () => search.queryGlobalSearch({ query: 'target' });
      vi.spyOn(runtime, 'ensureRuntimeDatabaseReady').mockImplementationOnce(async () => {
        await expect(query()).rejects.toMatchObject({ code: 'READ_FAILED' });
        throw new Error('initialization failed');
      });
      await expect(database.switchRuntimeDatabase('sqlite', '')).rejects.toThrow('initialization failed');
      await expect(query()).resolves.toMatchObject({ sites: [{ id: 1 }] });
    });

    it('SQLite 分批扫描时可执行其他查询，快照仍一致，取消不返回前几批的计数', async () => {
      const { db, schema: s } = database;
      await db.insert(s.accountTokens).values({ id: 1, accountId: 1, name: 'main', token: 'fixture' }).run();
      const entries = Array.from({ length: 520 }, (_, i) => ({ tokenId: 1, modelName: 'demo-' + i, available: true }));
      await db.insert(s.tokenModelAvailability).values(entries).run();
      const controller = new AbortController();
      const pending = search.queryGlobalSearch({ query: 'demo-' }, controller.signal);
      if (dialect === 'sqlite') await new Promise<void>(resolve => setImmediate(resolve));
      controller.abort();
      await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
      if (dialect !== 'sqlite') return;
      const result = search.queryGlobalSearch({ query: 'demo-' });
      let settled = false;
      void result.then(() => { settled = true; });
      await new Promise<void>(resolve => setImmediate(resolve));
      await db.update(s.sites).set({ status: 'disabled' }).where(eq(s.sites.id, 1)).run();
      expect(settled).toBe(false);
      expect((await result).models.map(model => model.name)).toEqual(['demo-0', 'demo-1', 'demo-10', 'demo-100']);
      expect((await search.queryGlobalSearch({ query: 'demo-' })).models).toEqual([]);
    });

    if (dialect === 'sqlite') it('内存库零命中时也让出队列，跨批写入后不混用两版来源', async () => {
      const { db, schema: s } = database;
      // 迁移连接和运行连接各有自己的 :memory:，只在运行连接上建搜索涉及的空表。
      const tables = await db.all<[string]>(sql`select sql from sqlite_schema where type = 'table' and name in
        ('sites', 'accounts', 'account_tokens', 'checkin_logs', 'proxy_logs', 'model_availability', 'token_model_availability')`);
      await database.switchRuntimeDatabase('sqlite', ':memory:');
      try {
        for (const [statement] of tables) await db.run(sql.raw(statement));
        await db.insert(s.sites).values({ id: 1, name: 'Test', url: 'https://site.invalid', platform: 'new-api' }).run();
        await db.insert(s.accounts).values([
          { id: 1, siteId: 1, accessToken: 'fixture' },
          { id: 2, siteId: 1, accessToken: '', apiToken: 'fixture' },
        ]).run();
        await db.insert(s.accountTokens).values({ id: 1, accountId: 1, name: 'main', token: 'fixture' }).run();
        await db.insert(s.tokenModelAvailability).values(Array.from({ length: 520 }, (_, i) =>
          ({ tokenId: 1, modelName: 'demo-' + i, available: true }))).run();
        await db.insert(s.modelAvailability).values({ accountId: 2, modelName: 'demo-0', available: true }).run();

        let finished = false;
        const missing = search.queryGlobalSearch({ query: 'missing' }).then(result => {
          finished = true;
          return result.models;
        });
        await new Promise<void>(resolve => setImmediate(resolve));
        expect(await db.get(sql`select 1`)).toEqual([1]);
        expect(finished).toBe(false);
        expect(await missing).toEqual([]);

        const result = search.queryGlobalSearch({ query: 'demo-0' });
        await new Promise<void>(resolve => setImmediate(resolve));
        await db.update(s.accountTokens).set({ enabled: false }).run();
        expect((await result).models).toEqual([{ name: 'demo-0', accountCount: 1, tokenCount: 0, siteCount: 1 }]);
      } finally {
        await database.switchRuntimeDatabase('sqlite', '');
      }
    });

    it('提交前失败时回滚清空、批量已读和公告关联事件，不发送通知', async () => {
      const { db, schema: s } = database;
      await db.insert(s.events).values({ id: 100, type: 'status', title: 'fixture' }).run();
      const fail = () => { throw new Error('SQL private-failure'); };
      beforeCommit.mockImplementationOnce(fail);
      await expect(messages.markRecordsRead('events', { ids: [100] })).rejects.toMatchObject({ code: 'WRITE_UNCONFIRMED' });
      beforeCommit.mockImplementationOnce(fail);
      await expect(messages.clearRecords('events')).rejects.toMatchObject({ code: 'WRITE_UNCONFIRMED' });
      getAnnouncements.mockResolvedValue([{ sourceKey: 'announcement:8', title: 'Notice', level: 'info', content: 'News' }]);
      beforeCommit.mockImplementationOnce(fail);
      await expect(messages.syncAnnouncements({ siteId: 1 })).rejects.toMatchObject({
        code: 'WRITE_UNCONFIRMED', message: expect.not.stringMatching(/private-failure|SQL/i),
      });
      expect(notify).not.toHaveBeenCalled();
      expect(await messages.listAnnouncements({})).toMatchObject({ items: [], total: 0 });
      expect(await messages.listEvents({})).toMatchObject({ items: [{ id: 100, read: false }], total: 1 });
    });

    it('公告和事件已提交但回执丢失时中止同步，不重试、不通知、不继续拉取其他站点', async () => {
      const { db, schema: s } = database;
      await db.insert(s.sites).values({ id: 2, name: 'Other', url: 'https://other.invalid', platform: 'new-api' }).run();
      getAnnouncements.mockResolvedValue([
        { sourceKey: 'notice:1', title: 'First', level: 'info', content: 'News' },
        { sourceKey: 'notice:2', title: 'Next', level: 'info', content: 'News' },
      ]);
      afterCommit.mockImplementationOnce(() => { throw new Error('SQL private-failure'); });
      const { syncSiteAnnouncements } = await import('./siteAnnouncementService.js');
      await expect(syncSiteAnnouncements()).rejects.toMatchObject({
        code: 'WRITE_UNCONFIRMED', message: expect.not.stringMatching(/private-failure|SQL/i),
      });
      expect(afterCommit).toHaveBeenCalledTimes(1);
      expect(getAnnouncements).toHaveBeenCalledTimes(1);
      expect(notify).not.toHaveBeenCalled();
      const saved = await messages.listAnnouncements({});
      expect(saved).toMatchObject({ items: [{ title: 'First' }], total: 1, globalUnread: 1 });
      expect(await messages.listEvents({})).toMatchObject({
        items: [{ relatedId: saved.items[0].id, relatedType: 'site_announcement' }], total: 1, globalUnread: 1,
      });
    });

    if (dialect === 'sqlite') it('已读事务遇到数据库错误时全部回滚且不暴露内部错误', async () => {
      const { db, schema: s } = database;
      await db.insert(s.events).values([1, 2].map(id => ({ id, type: 'status', title: 'fixture' }))).run();
      await db.run(sql`create trigger reject_read before update on events when new.id = 2 begin select raise(abort, 'private-error'); end`);
      try {
        await expect(messages.markRecordsRead('events', { ids: [1, 2] })).rejects.toMatchObject({
          code: 'WRITE_UNCONFIRMED', message: expect.not.stringMatching(/private-error|SQL|update/i),
        });
        expect((await messages.readUnreadCounts()).events).toBe(2);
      } finally {
        await db.run(sql`drop trigger reject_read`);
      }
    });
  });
}
