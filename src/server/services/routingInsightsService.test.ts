import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eq } from 'drizzle-orm';
import type { ProxySourceSnapshot } from './proxySourceSnapshot.js';
import { composeProxyLogMessage } from './proxyLogMessage.js';

type Database = typeof import('../db/index.js');
describe('routing insights persisted facts', () => {
  let db: Database['db'];
  let schema: Database['schema'];
  let query: typeof import('./proxyLogQueryService.js');
  let insights: typeof import('./routingInsightsService.js');
  let projection: typeof import('./usageAggregationService.js');
  beforeAll(async () => {
    process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'metapi-routing-insights-'));
    await import('../db/migrate.js');
    ({ db, schema } = await import('../db/index.js'));
    query = await import('./proxyLogQueryService.js');
    insights = await import('./routingInsightsService.js');
    projection = await import('./usageAggregationService.js');
  });
  beforeEach(async () => {
    await db.delete(schema.analyticsProjectionCheckpoints).run();
    await db.delete(schema.insightDayUsage).run();
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
    await db.delete(schema.settings).run();
  });
  afterAll(() => {
    delete process.env.DATA_DIR;
  });
  async function owner() {
    const site = await db
      .insert(schema.sites)
      .values({ name: 'Original site', url: 'https://insight.invalid', platform: 'new-api' })
      .returning()
      .get();
    const account = await db
      .insert(schema.accounts)
      .values({ siteId: site.id, username: 'alice', accessToken: 'private' })
      .returning()
      .get();
    const source: ProxySourceSnapshot = {
      version: 1,
      accountId: account.id,
      siteId: site.id,
      siteName: site.name,
      platform: site.platform,
      credentialType: 'session',
      provider: null,
      accountIdentityRevision: 1,
      tokenId: null,
      tokenRevision: null,
    };
    return { site, account, source };
  }
  it('按下游密钥和客户端筛选时，列表、汇总和导出范围一致；不传时返回全部', async () => {
    const createdAt = '2026-12-07 04:00:00';
    await db
      .insert(schema.proxyLogs)
      .values([
        { modelRequested: 'a', status: 'success', downstreamApiKeyId: 7, clientFamily: 'codex', createdAt },
        { modelRequested: 'b', status: 'failed', downstreamApiKeyId: 7, clientFamily: 'claude_code', createdAt },
        { modelRequested: 'c', status: 'success', downstreamApiKeyId: 8, clientFamily: 'codex', createdAt },
        { modelRequested: 'd', status: 'success', createdAt },
      ])
      .run();
    const models = async (filter: Parameters<typeof query.queryInsightLogs>[0]) => {
      const page = await query.queryInsightLogs(filter);
      const exported = await query.prepareInsightLogExport({
        ...filter,
        from: '2026-12-07T00:00:00Z',
        to: '2026-12-08T00:00:00Z',
      }, Date.parse('2026-12-08T00:00:00Z'));
      expect(page.summary.totalCount).toBe(page.items.length);
      expect(exported.count).toBe(page.items.length);
      return page.items.map((row) => row.modelRequested).sort();
    };
    expect(await models({})).toEqual(['a', 'b', 'c', 'd']);
    expect(await models({ downstreamApiKeyId: 7 })).toEqual(['a', 'b']);
    expect(await models({ clientFamily: 'codex' })).toEqual(['a', 'c']);
    expect(await models({ downstreamApiKeyId: 7, clientFamily: 'codex' })).toEqual(['a']);
  });
  it('搜索排除协议元信息，仍能匹配原有前缀和报错正文', async () => {
    const wire = '[wire:1|responses|sse|completed|/v1/responses,http,|/v1/responses,sse,oauth_refresh]';
    const createdAt = '2026-12-07 04:00:00';
    await db.insert(schema.proxyLogs).values({
      modelRequested: 'alpha', status: 'success', createdAt, errorMessage: wire,
    }).run();
    for (const search of ['http', 'sse', 'completed', 'responses', 'oauth_refresh', '1']) {
      const page = await query.queryInsightLogs({ search });
      expect(page, search).toMatchObject({ items: [], total: 0, summary: { totalCount: 0 } });
    }

    const legacy = '[client:codex] [session:turn-x] [downstream:/v1/responses] [upstream:/messages] [usage:self-log]';
    const error = 'HTTP 502 ] [wire:provider] gateway failed';
    await db.insert(schema.proxyLogs).values([
      { modelRequested: 'beta', status: 'failed', createdAt, errorMessage: `${wire} ${legacy} ${error}` },
      { modelRequested: 'gamma', status: 'failed', createdAt, errorMessage: `${legacy} ${error}` },
    ]).run();
    for (const search of ['codex', 'turn-x', 'responses', '/messages', 'self-log', 'HTTP 502', '[wire:provider]', 'gateway']) {
      const page = await query.queryInsightLogs({ search, limit: 1, offset: 1 });
      const message = page.items[0]?.errorMessage;
      expect(message).not.toContain('turn-x');
      expect(message?.replace(/\[session:[a-f0-9]+\]/, '[session:turn-x]')).toBe(`${legacy} ${error}`);
      expect(page, search).toMatchObject({
        items: [{ modelRequested: 'beta' }],
        total: 2, summary: { totalCount: 2, failedCount: 2, successCount: 0 },
      });
    }
    for (const [search, count] of [['oauth_refresh', 0], ['HTTP 502', 2]] as const) {
      const prepared = await query.prepareInsightLogExport({ search }, Date.parse('2026-12-08T00:00:00Z'));
      const rows: string[] = [];
      for await (const row of prepared.csv) rows.push(row);
      expect(prepared.count).toBe(count);
      expect(rows).toHaveLength(count + 1);
      if (count) expect(rows.slice(1).map((row) => row.split(',')[2])).toEqual(['"beta"', '"gamma"']);
    }
  });

  it('SQLite 搜索与读取都只去掉写入方的首段协议记录', async () => {
    const body = '[wire:1|responses|sse|completed|/v1/responses,sse,oauth_refresh] bad request';
    const errorMessage = composeProxyLogMessage({
      protocol: { downstreamProtocol: 'chat', downstreamTransport: 'http', streamEndReason: null, dispatches: [] },
      downstreamPath: '/v1/chat/completions', errorMessage: body,
    });
    await db.insert(schema.proxyLogs).values({ status: 'failed', errorMessage }).run();
    expect(await query.queryInsightLogs({ search: 'oauth_refresh' })).toMatchObject({
      items: [{ protocol: { downstreamProtocol: 'chat' }, errorMessage: `[downstream:/v1/chat/completions] ${body}` }],
      total: 1, summary: { totalCount: 1 },
    });
    expect((await query.queryInsightLogs({ search: 'wire:1|chat' })).total).toBe(0);
  });

  it('格式错误、版本未知、出现在正文中的 wire 文本保持可搜索', async () => {
    for (const errorMessage of [
      '[wire:1|responses|sse|completed|/v1/messages,http,invalid] bad request',
      '[wire:1|responses|sse|completed',
      '[wire:2|responses|sse|completed] old',
      'HTTP 502 [wire:1|responses|sse|completed] in body',
      '[wire:1|chat|http|] [downstream:/chat] [wire:1|responses|sse|completed] in body',
    ]) {
      await db.insert(schema.proxyLogs).values({ status: 'failed', errorMessage }).run();
    }
    const page = await query.queryInsightLogs({ search: 'completed' });
    expect(page.total).toBe(5);
    expect(page.items.every((item) => item.errorMessage?.includes('completed'))).toBe(true);
  });

  it('密钥和客户端条件从查询串读取，非法值会被拒绝', async () => {
    const { insightLogQuerySchema } = await import('../contracts/insightLogQuery.js');
    expect(insightLogQuerySchema.parse({ downstreamApiKeyId: '7', clientFamily: 'codex' })).toEqual({
      downstreamApiKeyId: 7,
      clientFamily: 'codex',
    });
    expect(insightLogQuerySchema.parse({})).toEqual({});
    expect(insightLogQuerySchema.safeParse({ downstreamApiKeyId: '0' }).success).toBe(false);
    expect(insightLogQuerySchema.safeParse({ clientFamily: '' }).success).toBe(false);
    expect(insightLogQuerySchema.safeParse({ clientFamily: 'x'.repeat(65) }).success).toBe(false);
  });
  it('uses the identical combined filter for pagination, summary and exports beyond a page', async () => {
    const { account, source } = await owner();
    await db
      .insert(schema.proxyLogs)
      .values(
        Array.from({ length: 151 }, (_, index) => ({
          accountId: account.id,
          modelRequested: 'match-model',
          status: 'failed',
          terminationReason: 'upstream_error' as const,
          accessTypeSnapshot: 'account' as const,
          sourceSnapshot: JSON.stringify(source),
          createdAt: '2026-12-07 04:00:00',
          latencyMs: index === 150 ? null : index,
          totalTokens: index === 150 ? null : 10,
          estimatedCost: index === 150 ? null : 0,
        })),
      )
      .run();
    await db
      .insert(schema.proxyLogs)
      .values({
        accountId: account.id,
        modelRequested: 'match-model',
        status: 'success',
        accessTypeSnapshot: 'oauth',
        createdAt: '2026-12-07 04:00:00',
        latencyMs: 9999,
      })
      .run();
    const filter = {
      status: 'failed' as const,
      accountId: account.id,
      siteId: source.siteId,
      accessType: 'account' as const,
      search: 'match',
      from: '2026-12-07T00:00:00Z',
      to: '2026-12-08T00:00:00Z',
    };
    const page = await query.queryInsightLogs({ ...filter, limit: 50 });
    const exported = await query.queryInsightLogs({ ...filter, export: true });
    expect(page.items).toHaveLength(50);
    expect(exported.items).toHaveLength(151);
    expect(exported.export.complete).toBe(true);
    expect(page.summary).toEqual(exported.summary);
    expect(page.summary).toMatchObject({
      totalCount: 151,
      failedCount: 151,
      successCount: 0,
      tokenSamples: 150,
      totalTokens: 1500,
      costSamples: 150,
      estimatedCost: 0,
      latencySamples: 150,
      averageLatencyMs: 74.5,
    });
  });
  it('freezes old identity metadata and preserves day aggregates through resource deletion and raw cleanup', async () => {
    const { account, site, source } = await owner();
    await db
      .insert(schema.proxyLogs)
      .values([
        {
          accountId: account.id,
          sourceSnapshot: JSON.stringify(source),
          accessTypeSnapshot: 'account',
          terminationReason: 'completed',
          status: 'success',
          modelActual: 'gpt-4.1',
          totalTokens: 20,
          estimatedCost: 0.2,
          createdAt: '2026-12-01 04:00:00',
        },
        {
          accountId: account.id,
          status: 'failed',
          modelActual: 'old-model',
          totalTokens: null,
          estimatedCost: null,
          createdAt: '2026-12-01 05:00:00',
        },
      ])
      .run();
    await projection.runUsageAggregationProjectionPass();
    await projection.runUsageAggregationProjectionPass();
    await db
      .update(schema.accounts)
      .set({ oauthProvider: 'codex', identityRevision: 2 })
      .where(eq(schema.accounts.id, account.id))
      .run();
    await db
      .update(schema.sites)
      .set({ name: 'Renamed' })
      .where(eq(schema.sites.id, site.id))
      .run();
    const before = await query.queryInsightLogs({});
    expect(before.items.find((row) => row.accessType === 'account')?.siteName).toBe(
      'Original site',
    );
    expect(before.items.find((row) => row.accessType === 'account')?.username).toBeNull();
    expect(before.items.find((row) => row.modelActual === 'old-model')?.accessType).toBe('unknown');
    await db.delete(schema.accounts).where(eq(schema.accounts.id, account.id)).run();
    await db.delete(schema.sites).where(eq(schema.sites.id, site.id)).run();
    expect((await query.queryInsightLogs({ siteId: source.siteId })).total).toBe(1);
    expect((await query.queryInsightLogs({ accountId: account.id })).total).toBe(2);
    const { cleanupUsageLogs } = await import('./logCleanupService.js');
    await cleanupUsageLogs(1, Date.parse('2026-12-07T12:00:00Z'));
    expect(await db.select().from(schema.proxyLogs).all()).toHaveLength(0);
    const rows = await db.select().from(schema.insightDayUsage).all();
    expect(rows).toHaveLength(2);
    expect(rows.find((row) => row.accessType === 'account')).toMatchObject({
      successCount: 1,
      estimatedCost: 0.2,
      totalTokens: 20,
      costSamples: 1,
    });
    expect(rows.find((row) => row.accessType === 'unknown')).toMatchObject({
      failedCount: 1,
      costSamples: 0,
      totalTokenSamples: 0,
    });
    const result = await insights.readRoutingInsightSamples('all', Date.parse('2026-12-07T12:00:00Z'));
    expect(result.calendar.days.find((day) => day.date === '2026-12-01')).toMatchObject({
      calls: 2,
      spend: 0.2,
      tokens: 20,
    });
    expect(result.coverage.reason).toContain('原始日志留存不足');
    expect(result.coverage.from).toBeDefined();
  });
  it('只有启用采集之前真的有过调用，才算统计不完整', async () => {
    await db
      .insert(schema.analyticsProjectionCheckpoints)
      .values({
        projectorKey: 'routing-insights-v1',
        createdAt: '2026-12-07T09:00:00Z',
        lastProxyLogId: 0,
      })
      .run();
    const now = Date.parse('2026-12-07T12:00:00Z');
    await db
      .insert(schema.proxyLogs)
      .values({ status: 'success', createdAt: '2026-12-07 10:00:00' })
      .run();
    expect((await insights.readRoutingInsightSamples('all', now)).coverage).toMatchObject({
      complete: true,
      reason: [],
    });
    await db
      .insert(schema.proxyLogs)
      .values({ status: 'success', createdAt: '2026-12-07 08:00:00' })
      .run();
    // 旧记录没有渠道信息，按渠道筛选时也要说明。
    for (const scope of ['all', 'account'] as const)
      expect((await insights.readRoutingInsightSamples(scope, now)).coverage).toMatchObject({
        complete: false,
        reason: ['窗口起点早于统计采集启用时间'],
      });
  });
  it('streams a stable CSV across pages, escapes formulas and rejects oversized exports before producing data', async () => {
    await db
      .insert(schema.proxyLogs)
      .values(
        Array.from({ length: 1002 }, (_, index) => ({
          status: 'failed',
          errorMessage: index === 0
            ? '[wire:1|chat|sse|upstream_error|/v1/messages,http,|/v1/messages,sse,body] [downstream:/v1/chat/completions]'
            : '[downstream:/v1/chat/completions]',
          modelRequested: index === 0 ? ' =HYPERLINK("bad")' : 'matched',
          createdAt: '2026-12-07 04:00:00',
          totalTokens: 10,
        })),
      )
      .run();
    const prepared = await query.prepareInsightLogExport(
      { status: 'failed', from: '2026-12-07T00:00:00Z', to: '2026-12-08T00:00:00Z' },
      Date.parse('2026-12-07T12:00:00Z'),
    );
    await db
      .insert(schema.proxyLogs)
      .values({
        status: 'failed',
        modelRequested: 'late-backdated',
        createdAt: '2026-12-07 04:00:00',
      })
      .run();
    const parts: string[] = [];
    for await (const part of prepared.csv) parts.push(part);
    expect(prepared.count).toBe(1002);
    expect(parts).toHaveLength(1003);
    expect(parts[0]).toContain('downstreamProtocol,upstreamProtocol,upstreamEndpoint');
    expect(parts[1]).toContain('"chat","messages","/v1/messages","sse","sse","true","2","body","upstream_error"');
    expect(parts[2].trim()).toMatch(/(?:,""){9}$/);
    expect(parts.join('')).toContain('\' =HYPERLINK(""bad"")');
    expect(parts.join('')).not.toContain('late-backdated');
    await expect(
      query.prepareInsightLogExport(
        { from: '2026-10-01T00:00:00Z' },
        Date.parse('2026-12-07T12:00:00Z'),
      ),
    ).rejects.toThrow('31 天');
    for (let batch = 0; batch < 9; batch += 1)
      await db
        .insert(schema.proxyLogs)
        .values(
          Array.from({ length: 1000 }, () => ({
            status: 'failed',
            createdAt: '2026-12-07 04:00:00',
          })),
        )
        .run();
    await expect(
      query.prepareInsightLogExport(
        { from: '2026-12-07T00:00:00Z' },
        Date.parse('2026-12-07T12:00:00Z'),
      ),
    ).rejects.toThrow('10000');
  });
  it('没有选中通道的失败调用计入总数，但不算分不清渠道', async () => {
    const { account } = await owner();
    const createdAt = new Date(Date.now() - 60_000).toISOString().slice(0, 19).replace('T', ' ');
    await db
      .insert(schema.proxyLogs)
      .values([
        { createdAt, modelRequested: 'no-channel', status: 'failed', httpStatus: 503, totalTokens: 0 },
        { createdAt, modelRequested: 'legacy', status: 'success', accountId: account.id, totalTokens: 1 },
        // 导入备份后找不到原账号的旧日志，仍然分不清渠道。
        { createdAt, modelRequested: 'orphan', modelActual: 'orphan', status: 'success', totalTokens: 1 },
        { createdAt, modelRequested: 'orphan', modelActual: 'orphan', status: 'failed', httpStatus: 503, totalTokens: 0 },
      ])
      .run();

    const result = await insights.readRoutingInsightSamples('all');

    expect(result.scopeCounts.all).toBe(4);
    expect(result.coverage.unknownAccessCount).toBe(3);
  });

  it('keeps uncollected days missing, collected idle days zero, and scopes frozen snapshots', async () => {
    await db
      .insert(schema.analyticsProjectionCheckpoints)
      .values({
        projectorKey: 'routing-insights-v1',
        createdAt: '2026-12-01T00:00:00Z',
        lastProxyLogId: 0,
      })
      .run();
    const { source } = await owner();
    await db
      .insert(schema.proxyLogs)
      .values([
        {
          status: 'success',
          accessTypeSnapshot: 'account',
          sourceSnapshot: JSON.stringify(source),
          totalTokens: 0,
          estimatedCost: 0,
          createdAt: '2026-12-07 11:59:30',
        },
        {
          status: 'failed',
          accessTypeSnapshot: 'oauth',
          sourceSnapshot: JSON.stringify({ ...source, credentialType: 'oauth', provider: 'codex' }),
          totalTokens: null,
          estimatedCost: null,
          createdAt: '2026-12-07 11:59:40',
        },
        { status: 'retried', accountId: source.accountId, createdAt: '2026-12-06 11:00:00' },
        { status: 'success', createdAt: '2026-12-04 11:00:00' },
      ])
      .run();
    await projection.runUsageAggregationProjectionPass();
    const now = Date.parse('2026-12-07T12:00:00Z');
    const all = await insights.readRoutingInsightSamples('all', now);
    const account = await insights.readRoutingInsightSamples('account', now);
    const oauth = await insights.readRoutingInsightSamples('oauth', now);
    const compact = await insights.readRoutingInsights('all', now);
    expect(compact.samples).toEqual([]);
    expect(compact.aggregates?.totals).toMatchObject({ allCalls: 3, calls24h: 2, failed24h: 1 });
    expect(compact.coverage).toEqual(all.coverage);
    expect(compact.calendar).toEqual(all.calendar);
    expect(all.samples).toHaveLength(3);
    expect(account.samples).toHaveLength(1);
    expect(oauth.samples).toHaveLength(1);
    expect(all.scopeCounts).toEqual({ all: 3, account: 1, oauth: 1, unknown: 1 });
    expect(all.samples.length).toBe(
      account.samples.length + oauth.samples.length + all.coverage.unknownAccessCount,
    );
    const calls = (result: typeof all) =>
      result.calendar.days.reduce((sum, day) => sum + (day.calls ?? 0), 0);
    const unknownDays = await db
      .select()
      .from(schema.insightDayUsage)
      .where(eq(schema.insightDayUsage.accessType, 'unknown'))
      .all();
    const unknownCalls = unknownDays.reduce(
      (sum, day) => sum + day.successCount + day.failedCount + day.retriedCount,
      0,
    );
    expect(calls(all)).toBe(4);
    expect(calls(all)).toBe(calls(account) + calls(oauth) + unknownCalls);
    expect(account.calendar.days.find((day) => day.date === '2026-12-07')).toMatchObject({
      calls: 1,
      spend: 0,
      tokens: 0,
    });
    expect(oauth.calendar.days.find((day) => day.date === '2026-12-07')).toMatchObject({
      calls: 1,
      spend: null,
      tokens: null,
    });
    expect(account.samples[0]).toMatchObject({ totalTokens: 0, estimatedCost: 0 });
    expect(oauth.samples[0]?.totalTokens).toBeNull();
    expect(all.calendar.days.find((day) => day.date === '2026-11-30')?.calls).toBeNull();
    expect(all.calendar.days.find((day) => day.date === '2026-12-03')).toMatchObject({
      calls: 0,
      spend: 0,
      tokens: 0,
      complete: true,
    });
    expect(all.coverage.complete).toBe(true);
  });
});
