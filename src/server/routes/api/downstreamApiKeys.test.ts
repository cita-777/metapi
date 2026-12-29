import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { keyRpc } from '../../test-fixtures/keyRpc.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';
import { PgDialect } from 'drizzle-orm/pg-core';

type DbModule = typeof import('../../db/index.js');

describe('downstream api keys routes', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('../../trpc/index.js');

    app = await createRouteApp(routesModule.registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.downstreamApiKeys).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.sites).run();
  });

  it('builds postgres trend buckets by casting text timestamps before date_trunc', async () => {
    const trendServiceModule = await import('../../services/downstreamApiKeyTrendService.js') as Record<string, any>;

    expect(typeof trendServiceModule.buildBucketTsExpressionForDialect).toBe('function');

    const expression = trendServiceModule.buildBucketTsExpressionForDialect('postgres', schema.proxyLogs.createdAt, 3600);
    const rendered = new PgDialect().sqlToQuery(expression).sql;

    expect(rendered).toContain('date_trunc');
    expect(rendered).toContain('cast');
    expect(rendered).toContain('timestamp');
  });

  it('creates, updates, resets and deletes downstream api keys', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'portal-site',
      url: 'https://portal.example.com',
      status: 'active',
      platform: 'openai',
    }).returning().get();
    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.2',
      displayName: 'portal-route',
      enabled: true,
    }).returning().get();

    const createRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'portal-key',
        key: 'sk-portal-key-001',
        description: 'portal consumer',
        groupName: '项目A',
        tags: ['移动端', 'VIP'],
        enabled: true,
        maxCost: 12.5,
        maxRequests: 500,
        supportedModels: ['gpt-5.2', 'claude-sonnet-4-5'],
        allowedRouteIds: [route.id],
        siteWeightMultipliers: { [site.id]: 1.2 },
      });

    expect(createRes.statusCode).toBe(200);
    const createdBody = createRes.json();
    expect(createRes.body).not.toContain('sk-portal-key-001');
    expect(createdBody).toMatchObject({
      name: 'portal-key',
      keyMasked: expect.any(String),
      groupName: '项目A',
      tags: ['移动端', 'VIP'],
      maxCost: 12.5,
      maxRequests: 500,
      supportedModels: ['gpt-5.2', 'claude-sonnet-4-5'],
      allowedRouteIds: [route.id],
    });

    const keyId = createdBody.id as number;

    const updateRes = await keyRpc(app, 'downstreamKeys.edit', { id: keyId, patch: {
        name: 'portal-key-updated',
        key: 'sk-portal-key-001',
        groupName: '项目B',
        tags: ['批量候选', 'VIP'],
        enabled: false,
        maxCost: 20,
        maxRequests: 900,
      } });

    expect(updateRes.statusCode).toBe(200);
    expect(updateRes.json()).toMatchObject({
      id: keyId,
      name: 'portal-key-updated',
      groupName: '项目B',
      tags: ['批量候选', 'VIP'],
      enabled: false,
      maxCost: 20,
      maxRequests: 900,
    });

    await db.update(schema.downstreamApiKeys).set({
      usedCost: 5.5,
      usedRequests: 123,
    }).where(eq(schema.downstreamApiKeys.id, keyId)).run();

    const resetRes = await keyRpc(app, 'downstreamKeys.batch', { ids: [keyId], action: 'resetUsage' });

    expect(resetRes.statusCode).toBe(200);
    expect(resetRes.json().outcomes).toEqual([{ id: keyId, status: 'updated' }]);

    const resetRow = await db.select().from(schema.downstreamApiKeys)
      .where(eq(schema.downstreamApiKeys.id, keyId))
      .get();
    expect(resetRow?.usedCost).toBe(0);
    expect(resetRow?.usedRequests).toBe(0);

    const deleteRes = await keyRpc(app, 'downstreamKeys.batch', { ids: [keyId], action: 'delete' });

    expect(deleteRes.statusCode).toBe(200);
    expect(deleteRes.json().outcomes).toEqual([{ id: keyId, status: 'updated' }]);

    const listRes = await keyRpc(app, 'downstreamKeys.list');
    expect(listRes.statusCode).toBe(200);
    expect(listRes.json()).toEqual([]);
  });

  it('clears nullable editor fields when updating a downstream api key', async () => {
    const createRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'editor-key',
        key: 'sk-editor-key-001',
        description: 'editor consumer',
        groupName: '项目A',
        enabled: true,
        expiresAt: '2026-12-31T00:00:00.000Z',
        maxCost: 12.5,
        maxRequests: 500,
      });

    expect(createRes.statusCode).toBe(200);
    const keyId = createRes.json().id;

    const updateRes = await keyRpc(app, 'downstreamKeys.edit', { id: keyId, patch: {
        name: 'editor-key-updated',
        key: 'sk-editor-key-001',
        description: '',
        groupName: null,
        enabled: true,
        expiresAt: null,
        maxCost: null,
        maxRequests: null,
      } });

    expect(updateRes.statusCode).toBe(200);
    expect(updateRes.json()).toMatchObject({
      id: keyId,
      name: 'editor-key-updated',
      description: null,
      groupName: null,
      expiresAt: null,
      maxCost: null,
      maxRequests: null,
    });

    const row = await db.select().from(schema.downstreamApiKeys)
      .where(eq(schema.downstreamApiKeys.id, keyId))
      .get();
    expect(row).toMatchObject({
      name: 'editor-key-updated',
      description: null,
      groupName: null,
      expiresAt: null,
      maxCost: null,
      maxRequests: null,
    });
  });

  it('roundtrips excluded sites and excluded credentials through create, update, and list', async () => {
    const siteA = await db.insert(schema.sites).values({
      name: 'site-a',
      url: 'https://site-a.example.com',
      status: 'active',
      platform: 'new-api',
    }).returning().get();
    const siteB = await db.insert(schema.sites).values({
      name: 'site-b',
      url: 'https://site-b.example.com',
      status: 'active',
      platform: 'new-api',
    }).returning().get();

    const accountA = await db.insert(schema.accounts).values({
      siteId: siteA.id,
      username: 'account-a',
      accessToken: 'access-a',
      apiToken: 'sk-default-a',
      status: 'active',
    }).returning().get();
    const accountB = await db.insert(schema.accounts).values({
      siteId: siteB.id,
      username: 'account-b',
      accessToken: 'access-b',
      apiToken: 'sk-default-b',
      status: 'active',
    }).returning().get();

    const tokenA = await db.insert(schema.accountTokens).values({
      accountId: accountA.id,
      name: 'token-a',
      token: 'sk-token-a',
      enabled: true,
      isDefault: true,
      valueStatus: 'ready',
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.2',
      displayName: 'portal-route',
      enabled: true,
    }).returning().get();

    const createRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'exclude-key',
        key: 'sk-exclude-key-001',
        allowedRouteIds: [route.id],
        excludedSiteIds: [siteB.id],
        excludedCredentialRefs: [
          { kind: 'default_api_key', siteId: siteB.id, accountId: accountB.id },
          { kind: 'account_token', siteId: siteA.id, accountId: accountA.id, tokenId: tokenA.id },
        ],
      });

    expect(createRes.statusCode).toBe(200);
    expect(createRes.json()).toMatchObject({
      excludedSiteIds: [siteB.id],
      excludedCredentialRefs: [
        { kind: 'account_token', siteId: siteA.id, accountId: accountA.id, tokenId: tokenA.id },
        { kind: 'default_api_key', siteId: siteB.id, accountId: accountB.id },
      ],
    });

    const keyId = createRes.json().id as number;
    const updateRes = await keyRpc(app, 'downstreamKeys.edit', { id: keyId, patch: {
        excludedSiteIds: [siteB.id, siteA.id, siteB.id],
        excludedCredentialRefs: [
          { kind: 'default_api_key', siteId: siteB.id, accountId: accountB.id },
          { kind: 'account_token', siteId: siteA.id, accountId: accountA.id, tokenId: tokenA.id },
          { kind: 'account_token', siteId: siteA.id, accountId: accountA.id, tokenId: tokenA.id },
        ],
      } });

    expect(updateRes.statusCode).toBe(200);
    expect(updateRes.json()).toMatchObject({
      excludedSiteIds: [siteA.id, siteB.id],
      excludedCredentialRefs: [
        { kind: 'account_token', siteId: siteA.id, accountId: accountA.id, tokenId: tokenA.id },
        { kind: 'default_api_key', siteId: siteB.id, accountId: accountB.id },
      ],
    });

    const listRes = await keyRpc(app, 'downstreamKeys.list');

    expect(listRes.statusCode).toBe(200);
    expect(listRes.json()).toMatchObject([
        expect.objectContaining({
          id: keyId,
          excludedSiteIds: [siteA.id, siteB.id],
          excludedCredentialRefs: [
            { kind: 'account_token', siteId: siteA.id, accountId: accountA.id, tokenId: tokenA.id },
            { kind: 'default_api_key', siteId: siteB.id, accountId: accountB.id },
          ],
        }),
    ]);
  });

  it('rejects unknown or mismatched exclusion references', async () => {
    const siteA = await db.insert(schema.sites).values({
      name: 'site-a',
      url: 'https://site-a.example.com',
      status: 'active',
      platform: 'new-api',
    }).returning().get();
    const siteB = await db.insert(schema.sites).values({
      name: 'site-b',
      url: 'https://site-b.example.com',
      status: 'active',
      platform: 'new-api',
    }).returning().get();
    const accountA = await db.insert(schema.accounts).values({
      siteId: siteA.id,
      username: 'account-a',
      accessToken: 'access-a',
      apiToken: 'sk-default-a',
      status: 'active',
    }).returning().get();
    const accountB = await db.insert(schema.accounts).values({
      siteId: siteB.id,
      username: 'account-b',
      accessToken: 'access-b',
      apiToken: null,
      status: 'active',
    }).returning().get();
    const tokenA = await db.insert(schema.accountTokens).values({
      accountId: accountA.id,
      name: 'token-a',
      token: 'sk-token-a',
      enabled: true,
      isDefault: true,
      valueStatus: 'ready',
    }).returning().get();

    const unknownSiteRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'bad-site',
        key: 'sk-bad-site-001',
        excludedSiteIds: [999999],
      });
    expect(unknownSiteRes.statusCode).toBe(400);

    const mismatchedTokenRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'bad-token',
        key: 'sk-bad-token-001',
        excludedCredentialRefs: [
          { kind: 'account_token', siteId: siteB.id, accountId: accountA.id, tokenId: tokenA.id },
        ],
      });
    expect(mismatchedTokenRes.statusCode).toBe(400);

    const missingDefaultApiKeyRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'bad-default',
        key: 'sk-bad-default-001',
        excludedCredentialRefs: [
          { kind: 'default_api_key', siteId: siteB.id, accountId: accountB.id },
        ],
      });
    expect(missingDefaultApiKeyRes.statusCode).toBe(400);
  });

  it('supports batch enable/disable/reset/delete operations', async () => {
    const inserted = await db.insert(schema.downstreamApiKeys).values([
      {
        name: 'batch-a',
        key: 'sk-batch-a-001',
        enabled: true,
        usedCost: 1.2,
        usedRequests: 12,
      },
      {
        name: 'batch-b',
        key: 'sk-batch-b-001',
        enabled: false,
        usedCost: 2.4,
        usedRequests: 24,
      },
    ]).returning().all();

    const disableRes = await keyRpc(app, 'downstreamKeys.batch', {
        ids: [inserted[0].id, inserted[1].id],
        action: 'disable',
      });
    expect(disableRes.statusCode).toBe(200);
    expect(disableRes.json()).toMatchObject({
      outcomes: [{ id: inserted[0].id, status: 'updated' }, { id: inserted[1].id, status: 'unchanged' }],

    });

    const disabledRows = await db.select().from(schema.downstreamApiKeys).all();
    expect(disabledRows.every((row) => row.enabled === false)).toBe(true);

    const resetRes = await keyRpc(app, 'downstreamKeys.batch', {
        ids: [inserted[0].id, inserted[1].id],
        action: 'resetUsage',
      });
    expect(resetRes.statusCode).toBe(200);
    const resetRows = await db.select().from(schema.downstreamApiKeys).all();
    expect(resetRows.every((row) => Number(row.usedCost) === 0 && Number(row.usedRequests) === 0)).toBe(true);

    const deleteRes = await keyRpc(app, 'downstreamKeys.batch', {
        ids: [inserted[0].id, inserted[1].id],
        action: 'delete',
      });
    expect(deleteRes.statusCode).toBe(200);
    expect(await db.select().from(schema.downstreamApiKeys).all()).toHaveLength(0);
  });

  it('supports batch metadata update for group and tags', async () => {
    const inserted = await db.insert(schema.downstreamApiKeys).values([
      {
        name: 'meta-a',
        key: 'sk-meta-a-001',
        groupName: '旧分组',
        tags: JSON.stringify(['旧标签']),
        enabled: true,
      },
      {
        name: 'meta-b',
        key: 'sk-meta-b-001',
        tags: JSON.stringify(['旧标签', '公共']),
        enabled: true,
      },
    ]).returning().all();

    const res = await keyRpc(app, 'downstreamKeys.batch', {
        ids: inserted.map((item) => item.id),
        action: 'updateMetadata',
        groupOperation: 'set',
        groupName: '新分组',
        tagOperation: 'append',
        tags: ['项目A', '公共'],
      });

    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({
      outcomes: inserted.map(({ id }) => ({ id, status: 'updated' })),

    });

    const rows = await db.select().from(schema.downstreamApiKeys).all();
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(row.groupName).toBe('新分组');
    }
    const views = rows.map((row) => ({
      id: row.id,
      groupName: row.groupName,
      tags: JSON.parse(String(row.tags || '[]')),
    }));
    expect(views).toContainEqual(expect.objectContaining({ tags: ['旧标签', '项目A', '公共'] }));
    expect(views).toContainEqual(expect.objectContaining({ tags: ['旧标签', '公共', '项目A'] }));
  });

  it('rejects duplicate key creation and invalid batch action', async () => {
    const firstRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'dup-a',
        key: 'sk-dup-key-001',
      });
    expect(firstRes.statusCode).toBe(200);

    const duplicateRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'dup-b',
        key: 'sk-dup-key-001',
      });
    expect(duplicateRes.statusCode).toBe(409);
    expect(duplicateRes.json()).toMatchObject({
      message: 'API key 已存在',
    });

    const invalidBatchRes = await keyRpc(app, 'downstreamKeys.batch', {
        ids: [999],
        action: 'archive',
      });
    expect(invalidBatchRes.statusCode).toBe(400);
    expect(invalidBatchRes.json()).toMatchObject({
      data: { code: 'BAD_REQUEST' },
    });
  });

  it('rejects duplicate key update with conflict status', async () => {
    const firstRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'dup-a',
        key: 'sk-dup-key-001',
      });
    expect(firstRes.statusCode).toBe(200);

    const secondRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'dup-b',
        key: 'sk-dup-key-002',
      });
    expect(secondRes.statusCode).toBe(200);

    const secondId = secondRes.json().id as number;
    const duplicateUpdateRes = await keyRpc(app, 'downstreamKeys.edit', { id: secondId, patch: {
        name: 'dup-b-updated',
        key: 'sk-dup-key-001',
      } });

    expect(duplicateUpdateRes.statusCode).toBe(409);
    expect(duplicateUpdateRes.json()).toMatchObject({
      message: 'API key 已存在',
    });
  });

  it('rejects malformed create, update, and batch payloads at the route boundary', async () => {
    const invalidCreateRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'bad-create',
        key: 'sk-bad-create-001',
        enabled: 'false',
      });
    expect(invalidCreateRes.statusCode).toBe(400);
    expect(invalidCreateRes.json()).toMatchObject({
      data: { code: 'BAD_REQUEST' },
    });

    const createRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'shape-ok',
        key: 'sk-shape-ok-001',
      });
    expect(createRes.statusCode).toBe(200);
    const keyId = createRes.json().id as number;

    const invalidUpdateRes = await keyRpc(app, 'downstreamKeys.edit', { id: keyId, patch: {
        tags: ['valid', 123],
      } });
    expect(invalidUpdateRes.statusCode).toBe(400);
    expect(invalidUpdateRes.json()).toMatchObject({
      data: { code: 'BAD_REQUEST' },
    });

    const invalidBatchRes = await keyRpc(app, 'downstreamKeys.batch', {
        ids: [String(keyId)],
        action: 'disable',
      });
    expect(invalidBatchRes.statusCode).toBe(400);
    expect(invalidBatchRes.json()).toMatchObject({
      data: { code: 'BAD_REQUEST' },
    });
  });

  it('区分没有请求、全部未知、部分未知和已知为零的用量，Token 和费用分别统计', async () => {
    const createdAt = new Date().toISOString();
    const known = { totalTokens: 50, estimatedCost: 1.25 };
    const unknown = { totalTokens: null, estimatedCost: null };
    const cases = [
      { logs: [], tokens: 0, cost: 0, unknownTokens: 0, unknownCost: 0 },
      { logs: [unknown, unknown], tokens: 0, cost: 0, unknownTokens: 2, unknownCost: 2 },
      { logs: [known, unknown, { totalTokens: 0, estimatedCost: null }], tokens: 50, cost: 1.25, unknownTokens: 1, unknownCost: 2 },
      { logs: [known, known, { totalTokens: 0, estimatedCost: 0 }], tokens: 100, cost: 2.5, unknownTokens: 0, unknownCost: 0 },
    ];
    const expected = new Map();
    for (const [index, sample] of cases.entries()) {
      const key = await db.insert(schema.downstreamApiKeys).values({
        name: 'summary-' + index, key: 'sk-test-summary-' + index,
      }).returning().get();
      if (sample.logs.length) await db.insert(schema.proxyLogs).values(
        sample.logs.map((log) => ({ ...log, downstreamApiKeyId: key.id, status: 'success', createdAt })),
      ).run();
      const totals = {
        totalRequests: sample.logs.length, totalTokens: sample.tokens, totalCost: sample.cost,
        unknownTokensRequests: sample.unknownTokens, unknownCostRequests: sample.unknownCost,
      };
      expected.set(key.id, { ...totals, usageUnavailable: false });
      // 分别走本地自然日和数据库小时分桶，未知用量不能被聚合成已知的零。
      for (const range of ['all', '24h']) {
        const trend = await keyRpc(app, 'downstreamKeys.trend', { id: key.id, range });
        expect(trend.json().buckets).toMatchObject(sample.logs.length ? [totals] : []);
      }
    }
    const response = await keyRpc(app, 'downstreamKeys.summary', { range: 'all' });
    expect(response.statusCode).toBe(200);
    expect(response.json().items).toHaveLength(cases.length);
    for (const { id, rangeUsage } of response.json().items) expect(rangeUsage).toMatchObject(expected.get(id));
  });

  it('不能将日志关联到密钥时标明汇总不可用', async () => {
    const { id } = await db.insert(schema.downstreamApiKeys).values({ name: 'unavailable', key: 'sk-test-unavailable' }).returning().get();
    const column = vi.spyOn(await import('../../db/index.js'), 'hasProxyLogDownstreamApiKeyIdColumn').mockResolvedValue(false);
    try {
      const response = await keyRpc(app, 'downstreamKeys.summary', { range: 'all' });
      expect(response.json().items[0].rangeUsage.usageUnavailable).toBe(true);
      const trend = await keyRpc(app, 'downstreamKeys.trend', { id, range: '24h' });
      expect(trend.json()).toMatchObject({ id, usageUnavailable: true, buckets: [] });
    } finally {
      column.mockRestore();
    }
  });

  it('returns summary for all ranges and trend aggregated from proxy logs', async () => {
    const inserted = await db.insert(schema.downstreamApiKeys).values({
      name: 'analytics-key',
      key: 'sk-analytics-key-001',
      enabled: true,
      description: 'analytics',
      usedCost: 0,
      usedRequests: 0,
    }).returning().get();

    const now = Date.now();
    const within24h = new Date(now - 2 * 60 * 60 * 1000).toISOString();
    const within7d = new Date(now - 2 * 24 * 60 * 60 * 1000).toISOString();
    const outside7d = new Date(now - 10 * 24 * 60 * 60 * 1000).toISOString();

    await db.insert(schema.proxyLogs).values([
      {
        downstreamApiKeyId: inserted.id,
        status: 'success',
        totalTokens: 1200,
        estimatedCost: 0.12,
        createdAt: within24h,
      },
      {
        downstreamApiKeyId: inserted.id,
        status: 'failed',
        totalTokens: 300,
        estimatedCost: 0.03,
        createdAt: within24h,
      },
      {
        downstreamApiKeyId: inserted.id,
        status: 'success',
        totalTokens: 600,
        estimatedCost: 0.06,
        createdAt: within7d,
      },
      {
        downstreamApiKeyId: inserted.id,
        status: 'success',
        totalTokens: 900,
        estimatedCost: 0.09,
        createdAt: outside7d,
      },
    ]).run();

    const summaryRes = await keyRpc(app, 'downstreamKeys.summary', { range: '24h' });

    expect(summaryRes.statusCode).toBe(200);
    expect(summaryRes.json()).toMatchObject({
      range: '24h',

      items: [
        {
          id: inserted.id,

          rangeUsage: {
            totalRequests: 2,
            successRequests: 1,
            failedRequests: 1,
            successRate: 50,
            totalTokens: 1500,
            totalCost: 0.15,
          },
        },
      ],
    });

    const list = await keyRpc(app, 'downstreamKeys.list');
    expect(list.json()).toMatchObject([{ id: inserted.id, name: 'analytics-key' }]);
    const ranges = ['24h', '7d', 'all'] as const;
    const usage: Record<string, unknown> = {};
    for (const range of ranges) {
      const response = await keyRpc(app, 'downstreamKeys.summary', { range });
      expect(response.statusCode).toBe(200);
      expect(response.json()).toMatchObject({ range, items: [{ id: inserted.id }] });
      usage[range] = response.json().items[0].rangeUsage;
    }
    expect({ usage }).toMatchObject({
      usage: {

        '24h': {
          totalRequests: 2,
          successRequests: 1,
          failedRequests: 1,
          totalTokens: 1500,
          totalCost: 0.15,
        },
        '7d': {
          totalRequests: 3,
          successRequests: 2,
          failedRequests: 1,
          totalTokens: 2100,
          totalCost: 0.21,
        },
        all: {
          totalRequests: 4,
          successRequests: 3,
          failedRequests: 1,
          totalTokens: 3000,
          totalCost: 0.3,
        },
      },
    });

    const trendRes = await keyRpc(app, 'downstreamKeys.trend', { id: inserted.id, range: 'all' });

    expect(trendRes.statusCode).toBe(200);
    const trendBody = trendRes.json();
    expect(trendBody.usageUnavailable).toBe(false);
    expect(trendBody.range).toBe('all');
    expect(trendBody.id).toBe(inserted.id);
    expect(Array.isArray(trendBody.buckets)).toBe(true);
    expect(trendBody.buckets.length).toBeGreaterThanOrEqual(3);
    expect(trendBody.buckets.some((bucket: any) => bucket.totalTokens === 1500)).toBe(true);
    expect(trendBody.buckets.some((bucket: any) => bucket.totalTokens === 600)).toBe(true);
    expect(trendBody.buckets.some((bucket: any) => bucket.totalTokens === 900)).toBe(true);
  });

  it('groups all-range trend buckets by local day boundaries', async () => {
    const inserted = await db.insert(schema.downstreamApiKeys).values({
      name: 'local-day-key',
      key: 'sk-local-day-key-001',
      enabled: true,
      description: 'local day trend',
      usedCost: 0,
      usedRequests: 0,
    }).returning().get();

    await db.insert(schema.proxyLogs).values([
      {
        downstreamApiKeyId: inserted.id,
        status: 'success',
        totalTokens: 100,
        estimatedCost: 0.01,
        createdAt: '2026-04-05T23:30:00.000Z',
      },
      {
        downstreamApiKeyId: inserted.id,
        status: 'failed',
        totalTokens: 200,
        estimatedCost: 0.02,
        createdAt: '2026-04-06T01:00:00.000Z',
      },
      {
        downstreamApiKeyId: inserted.id,
        status: 'success',
        totalTokens: 300,
        estimatedCost: 0.03,
        createdAt: '2026-04-06T16:30:00.000Z',
      },
    ]).run();

    const trendRes = await keyRpc(app, 'downstreamKeys.trend', { id: inserted.id, range: 'all', timeZone: 'Asia/Shanghai' });

    expect(trendRes.statusCode).toBe(200);
    expect(trendRes.json()).toMatchObject({
      range: 'all',
      timeZone: 'Asia/Shanghai',
      buckets: [
        {
          startUtc: '2026-04-05T16:00:00.000Z',
          totalRequests: 2,
          successRequests: 1,
          failedRequests: 1,
          totalTokens: 300,
          totalCost: 0.03,
        },
        {
          startUtc: '2026-04-06T16:00:00.000Z',
          totalRequests: 1,
          successRequests: 1,
          failedRequests: 0,
          totalTokens: 300,
          totalCost: 0.03,
        },
      ],
    });
  });

  it('rejects unknown route ids and site ids in downstream policy payloads', async () => {
    const createRes = await keyRpc(app, 'downstreamKeys.create', {
        name: 'invalid-policy',
        key: 'sk-invalid-policy-001',
        allowedRouteIds: [999],
      });
    expect(createRes.statusCode).toBe(400);
    expect(createRes.json()).toMatchObject({
      message: 'allowedRouteIds 包含不存在的路由: 999',
    });

    const site = await db.insert(schema.sites).values({
      name: 'site-a',
      url: 'https://example.com',
      status: 'active',
      platform: 'openai',
    }).returning().get();
    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.2',
      enabled: true,
    }).returning().get();
    const created = await keyRpc(app, 'downstreamKeys.create', {
        name: 'valid-policy',
        key: 'sk-valid-policy-001',
        allowedRouteIds: [route.id],
        siteWeightMultipliers: { [site.id]: 1.2 },
      });
    expect(created.statusCode).toBe(200);
    const keyId = created.json().id as number;

    const updateRes = await keyRpc(app, 'downstreamKeys.edit', { id: keyId, patch: {
        siteWeightMultipliers: { 999: 1.5 },
      } });
    expect(updateRes.statusCode).toBe(400);
    expect(updateRes.json()).toMatchObject({
      message: '策略中包含不存在的站点: 999',
    });

    const summaryRes = await keyRpc(app, 'downstreamKeys.summary', { range: 'all' });
    expect(summaryRes.statusCode).toBe(200);
    expect(summaryRes.json()).toMatchObject({
      range: 'all', items: [{ id: keyId }],

    });
  });
});
