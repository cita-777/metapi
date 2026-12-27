import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

type DbModule = typeof import('../db/index.js');
type ServiceModule = typeof import('./downstreamApiKeyService.js');

describe('downstreamApiKeyService', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let service: ServiceModule;

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const serviceModule = await import('./downstreamApiKeyService.js');

    service = serviceModule;
  });

  beforeEach(async () => {
    await db.delete(schema.downstreamApiKeys).run();
    await db.delete(schema.tokenRoutes).run();
    withConfig({ proxyToken: 'sk-global-proxy-token' });
  });

  it('authorizes global proxy token when no managed key matches', async () => {
    const result = await service.authorizeDownstreamToken('sk-global-proxy-token');
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.key).toBeNull();
      expect(result.policy.allowedRouteIds).toEqual([]);
      expect(result.policy.supportedModels).toEqual([]);
    }
  });

  it('rejects managed keys by lifecycle guards (disabled, expired, over budget, over requests)', async () => {
    const now = Date.now();

    const disabled = await db.insert(schema.downstreamApiKeys).values({
      name: 'disabled',
      key: 'sk-disabled',
      enabled: false,
    }).returning().get();

    const expired = await db.insert(schema.downstreamApiKeys).values({
      name: 'expired',
      key: 'sk-expired',
      enabled: true,
      expiresAt: new Date(now - 60_000).toISOString(),
    }).returning().get();

    const overBudget = await db.insert(schema.downstreamApiKeys).values({
      name: 'over-budget',
      key: 'sk-over-budget',
      enabled: true,
      maxCost: 1,
      usedCost: 1.2,
    }).returning().get();

    const overRequests = await db.insert(schema.downstreamApiKeys).values({
      name: 'over-requests',
      key: 'sk-over-requests',
      enabled: true,
      maxRequests: 10,
      usedRequests: 10,
    }).returning().get();

    const r1 = await service.authorizeDownstreamToken(disabled.key);
    const r2 = await service.authorizeDownstreamToken(expired.key);
    const r3 = await service.authorizeDownstreamToken(overBudget.key);
    const r4 = await service.authorizeDownstreamToken(overRequests.key);

    expect(r1.ok).toBe(false);
    expect(r2.ok).toBe(false);
    expect(r3.ok).toBe(false);
    expect(r4.ok).toBe(false);
    // 已识别但被策略拦下的密钥是 403；无法识别的密钥是认证失败，返回 401。
    for (const result of [r1, r2, r3, r4]) expect(result).toMatchObject({ statusCode: 403 });
    expect(await service.authorizeDownstreamToken('sk-unregistered')).toMatchObject({
      ok: false, statusCode: 401, reason: 'invalid',
    });
  });

  it('parses policy fields and supports model matching patterns', async () => {
    const row = await db.insert(schema.downstreamApiKeys).values({
      name: 'project-a',
      key: 'sk-project-a',
      enabled: true,
      supportedModels: JSON.stringify(['re:^claude-(opus|sonnet)-4-6$', 'gpt-4o-mini']),
      allowedRouteIds: JSON.stringify([101, 102]),
      siteWeightMultipliers: JSON.stringify({ '1': 2.5, '7': 0.4 }),
    }).returning().get();

    const result = await service.authorizeDownstreamToken(row.key);
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(result.key?.id).toBe(row.id);
    expect(result.policy.allowedRouteIds).toEqual([101, 102]);
    expect(result.policy.siteWeightMultipliers[1]).toBeCloseTo(2.5);
    expect(result.policy.siteWeightMultipliers[7]).toBeCloseTo(0.4);

    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('claude-opus-4-6', result.policy)).toBe(true);
    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('gpt-4o-mini', result.policy)).toBe(true);
    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('gemini-2.0-flash', result.policy)).toBe(false);
  });

  it('keeps all explicitly selected supported models when list exceeds 200 items', () => {
    const selectedModels = Array.from({ length: 260 }, (_, index) => `model-${String(index + 1).padStart(3, '0')}`);

    expect(service.normalizeSupportedModelsInput(selectedModels)).toEqual(selectedModels);
  });

  it('treats selected groups as additional allowed exposed route scope (union semantics)', async () => {
    const claudeGroup = await db.insert(schema.tokenRoutes).values({
      modelPattern: 're:^claude-(opus|sonnet)-4-6$',
      displayName: 'claude-4-6-group',
      enabled: true,
    }).returning().get();

    const policy = {
      supportedModels: ['gpt-4o-mini'],
      allowedRouteIds: [claudeGroup.id],
      siteWeightMultipliers: {},
    };

    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('claude-4-6-group', policy)).toBe(true);
    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('claude-opus-4-6', policy)).toBe(false);
    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('gpt-4o-mini', policy)).toBe(true);
    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('gemini-2.0-flash', policy)).toBe(false);
  });

  it('denies all models when both supportedModels and allowedRouteIds are empty', async () => {
    const policy = {
      supportedModels: [],
      allowedRouteIds: [],
      siteWeightMultipliers: {},
      denyAllWhenEmpty: true,
    };

    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('gpt-4o-mini', policy)).toBe(false);
    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('claude-opus-4-6', policy)).toBe(false);
  });

  it('treats empty managed-key selections as runtime-wide access by default', async () => {
    const policy = service.toPolicyFromView({
      supportedModels: [],
      allowedRouteIds: [],
      siteWeightMultipliers: {},
      excludedSiteIds: [],
      excludedCredentialRefs: [],
    });

    expect(policy.denyAllWhenEmpty).toBe(false);
    await expect(service.isModelAllowedByPolicyOrAllowedRoutes('gpt-4o-mini', policy)).resolves.toBe(true);
    await expect(service.isModelAllowedByPolicyOrAllowedRoutes('claude-opus-4-6', policy)).resolves.toBe(true);
  });

  it('authorizes by selected group model pattern only, not arbitrary internal models', async () => {
    const virtualModelGroup = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-opus-4-6',
      enabled: true,
    }).returning().get();

    const policy = {
      supportedModels: [],
      allowedRouteIds: [virtualModelGroup.id],
      siteWeightMultipliers: {},
    };

    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('claude-opus-4-6', policy)).toBe(true);
    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('claude-sonnet-4-6', policy)).toBe(false);
  });

  it('only authorizes selected route display name alias, not models covered by group pattern', async () => {
    const aliasRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 're:^claude-(opus|sonnet)-4-5$',
      displayName: 'claude-opus-4-6',
      enabled: true,
    }).returning().get();

    const policy = {
      supportedModels: [],
      allowedRouteIds: [aliasRoute.id],
      siteWeightMultipliers: {},
    };

    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('claude-opus-4-6', policy)).toBe(true);
    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('claude-sonnet-4-5', policy)).toBe(false);
    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('claude-opus-4-5', policy)).toBe(false);
    expect(await service.isModelAllowedByPolicyOrAllowedRoutes('gpt-4o-mini', policy)).toBe(false);
  });

  it.each([
    { operation: '普通写入', limit: 5, undo: false },
    { operation: '条件撤销', limit: 1, undo: true },
  ])('$operation 遇到持续的配置变更，尝试 $limit 次后报告冲突', async ({ limit, undo }) => {
    const updatedAt = '2026-12-01T12:00:00.000Z';
    const { id } = await db.insert(schema.downstreamApiKeys).values({
      name: 'initial', key: 'sk-conflict', enabled: true, updatedAt,
    }).returning().get();
    let attempts = 0;
    const result = await service.updateDownstreamApiKey(id, async () => {
      attempts += 1;
      if (attempts <= limit) {
        await service.updateDownstreamApiKey(id, () => ({ name: `edit-${attempts}` }));
      }
      return { enabled: false };
    }, undo ? updatedAt : undefined);
    expect(attempts).toBe(limit);
    expect(result).toMatchObject({ ok: false, statusCode: 409 });
    expect(await service.getDownstreamApiKeyById(id)).toMatchObject({ enabled: true, name: `edit-${limit}` });
  });

  it('请求和计费分别推进最近使用时间，保留管理员写入的配置版本', async () => {
    const updatedAt = '2026-12-01T12:00:00.000Z';
    const { id } = await db.insert(schema.downstreamApiKeys).values({
      name: 'usage', key: 'sk-usage', enabled: true, updatedAt, usedRequests: 3, usedCost: 1,
    }).returning().get();
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.setSystemTime(new Date('2026-12-01T12:01:00.000Z'));
      await service.consumeManagedKeyRequest(id);
      expect(await service.getDownstreamApiKeyById(id)).toMatchObject({
        updatedAt, lastUsedAt: '2026-12-01T12:01:00.000Z', usedRequests: 4, usedCost: 1,
      });
      vi.setSystemTime(new Date('2026-12-01T12:02:00.000Z'));
      await service.recordManagedKeyCostUsage(id, 0.25);
      expect(await service.getDownstreamApiKeyById(id)).toMatchObject({
        updatedAt, lastUsedAt: '2026-12-01T12:02:00.000Z', usedRequests: 4, usedCost: 1.25,
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it('accumulates managed key request/cost usage and applies limits', async () => {
    const row = await db.insert(schema.downstreamApiKeys).values({
      name: 'metered-key',
      key: 'sk-metered-key',
      enabled: true,
      maxRequests: 2,
      maxCost: 1,
      usedRequests: 0,
      usedCost: 0,
    }).returning().get();

    await service.consumeManagedKeyRequest(row.id);
    await service.consumeManagedKeyRequest(row.id);
    await service.recordManagedKeyCostUsage(row.id, 0.4);
    await service.recordManagedKeyCostUsage(row.id, 0.6);

    const latest = await service.getDownstreamApiKeyById(row.id);
    expect(latest?.usedRequests).toBe(2);
    expect(latest?.usedCost).toBeCloseTo(1);

    const authResult = await service.authorizeDownstreamToken(row.key);
    expect(authResult.ok).toBe(false);
  });
});
