import { errorMessage } from '../../shared/errors.js';
import { eq, inArray, sql } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';
import { insertAndGetById } from '../../db/insertHelpers.js';
import * as routeRefreshWorkflow from '../routeRefreshWorkflow.js';
import { invalidateTokenRouterCache } from '../tokenRouter.js';
import { normalizeRouteUnitStrategy, uniquePositiveIds, type OAuthRouteUnitStrategy } from './routeUnitService.js';

function assertRouteUnitStrategy(value: unknown): OAuthRouteUnitStrategy {
  const normalized = normalizeRouteUnitStrategy(value);
  if (!normalized) {
    throw new Error('路由单元调度策略无效');
  }
  return normalized;
}

function isOauthRouteUnitAccountUniqueConflict(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const code = String((error as { code?: unknown }).code || '');
  const lowered = String((error as { message?: unknown }).message || '').toLowerCase();
  return (
    ((code === 'SQLITE_CONSTRAINT' || code === 'SQLITE_CONSTRAINT_UNIQUE')
      && lowered.includes('oauth_route_unit_members.account_id'))
    || (code === 'ER_DUP_ENTRY' && lowered.includes('oauth_route_unit_members_account_unique'))
    || (code === '23505' && lowered.includes('oauth_route_unit_members_account_unique'))
    || (lowered.includes('duplicate key value violates unique constraint')
      && lowered.includes('oauth_route_unit_members_account_unique'))
  );
}

async function rollbackCreatedOauthRouteUnit(routeUnitId: number): Promise<void> {
  await db.transaction(async (tx) => {
    await tx.delete(schema.routeChannels)
      .where(eq(schema.routeChannels.oauthRouteUnitId, routeUnitId))
      .run();
    await tx.delete(schema.oauthRouteUnitMembers)
      .where(eq(schema.oauthRouteUnitMembers.unitId, routeUnitId))
      .run();
    await tx.delete(schema.oauthRouteUnits)
      .where(eq(schema.oauthRouteUnits.id, routeUnitId))
      .run();
  });
}

async function restoreDeletedOauthRouteUnit(snapshot: {
  unit: typeof schema.oauthRouteUnits.$inferSelect;
  members: Array<typeof schema.oauthRouteUnitMembers.$inferSelect>;
  channels: Array<typeof schema.routeChannels.$inferSelect>;
}): Promise<void> {
  await db.transaction(async (tx) => {
    await tx.insert(schema.oauthRouteUnits).values({
      id: snapshot.unit.id,
      siteId: snapshot.unit.siteId,
      provider: snapshot.unit.provider,
      name: snapshot.unit.name,
      strategy: snapshot.unit.strategy,
      enabled: snapshot.unit.enabled,
      createdAt: snapshot.unit.createdAt,
      updatedAt: snapshot.unit.updatedAt,
    }).run();

    if (snapshot.members.length > 0) {
      await tx.insert(schema.oauthRouteUnitMembers).values(snapshot.members.map((member) => ({
        id: member.id,
        unitId: member.unitId,
        accountId: member.accountId,
        sortOrder: member.sortOrder,
        createdAt: member.createdAt,
        updatedAt: member.updatedAt,
      }))).run();
    }

    if (snapshot.channels.length > 0) {
      await tx.insert(schema.routeChannels).values(snapshot.channels.map((channel) => ({
        id: channel.id,
        routeId: channel.routeId,
        accountId: channel.accountId,
        tokenId: channel.tokenId,
        oauthRouteUnitId: channel.oauthRouteUnitId,
        sourceModel: channel.sourceModel,
        priority: channel.priority,
        weight: channel.weight,
        enabled: channel.enabled,
        manualOverride: channel.manualOverride,
        successCount: channel.successCount,
        failCount: channel.failCount,
        totalLatencyMs: channel.totalLatencyMs,
        totalCost: channel.totalCost,
        lastUsedAt: channel.lastUsedAt,
        lastSelectedAt: channel.lastSelectedAt,
        lastFailAt: channel.lastFailAt,
        consecutiveFailCount: channel.consecutiveFailCount,
        cooldownLevel: channel.cooldownLevel,
        cooldownUntil: channel.cooldownUntil,
      }))).run();
    }
  });
}

async function rebuildAfterRouteUnitRollback(unitId: number) {
  try {
    await routeRefreshWorkflow.rebuildRoutesOnly();
  } catch (error) {
    console.warn(`[oauth] 路由单元 ${unitId} 回滚后重建路由失败`, error);
  }
}

export async function createOauthRouteUnit(input: {
  accountIds: number[];
  name: string;
  strategy: OAuthRouteUnitStrategy;
}) {
  const accountIds = uniquePositiveIds(input.accountIds);
  if (accountIds.length < 2) {
    throw new Error('路由单元至少需要选择 2 个连接');
  }
  const name = input.name.trim();
  if (!name) {
    throw new Error('请填写路由单元名称');
  }
  const strategy = assertRouteUnitStrategy(input.strategy);

  const rows = await db.select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(inArray(schema.accounts.id, accountIds))
    .all();
  if (rows.length !== accountIds.length) {
    throw new Error('路由单元包含不存在的连接');
  }

  const first = rows[0]!;
  const expectedSiteId = first.accounts.siteId;
  const expectedProvider = (first.accounts.oauthProvider || '').trim();
  if (!expectedProvider) {
    throw new Error('路由单元仅支持 OAuth 连接');
  }

  for (const row of rows) {
    if (row.accounts.siteId !== expectedSiteId) {
      throw new Error('路由单元中的连接必须属于同一站点');
    }
    if ((row.accounts.oauthProvider || '').trim() !== expectedProvider) {
      throw new Error('路由单元中的连接必须属于同一 OAuth 提供方');
    }
  }

  let created;
  try {
    created = await db.transaction(async (tx) => {
      const existingMembers = await tx.select({
        accountId: schema.oauthRouteUnitMembers.accountId,
      }).from(schema.oauthRouteUnitMembers)
        .where(inArray(schema.oauthRouteUnitMembers.accountId, accountIds))
        .all();
      if (existingMembers.length > 0) {
        throw new Error('所选连接已属于其他路由单元');
      }

      const inserted = await insertAndGetById({
        txDb: tx,
        table: schema.oauthRouteUnits,
        values: {
          siteId: expectedSiteId,
          provider: expectedProvider,
          name,
          strategy,
          enabled: true,
        },
        insertErrorMessage: '创建 OAuth 路由单元失败',
      });

      await tx.insert(schema.oauthRouteUnitMembers).values(
        accountIds.map((accountId, index) => ({
          unitId: inserted.id,
          accountId,
          sortOrder: index,
        })),
      ).run();
      return inserted;
    });
  } catch (error) {
    const rawMessage = errorMessage(error, '');
    if (
      rawMessage === '所选连接已属于其他路由单元'
      || rawMessage === 'oauth route unit accounts already grouped'
      || isOauthRouteUnitAccountUniqueConflict(error)
    ) {
      throw new Error('所选连接已属于其他路由单元');
    }
    throw error;
  }

  try {
    await routeRefreshWorkflow.rebuildRoutesOnly();
  } catch (error) {
    await rollbackCreatedOauthRouteUnit(created.id);
    await rebuildAfterRouteUnitRollback(created.id);
    throw error;
  }

  return {
    success: true as const,
    routeUnit: {
      id: created.id,
      siteId: created.siteId,
      provider: created.provider,
      name: created.name,
      strategy,
      enabled: created.enabled ?? true,
      memberCount: accountIds.length,
    },
  };
}

export async function updateOauthRouteUnit(input: {
  routeUnitId: number;
  name?: string;
  strategy?: OAuthRouteUnitStrategy;
}) {
  const existing = await db.select().from(schema.oauthRouteUnits)
    .where(eq(schema.oauthRouteUnits.id, input.routeUnitId))
    .get();
  if (!existing) {
    throw new Error('没有找到这个 OAuth 路由单元，请刷新页面');
  }

  const updates: Partial<typeof schema.oauthRouteUnits.$inferInsert> = {
    updatedAt: new Date().toISOString(),
  };
  if (input.name !== undefined) {
    const nextName = input.name.trim();
    if (!nextName) {
      throw new Error('请填写路由单元名称');
    }
    updates.name = nextName;
  }
  if (input.strategy !== undefined) {
    updates.strategy = assertRouteUnitStrategy(input.strategy);
  }

  await db.update(schema.oauthRouteUnits).set(updates)
    .where(eq(schema.oauthRouteUnits.id, input.routeUnitId))
    .run();

  invalidateTokenRouterCache();

  const memberCountRow = await db.select({
    count: sql<number>`COUNT(*)`,
  }).from(schema.oauthRouteUnitMembers)
    .where(eq(schema.oauthRouteUnitMembers.unitId, input.routeUnitId))
    .get();

  const updated = await db.select().from(schema.oauthRouteUnits)
    .where(eq(schema.oauthRouteUnits.id, input.routeUnitId))
    .get();
  if (!updated) {
    throw new Error('没有找到这个 OAuth 路由单元，请刷新页面');
  }

  return {
    success: true as const,
    routeUnit: {
      id: updated.id,
      siteId: updated.siteId,
      provider: updated.provider,
      name: updated.name,
      strategy: assertRouteUnitStrategy(updated.strategy),
      enabled: updated.enabled ?? true,
      memberCount: Number(memberCountRow?.count || 0),
    },
  };
}

export async function deleteOauthRouteUnit(routeUnitId: number) {
  const existing = await db.select().from(schema.oauthRouteUnits)
    .where(eq(schema.oauthRouteUnits.id, routeUnitId))
    .get();
  if (!existing) {
    throw new Error('没有找到这个 OAuth 路由单元，请刷新页面');
  }

  const existingMembers = await db.select().from(schema.oauthRouteUnitMembers)
    .where(eq(schema.oauthRouteUnitMembers.unitId, routeUnitId))
    .all();
  const existingChannels = await db.select().from(schema.routeChannels)
    .where(eq(schema.routeChannels.oauthRouteUnitId, routeUnitId))
    .all();

  await db.delete(schema.routeChannels)
    .where(eq(schema.routeChannels.oauthRouteUnitId, routeUnitId))
    .run();
  await db.delete(schema.oauthRouteUnitMembers)
    .where(eq(schema.oauthRouteUnitMembers.unitId, routeUnitId))
    .run();
  await db.delete(schema.oauthRouteUnits)
    .where(eq(schema.oauthRouteUnits.id, routeUnitId))
    .run();

  try {
    await routeRefreshWorkflow.rebuildRoutesOnly();
  } catch (error) {
    await restoreDeletedOauthRouteUnit({
      unit: existing,
      members: existingMembers,
      channels: existingChannels,
    });
    await rebuildAfterRouteUnitRollback(routeUnitId);
    throw error;
  }
  return { success: true as const };
}
