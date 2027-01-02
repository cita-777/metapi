import { errorMessage } from '../../shared/errors.js';
import { eq, inArray, sql } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';
import { insertAndGetById } from '../../db/insertHelpers.js';
import { forUpdate } from '../../db/dialectQueries.js';
import { mutateRoutePool } from '../routeRebuild.js';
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

async function loadPoolOwner(tx: typeof db, accountIds: number[]) {
  const { accounts, routeChannels } = schema;
  // 与请求结算保持一致，先锁通道，再锁账号。创建成员时的外键检查也会锁账号。
  await forUpdate(tx.select({ id: routeChannels.id }).from(routeChannels)
    .where(inArray(routeChannels.accountId, accountIds)).orderBy(routeChannels.id)).all();
  const rows = await forUpdate(tx.select({ siteId: accounts.siteId, provider: accounts.oauthProvider })
    .from(accounts).where(inArray(accounts.id, accountIds)).orderBy(accounts.id)).all();
  if (rows.length !== accountIds.length) throw new Error('路由单元包含不存在的连接');
  const { siteId } = rows[0];
  const provider = rows[0].provider?.trim();
  if (!provider) throw new Error('路由单元仅支持 OAuth 连接');
  for (const row of rows) {
    if (row.siteId !== siteId) throw new Error('路由单元中的连接必须属于同一站点');
    if (row.provider?.trim() !== provider) throw new Error('路由单元中的连接必须属于同一 OAuth 提供方');
  }
  return { siteId, provider };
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

  let created;
  try {
    created = await mutateRoutePool(async (tx) => {
      const owner = await loadPoolOwner(tx, accountIds);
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
          ...owner,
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
  await mutateRoutePool(async tx => {
    await tx.delete(schema.routeChannels).where(eq(schema.routeChannels.oauthRouteUnitId, routeUnitId)).run();
    await tx.delete(schema.oauthRouteUnitMembers).where(eq(schema.oauthRouteUnitMembers.unitId, routeUnitId)).run();
    const removed = await tx.delete(schema.oauthRouteUnits).where(eq(schema.oauthRouteUnits.id, routeUnitId)).run();
    if (!removed.changes) throw new Error('没有找到这个 OAuth 路由单元，请刷新页面');
  });
  return { success: true as const };
}
