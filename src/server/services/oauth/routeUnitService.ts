import { eq, inArray, sql } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';

export type OAuthRouteUnitStrategy = 'round_robin' | 'stick_until_unavailable';

export type OAuthRouteUnitSummary = {
  id: number;
  siteId: number;
  provider: string;
  name: string;
  strategy: OAuthRouteUnitStrategy;
  enabled: boolean;
  memberCount: number;
};

export type OAuthRouteUnitAccountParticipation = {
  kind: 'route_unit';
  id: number;
  name: string;
  strategy: OAuthRouteUnitStrategy;
  memberCount: number;
};

export type OAuthRouteUnitMemberDetail = {
  member: typeof schema.oauthRouteUnitMembers.$inferSelect;
  unit: typeof schema.oauthRouteUnits.$inferSelect;
  account: typeof schema.accounts.$inferSelect;
  site: typeof schema.sites.$inferSelect;
};

export function normalizeRouteUnitStrategy(value: unknown): OAuthRouteUnitStrategy | null {
  if (typeof value !== 'string') return null;
  const normalized = value.trim().toLowerCase();
  if (normalized === 'round_robin') return 'round_robin';
  if (normalized === 'stick_until_unavailable') return 'stick_until_unavailable';
  return null;
}

export function uniquePositiveIds(accountIds: number[]): number[] {
  return Array.from(new Set(
    accountIds
      .filter((id) => Number.isFinite(id) && id > 0)
      .map((id) => Math.trunc(id)),
  ));
}

export async function listOauthRouteUnitsByAccountIds(accountIds: number[]): Promise<Map<number, OAuthRouteUnitAccountParticipation>> {
  const uniqueIds = uniquePositiveIds(accountIds);
  if (uniqueIds.length === 0) return new Map();

  const rows = await db.select({
    accountId: schema.oauthRouteUnitMembers.accountId,
    unitId: schema.oauthRouteUnits.id,
    siteId: schema.oauthRouteUnits.siteId,
    provider: schema.oauthRouteUnits.provider,
    name: schema.oauthRouteUnits.name,
    strategy: schema.oauthRouteUnits.strategy,
    enabled: schema.oauthRouteUnits.enabled,
    memberCount: sql<number>`COUNT(*) OVER (PARTITION BY ${schema.oauthRouteUnits.id})`,
  }).from(schema.oauthRouteUnitMembers)
    .innerJoin(schema.oauthRouteUnits, eq(schema.oauthRouteUnitMembers.unitId, schema.oauthRouteUnits.id))
    .where(inArray(schema.oauthRouteUnitMembers.accountId, uniqueIds))
    .all();

  const result = new Map<number, OAuthRouteUnitAccountParticipation>();
  for (const row of rows) {
    const strategy = normalizeRouteUnitStrategy(row.strategy) || 'round_robin';
    result.set(row.accountId, {
      kind: 'route_unit',
      id: row.unitId,
      name: row.name,
      strategy,
      memberCount: Math.max(1, Number(row.memberCount || 0)),
    });
  }
  return result;
}

export async function listOauthRouteUnitMembersByUnitIds(unitIds: number[]): Promise<Map<number, OAuthRouteUnitMemberDetail[]>> {
  const normalizedUnitIds = uniquePositiveIds(unitIds);
  if (normalizedUnitIds.length === 0) return new Map();

  const rows = await db.select()
    .from(schema.oauthRouteUnitMembers)
    .innerJoin(schema.oauthRouteUnits, eq(schema.oauthRouteUnitMembers.unitId, schema.oauthRouteUnits.id))
    .innerJoin(schema.accounts, eq(schema.oauthRouteUnitMembers.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(inArray(schema.oauthRouteUnitMembers.unitId, normalizedUnitIds))
    .all();

  const result = new Map<number, OAuthRouteUnitMemberDetail[]>();
  for (const row of rows) {
    if (!result.has(row.oauth_route_unit_members.unitId)) {
      result.set(row.oauth_route_unit_members.unitId, []);
    }
    result.get(row.oauth_route_unit_members.unitId)!.push({
      member: row.oauth_route_unit_members,
      unit: row.oauth_route_units,
      account: row.accounts,
      site: row.sites,
    });
  }

  for (const members of result.values()) {
    members.sort((left, right) => (
      (left.member.sortOrder ?? 0) - (right.member.sortOrder ?? 0)
      || left.member.id - right.member.id
    ));
  }

  return result;
}

export async function listEnabledOauthRouteUnitsWithMembers(): Promise<Array<{
  unit: typeof schema.oauthRouteUnits.$inferSelect;
  members: OAuthRouteUnitMemberDetail[];
}>> {
  const units = await db.select().from(schema.oauthRouteUnits)
    .where(eq(schema.oauthRouteUnits.enabled, true))
    .all();
  if (units.length === 0) return [];

  const membersByUnitId = await listOauthRouteUnitMembersByUnitIds(units.map((unit) => unit.id));
  return units.map((unit) => ({
    unit,
    members: membersByUnitId.get(unit.id) || [],
  }));
}

export async function loadOauthRouteUnitSummariesByIds(routeUnitIds: number[]): Promise<Map<number, OAuthRouteUnitSummary>> {
  const normalizedIds = uniquePositiveIds(routeUnitIds);
  if (normalizedIds.length === 0) return new Map();

  const rows = await db.select({
    id: schema.oauthRouteUnits.id,
    siteId: schema.oauthRouteUnits.siteId,
    provider: schema.oauthRouteUnits.provider,
    name: schema.oauthRouteUnits.name,
    strategy: schema.oauthRouteUnits.strategy,
    enabled: schema.oauthRouteUnits.enabled,
    memberCount: sql<number>`COUNT(${schema.oauthRouteUnitMembers.id})`,
  }).from(schema.oauthRouteUnits)
    .leftJoin(schema.oauthRouteUnitMembers, eq(schema.oauthRouteUnits.id, schema.oauthRouteUnitMembers.unitId))
    .where(inArray(schema.oauthRouteUnits.id, normalizedIds))
    .groupBy(schema.oauthRouteUnits.id)
    .all();

  const result = new Map<number, OAuthRouteUnitSummary>();
  for (const row of rows) {
    result.set(row.id, {
      id: row.id,
      siteId: row.siteId,
      provider: row.provider,
      name: row.name,
      strategy: normalizeRouteUnitStrategy(row.strategy) || 'round_robin',
      enabled: row.enabled ?? true,
      memberCount: Number(row.memberCount || 0),
    });
  }
  return result;
}

export function getOauthRouteUnitStrategyLabel(strategy: OAuthRouteUnitStrategy): string {
  return strategy === 'stick_until_unavailable' ? '单个用到不可用再切' : '轮询';
}
