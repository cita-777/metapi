import { and, eq, inArray } from 'drizzle-orm';
import { config } from '../config.js';
import { type db, schema } from '../db/index.js';
import { requiresManagedAccountTokens } from './accountExtraConfig.js';
import { isAccountTokenCurrentIdentity, isAccountTokenModelAllowed } from './accountTokenModelPolicy.js';
import { ACCOUNT_TOKEN_VALUE_STATUS_READY, isUsableAccountToken } from './accountTokenService.js';
import { getBlockedBrandRules, isModelBlockedByBrand } from './brandMatcher.js';

type Reader = Pick<typeof db, 'select'>;

export function activeRouteOwner() {
  return and(eq(schema.accounts.status, 'active'), eq(schema.sites.status, 'active'));
}

export function loadRouteTokenAvailability(database: Reader) {
  return database.select().from(schema.tokenModelAvailability)
    .innerJoin(schema.accountTokens, eq(schema.tokenModelAvailability.tokenId, schema.accountTokens.id))
    .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(
      eq(schema.tokenModelAvailability.available, true),
      eq(schema.accountTokens.enabled, true),
      eq(schema.accountTokens.valueStatus, ACCOUNT_TOKEN_VALUE_STATUS_READY),
      activeRouteOwner(),
    )).all();
}

export function isEligibleRouteToken(row: {
  accounts: typeof schema.accounts.$inferSelect;
  account_tokens: typeof schema.accountTokens.$inferSelect;
  token_model_availability: typeof schema.tokenModelAvailability.$inferSelect;
}) {
  const { accounts: account, account_tokens: token } = row;
  return isUsableAccountToken(token)
    && requiresManagedAccountTokens(account)
    && isAccountTokenCurrentIdentity(token, account)
    && isAccountTokenModelAllowed(token.modelAllowlist, row.token_model_availability.modelName);
}

// 通配路由可脱离全量重建单独启用或恢复。每次按本次连接读取站点策略，不能依赖上次重建留下的候选集。
export async function loadRouteModelFilter(database: Reader) {
  const disabledModelsBySite = new Map<number, Set<string>>();
  for (const { siteId, modelName } of await database.select().from(schema.siteDisabledModels).all()) {
    const disabled = disabledModelsBySite.get(siteId) ?? new Set<string>();
    disabled.add(modelName.trim().toLowerCase());
    disabledModelsBySite.set(siteId, disabled);
  }
  const blockedBrands = getBlockedBrandRules(config.globalBlockedBrands);
  const allowedModels = new Set(config.globalAllowedModels.map((name) => name.trim().toLowerCase()).filter(Boolean));

  return (siteId: number, modelName: string) => {
    const key = modelName.trim().toLowerCase();
    return key.length > 0
      && (!allowedModels.size || allowedModels.has(key))
      && !disabledModelsBySite.get(siteId)?.has(key)
      && !isModelBlockedByBrand(modelName, blockedBrands);
  };
}

type ChannelOwner = Pick<typeof schema.routeChannels.$inferSelect, 'accountId' | 'oauthRouteUnitId'>;

// 池通道的 accountId 只是代表账号。查找存活来源和核对可用成员都要按池身份进行。
export function routeChannelOwnerIds(channels: ChannelOwner[]) {
  const accountIds = new Set<number>();
  const unitIds = new Set<number>();
  for (const channel of channels) {
    if (channel.oauthRouteUnitId) unitIds.add(channel.oauthRouteUnitId);
    else accountIds.add(channel.accountId);
  }
  return { accountIds: [...accountIds], unitIds: [...unitIds] };
}

export async function loadRouteChannelFilter(
  database: Reader, channels: ChannelOwner[], isModelAllowed: Awaited<ReturnType<typeof loadRouteModelFilter>>,
) {
  const { accounts, sites, oauthRouteUnits, oauthRouteUnitMembers } = schema;
  const { accountIds, unitIds } = routeChannelOwnerIds(channels);
  const accountSites = new Map<number, number>();
  if (accountIds.length) {
    const rows = await database.select({ accountId: accounts.id, siteId: accounts.siteId })
      .from(accounts).innerJoin(sites, eq(accounts.siteId, sites.id))
      .where(and(inArray(accounts.id, accountIds), activeRouteOwner())).all();
    for (const row of rows) accountSites.set(row.accountId, row.siteId);
  }
  const unitSites = new Map<number, Set<number>>();
  if (unitIds.length) {
    const members = await database.select({ unitId: oauthRouteUnits.id, siteId: accounts.siteId })
      .from(oauthRouteUnitMembers)
      .innerJoin(oauthRouteUnits, eq(oauthRouteUnitMembers.unitId, oauthRouteUnits.id))
      .innerJoin(accounts, eq(oauthRouteUnitMembers.accountId, accounts.id))
      .innerJoin(sites, eq(accounts.siteId, sites.id))
      .where(and(inArray(oauthRouteUnits.id, unitIds), eq(oauthRouteUnits.enabled, true), activeRouteOwner())).all();
    for (const { unitId, siteId } of members) {
      const siteIds = unitSites.get(unitId) ?? new Set<number>();
      siteIds.add(siteId);
      unitSites.set(unitId, siteIds);
    }
  }
  return (channel: ChannelOwner, modelName: string) => {
    if (channel.oauthRouteUnitId) {
      for (const siteId of unitSites.get(channel.oauthRouteUnitId) ?? []) {
        if (isModelAllowed(siteId, modelName)) return true;
      }
      return false;
    }
    const siteId = accountSites.get(channel.accountId);
    return siteId !== undefined && isModelAllowed(siteId, modelName);
  };
}
