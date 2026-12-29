import { and, eq } from 'drizzle-orm';
import type { AdminSite } from '../../shared/adminAccountSchemas.js';
import { db, schema } from '../db/index.js';
import { getSub2ApiSubscriptionFromExtraConfig, hasOauthProvider } from './accountExtraConfig.js';
import { attachSiteApiEndpoints } from './siteConfigurationService.js';
import { projectManagementSite } from './managementResourceProjection.js';

type SiteModelNameRow = { modelName: string };

type SiteSubscriptionAggregate = NonNullable<AdminSite['subscriptionSummary']>;

function roundMetric(value: number): number {
  return Math.round(value * 1_000_000) / 1_000_000;
}

function pickEarlierIsoDate(current?: string | null, next?: string | null): string | null {
  if (!current) return next || null;
  if (!next) return current;
  const currentMs = Date.parse(current);
  const nextMs = Date.parse(next);
  if (!Number.isFinite(currentMs)) return next;
  if (!Number.isFinite(nextMs)) return current;
  return nextMs < currentMs ? next : current;
}

function aggregateSiteSubscription(
  current: SiteSubscriptionAggregate | undefined,
  extraConfig?: string | null,
): SiteSubscriptionAggregate | undefined {
  const stored = getSub2ApiSubscriptionFromExtraConfig(extraConfig);
  if (!stored) return current;

  const planNames = new Set(current?.planNames || []);
  let totalMonthlyLimitUsd = current?.totalMonthlyLimitUsd ?? null;
  let nextExpiresAt = current?.nextExpiresAt ?? null;

  for (const item of stored.subscriptions) {
    if (item.groupName) planNames.add(item.groupName);
    if (typeof item.monthlyLimitUsd === 'number' && Number.isFinite(item.monthlyLimitUsd)) {
      totalMonthlyLimitUsd = roundMetric((totalMonthlyLimitUsd ?? 0) + item.monthlyLimitUsd);
    }
    nextExpiresAt = pickEarlierIsoDate(nextExpiresAt, item.expiresAt);
  }

  const totalUsedUsd = roundMetric((current?.totalUsedUsd || 0) + stored.totalUsedUsd);
  const totalRemainingUsd = totalMonthlyLimitUsd == null
    ? null
    : roundMetric(Math.max(0, totalMonthlyLimitUsd - totalUsedUsd));

  return {
    activeCount: (current?.activeCount || 0) + stored.activeCount,
    totalUsedUsd,
    totalMonthlyLimitUsd,
    totalRemainingUsd,
    nextExpiresAt,
    planNames: Array.from(planNames),
    updatedAt: Math.max(current?.updatedAt || 0, stored.updatedAt || 0) || null,
  };
}

async function readSiteAccountSummaries(siteId?: number) {
  const accountRows = await db.select({
    siteId: schema.accounts.siteId,
    balance: schema.accounts.balance,
    lastBalanceRefresh: schema.accounts.lastBalanceRefresh,
    oauthProvider: schema.accounts.oauthProvider,
    extraConfig: schema.accounts.extraConfig,
  }).from(schema.accounts).where(siteId === undefined ? undefined : eq(schema.accounts.siteId, siteId)).all();
  const summaries = new Map<number, { accountCount: number; oauthAccountCount: number; totalBalanceUsd: number | null; subscriptionSummary?: SiteSubscriptionAggregate }>();
  for (const row of accountRows) {
    const previous = summaries.get(row.siteId);
    summaries.set(row.siteId, {
      accountCount: (previous?.accountCount ?? 0) + 1,
      oauthAccountCount: (previous?.oauthAccountCount ?? 0) + Number(hasOauthProvider(row)),
      totalBalanceUsd: row.lastBalanceRefresh && row.balance != null
        ? roundMetric((previous?.totalBalanceUsd ?? 0) + row.balance)
        : previous?.totalBalanceUsd ?? null,
      subscriptionSummary: aggregateSiteSubscription(previous?.subscriptionSummary, row.extraConfig),
    });
  }
  return summaries;
}

export async function readAdminSites(id?: number) {
  const rows: Array<typeof schema.sites.$inferSelect> = await db.select().from(schema.sites).where(id === undefined ? undefined : eq(schema.sites.id, id)).all();
  const [sites, summaries] = await Promise.all([attachSiteApiEndpoints(rows), readSiteAccountSummaries(id)]);
  return sites.map(site => {
    const summary = summaries.get(site.id);
    return projectManagementSite({
      ...site,
      accountCount: summary?.accountCount ?? 0,
      oauthAccountCount: summary?.oauthAccountCount ?? 0,
      totalBalanceUsd: summary?.totalBalanceUsd ?? null,
      subscriptionSummary: summary?.subscriptionSummary ?? null,
    });
  });
}

export async function readSiteModels(id: number, source: 'disabled' | 'available') {
  const site = await db.select({ id: schema.sites.id }).from(schema.sites).where(eq(schema.sites.id, id)).get();
  if (!site) return null;
  if (source === 'disabled') {
    const rows: SiteModelNameRow[] = await db.select({ modelName: schema.siteDisabledModels.modelName })
      .from(schema.siteDisabledModels).where(eq(schema.siteDisabledModels.siteId, id)).all();
    return { siteId: id, models: rows.map(row => row.modelName) };
  }
  // 站点页既要列出连接发现的模型，也要列出只在单个令牌上可用的模型。
  const accountModels = await db.select({ modelName: schema.modelAvailability.modelName })
    .from(schema.modelAvailability)
    .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
    .where(
      and(
        eq(schema.accounts.siteId, id),
        eq(schema.modelAvailability.available, true),
      ),
    )
    .all() as SiteModelNameRow[];

  const tokenModels = await db.select({ modelName: schema.tokenModelAvailability.modelName })
    .from(schema.tokenModelAvailability)
    .innerJoin(schema.accountTokens, eq(schema.tokenModelAvailability.tokenId, schema.accountTokens.id))
    .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
    .where(
      and(
        eq(schema.accounts.siteId, id),
        eq(schema.tokenModelAvailability.available, true),
      ),
    )
    .all() as SiteModelNameRow[];

  const models = Array.from(new Set([
    ...accountModels.map((r) => r.modelName.trim()),
    ...tokenModels.map((r) => r.modelName.trim()),
  ])).filter((m) => m.length > 0).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));

  return { siteId: id, models };
}
