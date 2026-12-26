import { and, asc, eq, gt, inArray, max, min, ne, or, sql, type Column } from 'drizzle-orm';
import { isRetiredPlatform } from '../../shared/platformIdentity.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { exactTextMatch } from '../db/textComparison.js';
import {
  belongsToRetiredUpstream, recordAccountChange, videoSourceAtCreation,
  resolveHistoryOwner, type AccountChanges, type HistoryOwners, type RetirementIds, type VideoSource,
} from './retiredUpstreamOwnership.js';
import { normalizeSiteApiEndpointBaseUrl } from './siteApiEndpointService.js';
import { purgeRetiredProxyLogs } from './retiredUpstreamUsage.js';

type Tx = typeof db;
const BATCH = 500;

export async function deleteRetiredRows(
  tx: Tx,
  table: { id: Column },
  ids: Set<number>,
): Promise<void> {
  const keys = [...ids];
  for (let start = 0; start < keys.length; start += BATCH) {
    await tx.delete(table).where(inArray(table.id, keys.slice(start, start + BATCH))).run();
  }
}

// 一次性升级也必须能处理大日志库。按主键游标扫描归属列，不加载日志正文、调试内容或凭据。
async function purgeHistory<T extends { id: number }>(
  tx: Tx,
  table: { id: Column },
  columns: Record<keyof T, Column>,
  classify: (row: T) => boolean | { retired: boolean; detach: boolean },
  detach?: (ids: number[]) => Promise<void>,
): Promise<number> {
  let after = 0;
  let removed = 0;
  for (;;) {
    const rows: T[] = await tx.select(columns).from(table)
      .where(gt(table.id, after)).orderBy(asc(table.id)).limit(BATCH).all();
    const matches = new Set<number>();
    const detached: number[] = [];
    for (const row of rows) {
      const decision = classify(row);
      if (typeof decision === 'boolean' ? decision : decision.retired) matches.add(row.id);
      else if (typeof decision !== 'boolean' && decision.detach) detached.push(row.id);
    }
    if (detached.length) await detach?.(detached);
    await deleteRetiredRows(tx, table, matches);
    removed += matches.size;
    if (rows.length < BATCH) return removed;
    after = rows[rows.length - 1].id;
  }
}

async function purgeRetiredVideos(tx: Tx, { ids, changes, channelAccounts }: HistoryOwners): Promise<number> {
  const { proxyVideoTasks: videos, routeChannels, accounts, accountTokens, sites, siteApiEndpoints } = schema;
  if (!ids.sites.size && !ids.accounts.size && !ids.channels.size && !changes.size) return 0;
  const addresses = new Map<number, Set<string>>();
  for (const { id, url } of await tx.select({ id: sites.id, url: sites.url }).from(sites).all()) {
    addresses.set(id, new Set([normalizeSiteApiEndpointBaseUrl(url)]));
  }
  for (const { siteId, url } of await tx.select({ siteId: siteApiEndpoints.siteId, url: siteApiEndpoints.url }).from(siteApiEndpoints).all()) {
    addresses.get(siteId)?.add(normalizeSiteApiEndpointBaseUrl(url));
  }
  const retiredAddresses = new Set<string>();
  for (const id of ids.sites) {
    for (const url of addresses.get(id) ?? []) retiredAddresses.add(url);
  }
  // 在库内按字节比对，不将任务或账号的凭据读出。通道只补充没有记录账号的旧映射。
  const accountId = sql<number | null>`coalesce(${videos.accountId}, ${routeChannels.accountId})`;
  const current = and(ne(videos.tokenValue, ''), or(
    exactTextMatch(videos.tokenValue, accounts.apiToken, runtimeDbDialect),
    exactTextMatch(videos.tokenValue, accounts.accessToken, runtimeDbDialect),
  ));
  let after = 0;
  let removed = 0;
  for (;;) {
    const rows: VideoSource[] = await tx.select({
      id: videos.id, accountId, channelId: videos.channelId, createdAt: videos.createdAt, siteUrl: videos.siteUrl,
      siteId: accounts.siteId, revision: accounts.identityRevision, accountCreatedAt: accounts.createdAt,
      matchesCurrent: sql<number>`case when ${current} then 1 else 0 end`,
    }).from(videos).leftJoin(routeChannels, eq(videos.channelId, routeChannels.id))
      .leftJoin(accounts, eq(accounts.id, accountId))
      .where(gt(videos.id, after)).orderBy(asc(videos.id)).limit(BATCH).all();
    const candidates = rows.filter((row) => {
      if (ids.accounts.has(row.accountId ?? 0) || ids.channels.has(row.channelId ?? 0)
        || changes.has(row.accountId ?? 0) || changes.has(channelAccounts.get(row.channelId ?? 0) ?? 0)) return true;
      const url = normalizeSiteApiEndpointBaseUrl(row.siteUrl);
      return retiredAddresses.has(url) && !addresses.get(row.siteId ?? 0)?.has(url);
    });
    if (candidates.length) {
      // 相同值可能出现在多个代次。只在最小和最大代次相同时才能作为唯一归属证据。
      const byTask = new Map<number, Set<number>>();
      const matched = await tx.select({
        id: videos.id, first: min(accountTokens.accountIdentityRevision), last: max(accountTokens.accountIdentityRevision),
      }).from(videos).leftJoin(routeChannels, eq(videos.channelId, routeChannels.id))
        .innerJoin(accountTokens, and(eq(accountTokens.accountId, accountId),
          exactTextMatch(videos.tokenValue, accountTokens.token, runtimeDbDialect)))
        .where(and(inArray(videos.id, candidates.map((row) => row.id)), ne(videos.tokenValue, '')))
        .groupBy(videos.id).all();
      for (const { id, first, last } of matched) byTask.set(id, new Set([first, last]));
      const discard = new Set<number>();
      const detach: number[] = [];
      const uncertain: number[] = [];
      for (const row of candidates) {
        const revisions = byTask.get(row.id) ?? new Set<number>();
        if (Number(row.matchesCurrent) === 1 && row.revision) revisions.add(row.revision);
        const source = videoSourceAtCreation(row, ids, changes.get(row.accountId ?? 0) ?? [], revisions);
        const channelAccount = channelAccounts.get(row.channelId ?? 0);
        if (!source?.siteId || (channelAccount && channelAccount !== row.accountId)
          || (source.revision === row.revision && source.siteId !== row.siteId)) {
          uncertain.push(row.id);
          continue;
        }
        const url = normalizeSiteApiEndpointBaseUrl(row.siteUrl);
        const sameAddress = addresses.get(source.siteId)?.has(url);
        // 已知保留站点可能改过地址。仅当旧地址明确指向别的退出站点时才视为冲突。
        if (source.retired && sameAddress) discard.add(row.id);
        else if (source.retired || ids.sites.has(source.siteId)
          || (!sameAddress && retiredAddresses.has(url))) uncertain.push(row.id);
        else if (!sameAddress || source.revision !== row.revision || ids.accounts.has(row.accountId ?? 0)
          || ids.channels.has(row.channelId ?? 0)) detach.push(row.id);
      }
      await deleteRetiredRows(tx, videos, discard);
      removed += discard.size;
      // 解除关联后仍可凭原地址调用，因此来源不明的任务还要清空凭据。
      const detached = { accountId: null, channelId: null };
      if (uncertain.length) await tx.update(videos).set({ ...detached, tokenValue: '' }).where(inArray(videos.id, uncertain)).run();
      if (detach.length) await tx.update(videos).set(detached).where(inArray(videos.id, detach)).run();
    }
    if (rows.length < BATCH) return removed;
    after = rows[rows.length - 1].id;
  }
}

export async function purgeRetiredHistory(tx: Tx, owners: HistoryOwners): Promise<number> {
  const { ids, changes } = owners;
  const { checkinLogs, proxyDebugTraces, insightDayUsage, events } = schema;
  let removed = await purgeRetiredProxyLogs(tx, owners);
  removed += await purgeHistory<Pick<typeof checkinLogs.$inferSelect, 'id' | 'identitySnapshot' | 'accountId' | 'createdAt'>>(
    tx, checkinLogs, {
      id: checkinLogs.id, identitySnapshot: checkinLogs.identitySnapshot,
      accountId: checkinLogs.accountId, createdAt: checkinLogs.createdAt,
    },
    (row) => resolveHistoryOwner(owners, { ...row, snapshot: row.identitySnapshot }),
    async (detached) => {
      await tx.update(checkinLogs).set({ accountId: null }).where(inArray(checkinLogs.id, detached)).run();
    },
  );
  removed += await purgeHistory<Pick<typeof proxyDebugTraces.$inferSelect,
    'id' | 'createdAt' | 'selectedSiteId' | 'selectedSitePlatform' | 'selectedChannelId' | 'selectedAccountId' | 'stickyHitChannelId'>>(
    tx, proxyDebugTraces, {
      id: proxyDebugTraces.id, createdAt: proxyDebugTraces.createdAt, selectedSiteId: proxyDebugTraces.selectedSiteId,
      selectedSitePlatform: proxyDebugTraces.selectedSitePlatform,
      selectedAccountId: proxyDebugTraces.selectedAccountId, selectedChannelId: proxyDebugTraces.selectedChannelId,
      stickyHitChannelId: proxyDebugTraces.stickyHitChannelId,
    },
    (row) => resolveHistoryOwner(owners, {
      snapshot: { platform: row.selectedSitePlatform, siteId: row.selectedSiteId }, createdAt: row.createdAt,
      accountId: row.selectedAccountId, channelId: row.selectedChannelId ?? row.stickyHitChannelId,
    }),
    async (detached) => {
      await tx.update(proxyDebugTraces).set({ selectedAccountId: null, selectedChannelId: null, stickyHitChannelId: null })
        .where(inArray(proxyDebugTraces.id, detached)).run();
    },
  );
  removed += await purgeRetiredVideos(tx, owners);
  removed += await purgeHistory<Pick<typeof insightDayUsage.$inferSelect, 'id' | 'platformSnapshot' | 'siteIdSnapshot'>>(
    tx, insightDayUsage, {
      id: insightDayUsage.id, platformSnapshot: insightDayUsage.platformSnapshot, siteIdSnapshot: insightDayUsage.siteIdSnapshot,
    },
    (row) => row.platformSnapshot && row.platformSnapshot !== 'unknown'
      ? isRetiredPlatform(row.platformSnapshot) : ids.sites.has(row.siteIdSnapshot),
  );

  const eventOwners = new Map([
    ['site', ids.sites], ['account', ids.accounts], ['route', ids.routes], ['token', ids.tokens],
    ['channel', ids.channels], ['site_announcement', ids.announcements],
  ]);
  if (changes.size || [...eventOwners.values()].some((group) => group.size > 0)) {
    removed += await purgeHistory<Pick<typeof events.$inferSelect, 'id' | 'createdAt' | 'relatedType' | 'relatedId'>>(
      tx, events, { id: events.id, createdAt: events.createdAt, relatedType: events.relatedType, relatedId: events.relatedId },
      (row) => {
        if (row.relatedType === 'account') return resolveHistoryOwner(owners, { accountId: row.relatedId, createdAt: row.createdAt });
        if (row.relatedType === 'channel') return resolveHistoryOwner(owners, { channelId: row.relatedId, createdAt: row.createdAt });
        return eventOwners.get(row.relatedType ?? '')?.has(row.relatedId ?? 0) === true;
      },
      async (detached) => {
        await tx.update(events).set({ relatedId: null, relatedType: null }).where(inArray(events.id, detached)).run();
      },
    );
  }
  return removed;
}

type Identity = Omit<typeof schema.resourceIdentityOperations.$inferSelect, 'result'>;

export async function purgeRetiredIdentityOperations(tx: Tx, ids: RetirementIds): Promise<AccountChanges> {
  const table = schema.resourceIdentityOperations;
  const operations: Identity[] = await tx.select({
    operationKey: table.operationKey, resourceType: table.resourceType, resourceId: table.resourceId,
    expectedRevision: table.expectedRevision, createdAt: table.createdAt,
    beforeIdentity: table.beforeIdentity, afterIdentity: table.afterIdentity,
  }).from(table).orderBy(asc(table.expectedRevision)).all();
  const changes: AccountChanges = new Map();
  // 旧代次的隔离令牌可能仍挂在已经迁往其他站点的连接上。
  const revisions = new Map<number, Set<number>>();
  for (const op of operations) {
    if (op.resourceType !== 'account') continue;
    const change = recordAccountChange(changes, ids, op);
    for (const { retired, revision } of [change.before, change.after]) {
      if (!retired) continue;
      const owned = revisions.get(op.resourceId) ?? new Set<number>();
      owned.add(revision);
      revisions.set(op.resourceId, owned);
    }
  }
  if (revisions.size > 0) {
    const tokens = schema.accountTokens;
    const rows = await tx.select({ id: tokens.id, accountId: tokens.accountId, revision: tokens.accountIdentityRevision })
      .from(tokens).where(eq(tokens.identityStatus, 'quarantined')).all();
    for (const row of rows) {
      if (revisions.get(row.accountId)?.has(row.revision)) ids.tokens.add(row.id);
    }
  }
  for (const op of operations) {
    const owner = op.resourceType === 'site-model-key' ? ids.sites
      : op.resourceType === 'model-key' || op.resourceType === 'account' ? ids.accounts : ids.tokens;
    if (owner.has(op.resourceId) || belongsToRetiredUpstream(ids, op.beforeIdentity) || belongsToRetiredUpstream(ids, op.afterIdentity)) {
      await tx.delete(table).where(eq(table.operationKey, op.operationKey)).run();
    }
  }
  // 仅把曾经或当前关联退出上游的身份时间线交给历史清理。
  for (const id of changes.keys()) {
    if (!ids.accounts.has(id) && !revisions.has(id)) changes.delete(id);
  }
  return changes;
}
