import { asc, eq, gt, inArray, type Column } from 'drizzle-orm';
import { isRetiredPlatform } from '../../shared/platformIdentity.js';
import { db, schema } from '../db/index.js';
import { parseRecordOrEmpty } from '../shared/values.js';
import { belongsToRetiredUpstream, type RetirementIds } from './retiredUpstreamOwnership.js';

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
  shouldRemove: (row: T) => boolean,
): Promise<number> {
  let after = 0;
  let removed = 0;
  for (;;) {
    const rows: T[] = await tx.select(columns).from(table)
      .where(gt(table.id, after)).orderBy(asc(table.id)).limit(BATCH).all();
    const matches = new Set(rows.filter(shouldRemove).map((row) => row.id));
    await deleteRetiredRows(tx, table, matches);
    removed += matches.size;
    if (rows.length < BATCH) return removed;
    after = rows[rows.length - 1].id;
  }
}

export async function purgeRetiredHistory(tx: Tx, ids: RetirementIds): Promise<number> {
  const { proxyLogs, checkinLogs, proxyDebugTraces, proxyVideoTasks, insightDayUsage, events } = schema;
  let removed = await purgeHistory<Pick<typeof proxyLogs.$inferSelect, 'id' | 'sourceSnapshot' | 'accountId' | 'channelId'>>(
    tx, proxyLogs,
    { id: proxyLogs.id, sourceSnapshot: proxyLogs.sourceSnapshot, accountId: proxyLogs.accountId, channelId: proxyLogs.channelId },
    (row) => belongsToRetiredUpstream(ids, row.sourceSnapshot, row.accountId, row.channelId),
  );
  removed += await purgeHistory<Pick<typeof checkinLogs.$inferSelect, 'id' | 'identitySnapshot' | 'accountId'>>(
    tx, checkinLogs, { id: checkinLogs.id, identitySnapshot: checkinLogs.identitySnapshot, accountId: checkinLogs.accountId },
    (row) => belongsToRetiredUpstream(ids, row.identitySnapshot, row.accountId),
  );
  // 账号曾由保留站点迁入退出站点时，剩下的签到属于旧身份。先解除关联，避免被账号外键级联删除。
  if (ids.accounts.size > 0) {
    const owners = [...ids.accounts];
    for (let start = 0; start < owners.length; start += BATCH) {
      await tx.update(checkinLogs).set({ accountId: null })
        .where(inArray(checkinLogs.accountId, owners.slice(start, start + BATCH))).run();
    }
  }
  removed += await purgeHistory<Pick<typeof proxyDebugTraces.$inferSelect,
    'id' | 'selectedSiteId' | 'selectedSitePlatform' | 'selectedChannelId' | 'selectedAccountId' | 'stickyHitChannelId'>>(
    tx, proxyDebugTraces, {
      id: proxyDebugTraces.id, selectedSiteId: proxyDebugTraces.selectedSiteId,
      selectedSitePlatform: proxyDebugTraces.selectedSitePlatform,
      selectedAccountId: proxyDebugTraces.selectedAccountId, selectedChannelId: proxyDebugTraces.selectedChannelId,
      stickyHitChannelId: proxyDebugTraces.stickyHitChannelId,
    },
    (row) => {
      if (row.selectedSitePlatform) return isRetiredPlatform(row.selectedSitePlatform);
      if (row.selectedSiteId) return ids.sites.has(row.selectedSiteId);
      return ids.accounts.has(row.selectedAccountId ?? 0)
        || ids.channels.has(row.selectedChannelId ?? row.stickyHitChannelId ?? 0);
    },
  );
  removed += await purgeHistory<Pick<typeof proxyVideoTasks.$inferSelect, 'id' | 'channelId' | 'accountId'>>(
    tx, proxyVideoTasks, { id: proxyVideoTasks.id, channelId: proxyVideoTasks.channelId, accountId: proxyVideoTasks.accountId },
    (row) => ids.accounts.has(row.accountId ?? 0) || ids.channels.has(row.channelId ?? 0),
  );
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
  if ([...eventOwners.values()].some((owners) => owners.size > 0)) {
    removed += await purgeHistory<Pick<typeof events.$inferSelect, 'id' | 'relatedType' | 'relatedId'>>(
      tx, events, { id: events.id, relatedType: events.relatedType, relatedId: events.relatedId },
      (row) => eventOwners.get(row.relatedType ?? '')?.has(row.relatedId ?? 0) === true,
    );
  }
  return removed;
}

type Identity = typeof schema.resourceIdentityOperations.$inferSelect;

export async function purgeRetiredIdentityOperations(tx: Tx, ids: RetirementIds): Promise<void> {
  const table = schema.resourceIdentityOperations;
  const operations: Identity[] = await tx.select().from(table).all();
  // 旧代次的隔离令牌可能仍挂在已经迁往其他站点的连接上。
  const revisions = new Map<number, Set<number>>();
  for (const op of operations) {
    if (op.resourceType !== 'account') continue;
    for (const snapshot of [op.beforeIdentity, op.afterIdentity]) {
      if (!belongsToRetiredUpstream(ids, snapshot)) continue;
      const revision = parseRecordOrEmpty(snapshot).identityRevision;
      if (typeof revision !== 'number') continue;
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
    const owner = op.resourceType === 'account' ? ids.accounts : ids.tokens;
    if (owner.has(op.resourceId) || belongsToRetiredUpstream(ids, op.beforeIdentity) || belongsToRetiredUpstream(ids, op.afterIdentity)) {
      await tx.delete(table).where(eq(table.operationKey, op.operationKey)).run();
    }
  }
}
