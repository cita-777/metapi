import type { CheckinLogsQuery, CheckinRetryTarget } from '../../shared/checkinAdminContracts.js';
import { BATCH_ID_LIMIT } from '../../shared/batchWrite.js';
import { and, desc, eq, gt, gte, lt, sql, isNotNull, type SQL } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { canRetryCheckin, checkinLogIdentity } from './checkinLogService.js';
import { formatUtcSqlDateTime } from './localTimeService.js';

const { accounts, sites, checkinLogs } = schema;
const eligibility = {
  account: {
    id: accounts.id, identityRevision: accounts.identityRevision, checkinEnabled: accounts.checkinEnabled,
    status: accounts.status, accessToken: accounts.accessToken, extraConfig: accounts.extraConfig, oauthProvider: accounts.oauthProvider,
  },
  site: { id: sites.id, platform: sites.platform, status: sites.status, checkinPreset: sites.checkinPreset },
};

function checkinSnapshotField(key: 'siteId' | 'accountName' | 'siteName') {
  if (runtimeDbDialect === 'postgres') return sql<string>`${checkinLogs.identitySnapshot}->>${key}`;
  const path = `$.${key}`;
  if (runtimeDbDialect === 'mysql') return sql<string>`json_unquote(json_extract(${checkinLogs.identitySnapshot}, ${path}))`;
  return sql<string>`case when json_valid(${checkinLogs.identitySnapshot}) then json_extract(${checkinLogs.identitySnapshot}, ${path}) end`;
}

export async function queryCheckinLogs(query: CheckinLogsQuery) {
  const filters: SQL[] = [];
  if (!query.includeDetached) filters.push(isNotNull(checkinLogs.accountId));
  if (query.accountId) filters.push(eq(checkinLogs.accountId, query.accountId));
  if (query.from) filters.push(gte(checkinLogs.createdAt, formatUtcSqlDateTime(new Date(query.from))));
  if (query.to) filters.push(lt(checkinLogs.createdAt, formatUtcSqlDateTime(new Date(query.to))));
  if (query.siteId) filters.push(sql`cast(${checkinSnapshotField('siteId')} as ${sql.raw(runtimeDbDialect === 'mysql' ? 'signed' : 'integer')}) = ${query.siteId}`);
  if (query.q.trim()) {
    const needle = `%${query.q.trim().toLowerCase()}%`;
    filters.push(sql`(lower(coalesce(${checkinSnapshotField('accountName')}, '')) like ${needle} or lower(coalesce(${checkinSnapshotField('siteName')}, '')) like ${needle} or lower(coalesce(${checkinLogs.message}, '')) like ${needle} or lower(coalesce(${checkinLogs.reward}, '')) like ${needle})`);
  }
  const windowCondition = and(...filters);
  const condition = query.status === 'all' ? windowCondition : and(windowCondition, eq(checkinLogs.status, query.status));
  const ranked = db.select({ id: checkinLogs.id, accountId: checkinLogs.accountId, identitySnapshot: checkinLogs.identitySnapshot, status: checkinLogs.status,
    rowIndex: sql<number>`row_number() over (partition by ${checkinLogs.accountId} order by ${checkinLogs.createdAt} desc, ${checkinLogs.id} desc)`.as('row_index'),
  }).from(schema.checkinLogs).where(and(windowCondition, isNotNull(checkinLogs.accountId))).as('latest_checkin');
  // 先取范围内每个账号的最后一条，再按可重试的连接计数。旧代次、停用等不能占用 500 个名额。
  async function readRetries() {
    const retryTargets: CheckinRetryTarget[] = [];
    let after = 0;
    while (true) {
      const candidates = await db.select({
        id: ranked.id, accountId: ranked.accountId, identitySnapshot: ranked.identitySnapshot, status: ranked.status, ...eligibility,
      }).from(ranked).innerJoin(accounts, eq(ranked.accountId, accounts.id)).innerJoin(sites, eq(accounts.siteId, sites.id))
        .where(and(eq(ranked.rowIndex, 1), eq(ranked.status, 'failed'), gt(ranked.accountId, after),
          eq(accounts.checkinEnabled, true), eq(accounts.status, 'active')))
        .orderBy(ranked.accountId).limit(BATCH_ID_LIMIT + 1).all();
      for (const row of candidates) {
        after = row.accountId;
        if (!canRetryCheckin(row, checkinLogIdentity(row.identitySnapshot), row.account, row.site)) continue;
        if (retryTargets.length === BATCH_ID_LIMIT) return { retryTargets, retryLimitReached: true };
        retryTargets.push({ logId: row.id, accountId: row.accountId, identityRevision: row.account.identityRevision });
      }
      if (candidates.length <= BATCH_ID_LIMIT) return { retryTargets, retryLimitReached: false };
    }
  }
  type PageRow = {
    log: typeof checkinLogs.$inferSelect;
    account: Parameters<typeof canRetryCheckin>[2];
    site: Parameters<typeof canRetryCheckin>[3];
  };
  type Totals = Record<'total' | 'success' | 'failed' | 'skipped', number>;
  const [records, totals, retries]: [PageRow[], Totals, Awaited<ReturnType<typeof readRetries>>] = await Promise.all([
    db.select({ log: checkinLogs, ...eligibility }).from(checkinLogs)
      .leftJoin(accounts, eq(checkinLogs.accountId, accounts.id)).leftJoin(sites, eq(accounts.siteId, sites.id))
      .where(condition).orderBy(desc(checkinLogs.createdAt), desc(checkinLogs.id)).limit(query.limit).offset(query.offset).all(),
    db.select({
      total: sql<number>`count(*)`,
      success: sql<number>`coalesce(sum(case when ${checkinLogs.status} = 'success' then 1 else 0 end), 0)`,
      failed: sql<number>`coalesce(sum(case when ${checkinLogs.status} = 'failed' then 1 else 0 end), 0)`,
      skipped: sql<number>`coalesce(sum(case when ${checkinLogs.status} = 'skipped' then 1 else 0 end), 0)`,
    }).from(checkinLogs).where(condition).get(),
    readRetries(),
  ]);
  const items = records.map(({ log: row, account, site }) => {
    const identity = checkinLogIdentity(row.identitySnapshot);
    return {
      id: row.id, accountId: row.accountId, accountName: identity?.accountName ?? null, siteId: identity?.siteId ?? null,
      siteName: identity?.siteName ?? null, identityRevision: identity?.accountIdentityRevision ?? null, status: row.status,
      message: row.message, reward: row.reward, presetId: row.presetId, rewardKind: row.rewardKind,
      verificationState: row.verificationState, createdAt: row.createdAt, canRetry: canRetryCheckin(row, identity, account, site),
    };
  });
  return {
    items, total: Number(totals.total), limit: query.limit, offset: query.offset, ...retries,
    summary: { success: Number(totals.success), failed: Number(totals.failed), skipped: Number(totals.skipped) },
  };
}
