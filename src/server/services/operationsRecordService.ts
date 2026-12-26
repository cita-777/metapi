import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { and, desc, eq, gte, lt, sql, inArray, isNull, isNotNull, or, type SQL } from 'drizzle-orm';
import { z } from 'zod';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { getCredentialModeFromExtraConfig } from './accountExtraConfig.js';
import { getAdapter } from './platforms/index.js';
import { getSiteAnnouncementListSelectFields } from './siteAnnouncementStore.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { NOTICE_TITLE } from '../../shared/generatedAnnouncementTitle.js';
import { matchCheckinEventTitles } from '../../shared/checkinEventTitles.js';

export const operationsQuerySchema = z.object({
  view: z.string().optional(), q: z.string().max(200).default(''), limit: z.coerce.number().int().min(1).max(100).default(30), offset: z.coerce.number().int().min(0).default(0),
  accountId: z.coerce.number().int().positive().optional(), siteId: z.coerce.number().int().positive().optional(),
  status: z.enum(['all', 'success', 'failed', 'skipped', 'active', 'expired', 'dismissed']).default('all'),
  level: z.enum(['all', 'info', 'warning', 'error']).default('all'), type: z.string().optional(),
  read: z.enum(['all', 'true', 'false']).default('all'), from: z.string().datetime({ offset: true }).optional(), to: z.string().datetime({ offset: true }).optional(),
}).strict();
export type OperationsQuery = z.output<typeof operationsQuerySchema>;
const identitySchema = z.object({ version: z.literal(1), accountId: z.number(), accountName: z.string().nullable(), siteId: z.number(), siteName: z.string(), platform: z.string().transform(normalizePlatformAlias), accountIdentityRevision: z.number(), credentialType: z.string() });

function checkinSnapshotField(key: 'siteId' | 'accountName' | 'siteName') {
  if (runtimeDbDialect === 'postgres') return sql<string>`${schema.checkinLogs.identitySnapshot}->>${key}`;
  const path = `$.${key}`;
  if (runtimeDbDialect === 'mysql') return sql<string>`json_unquote(json_extract(${schema.checkinLogs.identitySnapshot}, ${path}))`;
  return sql<string>`case when json_valid(${schema.checkinLogs.identitySnapshot}) then json_extract(${schema.checkinLogs.identitySnapshot}, ${path}) end`;
}

export async function queryCheckinLogs(query: OperationsQuery, { includeDetached = true } = {}) {
  const filters: SQL[] = [];
  // 旧管理端要求每条记录都有数字账号 ID。分页、计数与列表在过滤时采用同一边界。
  if (!includeDetached) filters.push(isNotNull(schema.checkinLogs.accountId));
  if (query.accountId) filters.push(eq(schema.checkinLogs.accountId, query.accountId));
  if (query.from) filters.push(gte(schema.checkinLogs.createdAt, formatUtcSqlDateTime(new Date(query.from))));
  if (query.to) filters.push(lt(schema.checkinLogs.createdAt, formatUtcSqlDateTime(new Date(query.to))));
  if (query.siteId) filters.push(sql`cast(${checkinSnapshotField('siteId')} as ${sql.raw(runtimeDbDialect === 'mysql' ? 'signed' : 'integer')}) = ${query.siteId}`);
  if (query.q.trim()) {
    const needle = `%${query.q.trim().toLowerCase()}%`;
    filters.push(sql`(lower(coalesce(${checkinSnapshotField('accountName')}, '')) like ${needle} or lower(coalesce(${checkinSnapshotField('siteName')}, '')) like ${needle} or lower(coalesce(${schema.checkinLogs.message}, '')) like ${needle} or lower(coalesce(${schema.checkinLogs.reward}, '')) like ${needle})`);
  }
  const windowCondition = and(...filters);
  const condition = query.status === 'all' ? windowCondition : and(windowCondition, eq(schema.checkinLogs.status, query.status));
  const ranked = db.select({ id: schema.checkinLogs.id, accountId: schema.checkinLogs.accountId, identitySnapshot: schema.checkinLogs.identitySnapshot, status: schema.checkinLogs.status,
    rowIndex: sql<number>`row_number() over (partition by ${schema.checkinLogs.accountId} order by ${schema.checkinLogs.createdAt} desc, ${schema.checkinLogs.id} desc)`.as('row_index'),
  }).from(schema.checkinLogs).where(and(windowCondition, isNotNull(schema.checkinLogs.accountId))).as('latest_checkin');
  const [records, totals, latest]: [Array<typeof schema.checkinLogs.$inferSelect>, { total: number; success: number; failed: number; skipped: number }, Array<{accountId: number; identitySnapshot: string|null}>] = await Promise.all([
    db.select().from(schema.checkinLogs).where(condition).orderBy(desc(schema.checkinLogs.createdAt), desc(schema.checkinLogs.id)).limit(query.limit).offset(query.offset).all(),
    db.select({total:sql<number>`count(*)`,success:sql<number>`coalesce(sum(case when ${schema.checkinLogs.status} = 'success' then 1 else 0 end), 0)`,failed:sql<number>`coalesce(sum(case when ${schema.checkinLogs.status} = 'failed' then 1 else 0 end), 0)`,skipped:sql<number>`coalesce(sum(case when ${schema.checkinLogs.status} = 'skipped' then 1 else 0 end), 0)`}).from(schema.checkinLogs).where(condition).get(),
    db.select({accountId:ranked.accountId,identitySnapshot:ranked.identitySnapshot}).from(ranked).where(and(eq(ranked.rowIndex,1),eq(ranked.status,'failed'))).orderBy(ranked.accountId).limit(501).all(),
  ]);
  const relevantAccountIds = [...new Set([...records, ...latest].flatMap((row) => row.accountId == null ? [] : [row.accountId]))];
  const currentAccounts = relevantAccountIds.length === 0 ? [] : await db.select({ id: schema.accounts.id, revision: schema.accounts.identityRevision, enabled: schema.accounts.checkinEnabled, status: schema.accounts.status, platform: schema.sites.platform, checkinPreset: schema.sites.checkinPreset, accessToken: schema.accounts.accessToken, extraConfig: schema.accounts.extraConfig, oauthProvider: schema.accounts.oauthProvider, siteStatus: schema.sites.status })
    .from(schema.accounts).innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id)).where(inArray(schema.accounts.id,relevantAccountIds)).all();
  const eligible = new Map<number,number>(currentAccounts.filter((row) => row.enabled && row.status === 'active' && row.siteStatus !== 'disabled' && !!row.accessToken && !row.oauthProvider && getCredentialModeFromExtraConfig(row.extraConfig) !== 'apikey' && (getAdapter(row.platform)?.supportsCheckin || (getAdapter(row.platform)?.supportsCheckinPresets && row.checkinPreset !== 'none'))).map((row) => [row.id, row.revision]));
  const identityOf = (raw: string|null) => { try { const result = identitySchema.safeParse(JSON.parse(raw ?? 'null')); return result.success ? result.data : null; } catch { return null; } };
  const canRetry = (row: {accountId:number|null;identitySnapshot:string|null}) => {
    if (row.accountId == null) return false;
    const identity = identityOf(row.identitySnapshot);
    return !!identity && eligible.get(row.accountId) === identity.accountIdentityRevision;
  };
  return { items: records.map((row) => {
    const identity = identityOf(row.identitySnapshot);
    return { id: row.id, accountId: row.accountId, accountName: identity?.accountName ?? null, siteId: identity?.siteId ?? null, siteName: identity?.siteName ?? null, identityRevision: identity?.accountIdentityRevision ?? null,
      status: row.status, message: row.message, reward: row.reward, presetId: row.presetId, rewardKind: row.rewardKind, verificationState: row.verificationState, createdAt: row.createdAt, canRetry: canRetry(row) };
  }), total: Number(totals.total), limit: query.limit, offset: query.offset,
    summary: { success: Number(totals.success), failed: Number(totals.failed), skipped: Number(totals.skipped) }, retryAccountIds: latest.slice(0,500).filter(canRetry).map((row) => row.accountId), retryLimitReached: latest.length > 500 };
}

export async function queryEvents(query: OperationsQuery) {
  const filters: SQL[] = [];
  if (query.type) filters.push(eq(schema.events.type, query.type));
  if (query.level !== 'all') filters.push(eq(schema.events.level, query.level));
  if (query.read !== 'all') filters.push(eq(schema.events.read, query.read === 'true'));
  if (query.q) {
    const needle = `%${query.q.toLowerCase()}%`;
    const titles = matchCheckinEventTitles(query.q);
    filters.push(or(
      sql`lower(${schema.events.title}) like ${needle}`,
      sql`lower(${schema.events.message}) like ${needle}`,
      titles.length > 0 ? inArray(schema.events.title, titles) : undefined,
    ) as SQL);
  }
  if (query.from) filters.push(gte(schema.events.createdAt, formatUtcSqlDateTime(new Date(query.from))));
  if (query.to) filters.push(lt(schema.events.createdAt, formatUtcSqlDateTime(new Date(query.to))));
  const condition = and(...filters);
  const [items, total, globalUnread] = await Promise.all([
    db.select().from(schema.events).where(condition).orderBy(desc(schema.events.createdAt), desc(schema.events.id)).limit(query.limit).offset(query.offset).all(),
    db.select({ count: sql<number>`count(*)` }).from(schema.events).where(condition).get(),
    db.select({ count: sql<number>`count(*)` }).from(schema.events).where(eq(schema.events.read, false)).get(),
  ]);
  return { items, total: Number(total?.count ?? 0), globalUnread: Number(globalUnread?.count ?? 0), limit: query.limit, offset: query.offset };
}

export async function readAnnouncement(id: number) {
  return db.select(getSiteAnnouncementListSelectFields()).from(schema.siteAnnouncements).where(eq(schema.siteAnnouncements.id,id)).get();
}

export async function queryAnnouncements(query: OperationsQuery) {
  const table = schema.siteAnnouncements;
  const filters: SQL[] = [];
  if (query.siteId) filters.push(eq(table.siteId,query.siteId));
  if (query.read === 'true') filters.push(isNotNull(table.readAt));
  if (query.read === 'false') filters.push(isNull(table.readAt));
  if (query.status === 'dismissed') filters.push(isNotNull(table.dismissedAt));
  const now = new Date().toISOString();
  if (query.status === 'expired') filters.push(and(isNull(table.dismissedAt),lt(table.endsAt,now)) as SQL);
  if (query.status === 'active') filters.push(and(isNull(table.dismissedAt),or(isNull(table.endsAt),gte(table.endsAt,now))) as SQL);
  if (query.q.trim()) {
    const text = query.q.trim().toLowerCase();
    const needle = `%${text}%`;
    const matches = [sql`lower(${table.title}) like ${needle}`, sql`lower(${table.content}) like ${needle}`];
    // 自动起的标题按界面语言显示，中英文两种写法都要能搜到。
    if (Object.values(NOTICE_TITLE).some((title) => title.toLowerCase().includes(text))) {
      matches.push(sql`(${table.sourceKey} like 'notice:%' and ${inArray(table.title, Object.values(NOTICE_TITLE))})`);
    }
    const zh = sql`replace(${table.sourceKey}, 'announcement:', '公告 ')`;
    const en = sql`replace(${table.sourceKey}, 'announcement:', 'announcement ')`;
    matches.push(sql`(${table.sourceKey} like 'announcement:%' and lower(${table.title}) in (${zh}, ${en}) and (${zh} like ${needle} or ${en} like ${needle}))`);
    filters.push(or(...matches) as SQL);
  }
  const condition = and(...filters);
  const [items,total,globalUnread] = await Promise.all([
    db.select(getSiteAnnouncementListSelectFields()).from(table).where(condition).orderBy(desc(table.firstSeenAt),desc(table.id)).limit(query.limit).offset(query.offset).all(),
    db.select({count:sql<number>`count(*)`}).from(table).where(condition).get(),
    db.select({count:sql<number>`count(*)`}).from(table).where(isNull(table.readAt)).get(),
  ]);
  return {items,total:Number(total?.count ?? 0),globalUnread:Number(globalUnread?.count ?? 0),limit:query.limit,offset:query.offset};
}

export const recordIdsSchema = z.object({ ids: z.array(z.number().int().positive()).min(1).max(500) }).strict();

export async function markRecordsRead(kind: 'events' | 'announcements', ids: number[]) {
  const successIds: number[] = [];
  const failedItems: Array<{ id: number; message: string }> = [];
  for (const id of new Set(ids)) {
    try {
      const result = kind === 'events'
        ? await db.update(schema.events).set({ read: true }).where(eq(schema.events.id, id)).run()
        : await db.update(schema.siteAnnouncements).set({ readAt: formatUtcSqlDateTime(new Date()) }).where(eq(schema.siteAnnouncements.id, id)).run();
      if (result.changes > 0) { successIds.push(id); continue; }
      failedItems.push({ id, message: '记录不存在' });
    } catch { failedItems.push({ id, message: '已读状态保存失败' }); }
  }
  return { success: failedItems.length === 0, successIds, failedItems };
}
