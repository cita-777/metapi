import { wallClockFormatter } from '../../shared/usageCsv.js';
import { and, desc, eq, gte, inArray, isNotNull, isNull, lt, or, sql, type SQL } from 'drizzle-orm';
import {
  announcementPageSchema, announcementQuerySchema, announcementSchema, announcementSyncInputSchema,
  announcementSyncResultSchema, eventPageSchema, eventQuerySchema, recordIdsSchema, recordIdSchema,
  recordKindSchema, recordMutationResultSchema, recordReadResultSchema, unreadCountsSchema,
  type AnnouncementQuery, type AnnouncementSyncInput, type EventQuery, type EventRecord,
  type RecordIds, type RecordKind, type RecordReadResult,
} from '../../shared/adminDataContract.js';
import { matchCheckinEventTitles } from '../../shared/checkinEventTitles.js';
import { NOTICE_TITLE } from '../../shared/generatedAnnouncementTitle.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { usageInteger } from '../db/usageInteger.js';
import { sanitizeDisplayText, utcSecondBoundary, withAdminDataErrors } from './adminDataSupport.js';
import { formatUtcSqlDateTime, getResolvedTimeZone } from './localTimeService.js';
import { syncSiteAnnouncements } from './siteAnnouncementService.js';
import { getSiteAnnouncementListSelectFields, type SiteAnnouncementListRow } from './siteAnnouncementStore.js';
import { platformForSearch } from './sitePlatformAliases.js';

const tables = { events: schema.events, announcements: schema.siteAnnouncements };

function transaction<T>(operation: (tx: typeof db) => Promise<T>, write = false) {
  return withAdminDataErrors<T>(() => db.transaction(operation, write ? undefined : { isolationLevel: 'repeatable read' }), write);
}

function unread(kind: RecordKind) {
  return kind === 'events'
    ? or(eq(tables.events.read, false), isNull(tables.events.read))
    : isNull(tables.announcements.readAt);
}

async function countRecords(tx: typeof db, kind: RecordKind, condition: SQL | undefined) {
  const result = await tx.select({ total: sql`count(*)` }).from(tables[kind]).where(condition).get();
  return usageInteger(result.total);
}

export function readUnreadCounts() {
  return transaction(async tx => unreadCountsSchema.parse({
    events: await countRecords(tx, 'events', unread('events')),
    announcements: await countRecords(tx, 'announcements', unread('announcements')),
  }));
}

function timeFilters(column: typeof schema.events.createdAt | typeof schema.siteAnnouncements.firstSeenAt, query: EventQuery | AnnouncementQuery) {
  return and(
    query.from ? gte(column, utcSecondBoundary(query.from)) : undefined,
    query.to ? lt(column, utcSecondBoundary(query.to)) : undefined,
  );
}

function eventSearch(q: string) {
  const needle = `%${q.toLowerCase()}%`;
  const titles = matchCheckinEventTitles(q);
  return or(
    sql`lower(${schema.events.title}) like ${needle}`,
    sql`lower(${schema.events.message}) like ${needle}`,
    titles.length > 0 ? inArray(schema.events.title, titles) : undefined,
  );
}

export function listEvents(input: EventQuery) {
  const { limit = 30, offset = 0, ...query } = eventQuerySchema.parse(input);
  const table = tables.events;
  const condition = and(
    query.type ? eq(table.type, query.type) : undefined,
    query.level && query.level !== 'all' ? eq(table.level, query.level) : undefined,
    query.read === undefined ? undefined : query.read ? eq(table.read, true) : unread('events'),
    query.q ? eventSearch(query.q) : undefined,
    timeFilters(table.createdAt, query),
  );
  return transaction(async tx => {
    const items: EventRecord[] = await tx.select().from(table).where(condition)
      .orderBy(desc(table.createdAt), desc(table.id)).limit(limit).offset(offset).all();
    return eventPageSchema.parse({
      items: items.map(row => ({
        ...row, title: sanitizeDisplayText(row.title), message: sanitizeDisplayText(row.message),
      })),
      total: await countRecords(tx, 'events', condition),
      globalUnread: await countRecords(tx, 'events', unread('events')), limit, offset,
    });
  });
}

function announcementSearch(text: string) {
  const table = tables.announcements;
  const needle = `%${text}%`;
  const matches = [sql`lower(${table.title}) like ${needle}`, sql`lower(${table.content}) like ${needle}`];
  // 只有自动生成的标题才按界面的另一种语言匹配。
  if (Object.values(NOTICE_TITLE).some(title => title.toLowerCase().includes(text))) {
    matches.push(sql`(${table.sourceKey} like 'notice:%' and ${inArray(table.title, Object.values(NOTICE_TITLE))})`);
  }
  const zh = sql`replace(${table.sourceKey}, 'announcement:', '公告 ')`;
  const en = sql`replace(${table.sourceKey}, 'announcement:', 'announcement ')`;
  matches.push(sql`(${table.sourceKey} like 'announcement:%' and lower(${table.title}) in (${zh}, ${en}) and (${zh} like ${needle} or ${en} like ${needle}))`);
  return or(...matches);
}

function announcementStatus(status: AnnouncementQuery['status']) {
  const table = tables.announcements;
  const now = new Date().toISOString();
  if (status === 'dismissed') return isNotNull(table.dismissedAt);
  if (status === 'expired') return and(isNull(table.dismissedAt), lt(table.endsAt, now));
  if (status === 'active') return and(isNull(table.dismissedAt), or(isNull(table.endsAt), gte(table.endsAt, now)));
  return undefined;
}

function projectAnnouncement(row: SiteAnnouncementListRow, timezone = getResolvedTimeZone()) {
  const timestamp = (value: Date | string | null) => value instanceof Date
    ? wallClockFormatter(timezone)(value) : value?.trim() || null;
  return announcementSchema.parse({
    ...row, platform: normalizePlatformAlias(row.platform),
    title: sanitizeDisplayText(row.title), content: sanitizeDisplayText(row.content),
    sourceUrl: sanitizeDisplayText(row.sourceUrl), sourceKey: sanitizeDisplayText(row.sourceKey),
    firstSeenAt: timestamp(row.firstSeenAt), lastSeenAt: timestamp(row.lastSeenAt),
    dismissedAt: timestamp(row.dismissedAt), readAt: timestamp(row.readAt),
  });
}

function readAnnouncementPage(input: AnnouncementQuery) {
  const { limit = 30, offset = 0, ...query } = announcementQuerySchema.parse(input);
  const table = tables.announcements;
  const condition = and(
    query.siteId ? eq(table.siteId, query.siteId) : undefined,
    query.platform ? eq(platformForSearch(table.platform), normalizePlatformAlias(query.platform)) : undefined,
    query.read === undefined ? undefined : query.read ? isNotNull(table.readAt) : isNull(table.readAt),
    announcementStatus(query.status),
    query.q?.trim() ? announcementSearch(query.q.trim().toLowerCase()) : undefined,
    timeFilters(table.firstSeenAt, query),
  );
  return transaction(async tx => {
    const rows = await tx.select(getSiteAnnouncementListSelectFields()).from(table)
      .where(condition).orderBy(desc(table.firstSeenAt), desc(table.id)).limit(limit).offset(offset).all();
    return {
      items: rows.map((row: SiteAnnouncementListRow) => projectAnnouncement(row, query.timezone)),
      total: await countRecords(tx, 'announcements', condition),
      globalUnread: await countRecords(tx, 'announcements', unread('announcements')), limit, offset,
    };
  });
}

export async function listAnnouncements(input: AnnouncementQuery) {
  return announcementPageSchema.parse(await readAnnouncementPage(input));
}

export async function readAnnouncement(id: number) {
  if (!recordIdSchema.safeParse(id).success) return null;
  return withAdminDataErrors(async () => {
    const table = tables.announcements;
    const row = await db.select(getSiteAnnouncementListSelectFields()).from(table).where(eq(table.id, id)).get();
    return row ? projectAnnouncement(row) : null;
  });
}

async function markUnread(tx: typeof db, kind: RecordKind, ids?: number[]) {
  const condition = and(unread(kind), ids ? inArray(tables[kind].id, ids) : undefined);
  const result = kind === 'events'
    ? await tx.update(tables.events).set({ read: true }).where(condition).run()
    : await tx.update(tables.announcements).set({ readAt: formatUtcSqlDateTime(new Date()) }).where(condition).run();
  return usageInteger(result.changes);
}

export function markRecordsRead(kind: RecordKind, input: RecordIds) {
  recordKindSchema.parse(kind);
  const { ids } = recordIdsSchema.parse(input);
  return transaction(async tx => {
    const table = tables[kind];
    // 先按主键顺序锁定当前记录。已读项仍是成功，保留首次阅读时间，缺项单独回报。
    const query = tx.select({ id: table.id, unread: sql`case when ${unread(kind)} then 1 else 0 end` })
      .from(table).where(inArray(table.id, ids)).orderBy(table.id);
    const rows: Array<{ id: number; unread: number }> = await (runtimeDbDialect === 'sqlite' ? query : query.for('update')).all();
    const states = new Map(rows.map(row => [row.id, Boolean(Number(row.unread))]));
    const items: RecordReadResult['items'] = ids.map(id => ({
      id, status: !states.has(id) ? 'missing' : states.get(id) ? 'marked' : 'alreadyRead',
    }));
    const pending = items.filter(item => item.status === 'marked').map(item => item.id);
    const affected = pending.length ? await markUnread(tx, kind, pending) : 0;
    return recordReadResultSchema.parse({ items, affected, globalUnread: await countRecords(tx, kind, unread(kind)) });
  }, true);
}

export function markAllRecordsRead(kind: RecordKind) {
  recordKindSchema.parse(kind);
  return transaction(async tx => recordMutationResultSchema.parse({
    affected: await markUnread(tx, kind), globalUnread: await countRecords(tx, kind, unread(kind)),
  }), true);
}

export function clearRecords(kind: RecordKind) {
  recordKindSchema.parse(kind);
  return transaction(async tx => {
    const result = await tx.delete(tables[kind]).run();
    return recordMutationResultSchema.parse({
      affected: result.changes, globalUnread: await countRecords(tx, kind, unread(kind)),
    });
  }, true);
}

export async function syncAnnouncements(input: AnnouncementSyncInput) {
  const scope = announcementSyncInputSchema.parse(input);
  return withAdminDataErrors(async () => {
    const result = await syncSiteAnnouncements(scope);
    if (!result.scannedSites) {
      result.warning = '没有可同步公告的站点';
    } else if (result.failed || result.unsupported) {
      result.warning = `公告同步结束，失败 ${result.failed} 个站点，不支持 ${result.unsupported} 个站点，外部通知失败 ${result.notificationFailures} 次`;
    }
    return announcementSyncResultSchema.parse({ ...result, unread: await readUnreadCounts() });
  }, true);
}
