import type { AnnouncementSyncResult } from '../../shared/adminDataContract.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { sanitizeDisplayText, withAdminDataErrors } from './adminDataSupport.js';
import { and, asc, eq } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { requireInsertedRowId } from '../db/insertHelpers.js';
import { getAdapter } from './platforms/index.js';
import { sendNotification } from './notifyService.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { lockSiteForWrite } from './siteWriteScope.js';
import type { SiteAnnouncement } from './platforms/base.js';

export type SiteAnnouncementSyncResult = Omit<AnnouncementSyncResult, 'unread'> & {
  summary?: { failed: number };
};

function toStoredPayload(rawPayload: unknown): string | null {
  if (rawPayload === undefined) return null;
  try {
    return JSON.stringify(rawPayload);
  } catch (error) {
    console.warn('[SiteAnnouncements] 原始公告无法序列化', error instanceof Error ? error.name : typeof error);
    return null;
  }
}

function buildAnnouncementMessage(row: SiteAnnouncement): string {
  const title = row.title.trim();
  const content = row.content.trim();
  // 自动起的标题没有信息，写进原文后也没法按界面语言翻译。
  if (title && content && title !== content && !row.titleGenerated) {
    return `${title}\n${content}`;
  }
  return content || title;
}

async function resolveSiteAccessToken(siteId: number, siteApiKey?: string | null): Promise<string> {
  const direct = siteApiKey?.trim();
  if (direct) return direct;

  const account = await db.select()
    .from(schema.accounts)
    .where(and(
      eq(schema.accounts.siteId, siteId),
      eq(schema.accounts.status, 'active'),
    ))
    .orderBy(asc(schema.accounts.id))
    .limit(1)
    .get();

  return account?.accessToken.trim() ?? '';
}

async function listTargetSites(siteId?: number | null) {
  if (siteId && Number.isFinite(siteId) && siteId > 0) {
    return await db.select()
      .from(schema.sites)
      .where(eq(schema.sites.id, siteId))
      .all();
  }

  return await db.select()
    .from(schema.sites)
    .where(eq(schema.sites.status, 'active'))
    .all();
}

export async function syncSiteAnnouncements(options?: { siteId?: number | null }): Promise<SiteAnnouncementSyncResult> {
  const result: SiteAnnouncementSyncResult = {
    scannedSites: 0,
    inserted: 0,
    updated: 0,
    unsupported: 0,
    notifications: 0,
    notificationFailures: 0,
    events: 0,
    failed: 0,
    failedSites: [],
  };

  const sites = await withAdminDataErrors(() => listTargetSites(options?.siteId ?? null));

  for (const site of sites) {
    result.scannedSites += 1;
    const adapter = getAdapter(site.platform);
    if (!adapter) {
      result.unsupported += 1;
      continue;
    }

    const accessToken = await withAdminDataErrors(() => resolveSiteAccessToken(site.id, site.apiKey));
    let announcements: SiteAnnouncement[];
    try {
      announcements = await adapter.getSiteAnnouncements(site.url, accessToken);
    } catch {
      result.failed += 1;
      result.failedSites.push({
        siteId: site.id,
        siteName: sanitizeDisplayText(site.name),
        message: '无法完成该站点的公告同步，请刷新后核实',
      });
      continue;
    }

    const seenAt = formatUtcSqlDateTime(new Date());

    for (const announcement of announcements) {
      const patch = {
        platform: normalizePlatformAlias(site.platform),
        title: announcement.title,
        content: announcement.content,
        level: announcement.level,
        sourceUrl: announcement.sourceUrl ?? null,
        startsAt: announcement.startsAt ?? null,
        endsAt: announcement.endsAt ?? null,
        upstreamCreatedAt: announcement.upstreamCreatedAt ?? null,
        upstreamUpdatedAt: announcement.upstreamUpdatedAt ?? null,
        lastSeenAt: seenAt,
        rawPayload: toStoredPayload(announcement.rawPayload),
      };

      const title = `站点公告：${sanitizeDisplayText(site.name)}`;
      const message = sanitizeDisplayText(buildAnnouncementMessage(announcement));
      // 提交回执丢失时，公告和事件可能已经写入。停止本次同步，由调用方核实。
      const created = await withAdminDataErrors(() => db.transaction(async (tx: typeof db) => {
        // 新公告还没有可锁的行。先锁所属站点，让手动同步和轮询依次查重。SQLite 已串行执行事务。
        if (runtimeDbDialect !== 'sqlite') await lockSiteForWrite(tx, site.id);
        const table = schema.siteAnnouncements;
        const query = tx.select({ id: table.id }).from(table).where(and(
          eq(table.siteId, site.id), eq(table.sourceKey, announcement.sourceKey),
        ));
        const existing = await (runtimeDbDialect === 'sqlite' ? query : query.for('update')).get();
        if (existing) {
          await tx.update(table).set(patch).where(eq(table.id, existing.id)).run();
          return false;
        }
        const inserted = await tx.insert(table).values({
          siteId: site.id, sourceKey: announcement.sourceKey, firstSeenAt: seenAt, ...patch,
        }).run();
        const announcementId = requireInsertedRowId(inserted, `保存站点 #${site.id} 的公告失败`);
        await tx.insert(schema.events).values({
          type: 'site_notice', title, message, level: announcement.level,
          relatedId: announcementId, relatedType: 'site_announcement', createdAt: seenAt,
        }).run();
        return true;
      }), true);
      if (!created) {
        result.updated += 1;
        continue;
      }
      result.inserted += 1;
      result.events += 1;
      // 公告和事件已提交。通知失败不能改写同步结果或重复写入公告。
      try {
        const delivery = await sendNotification(title, message, announcement.level);
        result.notifications += 1;
        if (delivery?.failed) result.notificationFailures += 1;
      } catch {
        result.notificationFailures += 1;
      }
    }
  }

  if (result.notificationFailures > 0) {
    // 旧任务页按 summary.failed 提示未完成项，顶层 failed 仍只统计同步失败的站点。
    result.summary = { failed: result.failed + result.notificationFailures };
    result.warning = '公告和站内事件已保存，部分外部通知未能送达';
  }
  return result;
}
