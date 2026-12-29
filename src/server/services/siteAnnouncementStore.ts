import { schema } from '../db/index.js';

// 公告列表和详情都不读取 rawPayload，避免历史大字段影响正文读取。
export function getSiteAnnouncementListSelectFields() {
  return {
    id: schema.siteAnnouncements.id,
    siteId: schema.siteAnnouncements.siteId,
    platform: schema.siteAnnouncements.platform,
    sourceKey: schema.siteAnnouncements.sourceKey,
    title: schema.siteAnnouncements.title,
    content: schema.siteAnnouncements.content,
    level: schema.siteAnnouncements.level,
    sourceUrl: schema.siteAnnouncements.sourceUrl,
    startsAt: schema.siteAnnouncements.startsAt,
    endsAt: schema.siteAnnouncements.endsAt,
    upstreamCreatedAt: schema.siteAnnouncements.upstreamCreatedAt,
    upstreamUpdatedAt: schema.siteAnnouncements.upstreamUpdatedAt,
    firstSeenAt: schema.siteAnnouncements.firstSeenAt,
    lastSeenAt: schema.siteAnnouncements.lastSeenAt,
    readAt: schema.siteAnnouncements.readAt,
    dismissedAt: schema.siteAnnouncements.dismissedAt,
  } as const;
}

export type SiteAnnouncementListRow = Omit<
  typeof schema.siteAnnouncements.$inferSelect,
  'rawPayload'
>;
