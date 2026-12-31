import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const getAdapterMock = vi.fn();
const sendNotificationMock = vi.fn();

vi.mock('./platforms/index.js', () => ({
  getAdapter: (...args: unknown[]) => getAdapterMock(...args),
}));

vi.mock('./notifyService.js', () => ({
  sendNotification: (...args: unknown[]) => sendNotificationMock(...args),
}));

type DbModule = typeof import('../db/index.js');
type ServiceModule = typeof import('./siteAnnouncementService.js');

describe('siteAnnouncementService', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let syncSiteAnnouncements: ServiceModule['syncSiteAnnouncements'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const serviceModule = await import('./siteAnnouncementService.js');
    syncSiteAnnouncements = serviceModule.syncSiteAnnouncements;
  });

  beforeEach(async () => {
    vi.useFakeTimers();
    getAdapterMock.mockReset();
    sendNotificationMock.mockReset();

    await db.delete(schema.siteAnnouncements).run();
    await db.delete(schema.events).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  afterAll(async () => {
    vi.useRealTimers();
  });

  it.each([['anyrouter', 'new-api'], ['cpa', 'cliproxyapi']])('公告按 %s 或 %s 精确筛选同一平台', async (alias, canonical) => {
    const { listAnnouncements } = await import('./messageRecordService.js');
    const site = await db.insert(schema.sites).values({ platform: canonical, name: 'fixture', url: 'https://panel.example.test' }).returning().get();
    await db.insert(schema.siteAnnouncements).values([alias, canonical, canonical + '-other'].map((platform) => ({
      siteId: site.id, platform, sourceKey: platform, title: platform, content: 'fixture',
    }))).run();
    for (const platform of [alias, canonical]) {
      const { items: rows, total } = await listAnnouncements({ platform });
      expect(total).toBe(2);
      expect(rows.map((row) => row.title).sort()).toEqual([alias, canonical].sort());
      expect(rows.map((row) => row.platform)).toEqual([canonical, canonical]);
    }
  });

  it('stores first-seen announcements, creates one event, and sends one notification', async () => {
    vi.setSystemTime(new Date('2026-03-20T10:00:00Z'));

    const site = await db.insert(schema.sites).values({
      name: 'Sub Site',
      url: 'https://sub.example.com',
      platform: 'sub2api',
      status: 'active',
    }).returning().get();
    await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'demo-user',
      accessToken: 'jwt-token',
      status: 'active',
    }).run();
    await db.insert(schema.sites).values({
      name: 'Unsupported Site',
      url: 'https://unsupported.example.com',
      platform: 'unregistered',
      status: 'active',
    }).run();

    getAdapterMock.mockImplementation((platform: string) => {
      if (platform === 'sub2api') {
        return {
          getSiteAnnouncements: vi.fn(async (_baseUrl: string, accessToken: string) => {
            expect(accessToken).toBe('jwt-token');
            return [{
              sourceKey: 'announcement:11',
              title: 'Maintenance',
              content: 'Window starts at 10:00',
              level: 'info',
              rawPayload: { id: 11, title: 'Maintenance' },
            }];
          }),
        };
      }
      return undefined;
    });

    const result = await syncSiteAnnouncements();

    expect(result).toMatchObject({
      scannedSites: 2,
      inserted: 1,
      updated: 0,
      unsupported: 1,
      notifications: 1,
      events: 1,
      failed: 0,
    });

    const announcementRows = await db.select().from(schema.siteAnnouncements).all();
    expect(announcementRows).toHaveLength(1);
    expect(announcementRows[0]).toMatchObject({
      siteId: site.id,
      platform: 'sub2api',
      sourceKey: 'announcement:11',
      title: 'Maintenance',
      content: 'Window starts at 10:00',
      level: 'info',
    });

    const eventRows = await db.select().from(schema.events).all();
    expect(eventRows).toHaveLength(1);
    expect(eventRows[0]).toMatchObject({
      type: 'site_notice',
      relatedType: 'site_announcement',
    });
    expect(Number(eventRows[0]?.relatedId)).toBe(Number(announcementRows[0]?.id));

    expect(sendNotificationMock).toHaveBeenCalledTimes(1);
    expect(sendNotificationMock.mock.calls[0]?.[0]).toContain('Sub Site');
    expect(sendNotificationMock.mock.calls[0]?.[1]).toContain('Window starts at 10:00');
    expect(sendNotificationMock.mock.calls[0]?.[2]).toBe('info');
  });

  it('updates existing announcements without duplicating events or notifications', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Sub Site',
      url: 'https://sub.example.com',
      platform: 'sub2api',
      status: 'active',
    }).returning().get();
    await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'demo-user',
      accessToken: 'jwt-token',
      status: 'active',
    }).run();

    getAdapterMock.mockReturnValue({
      getSiteAnnouncements: vi.fn(async () => [{
        sourceKey: 'announcement:11',
        title: 'Maintenance',
        content: 'Window starts at 10:00',
        level: 'info',
        rawPayload: { id: 11, title: 'Maintenance' },
      }]),
    });

    vi.setSystemTime(new Date('2026-03-20T10:00:00Z'));
    await syncSiteAnnouncements({ siteId: site.id });
    const firstRow = await db.select().from(schema.siteAnnouncements).get();

    vi.setSystemTime(new Date('2026-03-20T11:00:00Z'));
    const result = await syncSiteAnnouncements({ siteId: site.id });

    expect(result).toMatchObject({
      scannedSites: 1,
      inserted: 0,
      updated: 1,
      notifications: 0,
      events: 0,
      failed: 0,
    });

    const announcementRows = await db.select().from(schema.siteAnnouncements).all();
    expect(announcementRows).toHaveLength(1);
    expect(announcementRows[0]?.firstSeenAt).toBe(firstRow?.firstSeenAt);
    expect(announcementRows[0]?.lastSeenAt).not.toBe(firstRow?.lastSeenAt);

    const eventRows = await db.select().from(schema.events).all();
    expect(eventRows).toHaveLength(1);
    expect(sendNotificationMock).toHaveBeenCalledTimes(1);
  });

  it('自动起的标题不写进事件和通知的正文，站点自己写的标题保留', async () => {
    await db.insert(schema.sites).values({ name: 'Sub Site', url: 'https://sub.example.com', platform: 'sub2api', status: 'active', apiKey: 'key' }).run();
    getAdapterMock.mockReturnValue({
      getSiteAnnouncements: vi.fn(async () => [
        { sourceKey: 'announcement:11', title: '公告 11', titleGenerated: true, content: 'Maintenance', level: 'info' },
        { sourceKey: 'announcement:12', title: 'Announcement 12', content: 'Upgrade', level: 'info' },
      ]),
    });
    await syncSiteAnnouncements();
    const messages = (await db.select().from(schema.events).all()).map((row) => row.message);
    expect(messages).toEqual(['Maintenance', 'Announcement 12\nUpgrade']);
  });
});
