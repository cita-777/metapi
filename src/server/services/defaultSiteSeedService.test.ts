import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../db/index.js');
type SeedModule = typeof import('./defaultSiteSeedService.js');

describe('defaultSiteSeedService', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let ensureDefaultSitesSeeded: SeedModule['ensureDefaultSitesSeeded'];
  let DEFAULT_SITE_SEED_SETTING_KEY: SeedModule['DEFAULT_SITE_SEED_SETTING_KEY'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const seedModule = await import('./defaultSiteSeedService.js');

    ensureDefaultSitesSeeded = seedModule.ensureDefaultSitesSeeded;
    DEFAULT_SITE_SEED_SETTING_KEY = seedModule.DEFAULT_SITE_SEED_SETTING_KEY;
  });

  beforeEach(async () => {
    await db.delete(schema.settings).run();
    await db.delete(schema.sites).run();
  });

  it('seeds default official sites once when no site exists yet', async () => {
    await ensureDefaultSitesSeeded();

    const sites = await db.select().from(schema.sites).all();
    const sorted = [...sites].sort((left, right) => (left.sortOrder || 0) - (right.sortOrder || 0));
    expect(sorted.map((site) => ({
      name: site.name,
      url: site.url,
      platform: site.platform,
      status: site.status,
      useSystemProxy: site.useSystemProxy,
      isPinned: site.isPinned,
      globalWeight: site.globalWeight,
      sortOrder: site.sortOrder,
    }))).toEqual([
      {
        name: 'OpenAI 官方',
        url: 'https://api.openai.com',
        platform: 'openai',
        status: 'active',
        useSystemProxy: false,
        isPinned: false,
        globalWeight: 1,
        sortOrder: 0,
      },
      {
        name: 'Claude 官方',
        url: 'https://api.anthropic.com',
        platform: 'claude',
        status: 'active',
        useSystemProxy: false,
        isPinned: false,
        globalWeight: 1,
        sortOrder: 1,
      },
      {
        name: 'Gemini 官方',
        url: 'https://generativelanguage.googleapis.com',
        platform: 'gemini',
        status: 'active',
        useSystemProxy: false,
        isPinned: false,
        globalWeight: 1,
        sortOrder: 2,
      },
      {
        name: 'CLIProxyAPI',
        url: 'http://127.0.0.1:8317',
        platform: 'cliproxyapi',
        status: 'active',
        useSystemProxy: false,
        isPinned: false,
        globalWeight: 1,
        sortOrder: 3,
      },
    ]);

    const setting = await db.select().from(schema.settings).where(eq(schema.settings.key, DEFAULT_SITE_SEED_SETTING_KEY)).get();
    expect(JSON.parse(setting?.value || 'false')).toBe(true);
  });

  it('marks first-run evaluation without seeding when sites already exist', async () => {
    await db.insert(schema.sites).values({
      name: 'Existing Site',
      url: 'https://existing.example.com',
      platform: 'new-api',
    }).run();

    await ensureDefaultSitesSeeded();

    const sites = await db.select().from(schema.sites).all();
    expect(sites).toHaveLength(1);
    expect(sites[0]?.name).toBe('Existing Site');

    const setting = await db.select().from(schema.settings).where(eq(schema.settings.key, DEFAULT_SITE_SEED_SETTING_KEY)).get();
    expect(JSON.parse(setting?.value || 'false')).toBe(true);
  });

  it('does not seed again after the evaluation marker exists', async () => {
    await db.insert(schema.settings).values({
      key: DEFAULT_SITE_SEED_SETTING_KEY,
      value: JSON.stringify(true),
    }).run();

    await ensureDefaultSitesSeeded();

    const sites = await db.select().from(schema.sites).all();
    expect(sites).toHaveLength(0);
  });
});
