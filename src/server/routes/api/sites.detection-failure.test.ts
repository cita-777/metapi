import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('../../services/siteDetector.js', () => ({ detectSite: vi.fn(async () => null) }));

describe('unrecognized site errors', () => {
  let app: FastifyInstance;
  let database: typeof import('../../db/index.js');

  async function detailOf(receipt: { json(): { id: number } }) {
    const result = await app.inject('/api/sites/' + receipt.json().id);
    expect(result.statusCode).toBe(200);
    return result.json();
  }

  beforeAll(async () => {
    database = await migrateTestDb();
    const { adminHttpRoutes } = await import('./adminHttp.js');
    app = await createRouteApp(adminHttpRoutes);
  });

  it.each(['/api/sites', '/api/site-detections'])('returns a client error instead of success from %s', async (url) => {
    const response = await app.inject({ method: 'POST', url, payload: { ...(url === '/api/sites' ? { name: 'Unknown site' } : {}), url: 'https://unknown.example.com' } });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ message: '无法自动识别平台类型，请手动选择', code: 'PLATFORM_UNDETECTED' });
    expect(await database.db.select().from(database.schema.sites).all()).toHaveLength(0);
  });

  it('allows users to specify the platform after automatic detection fails', async () => {
    const response = await app.inject({
      method: 'POST', url: '/api/sites',
      payload: { name: 'Explicit site', url: 'https://unknown.example.com', platform: 'openai' },
    });
    expect(response.statusCode).toBe(201);
    expect(await detailOf(response)).toMatchObject({ name: 'Explicit site', platform: 'openai' });
    expect(await database.db.select().from(database.schema.sites).all()).toHaveLength(1);
  });

  it('创建与修改接受旧平台标识，保存 New API', async () => {
    const { db, schema } = database;
    const created = await app.inject({
      method: 'POST', url: '/api/sites',
      payload: { name: 'alias', url: 'https://panel.example.test', platform: ' AnyRouter ' },
    });
    expect(await detailOf(created)).toMatchObject({ platform: 'new-api' });
    const id = created.json().id;
    const stored = () => db.select().from(schema.sites).where(eq(schema.sites.id, id)).get();
    expect(await stored()).toMatchObject({ platform: 'new-api' });
    await db.update(schema.sites).set({ platform: 'anyrouter' }).where(eq(schema.sites.id, id)).run();
    const saved = await app.inject({ method: 'PATCH', url: '/api/sites/' + id, payload: { scope: 'ordinary', platform: 'anyrouter' } });
    expect(await detailOf(saved)).toMatchObject({ platform: 'new-api' });
    expect(await stored()).toMatchObject({ platform: 'new-api' });
  });
});
