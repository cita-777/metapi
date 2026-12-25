import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('../../services/siteDetector.js', () => ({ detectSite: vi.fn(async () => null) }));

describe('unrecognized site errors', () => {
  let app: FastifyInstance;
  let database: typeof import('../../db/index.js');

  beforeAll(async () => {
    database = await migrateTestDb();
    const { sitesRoutes } = await import('./sites.js');
    app = await createRouteApp(sitesRoutes);
  });

  it.each(['/api/sites', '/api/sites/detect'])('returns a client error instead of success from %s', async (url) => {
    const response = await app.inject({ method: 'POST', url, payload: { name: 'Unknown site', url: 'https://unknown.example.com' } });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: 'Could not detect platform. Please specify manually.', reason: 'undetected' });
    expect(await database.db.select().from(database.schema.sites).all()).toHaveLength(0);
  });

  it('allows users to specify the platform after automatic detection fails', async () => {
    const response = await app.inject({
      method: 'POST', url: '/api/sites',
      payload: { name: 'Explicit site', url: 'https://unknown.example.com', platform: 'openai' },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ name: 'Explicit site', platform: 'openai' });
    expect(await database.db.select().from(database.schema.sites).all()).toHaveLength(1);
  });
});
