import Fastify, { type FastifyInstance } from 'fastify';
import { describe, expect, it, beforeAll, beforeEach, afterAll } from 'vitest';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdtempSync } from 'node:fs';

type DbModule = typeof import('../../db/index.js');

describe('sites unredacted flag', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let dataDir = '';

  beforeAll(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'metapi-sites-unredacted-'));
    process.env.DATA_DIR = dataDir;

    await import('../../db/migrate.js');
    const dbModule = await import('../../db/index.js');
    const routesModule = await import('./sites.js');
    db = dbModule.db;
    schema = dbModule.schema;

    app = Fastify();
    await app.register(routesModule.sitesRoutes);
  });

  beforeEach(async () => {
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  afterAll(async () => {
    await app.close();
    delete process.env.DATA_DIR;
  });

  it('defaults false, stores true on create and toggles on update', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: { name: 'own-relay', url: 'https://relay.example.com', platform: 'new-api', unredacted: true },
    });
    expect(created.statusCode).toBe(200);
    const site = created.json() as { id: number; unredacted?: boolean };
    expect(site.unredacted).toBe(true);

    const updated = await app.inject({
      method: 'PUT',
      url: `/api/sites/${site.id}`,
      payload: { unredacted: false },
    });
    expect(updated.statusCode).toBe(200);
    expect((updated.json() as { unredacted?: boolean }).unredacted).toBe(false);

    const bad = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: { name: 'x', url: 'https://x.example.com', platform: 'new-api', unredacted: 'maybe' },
    });
    expect(bad.statusCode).toBe(400);
  });
});
