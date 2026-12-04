import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

vi.mock('../../services/siteDetector.js', () => ({ detectSite: vi.fn(async () => null) }));

describe('unrecognized site errors', () => {
  let app: FastifyInstance;
  let database: typeof import('../../db/index.js');
  let dataDir: string;

  beforeAll(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'metapi-site-detect-failure-'));
    vi.stubEnv('DATA_DIR', dataDir);
    vi.stubEnv('DB_TYPE', 'sqlite');
    vi.stubEnv('DB_URL', '');
    await import('../../db/migrate.js');
    database = await import('../../db/index.js');
    const { sitesRoutes } = await import('./sites.js');
    app = Fastify();
    await app.register(sitesRoutes);
  });

  afterAll(async () => {
    await app?.close();
    await database?.closeDbConnections();
    vi.unstubAllEnvs();
    rmSync(dataDir, { recursive: true, force: true });
  });

  it.each(['/api/sites', '/api/sites/detect'])('returns a client error instead of success from %s', async (url) => {
    const response = await app.inject({ method: 'POST', url, payload: { name: 'Unknown site', url: 'https://unknown.example.com' } });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: 'Could not detect platform. Please specify manually.' });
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
