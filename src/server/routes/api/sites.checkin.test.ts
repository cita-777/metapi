import { beforeAll, afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import Fastify, { type FastifyInstance } from 'fastify';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCheckinPreset } from '../../shared/siteCheckin.js';
const fetchMock = vi.hoisted(() => vi.fn());
vi.mock('undici', async (original) => ({ ...await original<typeof import('undici')>(), fetch: fetchMock }));

describe('site custom check-in management', () => {
  let app: FastifyInstance;
  let db: typeof import('../../db/index.js')['db'];
  let schema: typeof import('../../db/index.js')['schema'];
  let dir: string;
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'site-checkin-api-')); process.env.DATA_DIR = dir;
    await import('../../db/migrate.js');
    ({ db, schema } = await import('../../db/index.js'));
    app = Fastify();
    await app.register((await import('./sites.js')).sitesRoutes);
    await app.register((await import('./checkin.js')).checkinRoutes);
  });
  beforeEach(async () => {
    fetchMock.mockReset();
    await db.delete(schema.checkinLogs).run(); await db.delete(schema.accounts).run(); await db.delete(schema.sites).run();
  });
  afterAll(async () => { await app?.close(); await (await import('../../db/index.js')).closeDbConnections(); delete process.env.DATA_DIR; rmSync(dir, { recursive: true, force: true }); });
  it('saves and reads parsed configuration without any upstream call', async () => {
    const config = createCheckinPreset('panel');
    const created = await app.inject({ method: 'POST', url: '/api/sites', payload: { name: 'fixture', url: 'https://fixture.example', platform: 'sub2api', checkinConfig: config } });
    expect(created.statusCode).toBe(200);
    expect(created.json().checkinConfig).toEqual(config);
    const id = created.json().id;
    expect((await app.inject({ method: 'GET', url: `/api/sites/${id}` })).json().checkinConfig).toEqual(config);
    const stored = await db.select().from(schema.sites).get();
    expect(JSON.parse(stored!.checkinConfig!)).toEqual(config);
    expect(fetchMock).not.toHaveBeenCalled();
    expect((await app.inject({ method: 'PUT', url: `/api/sites/${id}`, payload: { checkinConfig: null } })).json().checkinConfig).toBeNull();
  });
  it('rejects unsafe custom configuration before saving or calling upstream', async () => {
    const config = createCheckinPreset('panel'); config.claimRequest.path = '//evil.example/claim';
    const res = await app.inject({ method: 'POST', url: '/api/sites', payload: { name: 'fixture', url: 'https://fixture.example', platform: 'sub2api', checkinConfig: config } });
    expect(res.statusCode).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it('status-only binds the account to the site and never writes logs or claims', async () => {
    const created = await app.inject({ method: 'POST', url: '/api/sites', payload: { name: 'fixture', url: 'https://fixture.example', platform: 'sub2api', checkinConfig: createCheckinPreset('panel') } });
    const siteId = created.json().id;
    await db.insert(schema.accounts).values({ id: 11, siteId, accessToken: 'fixture-session' }).run();
    fetchMock.mockResolvedValueOnce(Response.json({ code: 0, data: { claimed_today: false } }));
    const res = await app.inject({ method: 'POST', url: `/api/sites/${siteId}/checkin/status`, payload: { accountId: 11 } });
    expect(res.statusCode).toBe(200); expect(res.json().outcome).toBe('ready');
    expect(fetchMock).toHaveBeenCalledTimes(1); expect(fetchMock.mock.calls[0][1].method).toBe('GET');
    expect(await db.select().from(schema.checkinLogs).all()).toEqual([]);
    expect((await app.inject({ method: 'POST', url: `/api/sites/${siteId + 1}/checkin/status`, payload: { accountId: 11 } })).statusCode).toBe(404);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
