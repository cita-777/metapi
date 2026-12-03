import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { type AddressInfo } from 'node:net';
import { eq } from 'drizzle-orm';

// Pause a validated write at the transaction boundary, without replacing the
// real SQLite transaction or the PUT request under test.
const { beforeSiteWrite } = vi.hoisted(() => ({ beforeSiteWrite: vi.fn() }));
vi.mock('../../db/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../db/index.js')>();
  return {
    ...actual,
    db: new Proxy(actual.db, {
      get(target, property) {
        if (property !== 'transaction') return Reflect.get(target, property);
        return async (operation: unknown) => {
          await beforeSiteWrite();
          return target.transaction(operation);
        };
      },
    }),
  };
});

describe('site check-in preset routes', () => {
  let app: FastifyInstance;
  let closeDbConnections: (() => Promise<void>) | undefined;
  let dataDir: string;

  beforeAll(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'metapi-site-checkin-presets-'));
    vi.stubEnv('DATA_DIR', dataDir);
    vi.stubEnv('DB_TYPE', 'sqlite');
    vi.stubEnv('DB_URL', '');
    await import('../../db/migrate.js');
    ({ closeDbConnections } = await import('../../db/index.js'));
    const { sitesRoutes } = await import('./sites.js');
    app = Fastify();
    await app.register(sitesRoutes);
  });

  afterAll(async () => {
    await app?.close();
    await closeDbConnections?.();
    if (dataDir) rmSync(dataDir, { recursive: true, force: true });
    vi.unstubAllEnvs();
  });

  /** Create a site using the public management route. */
  function createSite(name: string, fields: Record<string, unknown> = {}) {
    return app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: { name, url: `https://${name}.example.test`, platform: 'sub2api', ...fields },
    });
  }

  it('defaults a new site to auto and returns the setting in the site list', async () => {
    const created = await createSite('default-preset');
    expect(created.statusCode).toBe(200);
    const site = created.json();
    expect(site.checkinPreset).toBe('auto');

    const list = await app.inject('/api/sites');
    expect(list.statusCode).toBe(200);
    expect(list.json()).toContainEqual(expect.objectContaining({ id: site.id, checkinPreset: 'auto' }));

    const detail = await app.inject(`/api/sites/${site.id}`);
    expect(detail.statusCode).toBe(200);
    expect(detail.json()).toMatchObject({ id: site.id, checkinPreset: 'auto' });
  });

  it('normalizes known API suffixes for an automatic site but keeps its deployment prefix', async () => {
    const created = await createSite('auto-api-suffix', { url: 'https://auto-api-suffix.example.test/v1/' });
    expect(created.statusCode).toBe(200);
    expect(created.json()).toMatchObject({ url: 'https://auto-api-suffix.example.test', checkinPreset: 'auto' });
    const siteUrl = `/api/sites/${created.json().id}`;

    for (const [inputPath, expectedPath] of [
      ['/panel/', '/panel'],
      ['/panel/v1/models/', '/panel'],
      ['/panel/api/v1/', '/panel'],
      ['/v1beta/', ''],
    ]) {
      const updated = await app.inject({
        method: 'PUT', url: siteUrl,
        payload: { url: `https://auto-api-suffix.example.test${inputPath}` },
      });
      expect(updated.statusCode).toBe(200);
      expect(updated.json()).toMatchObject({ url: `https://auto-api-suffix.example.test${expectedPath}`, checkinPreset: 'auto' });
    }
  });

  it('uses the persisted deployment base for Sub2API account verification and balance', async () => {
    const requests: string[] = [];
    const server = createServer((request, response) => {
      if (!request.headers.authorization && request.url === '/panel/api/v1/auth/me') {
        response.writeHead(401, { 'content-type': 'application/json' }).end(JSON.stringify({ code: 'UNAUTHORIZED' }));
        return;
      }
      if (request.headers.authorization) requests.push(request.url ?? '');
      if (request.url === '/panel/api/v1/auth/me' || request.url === '/v1/api/v1/auth/me') {
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
          code: 0, data: { id: 1, username: 'local-fixture', balance: 7.5 },
        }));
      } else if (request.url?.endsWith('/api/v1/subscriptions/summary')) {
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ code: 0, data: [] }));
      } else {
        response.writeHead(404).end();
      }
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      const { Sub2ApiAdapter } = await import('../../services/platforms/sub2api.js');
      const adapter = new Sub2ApiAdapter();
      const detected = await app.inject({ method: 'POST', url: '/api/sites/detect', payload: { url: `${origin}/panel/v1/` } });
      expect(detected.statusCode).toBe(200);
      expect(detected.json()).toMatchObject({ platform: 'sub2api', url: `${origin}/panel` });

      const auto = await createSite('local-auto', { url: `${origin}/panel/v1/` });
      expect(auto.statusCode).toBe(200);
      expect(auto.json().url).toBe(`${origin}/panel`);
      expect(await adapter.getUserInfo(auto.json().url, 'fixture-session')).toMatchObject({ username: 'local-fixture' });
      expect(await adapter.getBalance(auto.json().url, 'fixture-session')).toMatchObject({ balance: 7.5 });

      const named = await createSite('local-explicit-prefix', {
        url: `${origin}/v1/`, checkinPreset: 'sub2api-qingxiang-streak',
      });
      expect(named.statusCode).toBe(200);
      expect(named.json().url).toBe(`${origin}/v1`);
      expect(await adapter.getUserInfo(named.json().url, 'fixture-session')).toMatchObject({ username: 'local-fixture' });
      expect(await adapter.getBalance(named.json().url, 'fixture-session')).toMatchObject({ balance: 7.5 });
      expect(requests.sort()).toEqual([
        '/panel/api/v1/auth/me', '/panel/api/v1/auth/me', '/panel/api/v1/subscriptions/summary',
        '/v1/api/v1/auth/me', '/v1/api/v1/auth/me', '/v1/api/v1/subscriptions/summary',
      ]);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    }
  });

  it('rejects an overlapping edit validated against an older site configuration', async () => {
    const created = await createSite('concurrent-edit');
    expect(created.statusCode).toBe(200);
    const url = `/api/sites/${created.json().id}`;

    const { db, schema } = await import('../../db/index.js');
    beforeSiteWrite.mockImplementationOnce(async () => {
      // A different writer commits after the request reads its validation snapshot.
      await db.update(schema.sites).set({ platform: 'new-api' })
        .where(eq(schema.sites.id, created.json().id)).run();
    });
    const stale = await app.inject({
      method: 'PUT', url,
      payload: {
        checkinPreset: 'sub2api-qingxiang-streak',
        apiEndpoints: [{ url: 'https://rejected.example.test' }],
      },
    });
    expect(stale.statusCode).toBe(409);
    expect((await app.inject(url)).json()).toMatchObject({ platform: 'new-api', checkinPreset: 'auto', apiEndpoints: [] });
  });

  it('lists check-in preset metadata directly, without private request details', async () => {
    const response = await app.inject('/api/sites/checkin-presets');
    expect(response.statusCode).toBe(200);
    expect(response.json()[0]).toEqual({
      id: 'sub2api-qingxiang-streak',
      label: expect.stringMatching(/\p{Script=Han}/u),
      platform: 'sub2api',
      automationMode: 'automatic',
      rewardKind: 'balance',
    });
  });

  it('persists a known preset for a compatible platform and exposes it in the detail', async () => {
    const created = await createSite('explicit-preset', {
      platform: ' SUB2API ',
      checkinPreset: 'sub2api-qingxiang-streak',
    });
    expect(created.statusCode).toBe(200);
    const site = created.json();
    expect(site).toMatchObject({ platform: 'sub2api', checkinPreset: 'sub2api-qingxiang-streak' });

    const detail = await app.inject(`/api/sites/${site.id}`);
    expect(detail.statusCode).toBe(200);
    expect(detail.json()).toMatchObject({ checkinPreset: 'sub2api-qingxiang-streak' });
  });

  it.each([
    { checkinPreset: 'unknown-preset' },
    { checkinPreset: 'AUTO' },
    { checkinPreset: 'none ' },
    { checkinPreset: ' sub2api-qingxiang-streak' },
    { checkinPreset: '' },
    { checkinPreset: null },
    { checkinPreset: false },
    { checkinPreset: 'sub2api-qingxiang-streak', platform: 'newapi' },
  ])('rejects invalid or incompatible create values: %j', async (fields) => {
    const response = await createSite('invalid-preset', fields);
    expect(response.statusCode).toBe(400);
    expect(response.json().error).toContain('checkinPreset');
  });

  it('selects an explicit preset against the resulting platform, and preserves it on ordinary edits', async () => {
    const created = await createSite('update-preset', { platform: 'new-api', checkinPreset: 'none' });
    expect(created.statusCode).toBe(200);
    expect(created.json().checkinPreset).toBe('none');
    const url = `/api/sites/${created.json().id}`;

    const selected = await app.inject({
      method: 'PUT', url, payload: { platform: ' SUB2API ', checkinPreset: 'sub2api-qingxiang-streak' },
    });
    expect(selected.statusCode).toBe(200);
    expect(selected.json()).toMatchObject({ platform: 'sub2api', checkinPreset: 'sub2api-qingxiang-streak' });

    const renamed = await app.inject({ method: 'PUT', url, payload: { name: 'renamed' } });
    expect(renamed.statusCode).toBe(200);
    expect(renamed.json()).toMatchObject({ name: 'renamed', checkinPreset: 'sub2api-qingxiang-streak' });
  });

  it('rejects incompatible updates without saving either field', async () => {
    const created = await createSite('incompatible-update', { checkinPreset: 'sub2api-qingxiang-streak' });
    expect(created.statusCode).toBe(200);
    const url = `/api/sites/${created.json().id}`;

    for (const payload of [
      { checkinPreset: null },
      { checkinPreset: 'unknown-preset' },
      { platform: 'newapi', checkinPreset: 'sub2api-qingxiang-streak' },
    ]) {
      const updated = await app.inject({ method: 'PUT', url, payload });
      expect(updated.statusCode).toBe(400);
      expect(updated.json().error).toContain('checkinPreset');
    }

    const detail = await app.inject(url);
    expect(detail.json()).toMatchObject({ platform: 'sub2api', checkinPreset: 'sub2api-qingxiang-streak' });
  });

  it('requires an explicit replacement when changing to an incompatible platform', async () => {
    const created = await createSite('switch-platform', { checkinPreset: 'sub2api-qingxiang-streak' });
    expect(created.statusCode).toBe(200);
    const url = `/api/sites/${created.json().id}`;

    const rejected = await app.inject({ method: 'PUT', url, payload: { platform: 'new-api' } });
    expect(rejected.statusCode).toBe(400);
    expect((await app.inject(url)).json()).toMatchObject({ platform: 'sub2api', checkinPreset: 'sub2api-qingxiang-streak' });

    const changed = await app.inject({ method: 'PUT', url, payload: { platform: 'new-api', checkinPreset: 'auto' } });
    expect(changed.statusCode).toBe(200);
    expect(changed.json()).toMatchObject({ platform: 'new-api', checkinPreset: 'auto' });
  });

  it('preserves a named preset site’s configured path on create and update', async () => {
    const created = await createSite('prefixed-preset', {
      url: 'https://prefixed.example.test/v1/', checkinPreset: 'sub2api-qingxiang-streak',
    });
    expect(created.statusCode).toBe(200);
    expect(created.json().url).toBe('https://prefixed.example.test/v1');

    const updated = await app.inject({
      method: 'PUT', url: `/api/sites/${created.json().id}`,
      payload: { url: 'https://prefixed.example.test/v1beta/' },
    });
    expect(updated.statusCode).toBe(200);
    expect(updated.json().url).toBe('https://prefixed.example.test/v1beta');
  });

  it('returns 404 for a missing site detail', async () => {
    const detail = await app.inject('/api/sites/1000000');
    expect(detail.statusCode).toBe(404);
    expect(detail.json()).toEqual({ error: 'Site not found' });
  });
});
