import '../../test-fixtures/isolatedDb.js';
import { createRouteApp } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { createServer } from 'node:http';
import { type AddressInfo } from 'node:net';
import { eq } from 'drizzle-orm';
import { db, schema, switchRuntimeDatabase } from '../../db/index.js';
import { adminHttpRoutes } from './adminHttp.js';
import { registerAdminRpc } from '../../trpc/index.js';

// Coordinate concurrent requests without replacing the real SQLite transaction.
const { beforeSiteWrite, afterSiteWrite, queued } = vi.hoisted(() => ({ beforeSiteWrite: vi.fn(), afterSiteWrite: vi.fn(), queued: vi.fn() }));
vi.mock('../../db/sqliteQueryQueue.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../db/sqliteQueryQueue.js')>();
  return { createSqliteQueryQueue: () => {
    const enqueue = actual.createSqliteQueryQueue();
    return (operation: () => unknown) => { const result = enqueue(operation); queued(); return result; };
  } };
});
vi.mock('../../db/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../db/index.js')>();
  return {
    ...actual,
    db: new Proxy(actual.db, {
      get(target, property) {
        if (property !== 'transaction') return Reflect.get(target, property);
        return async (operation: (tx: unknown) => Promise<unknown>) => {
          await beforeSiteWrite();
          return target.transaction(async (tx: unknown) => {
            const result = await operation(tx);
            await afterSiteWrite();
            return result;
          });
        };
      },
    }),
  };
});

describe('site check-in preset routes', () => {
  let app: FastifyInstance;

  async function detailOf(receipt: { json(): { id: number } }) {
    const result = await app.inject('/api/sites/' + receipt.json().id);
    expect(result.statusCode).toBe(200);
    return result.json();
  }

  beforeAll(async () => {
    await switchRuntimeDatabase('sqlite', '');
    app = await createRouteApp(adminHttpRoutes, registerAdminRpc);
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
    expect(created.statusCode).toBe(201);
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
    const server = createServer((_, response) => response.writeHead(404).end());
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      const created = await createSite('auto-api-suffix', { url: `${origin}/v1/` });
      expect(created.statusCode).toBe(201);
      expect(await detailOf(created)).toMatchObject({ url: origin, checkinPreset: 'auto' });
      const siteUrl = `/api/sites/${created.json().id}`;
      for (const [inputPath, expectedPath] of [
        ['/panel/', '/panel'],
        ['/panel/v1/models/', '/panel'],
        ['/panel/api/v1/', '/panel'],
        ['/v1beta/', ''],
      ]) {
        const updated = await app.inject({ method: 'PATCH', url: siteUrl, payload: { scope: 'ordinary', url: `${origin}${inputPath}` } });
        expect(updated.statusCode).toBe(200);
        expect(await detailOf(updated)).toMatchObject({ url: `${origin}${expectedPath}`, checkinPreset: 'auto' });
      }
    } finally {
      await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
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
      const detected = await app.inject({ method: 'POST', url: '/api/site-detections', payload: { url: `${origin}/panel/v1/` } });
      expect(detected.statusCode).toBe(200);
      expect(detected.json()).toMatchObject({ platform: 'sub2api', url: `${origin}/panel` });

      const auto = await createSite('local-auto', { url: `${origin}/panel/v1/` });
      expect(auto.statusCode).toBe(201);
      expect((await detailOf(auto)).url).toBe(`${origin}/panel`);
      expect(await adapter.getUserInfo((await detailOf(auto)).url, 'fixture-session')).toMatchObject({ username: 'local-fixture' });
      expect(await adapter.getBalance((await detailOf(auto)).url, 'fixture-session')).toMatchObject({ balance: 7.5 });

      const named = await createSite('local-explicit-prefix', {
        url: `${origin}/v1/`, checkinPreset: 'sub2api-qingxiang-streak',
      });
      expect(named.statusCode).toBe(201);
      expect((await detailOf(named)).url).toBe(`${origin}/v1`);
      expect(await adapter.getUserInfo((await detailOf(named)).url, 'fixture-session')).toMatchObject({ username: 'local-fixture' });
      expect(await adapter.getBalance((await detailOf(named)).url, 'fixture-session')).toMatchObject({ balance: 7.5 });
      expect(requests.sort()).toEqual([
        '/panel/api/v1/auth/me', '/panel/api/v1/auth/me', '/panel/api/v1/subscriptions/summary',
        '/v1/api/v1/auth/me', '/v1/api/v1/auth/me', '/v1/api/v1/subscriptions/summary',
      ]);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    }
  });

  it.each([
    ['/v1', '/v1/'],
    ['/panel/v1', '/panel/v1/api/v1/models'],
    ['', '/v1/models'],
  ])('detects and saves deployment %s from %s', async (prefix, enteredPath) => {
    const server = createServer((request, response) => {
      if (request.url === `${prefix}/api/v1/auth/me`) {
        response.writeHead(401, { 'content-type': 'application/json' }).end(JSON.stringify({ code: 'UNAUTHORIZED' }));
      } else {
        response.writeHead(404).end();
      }
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      const enteredUrl = `${origin}${enteredPath}`;
      const detected = await app.inject({ method: 'POST', url: '/api/site-detections', payload: { url: enteredUrl } });
      expect(detected.json()).toMatchObject({ platform: 'sub2api', url: `${origin}${prefix}` });

      const created = await createSite('detected-base', { url: detected.json().url, platform: detected.json().platform });
      expect(await detailOf(created)).toMatchObject({ url: `${origin}${prefix}`, checkinPreset: 'auto' });

      const siteRoute = `/api/sites/${created.json().id}`;
      const updated = await app.inject({ method: 'PATCH', url: siteRoute, payload: { scope: 'ordinary', url: enteredUrl, checkinPreset: 'none' } });
      expect(await detailOf(updated)).toMatchObject({ url: `${origin}${prefix}`, checkinPreset: 'none' });

      await app.inject({ method: 'POST', url: '/api/trpc/sites.remove', payload: { id: created.json().id } });
      const inferred = await createSite('inferred-base', { url: enteredUrl, platform: undefined });
      expect(await detailOf(inferred)).toMatchObject({ platform: 'sub2api', url: `${origin}${prefix}`, checkinPreset: 'auto' });
    } finally {
      await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    }
  });

  it('strips an API endpoint even when a named preset preserves its versioned deployment prefix', async () => {
    const created = await createSite('named-api-suffix', {
      url: 'https://named-api-suffix.example.test/panel/v1/api/v1/models', checkinPreset: 'sub2api-qingxiang-streak',
    });
    expect(await detailOf(created)).toMatchObject({ url: 'https://named-api-suffix.example.test/panel/v1' });
    const updated = await app.inject({
      method: 'PATCH', url: `/api/sites/${created.json().id}`,
      payload: { scope: 'ordinary', url: 'https://named-api-suffix.example.test/v1/models' },
    });
    expect(await detailOf(updated)).toMatchObject({ url: 'https://named-api-suffix.example.test' });
  });

  it('rejects an overlapping edit validated against an older site configuration', async () => {
    const created = await createSite('concurrent-edit');
    expect(created.statusCode).toBe(201);
    const url = `/api/sites/${created.json().id}`;

    beforeSiteWrite.mockImplementationOnce(async () => {
      // A different writer commits after the request reads its validation snapshot.
      await db.update(schema.sites).set({ platform: 'new-api' })
        .where(eq(schema.sites.id, created.json().id)).run();
    });
    const stale = await app.inject({
      method: 'PATCH', url,
      payload: { scope: 'ordinary',
        checkinPreset: 'sub2api-qingxiang-streak',
        apiEndpoints: [{ url: 'https://rejected.example.test' }],
      },
    });
    expect(stale.statusCode).toBe(409);
    expect((await app.inject(url)).json()).toMatchObject({ platform: 'new-api', checkinPreset: 'auto', apiEndpoints: [] });
  });

  it('keeps overlapping delete and batch requests out of a rolled-back edit', async () => {
    const create = async (name: string) => (await createSite(name)).json().id as number;
    const [edited, removed, batchRemoved, proxied] = await Promise.all([
      create('rollback-edit'), create('overlapping-delete'), create('overlapping-batch-delete'), create('overlapping-batch-update'),
    ]);
    let signalWrite!: () => void;
    const writeInProgress = new Promise<void>((resolve) => { signalWrite = resolve; });
    let releaseWrite!: () => void;
    afterSiteWrite.mockImplementationOnce(async () => {
      signalWrite();
      await new Promise<void>((resolve) => { releaseWrite = resolve; });
      throw new Error('Test rollback');
    });
    const edit = app.inject({ method: 'PATCH', url: `/api/sites/${edited}`, payload: { scope: 'ordinary', name: 'discarded edit' } });
    await writeInProgress;
    const batch = (id: number, action: string) => app.inject({
      method: 'POST', url: '/api/trpc/sites.batch', payload: { scope: 'ordinary', ids: [id], action },
    });
    const queuedBefore = queued.mock.calls.length;
    const concurrent = Promise.all([
      app.inject({ method: 'POST', url: '/api/trpc/sites.remove', payload: { id: removed } }),
      batch(batchRemoved, 'delete'),
      batch(proxied, 'enableSystemProxy'),
    ]);
    try { await vi.waitFor(() => expect(queued.mock.calls.length).toBe(queuedBefore + 3)); }
    finally { releaseWrite(); }
    const [deleted, batchDeleted, batchUpdated] = await concurrent;
    expect((await edit).statusCode).toBe(500);
    expect(deleted.statusCode).toBe(200);
    expect(batchDeleted.json().result.data.items).toMatchObject([{ id: batchRemoved, write: 'updated' }]);
    expect(batchUpdated.json().result.data.items).toMatchObject([{ id: proxied, write: 'updated' }]);
    expect((await app.inject(`/api/sites/${edited}`)).json()).toMatchObject({ name: 'rollback-edit' });
    expect((await app.inject(`/api/sites/${removed}`)).statusCode).toBe(404);
    expect((await app.inject(`/api/sites/${batchRemoved}`)).statusCode).toBe(404);
    expect((await app.inject(`/api/sites/${proxied}`)).json()).toMatchObject({ useSystemProxy: true });
  });

  it('单项站点补丁不会撤销并发批量操作对连接的停用', async () => {
    const site = (await createSite('overlapping-status')).json();
    await db.insert(schema.accounts).values({ siteId: site.id, accessToken: '', status: 'active' }).run();
    let signalDisable!: () => void;
    const disableInProgress = new Promise<void>((resolve) => { signalDisable = resolve; });
    let releaseDisable!: () => void;
    afterSiteWrite.mockImplementationOnce(async () => {
      signalDisable();
      await new Promise<void>((resolve) => { releaseDisable = resolve; });
    });
    const disable = app.inject({ method: 'POST', url: '/api/trpc/sites.batch', payload: { scope: 'ordinary', ids: [site.id], action: 'disable' } });
    await disableInProgress;
    const url = `/api/sites/${site.id}`;
    const queuedBefore = queued.mock.calls.length;
    const enable = Promise.resolve(app.inject({ method: 'PATCH', url, payload: { scope: 'ordinary', status: 'active' } }));
    try { await vi.waitFor(() => expect(queued.mock.calls.length).toBe(queuedBefore + 1)); }
    finally { releaseDisable(); }
    expect((await disable).json().result.data.items).toMatchObject([{ id: site.id, write: 'updated' }]);
    expect((await enable).statusCode).toBe(200);
    expect((await app.inject(url)).json()).toMatchObject({ status: 'active' });
    expect(await db.select({ status: schema.accounts.status }).from(schema.accounts).where(eq(schema.accounts.siteId, site.id)).get())
      .toEqual({ status: 'disabled' });
  });

  it('lists check-in preset metadata directly, without private request details', async () => {
    const response = await app.inject('/api/checkin-presets');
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
    expect(created.statusCode).toBe(201);
    const site = created.json();
    expect(await detailOf(created)).toMatchObject({ platform: 'sub2api', checkinPreset: 'sub2api-qingxiang-streak' });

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
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('selects an explicit preset against the resulting platform, and preserves it on ordinary edits', async () => {
    const created = await createSite('update-preset', { platform: 'new-api', checkinPreset: 'none' });
    expect(created.statusCode).toBe(201);
    expect(created.json().checkinPreset).toBe('none');
    const url = `/api/sites/${created.json().id}`;

    const selected = await app.inject({
      method: 'PATCH', url, payload: { scope: 'ordinary', platform: ' SUB2API ', checkinPreset: 'sub2api-qingxiang-streak' },
    });
    expect(selected.statusCode).toBe(200);
    expect(await detailOf(selected)).toMatchObject({ platform: 'sub2api', checkinPreset: 'sub2api-qingxiang-streak' });

    const renamed = await app.inject({ method: 'PATCH', url, payload: { scope: 'ordinary', name: 'renamed' } });
    expect(renamed.statusCode).toBe(200);
    expect(await detailOf(renamed)).toMatchObject({ name: 'renamed', checkinPreset: 'sub2api-qingxiang-streak' });
  });

  it('rejects incompatible updates without saving either field', async () => {
    const created = await createSite('incompatible-update', { checkinPreset: 'sub2api-qingxiang-streak' });
    expect(created.statusCode).toBe(201);
    const url = `/api/sites/${created.json().id}`;

    for (const payload of [
      { checkinPreset: null },
      { checkinPreset: 'unknown-preset' },
      { platform: 'newapi', checkinPreset: 'sub2api-qingxiang-streak' },
    ]) {
      const updated = await app.inject({ method: 'PATCH', url, payload: { scope: 'ordinary', ...payload } });
      expect(updated.statusCode).toBe(400);
      expect(updated.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
    }

    const detail = await app.inject(url);
    expect(detail.json()).toMatchObject({ platform: 'sub2api', checkinPreset: 'sub2api-qingxiang-streak' });
  });

  it('requires an explicit replacement when changing to an incompatible platform', async () => {
    const created = await createSite('switch-platform', { checkinPreset: 'sub2api-qingxiang-streak' });
    expect(created.statusCode).toBe(201);
    const url = `/api/sites/${created.json().id}`;

    const rejected = await app.inject({ method: 'PATCH', url, payload: { scope: 'ordinary', platform: 'new-api' } });
    expect(rejected.statusCode).toBe(400);
    expect((await app.inject(url)).json()).toMatchObject({ platform: 'sub2api', checkinPreset: 'sub2api-qingxiang-streak' });

    const changed = await app.inject({ method: 'PATCH', url, payload: { scope: 'ordinary', platform: 'new-api', checkinPreset: 'auto' } });
    expect(changed.statusCode).toBe(200);
    expect(await detailOf(changed)).toMatchObject({ platform: 'new-api', checkinPreset: 'auto' });
  });

  it('preserves a named preset site’s configured path on create and update', async () => {
    const created = await createSite('prefixed-preset', {
      url: 'https://prefixed.example.test/v1/', checkinPreset: 'sub2api-qingxiang-streak',
    });
    expect(created.statusCode).toBe(201);
    expect((await detailOf(created)).url).toBe('https://prefixed.example.test/v1');

    const updated = await app.inject({
      method: 'PATCH', url: `/api/sites/${created.json().id}`,
      payload: { scope: 'ordinary', url: 'https://prefixed.example.test/v1beta/' },
    });
    expect(updated.statusCode).toBe(200);
    expect((await detailOf(updated)).url).toBe('https://prefixed.example.test/v1beta');
  });

  it('returns 404 for a missing site detail', async () => {
    const detail = await app.inject('/api/sites/1000000');
    expect(detail.statusCode).toBe(404);
    expect(detail.json()).toEqual({ code: 'SITE_NOT_FOUND', message: '站点不存在' });
  });
  it.each([
    ['GET', '/api/sites/1e2'], ['PATCH', '/api/sites/1e2'],
    ['POST', '/api/sites/1e2/checkin-detections'], ['POST', '/api/sites/1e2/probes/stream'],
  ] as const)('rejects nondecimal IDs before side effects: %s %s', async (method, url) => {
    const response = await app.inject({ method, url, ...(method === 'PATCH' ? { payload: { scope: 'ordinary', name: 'new' } } : {}) });
    expect(response.statusCode).toBe(400);
  });

});
