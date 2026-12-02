import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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
