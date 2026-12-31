import { createRouteApp, getRequiredRow, migrateTestDb, parseStoredJson } from '../test-fixtures/tempDb.js';
import { createServer, type ServerResponse } from 'node:http';
import type { FastifyInstance } from 'fastify';
import { eq } from 'drizzle-orm';
import { afterAll, afterEach, assert, beforeAll, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import type { CheckinPresetDefinition } from './checkinPresets/catalogue.js';

const notify = vi.hoisted(() => vi.fn());
vi.mock('./notifyService.js', () => ({ sendNotification: notify }));
// A controlled catalogue fixture exercises overlap without shipping a fake preset.
const presets = vi.hoisted((): CheckinPresetDefinition[] => []);
vi.mock(import('./checkinPresets/catalogue.js'), async (original) => {
  const actual = await original();
  presets.push(...actual.checkinPresets);
  return { ...actual, checkinPresets: presets };
});

const paths = ['/api/v1/check-in/status', '/api/checkin/status', '/api/v1/redeem/checkin/status',
  '/api/v1/user/checkin', '/api/v1/user/check-in/status', '/api/v1/checkin/status', '/api/v1/user/daily-checkin',
  '/api/v1/user/checkin/status', '/api/v1/checkin'];
const proId = 'sub2api-pro-redeem';
const proStatus = { code: 0, data: { enabled: true, checked_in_today: false, reward_min: 1, reward_max: 3 } };
function json(res: ServerResponse, body: unknown, status = 200) {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
}

describe('check-in detection through real SQLite, HTTP and management routes', { timeout: 20_000 }, () => {
  let database: typeof import('../db/index.js');
  let checkinAccount: typeof import('./checkinService.js').checkinAccount;
  let app: FastifyInstance;
  let baseUrl: string;
  let reply: (res: ServerResponse, path: string, method: string, auth?: string) => void;
  const requests: { path: string; method: string; auth?: string; custom?: string }[] = [];
  const server = createServer((req, res) => {
    requests.push({ path: req.url!, method: req.method!, auth: req.headers.authorization, custom: req.headers['x-checkin-test'] as string });
    reply(res, req.url!, req.method!, req.headers.authorization);
  });
  beforeAll(async () => {
    database = await migrateTestDb();
    ({ checkinAccount } = await import('./checkinService.js'));
    app = await createRouteApp((await import('../routes/api/adminHttp.js')).adminHttpRoutes);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('localhost server unavailable');
    baseUrl = `http://127.0.0.1:${address.port}/panel`;
  });
  beforeEach(() => {
    requests.length = 0;
    notify.mockReset();
    reply = (res) => json(res, { menu: [{ url: '/lottery' }], private: 'do-not-store' });
  });
  afterEach(async () => {
    await database.db.delete(database.schema.sites).run();
  });
  afterAll(async () => {
    if (server.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
  });
  async function seed(setting = 'auto', extraConfig?: string, token = 'fixture-session') {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({ name: '检测站点', url: baseUrl, platform: 'sub2api', checkinPreset: setting,
      customHeaders: JSON.stringify({ 'x-checkin-test': 'configured' }) }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: token, extraConfig }).returning().get();
    return { site, account };
  }
  async function stored(id: number) {
    const { db, schema } = database;
    const site = await getRequiredRow(db.select().from(schema.sites).where(eq(schema.sites.id, id)));
    return site.checkinDetection ? JSON.parse(site.checkinDetection) : null;
  }
  function detect(id: number) { return app.inject({ method: 'POST', url: `/api/sites/${id}/checkin-detections` }); }
  function expectProbes() {
    expect(requests.map(({ method, path }) => [method, path])).toEqual(paths.map((path) => ['GET', `/panel${path}`]));
    expect(requests.every(({ auth, custom }) => auth === 'Bearer fixture-session' && custom === 'configured')).toBe(true);
  }
  it('auto detects, persists a canonical match and claims exactly once in the same run', async () => {
    let balance = 10;
    reply = (res, path, method) => {
      if (method === 'POST') {
        balance += 2;
        json(res, { code: 0, data: { reward_amount: 2, new_balance: balance, message: '签到成功', checked_in_at: '2026-12-03T12:00:00+08:00' } });
      } else if (path === '/panel/api/v1/auth/me') json(res, { code: 0, data: { balance } });
      else if (path.endsWith(paths[2])) json(res, proStatus);
      else res.writeHead(404).end();
    };
    const { site, account } = await seed();
    expect(await checkinAccount(account.id)).toMatchObject({ status: 'success', reward: '2' });
    expect(requests.map(({ method, path }) => [method, path])).toEqual([
      ...paths.map((path) => ['GET', `/panel${path}`]), ['GET', `/panel${paths[2]}`],
      ['GET', '/panel/api/v1/auth/me'], ['POST', '/panel/api/v1/redeem/checkin'], ['GET', '/panel/api/v1/auth/me'],
    ]);
    expect(await stored(site.id)).toEqual({ state: 'matched', presetId: proId, detectedAt: expect.any(String), accountId: account.id });
    requests.length = 0;
    await checkinAccount(account.id);
    expect(requests.map(({ method }) => method)).toEqual(['GET', 'GET', 'POST', 'GET']);
    expect(notify).not.toHaveBeenCalled();
  });
  it.each([
    ['unknown', 200, { code: 0, data: {} }],
    ['unknown', 403, { message: 'Forbidden' }],
    ['needs_login', 401, { message: 'Unauthorized' }],
    ['needs_login', 200, { code: 401, message: 'session expired' }],
    ['blocked', 403, { message: 'Cloudflare challenge', private: 'do-not-store' }],
    ['temporary_failure', 429, {}],
    ['temporary_failure', 503, {}],
  ] as const)('classifies %s for HTTP %i safely without claiming', async (state, code, body) => {
    reply = (res) => json(res, body, code);
    const { site, account } = await seed();
    const result = await checkinAccount(account.id);
    expectProbes();
    expect(result.status).toBe(state === 'blocked' ? 'failed' : 'skipped');
    expect(result.message).toContain('签到检测');
    expect(await stored(site.id)).toEqual({
      state, detectedAt: expect.any(String), accountId: account.id,
    });
    const row = await getRequiredRow(database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id, account.id)));
    expect(parseStoredJson(row.extraConfig)).toMatchObject({ runtimeHealth: { reason: expect.stringContaining('签到检测') } });
    expect(JSON.stringify({ result, detection: await stored(site.id), notifications: notify.mock.calls })).not.toMatch(/do-not-store|fixture-session/);
    expect(notify.mock.calls.filter((call) => call[2] === 'warning')).toHaveLength(state === 'temporary_failure' ? 0 : 1);
  });
  it.each([200, 404, 405])('treats HTML HTTP %i as no match', async (status) => {
    reply = (res) => res.writeHead(status, { 'content-type': 'text/html' }).end('<html>SPA</html>');
    const { site, account } = await seed();
    expect((await checkinAccount(account.id)).status).toBe('skipped');
    expectProbes();
    expect(await stored(site.id)).toMatchObject({ state: 'unknown' });
  });
  it('deduplicates a shared path and records every matching candidate without claiming', async () => {
    const pro = presets.find(preset => preset.id === proId);
    assert.isDefined(pro);
    presets.push({ ...pro, id: 'fixture-overlap' });
    onTestFinished(() => { presets.pop(); });
    reply = (res, path) => path.endsWith(paths[2]) ? json(res, proStatus) : res.writeHead(404).end();
    const { site, account } = await seed();
    expect((await checkinAccount(account.id)).status).toBe('skipped');
    expectProbes();
    expect(await stored(site.id)).toEqual({ state: 'ambiguous', candidates: ['fixture-overlap', proId], detectedAt: expect.any(String), accountId: account.id });
  });
  it('warns once per state transition and deduplicates overlapping management probes separately from account probes', async () => {
    const { site, account } = await seed();
    const statesAtWarning: string[] = [];
    notify.mockImplementation(async () => { statesAtWarning.push((await stored(site.id))?.state); });
    const started = Promise.withResolvers<void>();
    let release!: () => void;
    let held = false;
    reply = (res) => {
      if (!held) { held = true; release = () => json(res, {}); started.resolve(); }
      else json(res, {});
    };
    const running = checkinAccount(account.id);
    await started.promise;
    const { detectSiteCheckin, __getPendingCheckinDetectionCountForTests } = await import('./checkinDetectionService.js');
    const management = [detectSiteCheckin(site.id, { force: true }), detectSiteCheckin(site.id, { force: true })];
    try { await vi.waitFor(() => expect(__getPendingCheckinDetectionCountForTests()).toBe(2)); }
    finally { release(); await Promise.all([running, ...management]); }
    expect(requests.map(({ method, path }) => [method, path])).toEqual([...paths, ...paths].map((path) => ['GET', `/panel${path}`]));
    expect(notify).toHaveBeenCalledTimes(1);
    await detect(site.id);
    expect(notify).toHaveBeenCalledTimes(1);
    reply = (res) => json(res, {}, 401);
    await detect(site.id);
    expect(notify).toHaveBeenCalledTimes(2);
    expect(statesAtWarning).toEqual(['unknown', 'needs_login']);
  });
  it('disambiguates the shared user/checkin route by its DomenLee payload', async () => {
    reply = (res, path) => path === '/panel/api/v1/user/checkin'
      ? json(res, { code: 0, data: { config: { enabled: true }, checked_today: false, today_reward: 0,
        total_reward: 0, recent_checkins: [], server_date: '2026-12-03', server_timezone: 'Asia/Shanghai' } })
      : res.writeHead(404).end();
    const { site } = await seed();
    expect((await detect(site.id)).json()).toMatchObject({ state: 'matched', presetId: 'sub2api-domen-user' });
    expectProbes();
  });
  it('returns detection objects in list/detail and never replaces a hand-picked preset', async () => {
    const { site } = await seed('sub2api-qingxiang-streak');
    reply = (res, path) => path.endsWith(paths[2]) ? json(res, proStatus) : res.writeHead(404).end();
    const response = await detect(site.id);
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ state: 'matched', presetId: proId });
    expectProbes();
    const detail = (await app.inject(`/api/sites/${site.id}`)).json();
    expect(detail).toMatchObject({ checkinPreset: 'sub2api-qingxiang-streak', checkinDetection: response.json() });
    expect((await app.inject('/api/sites')).json()).toContainEqual(expect.objectContaining({ checkinDetection: response.json() }));
  });
  it('clears stale detection on identity changes but preserves it for unrelated edits', async () => {
    const { site } = await seed();
    await detect(site.id);
    await app.inject({ method: 'PATCH', url: `/api/sites/${site.id}`, payload: { scope: 'ordinary', name: '改名' } });
    expect(await stored(site.id)).toMatchObject({ state: 'unknown' });
    await app.inject({ method: 'PATCH', url: `/api/sites/${site.id}`, payload: { scope: 'ordinary', url: `${baseUrl}/changed` } });
    expect(await stored(site.id)).toBeNull();
    await detect(site.id);
    await app.inject({ method: 'PATCH', url: `/api/sites/${site.id}`, payload: { scope: 'ordinary', platform: 'new-api' } });
    expect(await stored(site.id)).toBeNull();
  });
  it('uses the first active session account, excluding API-key-only and empty-token accounts', async () => {
    const { site } = await seed('auto', JSON.stringify({ credentialMode: 'apikey' }));
    const { db, schema } = database;
    await db.insert(schema.accounts).values([
      { siteId: site.id, accessToken: 'expired-session', status: 'expired' },
      { siteId: site.id, accessToken: '   ' },
      { siteId: site.id, accessToken: 'fixture-session' },
      { siteId: site.id, accessToken: 'later-session' },
    ]).run();
    const response = await detect(site.id);
    expect(response.statusCode).toBe(200);
    expectProbes();
    const selected = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, response.json().accountId)));
    expect(selected.accessToken).toBe('fixture-session');
  });
  it('never probes with API keys and allows retry after a transient result', async () => {
    const { site, account } = await seed('auto', JSON.stringify({ credentialMode: 'apikey' }));
    await checkinAccount(account.id);
    expect(requests).toEqual([]);
    expect((await detect(site.id)).json()).toMatchObject({ state: 'needs_login', accountId: null });
    expect(requests).toEqual([]);
    await database.db.update(database.schema.accounts).set({ extraConfig: null }).where(eq(database.schema.accounts.id, account.id)).run();
    reply = (res) => json(res, {}, 503);
    await detect(site.id);
    expect(await stored(site.id)).toMatchObject({ state: 'temporary_failure' });
    reply = (res) => json(res, {});
    requests.length = 0;
    await checkinAccount(account.id);
    expectProbes();
    expect(await stored(site.id)).toMatchObject({ state: 'unknown' });
  });
  it.each([['missing', 404], ['method', 405], ['SPA', 200]] as const)('needs login when the only relevant path refuses auth beside %s paths', async (_, status) => {
    reply = (res, path) => path.endsWith(paths[2]) ? json(res, { message: 'invalid token' }, 403)
      : res.writeHead(status, { 'content-type': 'text/html' }).end('<html>SPA</html>');
    const { site, account } = await seed();
    await checkinAccount(account.id);
    expectProbes();
    expect(await stored(site.id)).toMatchObject({ state: 'needs_login' });
  });
  it('does not save unknown when a probe needs login beside a non-matching JSON reply', async () => {
    reply = (res, path) => path.endsWith(paths[2]) ? json(res, { code: 401 }, 401) : json(res, { code: 0, data: {} });
    const { site } = await seed();
    expect((await detect(site.id)).json()).toMatchObject({ state: 'needs_login' });
    expect(await stored(site.id)).toMatchObject({ state: 'needs_login' });
    expectProbes();
  });
  it.each([401, 403, 503])('one exact match wins despite unrelated HTTP %i refusals', async (status) => {
    reply = (res, path) => path.endsWith(paths[2]) ? json(res, proStatus) : json(res, { message: 'Cloudflare challenge' }, status);
    const { site } = await seed();
    expect((await detect(site.id)).json()).toMatchObject({ state: 'matched', presetId: proId });
    expectProbes();
    expect(notify).not.toHaveBeenCalled();
  });
  it.each(['same-origin', 'cross-origin'])('does not follow %s redirects or advertised menu URLs', async (kind) => {
    reply = (res) => res.writeHead(307, { location: kind === 'same-origin' ? `${baseUrl}/lottery` : baseUrl.replace('127.0.0.1', 'localhost') }).end();
    const { site, account } = await seed();
    await checkinAccount(account.id);
    expectProbes();
    expect(await stored(site.id)).toMatchObject({ state: 'unknown' });
  });
  it.each([404, 405])('recognizes an explicit challenge even on HTTP %i', async (status) => {
    reply = (res) => res.writeHead(status, { 'cf-mitigated': 'challenge' }).end();
    const { site } = await seed();
    expect((await detect(site.id)).json()).toMatchObject({ state: 'blocked' });
    expectProbes();
  });
  it.each(['html', 'header'])('recognizes a precise WAF %s marker', async (kind) => {
    reply = (res) => res.writeHead(200, { 'content-type': 'text/html', ...(kind === 'header' ? { 'cf-mitigated': 'challenge' } : {}) })
      .end(kind === 'html' ? '<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script>' : 'Please wait');
    const { site, account } = await seed();
    expect((await checkinAccount(account.id)).status).toBe('failed');
    expectProbes();
    expect(await stored(site.id)).toMatchObject({ state: 'blocked' });
  });
  it.each(['oversized', 'lost', 'timeout'])('keeps %s replies retryable with no retry within a probe', async (mode) => {
    reply = (res, path) => {
      if (!path.endsWith(paths[0])) { res.writeHead(404).end(); return; }
      if (mode === 'timeout') return;
      if (mode === 'lost') { res.destroy(); return; }
      json(res, { data: 'x'.repeat(70 * 1024) });
    };
    const { site, account } = await seed();
    expect((await checkinAccount(account.id)).message).toContain('暂时失败');
    expectProbes();
    expect(await stored(site.id)).toMatchObject({ state: 'temporary_failure' });
    expect(notify).not.toHaveBeenCalled();
  });
  it('probes sequentially and discards a result when the site identity changed during HTTP', async () => {
    let release!: () => void;
    let started!: () => void;
    const firstRequest = new Promise<void>((resolve) => { started = resolve; });
    reply = (res, path) => {
      if (path.endsWith(paths[0])) { release = () => json(res, {}); started(); }
      else json(res, proStatus);
    };
    const { site, account } = await seed();
    const running = checkinAccount(account.id);
    await firstRequest;
    expect(requests).toHaveLength(1);
    expect((await app.inject({ method: 'PATCH', url: `/api/sites/${site.id}`, payload: { scope: 'ordinary', url: `${baseUrl}/new` } })).statusCode).toBe(200);
    release();
    expect((await running).status).toBe('skipped');
    expectProbes();
    expect(await stored(site.id)).toBeNull();
    expect(notify).not.toHaveBeenCalled();
  });
  it.each(['auto', proId])('does not claim on a %s mismatch without a replacement match', async (setting) => {
    const { site, account } = await seed(setting);
    await database.db.update(database.schema.sites).set({ checkinDetection: JSON.stringify({
      state: 'matched', presetId: proId, accountId: account.id, detectedAt: new Date().toISOString(),
    }) }).where(eq(database.schema.sites.id, site.id)).run();
    const result = await checkinAccount(account.id);
    if (setting === 'auto') {
      expect(result.status).toBe('skipped');
      expect(requests.map(({ method, path }) => [method, path])).toEqual([
        ['GET', `/panel${paths[2]}`], ...paths.map((path) => ['GET', `/panel${path}`]),
      ]);
      expect(await stored(site.id)).toMatchObject({ state: 'unknown' });
    } else {
      expect(result).toMatchObject({ status: 'failed', reason: 'preset_mismatch' });
      expect(requests.map(({ method, path }) => [method, path])).toEqual([['GET', `/panel${paths[2]}`]]);
      expect(await stored(site.id)).toMatchObject({ state: 'matched' });
    }
  });
  it('reruns once when fresh detection confirms the same preset', async () => {
    const { site, account } = await seed();
    reply = (res, path) => path.endsWith(paths[2]) ? json(res, proStatus) : res.writeHead(404).end();
    await detect(site.id);
    requests.length = 0;
    let statuses = 0;
    reply = (res, path) => {
      if (path.endsWith(paths[2])) return json(res, ++statuses === 1 ? { code: 0, data: {} }
        : statuses === 2 ? proStatus : { code: 0, data: { ...proStatus.data, checked_in_today: true } });
      res.writeHead(404).end();
    };
    expect(await checkinAccount(account.id)).toMatchObject({ status: 'success' });
    expect(statuses).toBe(3);
    expect(requests.every(({ method }) => method === 'GET')).toBe(true);
  });

  it.each(['auto', proId])('does not claim with %s after the site is opted out during status', async (setting) => {
    const { site, account } = await seed(setting);
    reply = (res, path) => path.endsWith(paths[2]) ? json(res, proStatus) : res.writeHead(404).end();
    if (setting === 'auto') await detect(site.id);
    requests.length = 0;
    let release!: () => void;
    const waiting = new Promise<void>((resolve) => {
      reply = (res, path) => {
        if (path.endsWith(paths[2])) { release = () => json(res, proStatus); resolve(); }
        else res.writeHead(404).end();
      };
    });
    const run = checkinAccount(account.id);
    await waiting;
    try {
      const edited = await app.inject({ method: 'PATCH', url: `/api/sites/${site.id}`, payload: { scope: 'ordinary', checkinPreset: 'none' } });
      expect(edited.statusCode).toBe(200);
    } finally { release(); }
    expect(await run).toMatchObject({ status: 'skipped' });
    expect(requests.every(({ method }) => method === 'GET')).toBe(true);
  });

  it('replaces a stale automatic preset and claims only through the new match', async () => {
    const { site, account } = await seed();
    await database.db.update(database.schema.sites).set({ checkinDetection: JSON.stringify({
      state: 'matched', presetId: proId, accountId: account.id, detectedAt: new Date().toISOString(),
    }) }).where(eq(database.schema.sites.id, site.id)).run();
    const replacementId = 'sub2api-tokenstation-activity';
    reply = (res, path, method) => {
      if (path === '/panel/api/v1/user/check-in/status' && method === 'GET') {
        json(res, { code: 0, data: {
          state: 'active', active: true, claimed_today: false, reward_amount: 1.5,
          start_at: '2026-11-28T00:00:00+08:00', end_at: '2026-12-06T00:00:00+08:00',
          check_in_date: '2026-12-01', next_reset_at: '2026-12-02T00:00:00+08:00',
        } });
      } else if (path === '/panel/api/v1/user/check-in/claim' && method === 'POST') {
        json(res, { code: 0, data: {
          reward_amount: 1.5, balance_after: 3, check_in_date: '2026-12-01', claimed_at: '2026-12-01T12:00:00+08:00',
        } });
      } else res.writeHead(404).end();
    };
    expect(await checkinAccount(account.id)).toMatchObject({ status: 'success', reward: '1.5' });
    expect(await stored(site.id)).toMatchObject({ state: 'matched', presetId: replacementId });
    expect(requests.map(({ method, path }) => [method, path])).toEqual([
      ['GET', `/panel${paths[2]}`], ...paths.map((path) => ['GET', `/panel${path}`]),
      ['GET', '/panel/api/v1/user/check-in/status'], ['POST', '/panel/api/v1/user/check-in/claim'],
    ]);
  });
  it('rejects absent, invalid, disabled and unsupported sites without probing', async () => {
    expect((await detect(999999)).statusCode).toBe(404);
    expect((await app.inject({ method: 'POST', url: '/api/sites/no/checkin-detections' })).statusCode).toBe(400);
    const { site } = await seed();
    await database.db.update(database.schema.sites).set({ status: 'disabled' }).where(eq(database.schema.sites.id, site.id)).run();
    expect((await detect(site.id)).statusCode).toBe(422);
    await database.db.update(database.schema.sites).set({ status: 'active', platform: 'new-api' }).where(eq(database.schema.sites.id, site.id)).run();
    expect((await detect(site.id)).statusCode).toBe(422);
    expect(requests).toEqual([]);
  });
  it('retains a configured prefix for automatic detection through create and update routes', async () => {
    const origin = new URL(baseUrl).origin;
    const created = await app.inject({ method: 'POST', url: '/api/sites', payload: { name: '自动检测前缀', url: `${origin}/panel/`, platform: 'sub2api' } });
    expect(created.statusCode).toBe(201);
    expect((await app.inject('/api/sites/' + created.json().id)).json().url).toBe(`${origin}/panel`);
    const updated = await app.inject({ method: 'PATCH', url: `/api/sites/${created.json().id}`, payload: { scope: 'ordinary', url: `${origin}/portal/` } });
    expect((await app.inject('/api/sites/' + updated.json().id)).json().url).toBe(`${origin}/portal`);
  });

  it('keeps management account selection deterministic while another account is probing', async () => {
    let release!: () => void;
    let started!: () => void;
    const firstRequest = new Promise<void>((resolve) => { started = resolve; });
    reply = (res, path, _method, auth) => {
      if (auth === 'Bearer second-session' && path.endsWith(paths[0])) { release = () => json(res, {}); started(); }
      else json(res, {});
    };
    const { site, account } = await seed();
    const second = await database.db.insert(database.schema.accounts).values({ siteId: site.id, accessToken: 'second-session' }).returning().get();
    const running = checkinAccount(second.id);
    await firstRequest;
    const { __getPendingCheckinDetectionCountForTests } = await import('./checkinDetectionService.js');
    const detecting = Promise.resolve(detect(site.id));
    try { await vi.waitFor(() => expect(__getPendingCheckinDetectionCountForTests()).toBe(2)); }
    finally { release(); await Promise.all([running, detecting]); }
    const management = await detecting;
    expect(management.json()).toMatchObject({ state: 'unknown', accountId: account.id });
    await running;
    for (const token of ['fixture-session', 'second-session']) {
      expect(requests.filter(({ auth }) => auth === `Bearer ${token}`).map(({ method, path }) => [method, path]))
        .toEqual(paths.map((path) => ['GET', `/panel${path}`]));
    }
    expect(await stored(site.id)).toMatchObject({ state: 'unknown', accountId: account.id });
    expect(notify).toHaveBeenCalledTimes(1);
  });
  it.each([null, false, [], { code: 'INVALID_TOKEN' }])('safely classifies JSON %j', async (body) => {
    reply = (res) => json(res, body);
    const { site } = await seed();
    const state = body && !Array.isArray(body) ? 'needs_login' : 'unknown';
    expect((await detect(site.id)).json()).toMatchObject({ state });
    expect(await stored(site.id)).toMatchObject({ state });
    expectProbes();
  });

  it.each([
    ['自动检测', '地址', 200], ['查询状态', '地址', 200], ['提交前核验', '地址', 200],
    ['提交被拒', '地址', 200], ['提交后核验', '地址', 200],
    ['提交前核验', '凭据', 200], ['提交后核验', '凭据', 503], ['提交后核验', '身份', 200],
  ] as const)('%s时续期期间变更%s（HTTP %i），只保留已确认的签到回执', async (stage, change, status) => {
    const { db, schema } = database;
    const { site, account } = await seed(stage === '自动检测' ? 'auto' : proId, JSON.stringify({
      sub2apiAuth: { refreshToken: 'fixture-refresh' }, runtimeHealth: { state: 'degraded', reason: '原状态' },
    }));
    const pending = Promise.withResolvers<ServerResponse>();
    let submitted = false;
    reply = (res, path, method) => {
      if (path.endsWith('/auth/refresh')) return pending.resolve(res);
      if (stage !== '自动检测' && stage !== '查询状态') {
        if (path.endsWith(paths[2])) return json(res, proStatus);
        if (path.endsWith('/auth/me') && stage !== '提交前核验' && !submitted) return json(res, { code: 0, data: { balance: 10 } });
        if (method === 'POST' && stage === '提交后核验') {
          submitted = true;
          return json(res, { code: 0, data: { message: 'ok', reward_amount: 2, new_balance: 12, checked_in_at: '2026-12-03T03:00:00Z' } });
        }
      }
      json(res, { message: 'Unauthorized' }, 401);
    };
    const checking = checkinAccount(account.id);
    const response = await pending.promise;
    const requestCount = requests.length;
    if (change === '地址') await db.update(schema.sites).set({ url: baseUrl + '/changed' }).where(eq(schema.sites.id, site.id)).run();
    else await db.update(schema.accounts).set(change === '凭据'
      ? { accessToken: 'replacement' } : { identityRevision: account.identityRevision + 1 }).where(eq(schema.accounts.id, account.id)).run();
    const current = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const before = await current();
    json(response, { code: 0, data: { access_token: 'renewed-session', refresh_token: 'renewed-refresh', expires_in: 3600 } }, status);
    const confirmed = stage === '提交后核验';
    expect(await checking).toMatchObject(confirmed
      ? { success: true, status: 'success', reward: '2' }
      : { success: false, status: 'failed', message: '签到期间站点或账号设置已变更，请重试' });
    expect(requests).toHaveLength(requestCount);
    expect(requests.filter(({ path }) => path.endsWith('/redeem/checkin'))).toHaveLength(confirmed || stage === '提交被拒' ? 1 : 0);
    expect(await current()).toEqual(before);
    const log = await getRequiredRow(db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)));
    expect(log).toMatchObject(confirmed
      ? { status: 'success', reward: '2', presetId: proId, rewardKind: 'balance', verificationState: 'unverified' }
      : { status: 'failed', reward: null });
    expect(parseStoredJson(log.identitySnapshot)).toMatchObject({ siteId: site.id, accountIdentityRevision: account.identityRevision });
    expect(notify).not.toHaveBeenCalled();
  });

  it.each([
    ['已签到', null], ['核验成功', 'verified'], ['核验未完成', 'unverified'], ['结果未知', null],
  ] as const)('提交后平台变更且%s，不重发领取或更新连接', async (state, verificationState) => {
    const { db, schema } = database;
    const { site, account } = await seed(proId);
    const pending = Promise.withResolvers<ServerResponse>();
    let submitted = false;
    reply = (res, path, method) => {
      if (method === 'POST') {
        submitted = true;
        if (state === '结果未知') return json(res, {}, 503);
        if (state === '已签到') return pending.resolve(res);
        return json(res, { code: 0, data: { message: 'ok', reward_amount: 2, new_balance: 12, checked_in_at: '2026-12-03T03:00:00Z' } });
      }
      if (submitted) return pending.resolve(res);
      json(res, path.endsWith(paths[2]) ? proStatus : { code: 0, data: { balance: 10 } });
    };
    const checking = checkinAccount(account.id);
    const response = await pending.promise;
    await db.update(schema.sites).set({ platform: 'openai' }).where(eq(schema.sites.id, site.id)).run();
    if (state === '已签到') json(response, { code: 409, reason: 'DAILY_CHECKIN_ALREADY_DONE' }, 409);
    else if (state === '核验未完成') json(response, {}, 503);
    else json(response, state === '结果未知' ? proStatus : { code: 0, data: { balance: 12 } });
    const status = state === '结果未知' ? 'failed' : 'success';
    expect(await checking).toMatchObject({ status });
    expect(requests.filter(({ method }) => method === 'POST')).toHaveLength(1);
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get()).toEqual(account);
    expect(await db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)).get())
      .toMatchObject({ status, presetId: proId, rewardKind: 'balance', reward: verificationState ? '2' : null, verificationState });
    expect(notify).not.toHaveBeenCalled();
  });

  it.each(['active', 'expired'])('recovers auto detection for a %s account via one managed refresh and claims', async (accountStatus) => {
    const expiredAt = Date.now() - 60_000;
    const { site, account } = await seed('auto', JSON.stringify({
      sub2apiAuth: { refreshToken: 'refresh-1', tokenExpiresAt: expiredAt },
    }));
    await database.db.update(database.schema.accounts).set({ status: accountStatus }).where(eq(database.schema.accounts.id, account.id)).run();
    let refreshes = 0;
    let balance = 10;
    reply = (res, path, method, auth) => {
      if (path === '/panel/api/v1/auth/refresh' && method === 'POST') {
        refreshes += 1;
        return json(res, {
          code: 0,
          data: {
            access_token: 'fresh-session',
            refresh_token: 'refresh-2',
            expires_in: 3600,
          },
        });
      }
      if (auth !== 'Bearer fresh-session') return json(res, { message: 'Unauthorized' }, 401);
      if (path === '/panel/api/v1/auth/me') return json(res, { code: 0, data: { balance } });
      if (path.endsWith(paths[2]) && method === 'GET') return json(res, proStatus);
      if (path === '/panel/api/v1/redeem/checkin' && method === 'POST') {
        balance = 15;
        return json(res, {
          code: 0,
          data: { message: 'ok', reward_amount: 5, new_balance: balance, checked_in_at: '2026-12-03T03:00:00Z' },
        });
      }
      return res.writeHead(404).end();
    };
    const result = await checkinAccount(account.id);
    expect(refreshes).toBe(1);
    expect(result).toMatchObject({ success: true, status: 'success', reward: '5' });
    expect(await stored(site.id)).toMatchObject({ state: 'matched', presetId: proId });
    expect(notify).not.toHaveBeenCalled();
  });

  it('re-probes a persisted needs_login detection on subsequent runs without duplicate warnings', async () => {
    reply = (res, path, method, auth) => {
      if (auth !== 'Bearer renewed-session') return json(res, { message: 'Unauthorized' }, 401);
      if (path === '/panel/api/v1/auth/me') return json(res, { code: 0, data: { balance: 15 } });
      if (path.endsWith(paths[2]) && method === 'GET') return json(res, proStatus);
      if (path === '/panel/api/v1/redeem/checkin' && method === 'POST') {
        return json(res, {
          code: 0,
          data: { message: 'ok', reward_amount: 5, new_balance: 15, checked_in_at: '2026-12-03T03:00:00Z' },
        });
      }
      return res.writeHead(404).end();
    };
    const { site, account } = await seed();
    expect((await checkinAccount(account.id)).status).toBe('skipped');
    expect(await stored(site.id)).toMatchObject({ state: 'needs_login' });
    expect(notify).toHaveBeenCalledTimes(1);

    // Still expired: re-probes, stays needs_login, does not resend warning.
    expect((await checkinAccount(account.id)).status).toBe('skipped');
    expect(notify).toHaveBeenCalledTimes(1);

    // Renew credentials: next run recovers automatically without manual re-detect.
    await database.db.update(database.schema.accounts)
      .set({ accessToken: 'renewed-session' })
      .where(eq(database.schema.accounts.id, account.id))
      .run();
    const recovered = await checkinAccount(account.id);
    expect(recovered).toMatchObject({ success: true, status: 'success', reward: '5' });
    expect(await stored(site.id)).toMatchObject({ state: 'matched', presetId: proId });
  });

  it('does not persist a probe after the account proxy changes', async () => {
    const { site, account } = await seed();
    let changed = false;
    reply = (res) => {
      if (!changed) {
        changed = true;
        void database.db.update(database.schema.accounts).set({ extraConfig: JSON.stringify({ proxyUrl: 'http://127.0.0.1:1' }) })
          .where(eq(database.schema.accounts.id, account.id)).run().then(() => json(res, { message: 'Cloudflare challenge' }, 403));
      } else json(res, { message: 'Cloudflare challenge' }, 403);
    };
    expect((await detect(site.id)).json()).toMatchObject({ state: 'temporary_failure' });
    expect(await stored(site.id)).toBeNull();
    expect(notify).not.toHaveBeenCalled();
  });

  it.each([{ status: 'disabled' }, { accessToken: 'replacement' }, { identityRevision: 2 }])('does not cache results after the probing account changes by %j', async (change) => {
    const { site, account } = await seed();
    let changed = false;
    reply = (res) => {
      if (changed) { json(res, { message: 'Cloudflare challenge' }, 403); return; }
      changed = true;
      void database.db.update(database.schema.accounts)
        .set(change)
        .where(eq(database.schema.accounts.id, account.id)).run()
        .then(() => json(res, { message: 'Cloudflare challenge' }, 403));
    };
    expect((await detect(site.id)).json()).toMatchObject({ state: 'temporary_failure' });
    expect(await stored(site.id)).toBeNull();
    expect(notify).not.toHaveBeenCalled();
  });

  it('keeps an account refresh callback separate when queued management reselects another account', async () => {
    const { site, account } = await seed('auto', JSON.stringify({ sub2apiAuth: { refreshToken: 'refresh-A' } }), 'account-A');
    const second = await database.db.insert(database.schema.accounts).values({ siteId: site.id, accessToken: 'account-B' }).returning().get();
    const { detectSiteCheckin, __getPendingCheckinDetectionCountForTests } = await import('./checkinDetectionService.js');
    const started = Promise.withResolvers<void>();
    let release!: () => void;
    let held = false;
    reply = (res, _path, _method, auth) => {
      if (!held && auth === 'Bearer account-B') {
        held = true; release = () => json(res, { message: 'Unauthorized' }, 401); started.resolve();
      } else json(res, { message: 'Unauthorized' }, 401);
    };
    const first = detectSiteCheckin(site.id, { accountId: second.id, force: true });
    await started.promise;
    const management = detectSiteCheckin(site.id, { force: true });
    const refresh = vi.fn(async () => null);
    let managed: ReturnType<typeof detectSiteCheckin> | undefined;
    try {
      await vi.waitFor(() => expect(__getPendingCheckinDetectionCountForTests()).toBe(2));
      managed = detectSiteCheckin(site.id, { accountId: account.id, force: true, refreshSession: refresh });
      await vi.waitFor(() => expect(__getPendingCheckinDetectionCountForTests()).toBe(3));
      await database.db.update(database.schema.accounts).set({ status: 'expired' }).where(eq(database.schema.accounts.id, account.id)).run();
    } finally { release(); await Promise.all([first, management, managed]); }
    expect(await management).toMatchObject({ success: true, detection: { accountId: second.id } });
    expect(await managed).toMatchObject({ success: true, detection: { accountId: account.id } });
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(refresh).toHaveBeenCalledWith('account-A');
  });

  it.each(['cron', 'interval'] as const)('does not submit scheduled %s claims after opting out', async (scheduleMode) => {
    const { account } = await seed(proId);
    await database.db.update(database.schema.accounts).set({ checkinEnabled: false }).where(eq(database.schema.accounts.id, account.id)).run();
    reply = (res, path) => path.endsWith(paths[2]) ? json(res, proStatus) : res.writeHead(404).end();
    await checkinAccount(account.id, { scheduleMode });
    expect(requests.some((entry) => entry.method === 'POST')).toBe(false);
  });

  it('does not send refreshed credentials to a site URL changed during a probe', async () => {
    const { site, account } = await seed('auto', JSON.stringify({ sub2apiAuth: { refreshToken: 'old-refresh' } }));
    let changed = false;
    reply = (res) => {
      if (!changed) {
        changed = true;
        void (async () => {
          await database.db.update(database.schema.sites).set({ url: baseUrl + '/changed' }).where(eq(database.schema.sites.id, site.id)).run();
          await database.db.update(database.schema.accounts).set({ extraConfig: JSON.stringify({ sub2apiAuth: { refreshToken: 'new-refresh' } }) }).where(eq(database.schema.accounts.id, account.id)).run();
          json(res, { message: 'Unauthorized' }, 401);
        })();
      } else json(res, { message: 'Unauthorized' }, 401);
    };
    await checkinAccount(account.id);
    expect(requests.some((entry) => entry.path.endsWith('/auth/refresh'))).toBe(false);
    expect(requests.some((entry) => entry.method === 'POST')).toBe(false);
  });

});
