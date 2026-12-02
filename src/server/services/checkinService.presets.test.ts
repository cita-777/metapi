import { createServer, type ServerResponse } from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eq } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const notify = vi.hoisted(() => vi.fn());
vi.mock('./notifyService.js', () => ({ sendNotification: notify }));

const presetId = 'sub2api-qingxiang-streak';
const prefix = '/panel';
const statusPath = `${prefix}/api/v1/check-in/status`;
const claimPath = `${prefix}/api/v1/check-in`;
const baseStatus = {
  enabled: true,
  checked_in_today: false,
  current_streak: 3,
  today_reward: 5.75,
  base_reward: 5,
  streak_bonus_percent: 5,
  check_in_date: '2026-01-01',
  balance: 10,
  makeup_enabled: true,
  makeup_cards: 0,
  makeup_max_days: 7,
  makeup_balance_cost: 5,
};

describe('checkinAccount with a Sub2API check-in preset', { timeout: 15_000 }, () => {
  let dataDir: string;
  let database: typeof import('../db/index.js');
  let checkinAccount: typeof import('./checkinService.js').checkinAccount;
  let baseUrl: string;
  let statusReply: (response: ServerResponse) => void;
  let claimReply: (response: ServerResponse) => void;
  const requests: Array<{ method: string | undefined; path: string | undefined; auth?: string; custom?: string }> = [];
  const server = createServer((request, response) => {
    requests.push({
      method: request.method,
      path: request.url,
      auth: request.headers.authorization,
      custom: request.headers['x-test-checkin'] as string | undefined,
    });
    if (request.method === 'GET' && request.url === statusPath) statusReply(response);
    else if (request.method === 'POST' && request.url === claimPath) claimReply(response);
    else response.writeHead(404).end();
  });

  beforeAll(async () => {
    dataDir = await mkdtemp(join(tmpdir(), 'metapi-checkin-presets-'));
    vi.stubEnv('DATA_DIR', dataDir);
    vi.stubEnv('DB_TYPE', 'sqlite');
    vi.stubEnv('DB_URL', '');
    await import('../db/migrate.js');
    database = await import('../db/index.js');
    ({ checkinAccount } = await import('./checkinService.js'));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('fake Sub2API did not start');
    baseUrl = `http://127.0.0.1:${address.port}${prefix}`;
  });

  beforeEach(() => {
    requests.length = 0;
    notify.mockReset();
    statusReply = (response) => json(response, baseStatus);
    claimReply = (response) => json(response, { reward_amount: 5.75, balance_after: 15.75, already_checked_in: false });
  });

  afterEach(async () => {
    const { db, schema } = database;
    await db.delete(schema.sites).run();
  });

  afterAll(async () => {
    try {
      if (server.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
      await database?.closeDbConnections();
    } finally {
      vi.unstubAllEnvs();
      if (dataDir) await rm(dataDir, { recursive: true, force: true });
    }
  });

  /** Return the public result and the recorded log/account effects for one run. */
  async function runCheckin(checkinPreset = presetId, extraConfig?: string) {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'fixture site', url: baseUrl, platform: 'sub2api', checkinPreset,
      customHeaders: JSON.stringify({ 'x-test-checkin': 'configured' }),
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture-session', balance: 10, extraConfig,
    }).returning().get();
    const result = await checkinAccount(account.id);
    const log = await db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)).get();
    const updated = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    return { result, log, updated };
  }

  it('reads status on the configured prefix before sending one claim, and logs only the declared reward', async () => {
    statusReply = (response) => json(response, { ...baseStatus, user: { email: 'fixture@example.invalid' } });
    const { result, log, updated } = await runCheckin();

    expect(requests).toEqual([
      { method: 'GET', path: statusPath, auth: 'Bearer fixture-session', custom: 'configured' },
      { method: 'POST', path: claimPath, auth: 'Bearer fixture-session', custom: 'configured' },
    ]);
    expect(result).toMatchObject({ success: true, status: 'success', reward: '5.75' });
    expect(log).toMatchObject({ status: 'success', reward: '5.75' });
    expect(JSON.stringify({ result, log, updated })).not.toContain('fixture@example.invalid');
    expect(updated.lastCheckinAt).toEqual(expect.any(String));
    expect(notify).not.toHaveBeenCalled();
  });

  it.each([
    { label: 'already claimed', status: { checked_in_today: true }, logStatus: 'success' },
    { label: 'disabled', status: { enabled: false }, logStatus: 'skipped' },
    { label: 'not eligible', status: { eligible: false }, logStatus: 'skipped' },
    { label: 'manual verification', status: { turnstile_required: true }, logStatus: 'skipped' },
  ])('never claims when status reports $label', async ({ status, logStatus }) => {
    statusReply = (response) => json(response, { ...baseStatus, ...status });
    const { result, log } = await runCheckin();

    expect(requests.map(({ method, path }) => [method, path])).toEqual([['GET', statusPath]]);
    expect(result).toMatchObject({ success: true, status: logStatus });
    expect(log).toMatchObject({ status: logStatus, reward: null });
    expect(notify).not.toHaveBeenCalled();
  });

  it('handles a duplicate claim reply without a second claim or a new reward', async () => {
    claimReply = (response) => json(response, { already_checked_in: true, reward_amount: 5.75 });
    const { result, log } = await runCheckin();

    expect(requests.map(({ method, path }) => [method, path])).toEqual([['GET', statusPath], ['POST', claimPath]]);
    expect(result).toMatchObject({ success: true, status: 'success' });
    expect(log).toMatchObject({ status: 'success', reward: null });
    expect(notify).not.toHaveBeenCalled();
  });

  it.each(['status', 'claim'] as const)('does not follow a redirect on the %s request', async (step) => {
    const redirect = (response: ServerResponse) => response.writeHead(307, {
      location: `${baseUrl.replace('127.0.0.1', 'localhost')}/other`,
    }).end();
    if (step === 'status') statusReply = redirect;
    else claimReply = redirect;
    const { result, log } = await runCheckin();

    expect(requests.map(({ method, path }) => [method, path])).toEqual(step === 'status'
      ? [['GET', statusPath]] : [['GET', statusPath], ['POST', claimPath]]);
    expect(result).toMatchObject({ success: false, status: 'failed' });
    expect(log.status).toBe('failed');
  });

  it('does not guess a claim from an unrecognized reply', async () => {
    statusReply = (response) => json(response, { enabled: false });
    const { result, log } = await runCheckin();

    expect(requests.map(({ method, path }) => [method, path])).toEqual([['GET', statusPath]]);
    expect(result).toMatchObject({ success: false, status: 'failed' });
    expect(log.status).toBe('failed');
  });

  it.each(['auto', 'none'])('makes no preset requests for %s', async (setting) => {
    const { result, log, updated } = await runCheckin(setting);

    expect(requests).toEqual([]);
    expect(result).toMatchObject({ success: true, status: 'skipped' });
    expect(log.status).toBe('skipped');
    expect(updated.lastCheckinAt).toBeNull();
    expect(notify).not.toHaveBeenCalled();
  });

  it('does not send an API-key connection as a session credential', async () => {
    const { result, updated } = await runCheckin(presetId, JSON.stringify({ credentialMode: 'apikey' }));

    expect(requests).toEqual([]);
    expect(result).toMatchObject({ success: true, status: 'skipped' });
    expect(updated.lastCheckinAt).toBeNull();
    expect(notify).not.toHaveBeenCalled();
  });
});

/** Send a fixture in the Sub2API response envelope. */
function json(response: ServerResponse, data: unknown) {
  response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ code: 0, data, message: 'ok' }));
}
