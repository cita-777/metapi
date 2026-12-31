import { getRequiredRow, migrateTestDb, parseStoredJson } from '../test-fixtures/tempDb.js';
import { createServer, type ServerResponse } from 'node:http';
import { eq, sql } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const notify = vi.hoisted(() => vi.fn());
vi.mock('./notifyService.js', () => ({ sendNotification: notify }));

const presetId = 'sub2api-qingxiang-streak';
const prefix = '/panel';
let statusPath = `${prefix}/api/v1/check-in/status`;
let claimPath = `${prefix}/api/v1/check-in`;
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

// Modeled V01/V03 protocol fixtures; these are not captured upstream responses.
const additionalPresets = [
  {
    id: 'sub2api-chatflows-period', path: '/api/checkin', reward: 50,
    status: {
      period_key: 'upstream-period-17', can_checkin: true, checked_in: false, amount: 50,
      next_reset_at: '2026-12-02T12:00:00+08:00', timezone: 'Asia/Shanghai', reset_hour: 12,
    },
    claimed: { checked_in: true }, receipt: { amount: 50, reward_amount: 999 },
    duplicate: { code: 409, message: '本轮已签到，请等待下轮' },
    otherDuplicate: { code: 409, reason: 'DAILY_CHECKIN_ALREADY_DONE', message: 'already checked in today' },
  },
  {
    id: 'sub2api-pro-redeem', path: '/api/v1/redeem/checkin', reward: 2.5,
    status: { enabled: true, checked_in_today: false, reward_min: 1, reward_max: 3 },
    claimed: { checked_in_today: true, reward_amount: 2.5 },
    receipt: {
      reward_amount: 2.5, amount: 999, message: '签到成功', new_balance: 12.5,
      checked_in_at: '2026-12-02T12:00:00+08:00',
    },
    duplicate: { code: 409, reason: 'DAILY_CHECKIN_ALREADY_DONE', message: 'already checked in today' },
    otherDuplicate: { code: 409, message: '本轮已签到，请等待下轮' },
  },
];

describe('checkinAccount with a Sub2API check-in preset', { timeout: 15_000 }, () => {
  let database: typeof import('../db/index.js');
  let checkinAccount: typeof import('./checkinService.js').checkinAccount;
  let baseUrl: string;
  let statusReply: (response: ServerResponse) => void;
  let claimReply: (response: ServerResponse) => void;
  let freshBalance: number;
  const balancePath = `${prefix}/api/v1/auth/me`;
  const checkinRequests = () => requests.filter(({ path }) => path !== balancePath);
  const requests: Array<{
    method: string | undefined; path: string | undefined; auth?: string; custom?: string; body: string;
  }> = [];
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => { body += chunk.toString(); });
    request.on('end', () => {
      requests.push({
        method: request.method,
        path: request.url,
        auth: request.headers.authorization,
        custom: request.headers['x-test-checkin'] as string | undefined,
        body,
      });
      if (request.method === 'GET' && request.url === statusPath) statusReply(response);
      else if (request.method === 'POST' && request.url === claimPath) claimReply(response);
      else if (request.method === 'GET' && request.url === balancePath) json(response, { balance: freshBalance });
      else if (request.method === 'POST' && request.url === `${prefix}/api/v1/auth/refresh`) {
        json(response, { access_token: 'renewed-session', refresh_token: 'renewed-refresh', expires_in: 3600 });
      }
      else response.writeHead(404).end();
    });
  });

  beforeAll(async () => {
    database = await migrateTestDb();
    ({ checkinAccount } = await import('./checkinService.js'));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('fake Sub2API did not start');
    baseUrl = `http://127.0.0.1:${address.port}${prefix}`;
  });

  beforeEach(() => {
    requests.length = 0;
    statusPath = `${prefix}/api/v1/check-in/status`;
    claimPath = `${prefix}/api/v1/check-in`;
    notify.mockReset();
    freshBalance = 15.75;
    statusReply = (response) => json(response, baseStatus);
    claimReply = (response) => json(response, { reward_amount: 5.75, balance_after: 15.75, already_checked_in: false });
  });

  afterEach(async () => {
    const { db, schema } = database;
    await db.delete(schema.sites).run();
  });

  afterAll(async () => {
    if (server.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  async function createAccount(checkinPreset = presetId, extraConfig?: string) {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'fixture site', url: baseUrl, platform: 'sub2api', checkinPreset,
      customHeaders: JSON.stringify({ 'x-test-checkin': 'configured' }),
    }).returning().get();
    return db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture-session', balance: 10, extraConfig,
    }).returning().get();
  }

  /** Return the public result and the recorded log/account effects for one run. */
  async function runCheckin(checkinPreset?: string, extraConfig?: string) {
    const { db, schema } = database;
    const account = await createAccount(checkinPreset, extraConfig);
    const result = await checkinAccount(account.id);
    if (!('status' in result)) throw new Error('预设签到缺少状态回执');
    const log = await getRequiredRow(db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)));
    const updated = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
    return { account, result, log, updated };
  }

  it.each(['查询状态', '已提交'])('批次%s时关闭自动签到，随后加入的手动调用只在批次未提交时继续', async (stage) => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'fixture', url: baseUrl, platform: 'sub2api', checkinPreset: presetId,
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture-session', checkinEnabled: true,
    }).returning().get();
    const beforeClaim = stage === '查询状态';
    const held = new Promise<ServerResponse>((resolve) => {
      if (beforeClaim) statusReply = resolve;
      else claimReply = resolve;
    });
    const batch = checkinAccount(account.id, { trigger: 'batch', scheduleMode: 'cron', skipEvent: true });
    const response = await held;
    statusReply = (reply) => json(reply, baseStatus);
    if (!beforeClaim) claimReply = (reply) => envelope(reply, 503, {});
    await db.update(schema.accounts).set({ checkinEnabled: false }).where(eq(schema.accounts.id, account.id)).run();
    const first = checkinAccount(account.id, { trigger: 'manual', scheduleMode: 'cron' });
    const second = checkinAccount(account.id);
    if (beforeClaim) json(response, baseStatus);
    else envelope(response, 503, {});

    const [automatic, manual, joined] = await Promise.all([batch, first, second]);
    expect(automatic).toMatchObject({ status: beforeClaim ? 'skipped' : 'failed' });
    expect(manual).toMatchObject(beforeClaim ? { status: 'success', reward: '5.75' } : automatic);
    expect(joined).toEqual(manual);
    expect(requests.map(({ path }) => path)).toEqual(beforeClaim
      ? [statusPath, statusPath, claimPath, balancePath] : [statusPath, claimPath, statusPath]);
    const logs = await db.select().from(schema.checkinLogs)
      .where(eq(schema.checkinLogs.accountId, account.id)).orderBy(schema.checkinLogs.id).all();
    expect(logs.map(({ status }) => status)).toEqual(beforeClaim ? ['skipped', 'success'] : ['failed']);
    expect(await db.select().from(schema.events).where(eq(schema.events.relatedId, account.id)).all())
      .toMatchObject([{ title: beforeClaim ? '签到成功' : '签到失败' }]);
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
      .toMatchObject({ checkinEnabled: false, identityRevision: account.identityRevision });
  });

  it('自动检测的预设在提交前变更又恢复，原批次跳过，随后手动核对并只领取一次', async () => {
    const { db, schema } = database;
    const { readCheckinTargets, runCheckinBatch, withCheckinClaims } = await import('./checkinService.js');
    const detection = (id: string) => JSON.stringify({
      state: 'matched', presetId: id, accountId: null, detectedAt: new Date().toISOString(),
    });
    const site = await db.insert(schema.sites).values({
      name: 'fixture', url: baseUrl, platform: 'sub2api', checkinPreset: 'auto', checkinDetection: detection(presetId),
    }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'fixture-session' }).returning().get();
    const held = new Promise<ServerResponse>(resolve => { statusReply = resolve; });
    await withCheckinClaims(await readCheckinTargets({ accountId: account.id }), async members => {
      const batch = runCheckinBatch(members);
      const response = await held;
      await db.update(schema.sites).set({ checkinDetection: detection('sub2api-pro-redeem') }).where(eq(schema.sites.id, site.id)).run();
      json(response, baseStatus);
      expect(await batch).toMatchObject([{ result: { status: 'skipped' } }]);
      expect(checkinRequests().map(({ path }) => path)).toEqual([statusPath]);
      await db.update(schema.sites).set({ checkinDetection: site.checkinDetection }).where(eq(schema.sites.id, site.id)).run();
      statusReply = reply => json(reply, baseStatus);
      const manual = await checkinAccount(account.id, { claim: members[0].claim });
      expect(manual).toMatchObject({ status: 'success', reward: '5.75' });
    });
    expect(checkinRequests().map(({ path }) => path)).toEqual([statusPath, statusPath, claimPath]);
    expect(await db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)).orderBy(schema.checkinLogs.id).all())
      .toMatchObject([{ status: 'skipped', reward: null }, { status: 'success', reward: '5.75' }]);
  });

  it.each(['提交前', '已提交', '已换绑', '查询失败'])('%s更改请求头，只有明确未提交且身份仍有效的新调用能继续', async (stage) => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'fixture', url: baseUrl, platform: 'sub2api', checkinPreset: presetId,
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture-session', checkinEnabled: true,
    }).returning().get();
    const held = new Promise<ServerResponse>((resolve) => {
      if (stage === '已提交') claimReply = resolve;
      else statusReply = resolve;
    });
    const old = checkinAccount(account.id, { trigger: 'batch', skipEvent: true });
    const response = await held;
    statusReply = (reply) => json(reply, baseStatus);
    await db.update(schema.sites).set({ customHeaders: JSON.stringify({ 'x-test-checkin': 'new' }) }).where(eq(schema.sites.id, site.id)).run();
    const manual = checkinAccount(account.id);
    const batch = checkinAccount(account.id, { trigger: 'batch', skipEvent: true });
    if (stage === '已换绑') {
      await db.update(schema.accounts).set({ identityRevision: account.identityRevision + 1 }).where(eq(schema.accounts.id, account.id)).run();
    }
    if (stage === '已提交' || stage === '查询失败') envelope(response, 503, {});
    else json(response, baseStatus);

    const [original, first, joined] = await Promise.all([old, manual, batch]);
    expect(original).toMatchObject({ status: stage === '已提交' || stage === '查询失败' ? 'failed' : 'skipped' });
    expect(first).toMatchObject(stage === '提交前' ? { status: 'success', reward: '5.75' } : original);
    expect(joined).toEqual(first);
    const claims = requests.filter(({ method }) => method === 'POST');
    expect(claims.map(({ custom }) => custom)).toEqual(stage === '提交前' ? ['new'] : stage === '已提交' ? [undefined] : []);
  });

  it.each(['领取期间', '通知期间'])('手动调用在%s加入批次，无需等待通知即可写入唯一账号事件', async (stage) => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'fixture', url: baseUrl, platform: 'sub2api', checkinPreset: presetId,
    }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'fixture-session' }).returning().get();
    freshBalance = 10;
    const held = new Promise<ServerResponse>((resolve) => { claimReply = resolve; });
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    const notifying = new Promise<void>((resolve) => {
      notify.mockImplementationOnce(() => { resolve(); return pending; });
    });
    const batch = checkinAccount(account.id, { trigger: 'batch', skipEvent: true });
    const response = await held;
    const early = stage === '领取期间' ? checkinAccount(account.id) : undefined;
    json(response, { reward_amount: 5.75, balance_after: 15.75, already_checked_in: false });
    await notifying;
    const manual = early ?? checkinAccount(account.id);
    const joined = checkinAccount(account.id);
    const events = () => db.select().from(schema.events).where(eq(schema.events.relatedId, account.id)).all();
    try {
      await vi.waitFor(async () => expect(await events()).toMatchObject([{ title: '签到成功' }]));
    } finally {
      release();
      await Promise.all([batch, manual, joined]);
    }
    expect(await events()).toHaveLength(1);
    expect(requests.filter(({ method }) => method === 'POST')).toHaveLength(1);
    expect(notify).toHaveBeenCalledTimes(1);
  });

  it.each(['单账号', '指定批次', '全部'])('管理端%s签到等候通知时换绑，新请求独立领取并返回新任务', async (kind) => {
    const { triggerAdminCheckin } = await import('./checkinAdminService.js');
    const { getBackgroundTask, waitForBackgroundTaskCompletion } = await import('./backgroundTaskService.js');
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'fixture', url: baseUrl, platform: 'sub2api', checkinPreset: presetId,
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'old-user', accessToken: 'old-session',
    }).returning().get();
    const scope = kind === '单账号' ? { accountId: account.id } : kind === '指定批次' ? { accountIds: [account.id] } : {};
    const notifying = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    freshBalance = 10;
    notify.mockImplementationOnce(() => { notifying.resolve(); return release.promise; });
    const old = await triggerAdminCheckin(scope);
    await notifying.promise;
    try {
      expect(await triggerAdminCheckin(scope)).toEqual({ ...old, reused: true });
      await db.update(schema.accounts).set({
        username: 'new-user', identityRevision: 2, accessToken: 'new-session', lastCheckinAt: null,
      }).where(eq(schema.accounts.id, account.id)).run();
      freshBalance = 15.75;
      const current = await triggerAdminCheckin(scope);
      expect(current.reused).toBe(false);
      expect(current.taskId).not.toBe(old.taskId);
      expect(await waitForBackgroundTaskCompletion(current.taskId)).toMatchObject({
        status: 'succeeded', result: { summary: { success: 1 } },
      });
      expect(getBackgroundTask(old.taskId)?.status).toBe('running');
    } finally {
      release.resolve();
      await waitForBackgroundTaskCompletion(old.taskId);
    }
    expect(requests.filter(({ method }) => method === 'POST').map(({ auth }) => auth))
      .toEqual(['Bearer old-session', 'Bearer new-session']);
    const logs = await db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id))
      .orderBy(schema.checkinLogs.id).all();
    expect(logs.map((log) => JSON.parse(log.identitySnapshot!))).toMatchObject([
      { accountName: 'old-user', accountIdentityRevision: 1 }, { accountName: 'new-user', accountIdentityRevision: 2 },
    ]);
  });

  it.each(['健康状态', '签到时间'])('%s写入失败时回滚账号，保留一次领取的回执和事件', async (step) => {
    const { db, schema } = database;
    await db.run(step === '健康状态'
      ? sql`CREATE TRIGGER reject_state BEFORE UPDATE OF extra_config ON accounts BEGIN SELECT RAISE(ABORT, 'health failure'); END`
      : sql`CREATE TRIGGER reject_state BEFORE UPDATE OF last_checkin_at ON accounts BEGIN SELECT RAISE(ABORT, 'time failure'); END`);
    const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      if (step === '签到时间') freshBalance = baseStatus.balance;
      const { account, result, log, updated } = await runCheckin();
      expect(result).toMatchObject({ success: true, status: 'success', reward: '5.75' });
      expect(requests.map(({ path }) => path)).toEqual([statusPath, claimPath, balancePath]);
      expect(updated).toEqual(account);
      expect(log).toMatchObject({
        status: 'success', reward: '5.75', presetId, rewardKind: 'balance',
        verificationState: step === '健康状态' ? 'verified' : 'unverified',
      });
      expect(parseStoredJson(log.identitySnapshot)).toMatchObject({ accountId: account.id, accountIdentityRevision: account.identityRevision });
      expect(await db.select().from(schema.events).where(eq(schema.events.relatedId, account.id)).all()).toMatchObject([
        { type: 'checkin', title: '签到成功', level: 'info', message: expect.stringContaining(log.message!) },
      ]);
      expect(warning).toHaveBeenCalledExactlyOnceWith(expect.stringContaining(`账号 #${account.id}`), expect.stringMatching(/^(SQLITE_[A-Z_]+|Error)$/));
      expect(notify).not.toHaveBeenCalled();
    } finally {
      warning.mockRestore();
      await db.run(sql`DROP TRIGGER reject_state`);
    }
  });

  it('签到记录本身写入失败时仍抛出错误，不重复领取', async () => {
    const { db } = database;
    const account = await createAccount();
    await db.run(sql`CREATE TRIGGER reject_log BEFORE INSERT ON checkin_logs BEGIN SELECT RAISE(ABORT, 'log failure'); END`);
    try {
      await expect(checkinAccount(account.id)).rejects.toMatchObject({ cause: { message: 'log failure' } });
      expect(requests.filter(({ path }) => path === claimPath)).toHaveLength(1);
    } finally {
      await db.run(sql`DROP TRIGGER reject_log`);
    }
  });

  it('奖励已核验后再换绑，概览仍计入原签到奖励', async () => {
    const { db, schema } = database;
    const presets = await import('./checkinPresets/index.js');
    const run = presets.runPresetCheckin;
    const engine = vi.spyOn(presets, 'runPresetCheckin').mockImplementationOnce(async (input) => {
      const receipt = await run(input);
      await db.update(schema.accounts).set({ identityRevision: 2, balance: 77 }).run();
      return receipt;
    });
    try {
      const { log, updated } = await runCheckin();
      expect(updated).toMatchObject({ identityRevision: 2, balance: 77, lastCheckinAt: null });
      expect(log).toMatchObject({ status: 'success', reward: '5.75', verificationState: 'verified' });
      const { getAccountsSnapshot } = await import('./accountsOverviewService.js');
      expect((await getAccountsSnapshot({ forceRefresh: true })).payload.accounts).toMatchObject([{ id: updated.id, todayReward: 5.75 }]);
      expect(notify).not.toHaveBeenCalled();
    } finally {
      engine.mockRestore();
    }
  });

  it('签到在身份变更期间完成时保留原事实，不把旧结果写入新连接', async () => {
    const { db, schema } = database;
    const oldSite = await db.insert(schema.sites).values({ name: 'old identity', url: baseUrl, platform: 'sub2api', checkinPreset: presetId }).returning().get();
    const newSite = await db.insert(schema.sites).values({ name: 'new identity', url: 'https://new.example.test', platform: 'sub2api' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: oldSite.id, username: 'old-user', accessToken: 'fixture-session', balance: 10, extraConfig: '{"credentialMode":"session"}' }).returning().get();
    claimReply = (response) => {
      void db.update(schema.accounts).set({ siteId: newSite.id, username: 'new-user', identityRevision: 2, accessToken: 'new-session', balance: 77, lastCheckinAt: null, extraConfig: '{"credentialMode":"session","note":"new identity"}' })
        .where(eq(schema.accounts.id, account.id)).run().then(() => json(response, { reward_amount: 5.75, balance_after: 15.75, already_checked_in: false }));
    };
    await checkinAccount(account.id);
    const current = await getRequiredRow(db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)));
    expect(current).toMatchObject({ siteId: newSite.id, identityRevision: 2, balance: 77, lastCheckinAt: null, accessToken: 'new-session' });
    expect(parseStoredJson(current.extraConfig)).toEqual({ credentialMode: 'session', note: 'new identity' });
    const log = await getRequiredRow(db.select().from(schema.checkinLogs).where(eq(schema.checkinLogs.accountId, account.id)));
    expect(parseStoredJson(log.identitySnapshot)).toMatchObject({ siteId: oldSite.id, siteName: 'old identity', accountIdentityRevision: 1, accountName: 'old-user' });
    const event = await db.select().from(schema.events).orderBy(sql`${schema.events.id} desc`).get();
    expect(event).toMatchObject({ relatedId: null, message: expect.stringContaining('old-user @ old identity') });
  });

  it('reads status on the configured prefix before sending one claim, and logs only the declared reward', async () => {
    statusReply = (response) => json(response, { ...baseStatus, user: { email: 'fixture@example.invalid' } });
    const { result, log, updated } = await runCheckin();

    expect(requests).toEqual([
      { method: 'GET', path: statusPath, auth: 'Bearer fixture-session', custom: 'configured', body: '' },
      { method: 'POST', path: claimPath, auth: 'Bearer fixture-session', custom: 'configured', body: '' },
      { method: 'GET', path: balancePath, auth: 'Bearer fixture-session', custom: 'configured', body: '' },
    ]);
    expect(result).toMatchObject({ success: true, status: 'success', reward: '5.75' });
    expect(log).toMatchObject({ status: 'success', reward: '5.75', presetId, rewardKind: 'balance', verificationState: 'verified' });
    expect(updated.balance).toBe(15.75);
    expect(JSON.stringify({ result, log, updated })).not.toContain('fixture@example.invalid');
    expect(updated.lastCheckinAt).toEqual(expect.any(String));
    expect(notify).not.toHaveBeenCalled();
  });

  it('refreshes a managed session once after a status 401 and sends one claim with the new token', async () => {
    let probes = 0;
    statusReply = (response) => {
      if (++probes === 1) envelope(response, 401, { code: 401 });
      else json(response, baseStatus);
    };
    const { result } = await runCheckin(presetId, JSON.stringify({ sub2apiAuth: { refreshToken: 'fixture-refresh' } }));
    expect(result.status).toBe('success');
    expect(requests.map(({ method, path, auth }) => [method, path, auth])).toEqual([
      ['GET', statusPath, 'Bearer fixture-session'],
      ['POST', `${prefix}/api/v1/auth/refresh`, 'Bearer fixture-session'],
      ['GET', statusPath, 'Bearer renewed-session'],
      ['POST', claimPath, 'Bearer renewed-session'],
      ['GET', balancePath, 'Bearer renewed-session'],
    ]);
  });

  it('rechecks status after the claim response is lost without sending a second POST', async () => {
    let claimed = false;
    statusReply = (response) => json(response, { ...baseStatus, checked_in_today: claimed });
    claimReply = (response) => { claimed = true; response.destroy(); };
    const { result, log } = await runCheckin();
    expect(result.status).toBe('success');
    expect(log.reward).toBeNull();
    expect(checkinRequests().map(({ method }) => method)).toEqual(['GET', 'POST', 'GET']);
  });

  it('checks status after a JSON 503 and never resubmits a committed claim', async () => {
    let claimed = false;
    statusReply = (response) => json(response, { ...baseStatus, checked_in_today: claimed });
    claimReply = (response) => {
      claimed = true;
      envelope(response, 503, { code: 503, message: 'upstream unavailable' });
    };
    const { result, log } = await runCheckin();
    expect(result.status).toBe('success');
    expect(log.reward).toBeNull();
    expect(checkinRequests().map(({ method }) => method)).toEqual(['GET', 'POST', 'GET']);
  });

  it('flags a positive reward when the fresh balance did not rise', async () => {
    freshBalance = 10;
    const { result, log } = await runCheckin();
    expect(result.status).toBe('success');
    expect(log.verificationState).toBe('unverified');
    expect(notify).toHaveBeenCalledWith('签到奖励未验证', expect.stringContaining(presetId), 'warning');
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

  it('recognizes the native daily protocol and submits the declared day once', async () => {
    const day = '2026-11-20';
    statusPath = claimPath = `${prefix}/api/v1/user/checkin`;
    statusReply = (response) => json(response, { day, reason: 'available', unit: 'USD', balance: 10 });
    claimReply = (response) => json(response, { day, reason: 'claimed', receipt: { day, amount: 0.19 } });
    freshBalance = 10.19;

    const { result, log } = await runCheckin('auto');

    expect(checkinRequests().filter(({ method }) => method === 'POST')).toMatchObject([
      { path: claimPath, body: JSON.stringify({ day }) },
    ]);
    expect(result).toMatchObject({ success: true, status: 'success', reward: '0.19' });
    expect(log).toMatchObject({ presetId: 'sub2api-native-daily', verificationState: 'verified' });
  });

  it('makes no upstream requests for none', async () => {
    const setting = 'none';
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

  it.each([
    { code: 409, message: '本轮已签到，请等待下轮' },
    { code: 409, reason: 'DAILY_CHECKIN_ALREADY_DONE' },
    { code: 0, data: { already_checked_in: true, reward_amount: 5.75 } },
    { code: 409, data: { already_checked_in: true } },
  ])('rejects every Qingxiang claim conflict: %j', async (body) => {
    claimReply = (response) => envelope(response, 409, body);
    const { result, log } = await runCheckin();
    expect(result).toMatchObject({ success: false, status: 'failed' });
    expect(log).toMatchObject({ status: 'failed', reward: null });
    expect(requests.map(({ method, path }) => [method, path])).toEqual([['GET', statusPath], ['POST', claimPath]]);
  });

  describe.each(additionalPresets)('$id with local HTTP and real SQLite', (fixture) => {
    beforeEach(() => {
      claimPath = `${prefix}${fixture.path}`;
      statusPath = `${claimPath}/status`;
      statusReply = (response) => json(response, fixture.status);
      claimReply = (response) => json(response, fixture.receipt);
    });

    /** Assert the complete request sequence, including bodyless authentication. */
    function expectRequests(post = true) {
      expect(checkinRequests()).toEqual((post ? ['GET', 'POST'] : ['GET']).map((method) => ({
        method, path: method === 'GET' ? statusPath : claimPath,
        auth: 'Bearer fixture-session', custom: 'configured', body: '',
      })));
    }

    it('claims once without a body and records only the declared balance reward', async () => {
      statusReply = (response) => json(response, { ...fixture.status, email: 'private-status@example.invalid' });
      claimReply = (response) => {
        freshBalance += fixture.reward;
        envelope(response, 201, {
        code: 0, message: 'private-receipt-marker',
          data: { ...fixture.receipt, user_id: 'private-user-marker', email: 'private-claim@example.invalid' },
        });
      };
      const { result, log, updated } = await runCheckin(fixture.id);
      expectRequests();
      expect(result).toMatchObject({ success: true, status: 'success', reward: String(fixture.reward) });
      expect(log).toMatchObject({ status: 'success', reward: String(fixture.reward) });
      expect(updated.lastCheckinAt).toEqual(expect.any(String));
      expect(JSON.stringify({ result, log, updated })).not.toContain('private-');
      expect(notify).not.toHaveBeenCalled();
    });

    it('accepts a completed status without posting or recording another reward', async () => {
      statusReply = (response) => json(response, { ...fixture.status, ...fixture.claimed });
      const { result, log } = await runCheckin(fixture.id);
      expectRequests(false);
      expect(result).toMatchObject({ success: true, status: 'success' });
      expect(log).toMatchObject({ status: 'success', reward: null });
      expect(notify).not.toHaveBeenCalled();
    });

    it.each([
      ['verification_required', true], ['captcha_required', true], ['turnstile_required', true],
      ['eligible', false], ['can_checkin', false], ['can_check_in', false],
    ] as const)('skips the explicit %s gate without posting', async (field, value) => {
      statusReply = (response) => json(response, { ...fixture.status, [field]: value });
      const { result, log, updated } = await runCheckin(fixture.id);
      expectRequests(false);
      expect(result).toMatchObject({ success: true, status: 'skipped' });
      expect(log).toMatchObject({ status: 'skipped', reward: null });
      expect(updated.lastCheckinAt).toBeNull();
      expect(notify).not.toHaveBeenCalled();
    });

    it('recognizes only its documented HTTP 409 duplicate', async () => {
      claimReply = (response) => envelope(response, 409, { ...fixture.duplicate, email: 'private-conflict@example.invalid' });
      const { result, log, updated } = await runCheckin(fixture.id);
      expectRequests();
      expect(result).toMatchObject({ success: true, status: 'success' });
      expect(log).toMatchObject({ status: 'success', reward: null });
      expect(JSON.stringify({ result, log, updated })).not.toContain('private-');
      expect(notify).not.toHaveBeenCalled();
    });

    it.each([
      ['another preset duplicate', 409, fixture.otherDuplicate],
      ['unrelated conflict', 409, { code: 409, reason: 'OTHER_CONFLICT', message: 'private-upstream-error' }],
      ['string conflict code', 409, { ...fixture.duplicate, code: '409' }],
      ['success code on conflict', 409, { ...fixture.duplicate, code: 0, data: fixture.receipt }],
      ['missing conflict code', 409, { ...fixture.duplicate, code: undefined }],
      ['duplicate on HTTP success', 200, fixture.duplicate],
      ['duplicate on HTTP forbidden', 403, fixture.duplicate],
      ['string success code', 200, { code: '0', data: fixture.receipt }],
      ['missing reward', 200, { code: 0, data: {} }],
      ['incorrect reward types', 200, { code: 0, data: { amount: '50', reward_amount: '2.5' } }],
      ['negative reward', 200, { code: 0, data: { amount: -1, reward_amount: -1 } }],
      ['success data on HTTP failure', 500, { code: 0, data: fixture.receipt }],
    ])('fails on %s without resubmitting the claim', async (_label, httpStatus, body) => {
      claimReply = (response) => envelope(response, httpStatus, body);
      const { result, log, updated } = await runCheckin(fixture.id);
      expect(checkinRequests().map(({ method, path }) => [method, path])).toEqual([
        ['GET', statusPath], ['POST', claimPath], ...(httpStatus === 200 || httpStatus >= 500 ? [['GET', statusPath]] : []),
      ]);
      expect(result).toMatchObject({ success: false, status: 'failed' });
      expect(log).toMatchObject({ status: 'failed', reward: null });
      expect(updated.lastCheckinAt).toBeNull();
      expect(JSON.stringify({ result, log, updated })).not.toContain('private-');
    });

    it.each([
      ['sparse status', 200, { code: 0, data: { enabled: false } }],
      ['malformed verification', 200, { code: 0, data: { ...fixture.status, captcha_required: 'true' } }],
      ['string code', 200, { code: '0', data: fixture.status }],
      ['unauthorized', 401, { code: 0, data: fixture.status }],
      ['WAF', 403, { errors: [{ code: 1010 }] }],
      ['duplicate on status', 409, fixture.duplicate],
      ['Qingxiang sibling', 200, { code: 0, data: baseStatus }],
    ])('fails on %s without guessing another endpoint or posting', async (_label, httpStatus, body) => {
      statusReply = (response) => envelope(response, httpStatus, body);
      const { result, log } = await runCheckin(fixture.id);
      expectRequests(false);
      expect(result).toMatchObject({ success: false, status: 'failed' });
      expect(log).toMatchObject({ status: 'failed', reward: null });
    });

    it.each(['status', 'claim', 'conflict'] as const)('bounds the %s body', async (step) => {
      const oversized = (response: ServerResponse) => envelope(response, step === 'conflict' ? 409 : 200, {
        ...(step === 'conflict' ? fixture.duplicate : { code: 0, data: step === 'status' ? fixture.status : fixture.receipt }),
        padding: 'x'.repeat(64 * 1024),
      });
      if (step === 'status') statusReply = oversized;
      else claimReply = oversized;
      const { result, log } = await runCheckin(fixture.id);
      expect(checkinRequests().map(({ method, path }) => [method, path])).toEqual(step === 'status'
        ? [['GET', statusPath]] : [['GET', statusPath], ['POST', claimPath], ['GET', statusPath]]);
      expect(result).toMatchObject({ success: false, status: 'failed' });
      expect(log).toMatchObject({ status: 'failed', reward: null });
    });

    it.each(['status', 'claim'] as const)('does not follow a redirect on the %s request', async (step) => {
      const redirect = (response: ServerResponse) => response.writeHead(307, {
        location: `${baseUrl.replace('127.0.0.1', 'localhost')}/sibling`, 'content-type': 'text/html',
      }).end('<html>Human verification required</html>');
      if (step === 'status') statusReply = redirect;
      else claimReply = redirect;
      const { result, log } = await runCheckin(fixture.id);
      expectRequests(step !== 'status');
      expect(result).toMatchObject({ success: false, status: 'failed' });
      expect(log.status).toBe('failed');
    });
  });

  it('does not replay a claim when the server rejects it', async () => {
    claimReply = (response) => envelope(response, 421, { code: 421 });
    const { result } = await runCheckin();
    expect(result.status).toBe('failed');
    expect(checkinRequests().map(({ method }) => method)).toEqual(['GET', 'POST']);
  });

  it('refreshes after a claim auth refusal but only retries the status read', async () => {
    claimReply = (response) => envelope(response, 401, { code: 401 });
    const { result } = await runCheckin(presetId, JSON.stringify({ sub2apiAuth: { refreshToken: 'fixture-refresh' } }));
    expect(result.status).toBe('failed');
    expect(requests.map(({ method, path, auth }) => [method, path, auth])).toEqual([
      ['GET', statusPath, 'Bearer fixture-session'], ['POST', claimPath, 'Bearer fixture-session'],
      ['POST', `${prefix}/api/v1/auth/refresh`, 'Bearer fixture-session'], ['GET', statusPath, 'Bearer renewed-session'],
    ]);
  });

  it('marks an expiring Tokenstation reward not applicable without reading balance', async () => {
    claimPath = `${prefix}/api/v1/user/check-in/claim`;
    statusPath = `${prefix}/api/v1/user/check-in/status`;
    statusReply = (response) => json(response, {
      state: 'active', active: true, claimed_today: false, reward_amount: 1.5,
      start_at: '2026-11-28T00:00:00+08:00', end_at: '2026-12-06T00:00:00+08:00',
      check_in_date: '2026-12-01', next_reset_at: '2026-12-02T00:00:00+08:00',
    });
    claimReply = (response) => json(response, {
      reward_amount: 1.5, balance_after: 3, check_in_date: '2026-12-01', claimed_at: '2026-12-01T12:00:00+08:00',
    });
    const { log } = await runCheckin('sub2api-tokenstation-activity');
    expect(log).toMatchObject({ status: 'success', reward: '1.5', rewardKind: 'expiring', verificationState: 'not_applicable' });
    expect(requests.map(({ method, path }) => [method, path])).toEqual([['GET', statusPath], ['POST', claimPath]]);
    expect(notify).not.toHaveBeenCalled();
  });

  it.each([false, true])('keeps the combined daily-and-bonus preset GET-only (claimed=%s)', async (dailyClaimed) => {
    statusPath = `${prefix}/api/v1/checkin`;
    claimPath = statusPath;
    statusReply = (response) => json(response, {
      enabled: true, amount_min: 1, amount_max: 2, daily_claimed: dailyClaimed, daily_available: !dailyClaimed,
      bonus_available: 1, bonus_earned_today: 1, bonus_claimed_today: 0, spend_per_extra: 10,
      today_spend: 10, spend_to_next_bonus: 10, can_claim: true, next_reset_at: '2026-12-03T00:00:00+08:00',
      min_tokens: 100, today_tokens: 120, tokens_met: true,
    });
    const { log } = await runCheckin('sub2api-hiyo-daily-bonus');
    expect(log.status).toBe('skipped');
    expect(log.message).toContain('人工签到：');
    expect(requests.map(({ method, path }) => [method, path])).toEqual([['GET', statusPath]]);
  });

  it.each([
    ['sub2api-aboutnb-normal', '/api/v1/user/checkin/status', {
      enabled: true, normal_enabled: true, lucky_enabled: true, eligible: true, can_check_in: true,
      business_date: '2026-12-02', timezone: 'Asia/Shanghai', checked_in_today: false,
      turnstile_enabled: true, next_reset_at: '2026-12-03T00:00:00+08:00',
    }],
    ['sub2api-minikites-daily', '/api/v1/user/daily-checkin', {
      enabled: true, ads_enabled: false, checked_in_today: false, today_reward: 0,
      reward_validity_days: 7, recharge_window_days: 30, recharge_eligible: true,
      checkin_date: '2026-12-02', next_available_at: '2026-12-03T00:00:00+08:00', exhausted_today: false,
    }],
    ['sub2api-youdao-state', '/api/v1/user/checkin', {
      enabled: true, status: 'available', today: '2026-12-02', seconds_until_reset: 3600,
      needs_captcha: true, needs_email: true, today_amount: null,
      stats: { total_days: 0, total_amount: 0, streak: 0 }, month: '2026-12', month_amount: 0, records: [],
    }],
  ] as const)('never submits a claim for the recognise-only %s preset', async (id, path, data) => {
    statusPath = `${prefix}${path}`;
    statusReply = (response) => json(response, data);
    const { log } = await runCheckin(id);
    expect(log).toMatchObject({ status: 'skipped', presetId: id, reward: null });
    expect(log.message).toContain('人工签到：');
    expect(requests.map(({ method, path }) => [method, path])).toEqual([['GET', statusPath]]);
  });

  it.each([
    ['sub2api-domen-user', '/api/v1/user/checkin', '/api/v1/user/checkin', {
      config: { enabled: true }, checked_today: false, today_reward: 0, total_reward: 0,
      recent_checkins: [], server_date: '2026-12-02', server_timezone: 'Asia/Shanghai',
    }, { already_checked: false, record: { id: 1, date: '2026-12-02', reward: 2, created_at: '2026-12-02T12:00:00+08:00' }, new_balance: 12 }, 2],
    ['sub2api-rulanup-checkin', '/api/v1/checkin/status', '/api/v1/checkin', {
      enabled: true, checked_in: false, amount: 0, min_amount: 1, max_amount: 3,
    }, { amount: 2, message: 'ok', timestamp: '2026-12-02T12:00:00+08:00' }, 2],
    ['sub2api-gaotk-streak', '/api/v1/user/checkin', '/api/v1/user/checkin', {
      enabled: true, today_checked_in: false, today_amount: 0, streak_days: 6, min_amount: 1, max_amount: 3,
      streak_bonus_amount: 5, streak_bonus_days: 7, month_records: [], total_checkin_count: 6, total_awarded_amount: 10,
    }, { amount_awarded: 7, base_amount: 2, streak_bonus_applied: true, streak_bonus_amount: 5, streak_days: 7, new_balance: 17 }, 7],
    ['sub2api-hvjava-daily', '/api/v1/user/daily-checkin', '/api/v1/user/daily-checkin', {
      checked_in_today: false, min_reward: 10, max_reward: 29,
    }, { checked_in_today: true, min_reward: 10, max_reward: 29, reward: 13, balance_after: 23,
      today: { id: 1, user_id: 2, checkin_date: '2026-12-02T00:00:00Z', reward: 13, balance_after: 23, created_at: '2026-12-02T12:00:00Z' },
    }, 13],
  ] as const)('claims and verifies only the declared reward for %s', async (id, status, claim, data, receipt, reward) => {
    statusPath = `${prefix}${status}`;
    claimPath = `${prefix}${claim}`;
    freshBalance = 10;
    statusReply = (response) => json(response, data);
    claimReply = (response) => { freshBalance += reward; json(response, receipt); };
    const { log } = await runCheckin(id);
    expect(log).toMatchObject({ status: 'success', presetId: id, reward: String(reward), verificationState: 'verified' });
    expect(requests.map(({ method, path }) => [method, path])).toEqual([
      ['GET', statusPath], ['GET', balancePath], ['POST', claimPath], ['GET', balancePath],
    ]);
    expect(notify).not.toHaveBeenCalled();
  });

  it('skips a disabled Pro status without posting', async () => {
    claimPath = `${prefix}/api/v1/redeem/checkin`;
    statusPath = `${claimPath}/status`;
    statusReply = (response) => json(response, { ...additionalPresets[1].status, enabled: false });
    const { result, log, updated } = await runCheckin('sub2api-pro-redeem');
    expect(requests.map(({ method, path }) => [method, path])).toEqual([['GET', statusPath]]);
    expect(result).toMatchObject({ success: true, status: 'skipped' });
    expect(log).toMatchObject({ status: 'skipped', reward: null });
    expect(updated.lastCheckinAt).toBeNull();
  });

  it.each([
    { message: undefined }, { new_balance: '12.5' }, { checked_in_at: 'not-a-timestamp' },
  ])('rejects an incomplete or malformed Sub2API Pro receipt: %j', async (fields) => {
    const fixture = additionalPresets[1];
    claimPath = `${prefix}${fixture.path}`;
    statusPath = `${claimPath}/status`;
    statusReply = (response) => json(response, fixture.status);
    claimReply = (response) => json(response, { ...fixture.receipt, ...fields });

    const { result, log } = await runCheckin(fixture.id);
    expect(result).toMatchObject({ success: false, status: 'failed' });
    expect(log).toMatchObject({ status: 'failed', reward: null });
    expect(checkinRequests().map(({ method, path }) => [method, path])).toEqual([
      ['GET', statusPath], ['POST', claimPath], ['GET', statusPath],
    ]);
  });

  it('honors the new Chatflows period at noon on the same Beijing calendar day', async () => {
    const fixture = additionalPresets[0];
    claimPath = `${prefix}${fixture.path}`;
    statusPath = `${claimPath}/status`;
    // Stub Date only: socket timers and the fake HTTP server stay real.
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.setSystemTime(new Date('2026-12-02T11:59:00+08:00'));
      statusReply = (response) => json(response, { ...fixture.status, ...fixture.claimed, can_checkin: false });
      const { updated } = await runCheckin(fixture.id);

      vi.setSystemTime(new Date('2026-12-02T12:01:00+08:00'));
      statusReply = (response) => json(response, {
        ...fixture.status, period_key: 'upstream-period-18', next_reset_at: '2026-12-03T12:00:00+08:00',
      });
      claimReply = (response) => json(response, fixture.receipt);
      expect(await checkinAccount(updated.id)).toMatchObject({ success: true, status: 'success', reward: '50' });
    } finally {
      vi.useRealTimers();
    }
    expect(checkinRequests().map(({ method, path }) => [method, path])).toEqual([
      ['GET', statusPath], ['GET', statusPath], ['POST', claimPath],
    ]);
  });
  it('returns completed check-ins when summary event persistence fails', async () => {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({ name: 'summary fixture', url: baseUrl, platform: 'sub2api', checkinPreset: 'none' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'fixture', checkinEnabled: true, status: 'active' }).returning().get();
    await db.run(sql`CREATE TRIGGER reject_summary BEFORE INSERT ON events WHEN NEW.title = '签到汇总' BEGIN SELECT RAISE(ABORT, 'summary rejected'); END`);
    const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const { checkinAll } = await import('./checkinService.js');
      const results = await checkinAll({ accountIds: [account.id], scheduleMode: 'interval' });
      expect(results).toHaveLength(1);
      expect(results[0].result).toMatchObject({ status: 'skipped' });
      expect(warning).toHaveBeenCalledWith('[checkin] summary event persistence failed');
    } finally { warning.mockRestore(); await db.run(sql`DROP TRIGGER reject_summary`); }
  });

});

/** Send a fixture in the Sub2API response envelope. */
function json(response: ServerResponse, data: unknown) {
  envelope(response, 200, { code: 0, data, message: 'ok' });
}

/** Send a modeled envelope with an explicit HTTP status. */
function envelope(response: ServerResponse, status: number, body: unknown) {
  response.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
}
