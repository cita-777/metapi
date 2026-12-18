import { beforeAll, afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCheckinPreset } from '../shared/siteCheckin.js';

let resetUncertainClaimsForTests: typeof import('./customCheckinPersistenceService.js')['__resetUncertainClaimsForTests'];
let hasUncertainDailyClaimToday: typeof import('./customCheckinPersistenceService.js')['hasUncertainDailyClaimToday'];
let rememberUncertainDailyClaim: typeof import('./customCheckinPersistenceService.js')['rememberUncertainDailyClaim'];
let persistCustomCheckinOutcome: typeof import('./customCheckinPersistenceService.js')['persistCustomCheckinOutcome'];

describe('uncertain custom claim guard', () => {
  let db: typeof import('../db/index.js')['db'];
  let schema: typeof import('../db/index.js')['schema'];
  let dir = '';
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'checkin-uncertain-'));
    process.env.DATA_DIR = dir;
    await import('../db/migrate.js');
    const dbModule = await import('../db/index.js');
    db = dbModule.db;
    schema = dbModule.schema;
    ({ __resetUncertainClaimsForTests: resetUncertainClaimsForTests, hasUncertainDailyClaimToday, rememberUncertainDailyClaim, persistCustomCheckinOutcome } = await import('./customCheckinPersistenceService.js'));
  });
  beforeEach(async () => {
    resetUncertainClaimsForTests();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });
  afterAll(async () => {
    await (await import('../db/index.js')).closeDbConnections();
    delete process.env.DATA_DIR;
    rmSync(dir, { recursive: true, force: true });
  });
  it('remembers an unresolved daily claim only until that account local day ends', async () => {
    const site = await db.insert(schema.sites).values({ name: 'fixture', url: 'https://fixture.example', platform: 'sub2api' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site!.id, username: 'fixture', accessToken: 'fixture-session' }).returning().get();
    expect(account && site).toBeTruthy();
    const beforeMidnight = new Date('2026-12-16T15:59:30Z');
    rememberUncertainDailyClaim(account!.id, 'Asia/Shanghai', beforeMidnight);
    expect(await hasUncertainDailyClaimToday(account!.id, 'Asia/Shanghai', new Date('2026-12-16T15:59:50Z'))).toBe(true);
    expect(await hasUncertainDailyClaimToday(account!.id, 'Asia/Shanghai', new Date('2026-12-16T16:00:10Z'))).toBe(false);
  });
  it('persists the guard across process memory resets for later same-day calls', async () => {
    const site = await db.insert(schema.sites).values({ name: 'fixture', url: 'https://fixture.example', platform: 'sub2api' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site!.id, username: 'fixture', accessToken: 'fixture-session' }).returning().get();
    const when = '2026-12-16 15:59:30';
    await db.insert(schema.checkinLogs).values({ accountId: account!.id, status: 'failed', message: 'uncertain', rewardDetails: JSON.stringify({ outcome: 'claim_uncertain' }), createdAt: when }).run();
    resetUncertainClaimsForTests();
    expect(await hasUncertainDailyClaimToday(account!.id, 'Asia/Shanghai', new Date('2026-12-16T15:59:40Z'))).toBe(true);
  });

  it('records a credit reward as an aggregatable amount so the balance column shows it', async () => {
    const site = await db.insert(schema.sites).values({ name: 'reward-fixture', url: 'https://reward.example', platform: 'sub2api', checkinConfig: JSON.stringify(createCheckinPreset('panel')) }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site!.id, username: 'reward-user', accessToken: 'fixture-session' }).returning().get();
    await persistCustomCheckinOutcome(account as any, site as any, {
      success: true,
      outcome: 'claimed',
      message: '签到领取成功',
      reward: '12.5',
      rawReward: 12.5,
      rewardUnit: 'credit',
      rewardAggregatable: true,
    } as any, { skipEvent: true });

    const log = await db.select().from(schema.checkinLogs).all();
    expect(log).toHaveLength(1);
    const details = JSON.parse(String(log[0].rewardDetails));
    expect(details).toMatchObject({ outcome: 'claimed', rawAmount: 12.5, unit: 'credit', normalizedAmount: 12.5, aggregatable: true });
  });
});
