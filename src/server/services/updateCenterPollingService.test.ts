import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { sql } from 'drizzle-orm';
import type { UpdateCenterRuntimeState } from './updateCenterRuntimeStateService.js';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => {
  const runtime: UpdateCenterRuntimeState = {
    schemaVersion: 1,
    updateState: 'healthy',
    currentVersion: '1.2.3',
    previousVersion: '1.1.0',
    installedVersions: ['1.2.3', '1.1.0'],
    restartPending: false,
    taskId: null,
    lastError: null,
    updatedAt: null,
    lastCheckedAt: null,
    lastCheckError: null,
    lastResolvedSource: null,
    lastResolvedDisplayVersion: null,
    lastResolvedCandidateKey: null,
    lastNotifiedCandidateKey: null,
    lastNotifiedAt: null,
    statusSnapshot: null,
  };
  return {
    runtime,
    loadConfig: vi.fn(),
    refreshStatus: vi.fn(),
    sendNotification: vi.fn(),
    patchRuntime: vi.fn(),
  };
});

vi.mock('./updateCenterConfigService.js', () => ({
  loadUpdateCenterConfig: (...args: unknown[]) => mocks.loadConfig(...args),
}));
vi.mock('./updateCenterStatusService.js', () => ({
  refreshUpdateCenterStatusCache: (...args: unknown[]) => mocks.refreshStatus(...args),
}));
vi.mock('./notifyService.js', () => ({
  sendNotification: (...args: unknown[]) => mocks.sendNotification(...args),
}));
vi.mock('./updateCenterRuntimeStateService.js', () => ({
  patchUpdateCenterRuntimeState: (...args: unknown[]) => mocks.patchRuntime(...args),
}));

let database: Awaited<ReturnType<typeof migrateTestDb>>;
let polling: typeof import('./updateCenterPollingService.js');

beforeAll(async () => {
  database = await migrateTestDb();
  polling = await import('./updateCenterPollingService.js');
});

const sync = () => polling.__runUpdateCenterSyncForTests();
const events = () => database.db.select().from(database.schema.events).all();
const receipts = () => database.db.select().from(database.schema.settings).all();

const candidate = {
  source: 'github-release' as const,
  kind: 'new-version' as const,
  candidateKey: 'github-release:v1.3.0',
  displayVersion: '1.3.0',
  tagName: 'v1.3.0',
  digest: null,
};

function statusResult(previousRuntime = mocks.runtime) {
  return {
    candidate,
    previousRuntime,
    runtime: {
      ...mocks.runtime,
      lastResolvedCandidateKey: candidate.candidateKey,
    },
  };
}

describe('updateCenterPollingService', () => {
  beforeEach(async () => {
    vi.useRealTimers();
    vi.clearAllMocks();
    polling.__resetUpdateCenterDeliveryCacheForTests();
    await database.db.delete(database.schema.settings).run();
    await database.db.delete(database.schema.events).run();
    mocks.loadConfig.mockResolvedValue({ enabled: false, channel: 'stable', autoCheck: false });
    mocks.patchRuntime.mockImplementation(async (patch: Record<string, unknown>) => ({ ...mocks.runtime, ...patch }));
    mocks.refreshStatus.mockResolvedValue(statusResult());
    mocks.sendNotification.mockResolvedValue({
      throttled: false, attempted: 1, succeeded: 1, failed: 0, failedChannels: [],
    });
  });

  afterEach(() => {
    polling.stopUpdateCenterPolling();
    vi.useRealTimers();
  });

  it('does not perform external checks while disabled', async () => {
    await sync();
    expect(mocks.refreshStatus).not.toHaveBeenCalled();
    expect(mocks.sendNotification).not.toHaveBeenCalled();
  });

  it('runs an enabled automatic check and records a new-release reminder', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    await sync();

    expect(mocks.refreshStatus).toHaveBeenCalledTimes(1);
    expect(await events()).toHaveLength(1);
    expect(mocks.sendNotification).toHaveBeenCalledWith(
      '发现 Metapi 新版本',
      expect.stringContaining('1.3.0'),
      'info',
      { bypassThrottle: true },
    );
    expect(mocks.patchRuntime).toHaveBeenCalledWith(expect.objectContaining({
      lastNotifiedCandidateKey: candidate.candidateKey,
      lastNotifiedAt: expect.any(String),
    }));
    const notificationPatch = mocks.patchRuntime.mock.calls[0]?.[0];
    expect(notificationPatch).not.toHaveProperty('updateState');
    expect(notificationPatch).not.toHaveProperty('currentVersion');
    expect(notificationPatch).not.toHaveProperty('restartPending');
  });

  it('notifies only once for the same candidate across repeated checks', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    let callCount = 0;
    mocks.refreshStatus.mockImplementation(async () => {
      callCount += 1;
      return statusResult(callCount === 1
        ? mocks.runtime
        : { ...mocks.runtime, lastNotifiedCandidateKey: candidate.candidateKey });
    });

    await sync();
    await sync();

    expect(mocks.sendNotification).toHaveBeenCalledTimes(1);
    expect(await events()).toHaveLength(1);
  });

  it.each([
    ['v1.4.1-dev.2', '开发版'],
    ['v1.4.1', '正式版'],
  ])('labels %s by the published version rather than the selected development channel', async (tagName, label) => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'development', autoCheck: true });
    mocks.refreshStatus.mockResolvedValue({ ...statusResult(), candidate: { ...candidate, tagName, displayVersion: tagName.slice(1) } });
    await sync();
    expect(mocks.sendNotification).toHaveBeenCalledWith(
      '发现 Metapi 新版本', expect.stringContaining(`官方${label} ${tagName.slice(1)}`), 'info', { bypassThrottle: true },
    );
  });

  it('persists a check error without creating a reminder', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.refreshStatus.mockRejectedValue(new Error('GitHub releases lookup timed out'));

    await sync();

    expect(mocks.sendNotification).not.toHaveBeenCalled();
    expect(await events()).toHaveLength(0);
    expect(mocks.patchRuntime).toHaveBeenCalledWith(expect.objectContaining({
      lastCheckError: 'GitHub releases lookup timed out',
      lastCheckedAt: expect.any(String),
    }));
  });

  it('keeps scheduler failures contained when runtime diagnostics cannot be written', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.refreshStatus.mockRejectedValue(new Error('GitHub unavailable'));
    mocks.patchRuntime.mockRejectedValue(new Error('runtime read-only'));

    await expect(sync()).resolves.toBeUndefined();
    expect(mocks.patchRuntime).toHaveBeenCalledTimes(1);
  });

  it('coalesces concurrent checks before the first await', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    let releaseGate!: () => void;
    const gate = new Promise<void>((resolve) => { releaseGate = resolve; });
    mocks.refreshStatus.mockImplementation(async () => {
      await gate;
      return statusResult();
    });

    const first = sync();
    const second = sync();
    await Promise.resolve();
    try { expect(mocks.refreshStatus).toHaveBeenCalledTimes(1); } finally {
      releaseGate();
      await Promise.all([first, second]);
    }
  });

  it('clamps very short polling intervals to a safe minimum', () => {
    expect(polling.startUpdateCenterPolling(1).intervalMs).toBe(10_000);
  });
  it.each([[2_147_483_648, 2_147_483_647], [NaN, 900_000], [Infinity, 900_000]])('bounds timer %s', (input, expected) => {
    expect(polling.startUpdateCenterPolling(input).intervalMs).toBe(expected);
  });
  it('does not repeat an event or notification after the runtime marker write failed', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.patchRuntime.mockRejectedValueOnce(new Error('write failed'));
    await sync();
    await sync();
    expect(await events()).toHaveLength(1);
    expect(mocks.sendNotification).toHaveBeenCalledTimes(1);
  });

  it('uses durable delivery confirmation after a restart even when the runtime marker was not saved', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.patchRuntime.mockRejectedValueOnce(new Error('runtime write failed'));
    await sync();
    polling.__resetUpdateCenterDeliveryCacheForTests();
    await sync();
    expect(mocks.sendNotification).toHaveBeenCalledTimes(1);
    expect(mocks.patchRuntime).toHaveBeenLastCalledWith(expect.objectContaining({ lastNotifiedCandidateKey: candidate.candidateKey }));
  });

  it('retries confirmation without resending when both confirmation stores initially fail', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    const { db } = database;
    await db.run(sql`CREATE TRIGGER fail_receipt BEFORE UPDATE ON settings BEGIN SELECT RAISE(ABORT, 'fail'); END`);
    mocks.patchRuntime.mockRejectedValueOnce(new Error('runtime write failed'));
    try {
      await sync();
      expect((await receipts())[0]?.value).toContain('pendingId');
    } finally {
      await db.run(sql`DROP TRIGGER fail_receipt`);
    }
    await sync();
    expect(mocks.sendNotification).toHaveBeenCalledTimes(1);
    expect((await receipts())[0]?.value).not.toContain('pendingId');
    expect(mocks.patchRuntime).toHaveBeenLastCalledWith(expect.objectContaining({
      lastNotifiedCandidateKey: candidate.candidateKey,
    }));
  });

  it('投递后未能保存回执即重启，切换版本再切回也不会重发或报告成功', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    const { db } = database;
    await db.run(sql`CREATE TRIGGER fail_receipt BEFORE UPDATE ON settings BEGIN SELECT RAISE(ABORT, 'fail'); END`);
    try {
      await sync();
    } finally {
      await db.run(sql`DROP TRIGGER fail_receipt`);
    }
    polling.__resetUpdateCenterDeliveryCacheForTests();
    mocks.refreshStatus.mockResolvedValueOnce({
      ...statusResult(), candidate: {
        ...candidate, candidateKey: 'github-release:v1.4.0-dev.1', displayVersion: '1.4.0-dev.1', tagName: 'v1.4.0-dev.1',
      },
    });
    await sync();
    await sync();
    expect(mocks.sendNotification).toHaveBeenCalledTimes(2);
    expect(await events()).toHaveLength(2);
    expect(mocks.patchRuntime).not.toHaveBeenCalledWith(expect.objectContaining({ lastNotifiedCandidateKey: candidate.candidateKey }));
    expect(mocks.patchRuntime).toHaveBeenLastCalledWith(expect.objectContaining({ lastCheckError: expect.stringContaining('未收到回执') }));
  });

  it.each([{ failedChannels: [] }, { failedChannels: ['smtp'] }])('兼容旧版通知回执，未知原因的投递失败不能直接补发（%#）', async ({ failedChannels }) => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    await database.db.insert(database.schema.settings).values({
      key: 'update_center_notification_delivery_v1',
      value: JSON.stringify({ candidateKey: candidate.candidateKey, checkedAt: '2025-04-04 12:00:00', failedChannels }),
    }).run();
    await sync();
    expect(mocks.sendNotification).not.toHaveBeenCalled();
    expect(mocks.patchRuntime).toHaveBeenLastCalledWith(expect.objectContaining(
      failedChannels.length
        ? { lastCheckError: expect.stringContaining('smtp') }
        : { lastNotifiedCandidateKey: candidate.candidateKey, lastNotifiedAt: '2025-04-04 12:00:00' },
    ));
  });

  it('重启后只补发明确拒绝的渠道，不把丢失回执的通知记为成功', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.sendNotification.mockResolvedValueOnce({
      failed: 2, failedChannels: ['webhook', 'smtp'], unconfirmedChannels: ['webhook'],
    });
    await sync();
    polling.__resetUpdateCenterDeliveryCacheForTests();
    await sync();
    polling.__resetUpdateCenterDeliveryCacheForTests();
    await sync();

    expect(mocks.sendNotification).toHaveBeenCalledTimes(2);
    expect(mocks.sendNotification).toHaveBeenLastCalledWith(expect.any(String), expect.any(String), 'info', {
      bypassThrottle: true, channels: ['smtp'],
    });
    expect(await events()).toHaveLength(1);
    expect(await receipts()).toHaveLength(1);
    expect((await receipts())[0]?.value).toContain('"unconfirmedChannels":["webhook"]');
    expect(mocks.patchRuntime).not.toHaveBeenCalledWith(expect.objectContaining({ lastNotifiedCandidateKey: candidate.candidateKey }));
    expect(mocks.patchRuntime).toHaveBeenLastCalledWith(expect.objectContaining({
      pendingNotification: null, lastCheckError: expect.stringContaining('webhook'),
    }));
  });

  it.each([
    { candidateKey: 'github-release:v1.2.7', failedChannels: ['smtp'] },
    { candidateKey: candidate.candidateKey, failedChannels: ['webhook'], unconfirmedChannels: ['webhook'] },
    { candidateKey: candidate.candidateKey, failedChannels: [], pendingId: '' },
  ])('不复用其他版本或自相矛盾的回执（%#）', async (record) => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    const value = JSON.stringify({ checkedAt: '2025-04-04 12:00:00', ...record });
    await database.db.insert(database.schema.settings).values({
      key: 'update_center_notification:' + candidate.candidateKey, value,
    }).run();
    await sync();
    expect(mocks.sendNotification).not.toHaveBeenCalled();
    expect(mocks.patchRuntime).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      lastCheckError: '更新提醒回执无效，请核对通知记录',
    }));
    expect((await receipts())[0]?.value).toBe(value);
  });

  it('登记失败不投递，不把数据库原文写入状态，下次检查可以正常投递', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    const { db } = database;
    await db.run(sql`CREATE TRIGGER fail_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'private fixture'); END`);
    try {
      await sync();
      expect(mocks.sendNotification).not.toHaveBeenCalled();
      expect(await receipts()).toHaveLength(0);
      expect(mocks.patchRuntime).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
        lastCheckError: expect.stringMatching(/^更新提醒处理失败（(?:Error|SQLITE_[A-Z_]+)）$/),
      }));
    } finally {
      await db.run(sql`DROP TRIGGER fail_event`);
    }
    await sync();
    expect(mocks.sendNotification).toHaveBeenCalledTimes(1);
    expect(await events()).toHaveLength(1);
  });

  it('未启用通知时不能把待补发的拒绝回执标记为已送达', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.sendNotification.mockResolvedValueOnce({ failed: 1, failedChannels: ['smtp'] })
      .mockResolvedValueOnce({ disabled: true, attempted: 0, succeeded: 0, failed: 0, failedChannels: [] });
    await sync();
    await sync();
    expect(mocks.patchRuntime).not.toHaveBeenCalledWith(expect.objectContaining({ lastNotifiedCandidateKey: candidate.candidateKey }));
    await sync();
    expect(mocks.sendNotification).toHaveBeenCalledTimes(3);
    expect(mocks.sendNotification).toHaveBeenLastCalledWith(expect.any(String), expect.any(String), 'info', {
      bypassThrottle: true, channels: ['smtp'],
    });
    expect(await events()).toHaveLength(1);
  });

  it('persists external delivery failures and retries only failed channels without another event', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.sendNotification.mockResolvedValueOnce({ failed: 1, failedChannels: ['smtp'] }).mockResolvedValueOnce({ failed: 0, failedChannels: [] });
    await sync();
    expect(mocks.patchRuntime).toHaveBeenCalledExactlyOnceWith({
      pendingNotification: { candidateKey: candidate.candidateKey, failedChannels: ['smtp'] },
      lastCheckedAt: expect.any(String), lastCheckError: '更新提醒发送失败：smtp',
    });
    mocks.refreshStatus.mockResolvedValue({ ...statusResult(), previousRuntime: { ...mocks.runtime,
      pendingNotification: { candidateKey: candidate.candidateKey, failedChannels: ['smtp'] } } });
    await sync();
    expect(await events()).toHaveLength(1);
    expect(mocks.sendNotification).toHaveBeenLastCalledWith(expect.any(String), expect.any(String), 'info', { bypassThrottle: true, channels: ['smtp'] });
    expect(mocks.patchRuntime).toHaveBeenLastCalledWith(expect.objectContaining({ pendingNotification: null, lastNotifiedCandidateKey: candidate.candidateKey }));
  });

});
