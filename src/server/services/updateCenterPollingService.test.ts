import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => {
  const runtime = {
    schemaVersion: 1,
    updateState: 'healthy' as const,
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
    eventGet: vi.fn(),
    deliveryGet: vi.fn(),
    saveDelivery: vi.fn(),
    db: {
      select: vi.fn(),
      insert: vi.fn(() => ({
        values: vi.fn(() => ({
          run: vi.fn(async () => undefined),
        })),
      })),
    },
    schema: { events: {}, settings: {} },
  };
});

vi.mock('../db/upsertSetting.js', () => ({ upsertSetting: (...args: unknown[]) => mocks.saveDelivery(...args) }));
vi.mock('../db/index.js', () => ({ db: mocks.db, schema: mocks.schema }));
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

import {
  __runUpdateCenterSyncForTests,
  __resetUpdateCenterDeliveryCacheForTests,
  startUpdateCenterPolling,
  stopUpdateCenterPolling,
} from './updateCenterPollingService.js';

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
  beforeEach(() => {
    vi.useRealTimers();
    vi.clearAllMocks();
    __resetUpdateCenterDeliveryCacheForTests();
    mocks.deliveryGet.mockResolvedValue(undefined);
    mocks.saveDelivery.mockImplementation(async (_key, value) => { mocks.deliveryGet.mockResolvedValue({ value: JSON.stringify(value) }); });
    mocks.eventGet.mockResolvedValue(undefined);
    mocks.db.select.mockReturnValue({ from: (table: unknown) => ({ where: () => ({ get: table === mocks.schema.settings ? mocks.deliveryGet : mocks.eventGet }) }) });
    mocks.loadConfig.mockResolvedValue({ enabled: false, channel: 'stable', autoCheck: false });
    mocks.patchRuntime.mockImplementation(async (patch: Record<string, unknown>) => ({ ...mocks.runtime, ...patch }));
    mocks.refreshStatus.mockResolvedValue(statusResult());
    mocks.sendNotification.mockResolvedValue({
      throttled: false, attempted: 1, succeeded: 1, failed: 0, failedChannels: [],
    });
  });

  afterEach(() => {
    stopUpdateCenterPolling();
    vi.useRealTimers();
  });

  it('does not perform external checks while disabled', async () => {
    await __runUpdateCenterSyncForTests();
    expect(mocks.refreshStatus).not.toHaveBeenCalled();
    expect(mocks.sendNotification).not.toHaveBeenCalled();
  });

  it('runs an enabled automatic check and records a new-release reminder', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    await __runUpdateCenterSyncForTests();

    expect(mocks.refreshStatus).toHaveBeenCalledTimes(1);
    expect(mocks.db.insert).toHaveBeenCalledTimes(1);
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
    const notificationPatch = mocks.patchRuntime.mock.calls[0]?.[0] as Record<string, unknown>;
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

    await __runUpdateCenterSyncForTests();
    await __runUpdateCenterSyncForTests();

    expect(mocks.sendNotification).toHaveBeenCalledTimes(1);
    expect(mocks.db.insert).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['v1.4.1-dev.2', '开发版'],
    ['v1.4.1', '正式版'],
  ])('labels %s by the published version rather than the selected development channel', async (tagName, label) => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'development', autoCheck: true });
    mocks.refreshStatus.mockResolvedValue({ ...statusResult(), candidate: { ...candidate, tagName, displayVersion: tagName.slice(1) } });
    await __runUpdateCenterSyncForTests();
    expect(mocks.sendNotification).toHaveBeenCalledWith(
      '发现 Metapi 新版本', expect.stringContaining(`官方${label} ${tagName.slice(1)}`), 'info', { bypassThrottle: true },
    );
  });

  it('persists a check error without creating a reminder', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.refreshStatus.mockRejectedValue(new Error('GitHub releases lookup timed out'));

    await __runUpdateCenterSyncForTests();

    expect(mocks.sendNotification).not.toHaveBeenCalled();
    expect(mocks.db.insert).not.toHaveBeenCalled();
    expect(mocks.patchRuntime).toHaveBeenCalledWith(expect.objectContaining({
      lastCheckError: 'GitHub releases lookup timed out',
      lastCheckedAt: expect.any(String),
    }));
  });

  it('keeps scheduler failures contained when runtime diagnostics cannot be written', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.refreshStatus.mockRejectedValue(new Error('GitHub unavailable'));
    mocks.patchRuntime.mockRejectedValue(new Error('runtime read-only'));

    await expect(__runUpdateCenterSyncForTests()).resolves.toBeUndefined();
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

    const first = __runUpdateCenterSyncForTests();
    const second = __runUpdateCenterSyncForTests();
    await Promise.resolve();
    try { expect(mocks.refreshStatus).toHaveBeenCalledTimes(1); } finally {
      releaseGate();
      await Promise.all([first, second]);
    }
  });

  it('clamps very short polling intervals to a safe minimum', () => {
    expect(startUpdateCenterPolling(1).intervalMs).toBe(10_000);
  });
  it.each([[2_147_483_648, 2_147_483_647], [NaN, 900_000], [Infinity, 900_000]])('bounds timer %s', (input, expected) => {
    expect(startUpdateCenterPolling(input).intervalMs).toBe(expected);
  });
  it('does not repeat an event or notification after the runtime marker write failed', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.patchRuntime.mockRejectedValueOnce(new Error('write failed'));
    mocks.eventGet.mockResolvedValueOnce(undefined).mockResolvedValueOnce({ id: 1 });
    await __runUpdateCenterSyncForTests();
    await __runUpdateCenterSyncForTests();
    expect(mocks.db.insert).toHaveBeenCalledTimes(1);
    expect(mocks.sendNotification).toHaveBeenCalledTimes(1);
  });

  it('uses durable delivery confirmation after a restart even when the runtime marker was not saved', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.patchRuntime.mockRejectedValueOnce(new Error('runtime write failed'));
    await __runUpdateCenterSyncForTests();
    __resetUpdateCenterDeliveryCacheForTests();
    mocks.eventGet.mockResolvedValue({ id: 1 });
    await __runUpdateCenterSyncForTests();
    expect(mocks.sendNotification).toHaveBeenCalledTimes(1);
    expect(mocks.patchRuntime).toHaveBeenLastCalledWith(expect.objectContaining({ lastNotifiedCandidateKey: candidate.candidateKey }));
  });

  it('retries confirmation without resending when both confirmation stores initially fail', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.saveDelivery.mockRejectedValueOnce(new Error('database write failed'));
    mocks.patchRuntime.mockRejectedValueOnce(new Error('runtime write failed'));
    await __runUpdateCenterSyncForTests();
    mocks.eventGet.mockResolvedValue({ id: 1 });
    await __runUpdateCenterSyncForTests();
    expect(mocks.sendNotification).toHaveBeenCalledTimes(1);
    expect(mocks.saveDelivery).toHaveBeenCalledTimes(2);
  });

  it('persists external delivery failures and retries only failed channels without another event', async () => {
    mocks.loadConfig.mockResolvedValue({ enabled: true, channel: 'stable', autoCheck: true });
    mocks.sendNotification.mockResolvedValueOnce({ failed: 1, failedChannels: ['smtp'] }).mockResolvedValueOnce({ failed: 0, failedChannels: [] });
    await __runUpdateCenterSyncForTests();
    expect(mocks.patchRuntime).toHaveBeenCalledWith({ pendingNotification: { candidateKey: candidate.candidateKey, failedChannels: ['smtp'] } });
    mocks.refreshStatus.mockResolvedValue({ ...statusResult(), previousRuntime: { ...mocks.runtime,
      pendingNotification: { candidateKey: candidate.candidateKey, failedChannels: ['smtp'] } } });
    mocks.eventGet.mockResolvedValue({ id: 1 });
    await __runUpdateCenterSyncForTests();
    expect(mocks.db.insert).toHaveBeenCalledTimes(1);
    expect(mocks.sendNotification).toHaveBeenLastCalledWith(expect.any(String), expect.any(String), 'info', { bypassThrottle: true, channels: ['smtp'] });
    expect(mocks.patchRuntime).toHaveBeenLastCalledWith(expect.objectContaining({ pendingNotification: null, lastNotifiedCandidateKey: candidate.candidateKey }));
  });

});
