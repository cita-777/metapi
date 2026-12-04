import { describe, expect, it } from 'vitest';
import type { DashboardSummary, UpdateCenterStatus } from '../../api.js';
import { dashboardPiStatus, updatePiStatus } from './piStatus.js';
import { isSnapshotFresh } from '../../components/useSnapshotFreshness.js';

const summary: DashboardSummary = {
  generatedAt: '2026-12-03T00:00:00.000Z', totalBalance: 1, totalUsed: 0,
  todaySpend: 0, todayReward: 0, activeAccounts: 1, totalAccounts: 1,
  todayCheckin: { success: 0, failed: 0, total: 0 },
  proxy24h: { success: 4, failed: 1, total: 5, totalTokens: 10 },
  performance: { windowSeconds: 60, requestsPerMinute: 2, tokensPerMinute: 10 },
};
const status: UpdateCenterStatus = {
  supported: true, mode: 'local-bundle', reason: null, currentVersion: '1.3.0',
  latestRelease: null, installedVersions: [], updateState: 'idle', restartPending: false,
  canUpdate: false, canRollback: false, lastError: null,
  config: { enabled: true, channel: 'stable', autoCheck: false },
};
const options = { readError: false, checking: false, working: false, taskStatus: null };

describe('π 的实际状态含义', () => {
  it('distinguishes historical failure, missing data, stale data and active requests', () => {
    const result = dashboardPiStatus(summary, true, false);
    expect(result.state).toBe('warning');
    expect(result.detail).toContain('过去 24 小时');
    expect(dashboardPiStatus(summary, false, false).state).toBe('unknown');
    expect(dashboardPiStatus(summary, true, true).state).toBe('unknown');
    expect(dashboardPiStatus(null, false, false).state).toBe('unknown');
    expect(dashboardPiStatus({ ...summary, proxy24h: { ...summary.proxy24h, total: 0 } }, true, false).state).toBe('unknown');
    expect(dashboardPiStatus({ ...summary, proxy24h: { ...summary.proxy24h, failed: 0 } }, true, false).state).toBe('idle');
    const now = Date.parse(summary.generatedAt);
    expect(isSnapshotFresh(summary.generatedAt, now + 59_999)).toBe(true);
    expect(isSnapshotFresh(summary.generatedAt, now + 60_000)).toBe(false);
    expect(isSnapshotFresh('invalid', now)).toBe(false);
  });

  it('does not hide an update failure during checking or replay historical success', () => {
    expect(updatePiStatus({ ...status, updateState: 'failed' }, { ...options, checking: true }).state).toBe('error');
    expect(updatePiStatus({ ...status, updateState: 'healthy' }, options).state).toBe('idle');
    expect(updatePiStatus({ ...status, updateState: 'rolled_back' }, options).state).toBe('warning');
    expect(updatePiStatus({ ...status, updateState: 'downloading' }, options).label).toBe('正在下载更新');
    expect(updatePiStatus({ ...status, restartPending: true }, options).label).toBe('正在等待重启');
    expect(updatePiStatus(status, { ...options, checking: true }).label).toBe('正在检查更新');
    expect(updatePiStatus(status, { ...options, readError: true }).state).toBe('unknown');
  });

  it.each(['pending', 'running'])('prioritizes a %s task over a previous failure after reopening', (taskStatus) => {
    const result = updatePiStatus({
      ...status, updateState: 'failed', lastError: 'old failure',
      runningTask: { id: 'new-task', status: taskStatus },
    }, options);
    expect(result.state).toBe('working');
    expect(result.detail).not.toContain('old failure');
  });
  it('keeps phase and restart labels while a task is active', () => {
    const running = { ...status, runningTask: { id: 'active', status: 'running' } };
    expect(updatePiStatus({ ...running, updateState: 'downloading' }, options).label).toBe('正在下载更新');
    expect(updatePiStatus({ ...running, updateState: 'staging' }, options).label).toBe('正在准备新版本');
    expect(updatePiStatus({ ...running, restartPending: true }, options).label).toBe('正在等待重启');
  });
});
