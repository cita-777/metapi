import { afterEach, expect, it, vi } from 'vitest';
import { startAdminSnapshotWarmScheduler, stopAdminSnapshotWarmScheduler, warmAdminSnapshotsOnce } from './adminSnapshotWarmService.js';

const { project, refresh, prune } = vi.hoisted(() => ({ project: vi.fn(), refresh: vi.fn(), prune: vi.fn() }));
vi.mock('./usageAggregationService.js', () => ({ runUsageAggregationProjectionPass: project }));
vi.mock('./accountsOverviewService.js', () => ({ getAccountsSnapshot: refresh }));
vi.mock('./adminSnapshotStore.js', () => ({ deleteExpiredAdminSnapshots: prune }));
vi.mock('./dashboardSnapshotService.js', () => ({ getDashboardInsightsSnapshot: refresh, getDashboardSummarySnapshot: refresh }));
vi.mock('./siteStatsSnapshotService.js', () => ({ getSiteStatsSnapshot: refresh }));

afterEach(async () => {
  await stopAdminSnapshotWarmScheduler();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

it('手动预热传递投影错误，调度入口处理投影和清理失败并继续刷新', async () => {
  vi.useFakeTimers();
  const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  const failure = new Error('Failed query: private', { cause: Object.assign(new Error(), { code: '22003' }) });
  project.mockRejectedValueOnce(failure).mockRejectedValueOnce(failure).mockRejectedValueOnce(failure);
  prune.mockRejectedValueOnce(failure);
  await expect(warmAdminSnapshotsOnce()).rejects.toBe(failure);
  startAdminSnapshotWarmScheduler();
  await vi.advanceTimersByTimeAsync(20_000);
  expect(warn).toHaveBeenCalledTimes(1);
  expect(warn).toHaveBeenCalledWith(expect.stringContaining('22003'));
  expect(refresh).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(6 * 20_000);
  expect(prune).toHaveBeenCalledTimes(1);
  expect(warn).toHaveBeenCalledTimes(2);
  expect(JSON.stringify(warn.mock.calls)).not.toContain('private');
  refresh.mockClear();
  await vi.advanceTimersByTimeAsync(20_000);
  expect(refresh).toHaveBeenCalledTimes(4);
});
