import { createBackgroundErrorReporter } from '../shared/errors.js';
import { getAccountsSnapshot } from "./accountsOverviewService.js";
import { deleteExpiredAdminSnapshots } from "./adminSnapshotStore.js";
import {
  getDashboardInsightsSnapshot,
  getDashboardSummarySnapshot,
} from "./dashboardSnapshotService.js";
import { getSiteStatsSnapshot } from "./siteStatsSnapshotService.js";
import { runUsageAggregationProjectionPass } from "./usageAggregationService.js";

const ADMIN_SNAPSHOT_WARM_INTERVAL_MS = 20_000;
const ADMIN_SNAPSHOT_PRUNE_EVERY_PASSES = 6;

type SnapshotWarmTarget = {
  name: string;
  refresh: () => Promise<unknown>;
};

let adminSnapshotWarmTimer: ReturnType<typeof setInterval> | null = null;
let adminSnapshotWarmInFlight: Promise<void> | null = null;
let completedWarmPassCount = 0;
const reportWarmFailure = createBackgroundErrorReporter('AdminSnapshotWarm');

const snapshotWarmTargets: SnapshotWarmTarget[] = [
  {
    name: "dashboard-summary",
    refresh: () => getDashboardSummarySnapshot({ forceRefresh: true }),
  },
  {
    name: "accounts-snapshot",
    refresh: () => getAccountsSnapshot({ forceRefresh: true }),
  },
  {
    name: "site-stats",
    refresh: () => getSiteStatsSnapshot({ days: 7, forceRefresh: true }),
  },
  {
    name: "dashboard-insights",
    refresh: () => getDashboardInsightsSnapshot({ forceRefresh: true }),
  },
];

async function runAdminSnapshotWarmPass() {
  await runUsageAggregationProjectionPass();
  const settled = await Promise.allSettled(
    snapshotWarmTargets.map(async (target) => {
      await target.refresh();
      return target.name;
    }),
  );

  for (const result of settled) {
    if (result.status === "rejected") {
      reportWarmFailure(result.reason);
    }
  }

  completedWarmPassCount += 1;
  if (completedWarmPassCount % ADMIN_SNAPSHOT_PRUNE_EVERY_PASSES === 0) {
    await deleteExpiredAdminSnapshots();
  }
}

export async function warmAdminSnapshotsOnce(): Promise<void> {
  if (adminSnapshotWarmInFlight) {
    return adminSnapshotWarmInFlight;
  }

  adminSnapshotWarmInFlight = runAdminSnapshotWarmPass().finally(() => {
    adminSnapshotWarmInFlight = null;
  });
  return adminSnapshotWarmInFlight;
}

export function startAdminSnapshotWarmScheduler() {
  if (adminSnapshotWarmTimer) return;
  const tick = () => { void warmAdminSnapshotsOnce().catch(reportWarmFailure); };
  tick();
  adminSnapshotWarmTimer = setInterval(tick, ADMIN_SNAPSHOT_WARM_INTERVAL_MS);
}

export async function stopAdminSnapshotWarmScheduler() {
  if (adminSnapshotWarmTimer) {
    clearInterval(adminSnapshotWarmTimer);
    adminSnapshotWarmTimer = null;
  }
  if (adminSnapshotWarmInFlight) {
    await Promise.allSettled([adminSnapshotWarmInFlight]);
  }
}
