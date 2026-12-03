import { parseReleaseVersion, compareReleaseVersions, type ReleaseChannel } from '../shared/stableVersion.js';
import { config as runtimeConfig } from '../config.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { listBackgroundTasks } from './backgroundTaskService.js';
import {
  fetchLatestGitHubRelease,
  findChecksumsAsset,
  findServerReleaseAsset,
  getCurrentRuntimeVersion,
  type UpdateCenterVersionCandidate,
} from './updateCenterVersionService.js';
import {
  loadUpdateCenterConfig,
  type UpdateCenterConfig,
} from './updateCenterConfigService.js';
import {
  getUpdateCenterLocalStatus,
  type UpdateCenterInstalledVersion,
  type UpdateCenterRuntimeCapability,
} from './updateCenterLocalUpdateService.js';
import {
  loadUpdateCenterRuntimeState,
  patchUpdateCenterRuntimeState,
  type UpdateCenterRuntimeState,
} from './updateCenterRuntimeStateService.js';
import {
  UPDATE_CENTER_ROLLBACK_TASK_TYPE,
  UPDATE_CENTER_UPDATE_TASK_TYPE,
} from './updateCenterTaskConstants.js';
import { RELEASE_CHECKSUM_SIGNATURE_ASSET } from './updateCenterReleaseSignature.js';
import { resolveUpdateReminderCandidate, type UpdateReminderCandidate } from './updateCenterReminderService.js';

type UpdateCenterTask = ReturnType<typeof listBackgroundTasks>[number];

export type UpdateCenterInstalledVersionSummary = {
  version: string;
  current: boolean;
  previous: boolean;
  installedAt?: string | null;
  switchBlockedReason?: string | null;
};

export type UpdateCenterStatusResult = {
  supported: boolean;
  mode: string;
  reason: string | null;
  currentVersion: string;
  currentChannel: ReleaseChannel | null;
  updateAction: 'upgrade' | 'switch' | null;
  updateBlockedReason: string | null;
  latestRelease: UpdateCenterVersionCandidate | null;
  installedVersions: UpdateCenterInstalledVersionSummary[];
  updateState: UpdateCenterRuntimeState['updateState'];
  restartPending: boolean;
  canUpdate: boolean;
  canRollback: boolean;
  lastError: string | null;
  config: UpdateCenterConfig;
  runningTask: UpdateCenterTask | null;
  lastFinishedTask: UpdateCenterTask | null;
  runtime: UpdateCenterRuntimeState;
};

function summarizeError(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  return String(error || 'unknown update error');
}

function getUpdateTasks(): UpdateCenterTask[] {
  return listBackgroundTasks(50, [UPDATE_CENTER_UPDATE_TASK_TYPE, UPDATE_CENTER_ROLLBACK_TASK_TYPE]);
}

function taskSnapshot(): { runningTask: UpdateCenterTask | null; lastFinishedTask: UpdateCenterTask | null } {
  const tasks = getUpdateTasks();
  return {
    runningTask: tasks.find((task) => task.status === 'pending' || task.status === 'running') || null,
    lastFinishedTask: tasks.find((task) => task.status === 'succeeded' || task.status === 'failed') || null,
  };
}

function mapInstalledVersions(entries: UpdateCenterInstalledVersion[]): UpdateCenterInstalledVersionSummary[] {
  return entries.map((entry) => ({
    version: entry.version,
    current: entry.current,
    previous: entry.previous,
    switchBlockedReason: entry.switchBlockedReason ?? null,
  }));
}

function fallbackCapability(runtimeDir?: string): UpdateCenterRuntimeCapability {
  return {
    supported: false,
    mode: 'unsupported',
    reason: '本地运行时目录不可用',
    runtimeDir: runtimeDir || runtimeConfig.updateCenterRuntimeDir || '',
    architecture: null,
    platform: process.platform,
    nodeMajor: Number.parseInt(process.versions.node.split('.')[0] || '0', 10),
    persistent: false,
    writable: false,
    currentVersion: null,
  };
}

async function inspectLocalState() {
  try {
    return await getUpdateCenterLocalStatus();
  } catch {
    return {
      capability: fallbackCapability(),
      state: await loadUpdateCenterRuntimeState(),
      pending: null,
      installedVersions: [],
    };
  }
}

function buildStatusResponse(
  config: UpdateCenterConfig,
  latestRelease: UpdateCenterVersionCandidate | null,
  local: Awaited<ReturnType<typeof inspectLocalState>>,
): UpdateCenterStatusResult {
  const currentVersion = local.capability.currentVersion
    || local.state.currentVersion
    || getCurrentRuntimeVersion();
  const installedVersions = mapInstalledVersions(local.installedVersions);
  const tasks = taskSnapshot();
  const comparison = compareReleaseVersions(currentVersion, latestRelease?.normalizedVersion);
  const currentChannel = parseReleaseVersion(currentVersion)?.channel ?? null;
  const switchToStable = config.channel === 'stable' && currentChannel === 'development' && comparison === 1;
  const hasNewRelease = comparison === -1 || switchToStable;
  const installedTarget = installedVersions.find((entry) => entry.version === latestRelease?.normalizedVersion);
  const updateBlockedReason = installedTarget?.switchBlockedReason || null;
  const busy = !!local.state.startupBlocked || !!tasks.runningTask || local.state.restartPending || !!local.pending;
  const hasSignedBundle = latestRelease && local.capability.architecture
    && findServerReleaseAsset(latestRelease, local.capability.architecture)
    && findChecksumsAsset(latestRelease)
    && latestRelease.assets.some((asset) => asset.name === RELEASE_CHECKSUM_SIGNATURE_ASSET && asset.downloadUrl);
  const canUpdate = config.enabled && local.capability.supported && hasNewRelease && (!!hasSignedBundle || !!installedTarget) && !busy && !updateBlockedReason;
  const canRollback = config.enabled
    && local.capability.supported
    && installedVersions.some((entry) => !entry.current && !entry.switchBlockedReason)
    && !busy;
  const runtime = local.state;
  const lastError = runtime.lastError || runtime.lastCheckError || local.capability.reason;
  return {
    supported: local.capability.supported,
    mode: local.capability.mode,
    reason: local.capability.reason,
    currentVersion,
    currentChannel,
    updateAction: hasNewRelease ? (switchToStable ? 'switch' : 'upgrade') : null,
    updateBlockedReason,
    latestRelease,
    installedVersions,
    updateState: runtime.updateState,
    restartPending: runtime.restartPending || !!local.pending,
    canUpdate,
    canRollback,
    lastError: lastError || null,
    config,
    runningTask: tasks.runningTask,
    lastFinishedTask: tasks.lastFinishedTask,
    runtime,
  };
}

function cachedReleaseForChannel(runtime: UpdateCenterRuntimeState, channel: ReleaseChannel) {
  if ((runtime.statusSnapshot?.channel ?? 'stable') !== channel) return null;
  const candidate = runtime.statusSnapshot?.githubRelease || null;
  if (channel === 'stable' && parseReleaseVersion(candidate?.normalizedVersion)?.channel !== 'stable') return null;
  return candidate;
}

export async function buildUpdateCenterStatus(): Promise<UpdateCenterStatusResult> {
  const [config, local] = await Promise.all([
    loadUpdateCenterConfig(),
    inspectLocalState(),
  ]);
  const latestRelease = cachedReleaseForChannel(local.state, config.channel);
  return buildStatusResponse(config, latestRelease, local);
}

export async function buildCachedUpdateCenterStatus(): Promise<UpdateCenterStatusResult> {
  return buildUpdateCenterStatus();
}

export async function refreshUpdateCenterStatusCache(
  checkedAt = formatUtcSqlDateTime(new Date()),
): Promise<{
  status: UpdateCenterStatusResult;
  candidate: UpdateReminderCandidate | null;
  previousRuntime: UpdateCenterRuntimeState;
  runtime: UpdateCenterRuntimeState;
}> {
  const config = await loadUpdateCenterConfig();
  const previousRuntime = await loadUpdateCenterRuntimeState();
  const cachedRelease = cachedReleaseForChannel(previousRuntime, config.channel);
  let latestRelease: UpdateCenterVersionCandidate | null = null;
  let checkError: string | null = null;
  if (config.enabled) {
    try {
      latestRelease = await fetchLatestGitHubRelease(config.channel);
    } catch (error) {
      checkError = summarizeError(error);
      latestRelease = cachedRelease;
    }
  } else {
    latestRelease = cachedRelease;
  }

  const local = await inspectLocalState();
  const currentVersion = local.capability.currentVersion
    || local.state.currentVersion
    || getCurrentRuntimeVersion();
  const candidate = resolveUpdateReminderCandidate({ currentVersion, latestRelease });
  const runtime = await patchUpdateCenterRuntimeState({
    lastCheckedAt: checkedAt,
    lastCheckError: checkError,
    lastResolvedSource: candidate?.source || null,
    lastResolvedDisplayVersion: candidate?.displayVersion || null,
    lastResolvedCandidateKey: candidate?.candidateKey || null,
    statusSnapshot: {
      channel: config.channel,
      githubRelease: latestRelease,
      installedVersions: local.installedVersions.map((entry) => entry.version),
      capability: {
        supported: local.capability.supported,
        mode: local.capability.mode,
        reason: local.capability.reason,
      },
    },
  });
  const status = buildStatusResponse(config, latestRelease, {
    ...local,
    state: runtime,
  });
  return { status, candidate, previousRuntime, runtime };
}

export async function getUpdateCenterStatus(): Promise<UpdateCenterStatusResult> {
  const cached = await buildCachedUpdateCenterStatus();
  if ((cached.runtime.statusSnapshot?.channel ?? 'stable') === cached.config.channel
    && (cached.latestRelease || cached.runtime.lastCheckedAt)) return cached;
  try { return (await refreshUpdateCenterStatusCache()).status; } catch (error) {
    if (['EROFS', 'EACCES', 'EPERM'].includes((error as NodeJS.ErrnoException)?.code || '')) return cached;
    throw error;
  }
}
