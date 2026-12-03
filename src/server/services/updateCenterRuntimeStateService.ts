import { normalizePending } from '../../../scripts/runtime/runtime-state.mjs';
import { withRuntimeFileLockAsync, readRuntimeJsonAsync, writeJsonAtomicAsync, patchRuntimeStateAsync, readPendingAsync, writePendingAsync, removePendingAsync } from '../../../scripts/runtime/runtime-state-async.mjs';
import { lstat, mkdir } from 'node:fs/promises';
import { existsSync, lstatSync, readFileSync, readlinkSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';

import { config } from '../config.js';
import { parseReleaseVersion, type UpdateCenterVersionCandidate, type UpdateCenterVersionSource } from './updateCenterVersionService.js';

export const UPDATE_CENTER_RUNTIME_STATE_FILE = 'state.json';
export const UPDATE_CENTER_PENDING_STATE_FILE = 'pending.json';
export const UPDATE_CENTER_RUNTIME_PERSISTENT_MARKER = '.persistent';
export const UPDATE_CENTER_RUNTIME_SCHEMA_VERSION = 1;

export type UpdateCenterUpdateState =
  | 'idle'
  | 'checking'
  | 'downloading'
  | 'staging'
  | 'switching'
  | 'restarting'
  | 'healthy'
  | 'failed'
  | 'rolled_back'
  | 'unsupported';

export type UpdateCenterPendingPhase =
  | 'downloading'
  | 'staging'
  | 'switching'
  | 'restarting'
  | 'health-check';

export type UpdateCenterPendingState = {
  schemaVersion: number;
  taskId: string;
  targetVersion: string;
  previousVersion: string | null;
  phase: UpdateCenterPendingPhase;
  rollbackBudget: number;
  createdAt: string;
  updatedAt: string;
  reason: 'install' | 'manual-rollback' | 'bootstrap';
  /** Runner-only marker retained across a rollback restart. */
  rollbackApplied?: boolean;
};

/**
 * Release metadata is cached here so a process restart can render the last
 * check without contacting GitHub.  The index signature allows status owners
 * to add presentation-only fields without making this file a deployment API.
 */
export type UpdateCenterStatusSnapshot = {
  channel?: 'stable' | 'development';
  githubRelease: UpdateCenterVersionCandidate | null;
  installedVersions: string[];
  capability?: {
    supported: boolean;
    mode: string;
    reason: string | null;
  } | null;
  [key: string]: unknown;
};

export type UpdateCenterRuntimeState = {
  startupBlocked?: boolean;
  pendingNotification?: { candidateKey: string; failedChannels: Array<'webhook' | 'bark' | 'serverchan' | 'telegram' | 'smtp'> } | null;
  schemaVersion: number;
  updateState: UpdateCenterUpdateState;
  currentVersion: string | null;
  previousVersion: string | null;
  installedVersions: string[];
  restartPending: boolean;
  taskId: string | null;
  lastError: string | null;
  updatedAt: string | null;
  lastCheckedAt: string | null;
  lastCheckError: string | null;
  lastResolvedSource: UpdateCenterVersionSource | null;
  lastResolvedDisplayVersion: string | null;
  lastResolvedCandidateKey: string | null;
  lastNotifiedCandidateKey: string | null;
  lastNotifiedAt: string | null;
  statusSnapshot: UpdateCenterStatusSnapshot | null;
};

function envBoolean(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  const normalized = value.trim().toLowerCase();
  if (!normalized) return fallback;
  return normalized === '1' || normalized === 'true' || normalized === 'yes' || normalized === 'on';
}

function configuredDataDir(): string {
  return (process.env.DATA_DIR || config.dataDir || './data').trim() || './data';
}

/** Resolve the runtime root without creating it. */
export function resolveUpdateCenterRuntimeDir(input?: string | { runtimeDir?: string }): string {
  const requested = typeof input === 'string' ? input : input?.runtimeDir;
  const configured = (requested ?? process.env.UPDATE_CENTER_RUNTIME_DIR ?? config.updateCenterRuntimeDir ?? '').trim();
  const raw = configured || join(configuredDataDir(), 'runtime');
  return isAbsolute(raw) ? resolve(raw) : resolve(process.cwd(), raw);
}

export const getUpdateCenterRuntimeDir = resolveUpdateCenterRuntimeDir;

/**
 * Compose opts into persistence through the env flag.  A marker file is also
 * accepted for operators that cannot alter the process environment.
 */
export function isUpdateCenterRuntimePersistent(runtimeDir = resolveUpdateCenterRuntimeDir()): boolean {
  const envValue = process.env.UPDATE_CENTER_RUNTIME_PERSISTENT;
  const configuredValue = envValue === undefined
    ? (config.updateCenterRuntimePersistent ? 'true' : undefined)
    : envValue;
  if (configuredValue !== undefined) return envBoolean(configuredValue, false);

  const markerPath = join(runtimeDir, UPDATE_CENTER_RUNTIME_PERSISTENT_MARKER);
  if (!existsSync(markerPath)) return false;
  try {
    const details = lstatSync(markerPath);
    if (!details.isFile() || details.isSymbolicLink()) return false;
    const marker = readFileSync(markerPath, 'utf8').trim().toLowerCase();
    return !marker || envBoolean(marker, false);
  } catch {
    return false;
  }
}

export const hasPersistentUpdateCenterRuntime = isUpdateCenterRuntimePersistent;

export function getUpdateCenterRuntimeStatePath(runtimeDir = resolveUpdateCenterRuntimeDir()): string {
  return join(runtimeDir, UPDATE_CENTER_RUNTIME_STATE_FILE);
}

export function getUpdateCenterPendingStatePath(runtimeDir = resolveUpdateCenterRuntimeDir()): string {
  return join(runtimeDir, UPDATE_CENTER_PENDING_STATE_FILE);
}

function asRecord(input: unknown): Record<string, unknown> {
  return input && typeof input === 'object' && !Array.isArray(input)
    ? input as Record<string, unknown>
    : {};
}

function nullableString(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const normalized = value.trim();
  return normalized || null;
}

function booleanValue(value: unknown, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback;
}

function stateValue(value: unknown): UpdateCenterUpdateState {
  switch (value) {
    case 'checking':
    case 'downloading':
    case 'staging':
    case 'switching':
    case 'restarting':
    case 'healthy':
    case 'failed':
    case 'rolled_back':
    case 'unsupported':
    case 'idle':
      return value;
    default:
      return 'idle';
  }
}

function normalizeVersionList(input: unknown): string[] {
  if (!Array.isArray(input)) return [];
  const seen = new Set<string>();
  const versions: string[] = [];
  for (const item of input) {
    const value = nullableString(item);
    if (!value || seen.has(value)) continue;
    seen.add(value);
    versions.push(value);
  }
  return versions;
}

function normalizeCandidate(input: unknown): UpdateCenterVersionCandidate | null {
  const record = asRecord(input);
  const source = record.source === 'github-release' ? 'github-release' : null;
  const rawVersion = nullableString(record.rawVersion);
  const normalizedVersion = nullableString(record.normalizedVersion);
  const tagName = nullableString(record.tagName);
  const version = parseReleaseVersion(normalizedVersion);
  if (!source || !rawVersion || !version || tagName !== `v${version.normalized}`) return null;
  if ((record.channel !== undefined && record.channel !== version.channel)
    || (record.prerelease !== undefined && record.prerelease !== (version.channel === 'development'))) return null;
  const assets = Array.isArray(record.assets)
    ? record.assets
      .map((asset) => {
        const value = asRecord(asset);
        const name = nullableString(value.name);
        const downloadUrl = nullableString(value.downloadUrl);
        if (!name || !downloadUrl) return null;
        return {
          name,
          downloadUrl,
          size: typeof value.size === 'number' && Number.isFinite(value.size) && value.size >= 0
            ? Math.trunc(value.size)
            : null,
          contentType: nullableString(value.contentType),
        };
      })
      .filter((asset): asset is NonNullable<typeof asset> => !!asset)
    : [];
  return {
    source,
    channel: version.channel,
    prerelease: version.channel === 'development',
    rawVersion,
    normalizedVersion: version.normalized,
    url: nullableString(record.url),
    tagName,
    digest: null,
    displayVersion: nullableString(record.displayVersion) || version.normalized,
    publishedAt: nullableString(record.publishedAt),
    assets,
  };
}

function normalizeStatusSnapshot(input: unknown): UpdateCenterStatusSnapshot | null {
  const record = asRecord(input);
  if (Object.keys(record).length === 0) return null;
  const capabilityRecord = asRecord(record.capability);
  const capability = Object.prototype.hasOwnProperty.call(record, 'capability')
    ? {
      supported: booleanValue(capabilityRecord.supported, false),
      mode: nullableString(capabilityRecord.mode) || 'unsupported',
      reason: nullableString(capabilityRecord.reason),
    }
    : undefined;
  return {
    channel: record.channel === 'development' ? 'development' : 'stable',
    githubRelease: normalizeCandidate(record.githubRelease),
    installedVersions: normalizeVersionList(record.installedVersions),
    ...(capability === undefined ? {} : { capability }),
  };
}

export function getDefaultUpdateCenterRuntimeState(): UpdateCenterRuntimeState {
  return {
    schemaVersion: UPDATE_CENTER_RUNTIME_SCHEMA_VERSION,
    updateState: 'idle',
    currentVersion: null,
    previousVersion: null,
    installedVersions: [],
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
}

function normalizePendingNotification(input: unknown): UpdateCenterRuntimeState['pendingNotification'] {
  const record = asRecord(input);
  if (typeof record.candidateKey !== 'string' || !Array.isArray(record.failedChannels)) return null;
  const channels = record.failedChannels.filter((value): value is 'webhook' | 'bark' | 'serverchan' | 'telegram' | 'smtp' =>
    ['webhook', 'bark', 'serverchan', 'telegram', 'smtp'].includes(value));
  return channels.length ? { candidateKey: record.candidateKey, failedChannels: channels } : null;
}

export function normalizeUpdateCenterRuntimeState(input: unknown): UpdateCenterRuntimeState {
  const defaults = getDefaultUpdateCenterRuntimeState();
  const record = asRecord(input);
  const source = record.lastResolvedSource === 'github-release' ? 'github-release' : null;
  return {
    schemaVersion: typeof record.schemaVersion === 'number' && Number.isFinite(record.schemaVersion)
      ? Math.max(1, Math.trunc(record.schemaVersion))
      : defaults.schemaVersion,
    ...(record.startupBlocked === true ? { startupBlocked: true } : {}),
    ...(record.pendingNotification === undefined ? {} : { pendingNotification: normalizePendingNotification(record.pendingNotification) }),
    updateState: stateValue(record.updateState),
    currentVersion: nullableString(record.currentVersion),
    previousVersion: nullableString(record.previousVersion),
    installedVersions: normalizeVersionList(record.installedVersions),
    restartPending: booleanValue(record.restartPending, defaults.restartPending),
    taskId: nullableString(record.taskId),
    lastError: nullableString(record.lastError),
    updatedAt: nullableString(record.updatedAt),
    lastCheckedAt: nullableString(record.lastCheckedAt),
    lastCheckError: nullableString(record.lastCheckError),
    lastResolvedSource: source,
    lastResolvedDisplayVersion: nullableString(record.lastResolvedDisplayVersion),
    lastResolvedCandidateKey: nullableString(record.lastResolvedCandidateKey),
    lastNotifiedCandidateKey: nullableString(record.lastNotifiedCandidateKey),
    lastNotifiedAt: nullableString(record.lastNotifiedAt),
    statusSnapshot: Object.prototype.hasOwnProperty.call(record, 'statusSnapshot')
      ? normalizeStatusSnapshot(record.statusSnapshot)
      : defaults.statusSnapshot,
  };
}

/** 只读观察使用原子快照；写入、损坏清理和读改写事务通过与 Runner 互通的异步文件锁。 */
export async function writeUpdateCenterJson(path: string, value: unknown): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  await withRuntimeFileLockAsync(dirname(path), path.endsWith('pending.json') ? 'pending' : 'state', () => writeJsonAtomicAsync(path, value));
}
export async function loadUpdateCenterRuntimeState(runtimeDir?: string): Promise<UpdateCenterRuntimeState> {
  const root = resolveUpdateCenterRuntimeDir(runtimeDir);
  return normalizeUpdateCenterRuntimeState(await readRuntimeJsonAsync(getUpdateCenterRuntimeStatePath(root)));
}
export async function saveUpdateCenterRuntimeState(input: unknown, runtimeDir?: string): Promise<UpdateCenterRuntimeState> {
  const root = resolveUpdateCenterRuntimeDir(runtimeDir);
  const next = normalizeUpdateCenterRuntimeState(input);
  await withRuntimeFileLockAsync(root, 'state', () => writeJsonAtomicAsync(getUpdateCenterRuntimeStatePath(root), next));
  return next;
}
export async function patchUpdateCenterRuntimeState(patch: Partial<UpdateCenterRuntimeState>, runtimeDir?: string): Promise<UpdateCenterRuntimeState> {
  return normalizeUpdateCenterRuntimeState(await patchRuntimeStateAsync(resolveUpdateCenterRuntimeDir(runtimeDir), patch));
}
export function normalizeUpdateCenterPendingState(input: unknown): UpdateCenterPendingState | null { return normalizePending(input); }
export async function loadUpdateCenterPendingState(runtimeDir?: string): Promise<UpdateCenterPendingState | null> {
  return readPendingAsync(resolveUpdateCenterRuntimeDir(runtimeDir));
}
export async function saveUpdateCenterPendingState(input: UpdateCenterPendingState, runtimeDir?: string): Promise<UpdateCenterPendingState> {
  return writePendingAsync(resolveUpdateCenterRuntimeDir(runtimeDir), input);
}
export async function clearUpdateCenterPendingState(runtimeDir?: string): Promise<void> {
  await removePendingAsync(resolveUpdateCenterRuntimeDir(runtimeDir));
}

function readReleaseManifestVersion(releasePath: string): string | null {
  try {
    const manifestPath = join(releasePath, 'release.json');
    const details = lstatSync(manifestPath);
    if (!details.isFile() || details.isSymbolicLink()) return null;
    const payload = JSON.parse(readFileSync(manifestPath, 'utf8')) as { version?: unknown };
    return parseReleaseVersion(nullableString(payload.version))?.normalized || null;
  } catch {
    return null;
  }
}

function linkTarget(runtimeDir: string, name: 'current' | 'previous'): string | null {
  const runtimeRoot = resolve(runtimeDir);
  const releasesRoot = join(runtimeRoot, 'releases');
  const pointerPath = join(runtimeRoot, name);
  try {
    const runtimeDetails = lstatSync(runtimeRoot);
    const releasesDetails = lstatSync(releasesRoot);
    if (!runtimeDetails.isDirectory() || runtimeDetails.isSymbolicLink()) return null;
    if (!releasesDetails.isDirectory() || releasesDetails.isSymbolicLink()) return null;

    const target = readlinkSync(pointerPath);
    if (!target || isAbsolute(target) || target.includes('\\')) return null;
    const resolvedTarget = resolve(runtimeRoot, target);
    if (!isPathInside(runtimeRoot, resolvedTarget)) return null;

    const releaseRelative = relative(releasesRoot, resolvedTarget).replaceAll('\\', '/');
    const targetVersion = parseReleaseVersion(releaseRelative)?.normalized;
    const canonicalTarget = targetVersion ? `releases/${targetVersion}` : '';
    if (!targetVersion || target !== canonicalTarget || targetVersion !== releaseRelative) return null;

    const targetDetails = lstatSync(resolvedTarget);
    if (!targetDetails.isDirectory() || targetDetails.isSymbolicLink()) return null;
    const realRuntime = realpathSync(runtimeRoot);
    const realReleases = realpathSync(releasesRoot);
    const realTarget = realpathSync(resolvedTarget);
    if (!isPathInside(realRuntime, realReleases) || !isPathInside(realReleases, realTarget)) return null;
    if (readReleaseManifestVersion(resolvedTarget) !== targetVersion) return null;
    return resolvedTarget;
  } catch {
    return null;
  }
}

export function readUpdateCenterPointer(runtimeDir: string, name: 'current' | 'previous'): string | null {
  const target = linkTarget(resolveUpdateCenterRuntimeDir(runtimeDir), name);
  return target && existsSync(target) ? target : null;
}

export async function ensureUpdateCenterRuntimeDirectories(runtimeDir?: string): Promise<string> {
  const root = resolveUpdateCenterRuntimeDir(runtimeDir);
  await mkdir(root, { recursive: true });
  const rootDetails = await lstat(root);
  if (!rootDetails.isDirectory() || rootDetails.isSymbolicLink()) {
    throw new Error('update center runtime root must be a real directory');
  }
  for (const name of ['releases', 'staging'] as const) {
    const child = join(root, name);
    try {
      const details = await lstat(child);
      if (!details.isDirectory() || details.isSymbolicLink()) {
        throw new Error(`update center runtime ${name} directory must not be a symbolic link`);
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') throw error;
      await mkdir(child, { recursive: false });
    }
  }
  return root;
}

export function isPathInside(parent: string, child: string): boolean {
  const relativePath = relative(resolve(parent), resolve(child));
  return relativePath === '' || (!relativePath.startsWith('..' + requirePathSeparator()) && relativePath !== '..' && !isAbsolute(relativePath));
}

function requirePathSeparator(): string {
  return process.platform === 'win32' ? '\\' : '/';
}

/** 状态展示不创建锁文件，也不清理损坏记录。 */
export async function observeUpdateCenterPendingState(runtimeDir?: string): Promise<UpdateCenterPendingState | null> {
  return normalizePending(await readRuntimeJsonAsync(getUpdateCenterPendingStatePath(resolveUpdateCenterRuntimeDir(runtimeDir))));
}
