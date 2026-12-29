import { asNullableString, asRecordOrEmpty } from '../shared/values.js';
import { summarizeError } from '../shared/errors.js';
import { acquireRuntimeUpdateLockAsync } from '../../../scripts/runtime/runtime-state-async.mjs';
import { createHash, randomUUID } from 'node:crypto';
import { access, copyFile, lstat, mkdir, open, readdir, readFile, rename, rm, symlink, unlink, writeFile } from 'node:fs/promises';
import { constants as fsConstants, createReadStream, existsSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, isAbsolute, join, posix, relative, resolve } from 'node:path';
import { fetch, type RequestInit as UndiciRequestInit } from 'undici';
import { extract as tarExtract, list as tarList } from 'tar';
import {
  normalizeDatabaseCompatibility, compareReleaseVersions, parseReleaseVersion, isUpdateTaskId,
  RELEASE_NODE_MAJOR, type DatabaseCompatibility, type ReleaseChannel,
} from '../../../scripts/runtime/update-contract.mjs';
import { updateCenterDatabaseBlockReason } from './updateCenterDatabaseCompatibility.js';
import { ReleaseSignatureVerificationError, RELEASE_CHECKSUM_SIGNATURE_ASSET, verifyOfficialReleaseChecksums } from './updateCenterReleaseSignature.js';

import {
  buildServerReleaseAssetName,
  fetchGitHubRelease,
  fetchLatestGitHubRelease,
  findChecksumsAsset,
  findServerReleaseAsset,
  getCurrentUpdateCenterArchitecture,
  type UpdateCenterReleaseAsset,
  type UpdateCenterVersionCandidate,
} from './updateCenterVersionService.js';
import {
  clearUpdateCenterPendingState,
  ensureUpdateCenterRuntimeDirectories,
  isPathInside,
  isUpdateCenterRuntimePersistent,
  loadUpdateCenterPendingState,
  observeUpdateCenterPendingState,
  loadUpdateCenterRuntimeState,
  patchUpdateCenterRuntimeState,
  readUpdateCenterPointer,
  resolveUpdateCenterRuntimeDir,
  saveUpdateCenterPendingState,
  type UpdateCenterPendingPhase,
  type UpdateCenterPendingState,
  type UpdateCenterRuntimeState,
} from './updateCenterRuntimeStateService.js';

export const UPDATE_CENTER_MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024;
export const UPDATE_CENTER_MAX_EXTRACTED_BYTES = 2 * 1024 * 1024 * 1024;
export const UPDATE_CENTER_MAX_ARCHIVE_ENTRIES = 100_000;
export const UPDATE_CENTER_MAX_REDIRECTS = 5;
export const UPDATE_CENTER_REQUIRED_NODE_MAJOR = RELEASE_NODE_MAJOR;
export const UPDATE_CENTER_RELEASE_HOSTS = Object.freeze([
  'github.com',
  'api.github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
  'github-releases.githubusercontent.com',
]);

const RELEASE_HOST_SET = new Set(UPDATE_CENTER_RELEASE_HOSTS);
const MANIFEST_FILE = 'release.json';
const ALLOWED_TAR_METADATA_TYPES = new Set([
  'GlobalExtendedHeader',
  'ExtendedHeader',
  'NextFileHasLongPath',
  'NextFileHasLongLinkpath',
  'OldExtendedHeader',
]);
const requireFromBundle = createRequire(import.meta.url);

export type UpdateCenterRuntimeCapability = {
  supported: boolean;
  mode: 'local-bundle' | 'unsupported';
  reason: string | null;
  runtimeDir: string;
  architecture: 'amd64' | 'arm64' | null;
  platform: NodeJS.Platform;
  nodeMajor: number;
  persistent: boolean;
  writable: boolean;
  currentVersion: string | null;
};

export type UpdateCenterReleaseManifest = {
  schemaVersion: number;
  version: string;
  channel: ReleaseChannel;
  databaseCompatibility?: DatabaseCompatibility | null;
  platform: 'linux';
  arch: 'amd64' | 'arm64';
  nodeMajor: number;
  entrypoint: string;
  migrationEntrypoint: string | null;
  artifactName: string | null;
  artifactSha256: string | null;
  gitSha: string | null;
};

export type UpdateCenterInstalledVersion = {
  version: string;
  path: string;
  manifest: UpdateCenterReleaseManifest;
  current: boolean;
  previous: boolean;
  switchBlockedReason?: string | null;
};

export type UpdateCenterDownloadProgress = {
  downloadedBytes: number;
  totalBytes: number | null;
};

export type UpdateCenterInstallInput = {
  targetVersion?: string;
  channel?: ReleaseChannel;
  version?: string;
  candidate?: UpdateCenterVersionCandidate | null;
  asset?: UpdateCenterReleaseAsset | null;
  checksumAsset?: UpdateCenterReleaseAsset | null;
  expectedSha256?: string | null;
  archivePath?: string;
  runtimeDir?: string;
  taskId?: string;
  signal?: AbortSignal;
  architecture?: 'amd64' | 'arm64';
  platform?: NodeJS.Platform;
  enforcePersistent?: boolean;
  validateNativeModules?: boolean;
  onProgress?: (progress: UpdateCenterDownloadProgress) => void;
};

export type UpdateCenterInstallResult = {
  success: true;
  taskId: string;
  targetVersion: string;
  previousVersion: string | null;
  releasePath: string;
  archiveSha256: string;
  restartRequired: true;
  state: UpdateCenterRuntimeState;
};

export type UpdateCenterRollbackInput = {
  targetVersion?: string;
  runtimeDir?: string;
  taskId?: string;
  platform?: NodeJS.Platform;
  architecture?: 'amd64' | 'arm64';
  enforcePersistent?: boolean;
  validateNativeModules?: boolean;
};

export type UpdateCenterRollbackResult = {
  success: true;
  taskId: string;
  targetVersion: string;
  previousVersion: string | null;
  restartRequired: true;
  state: UpdateCenterRuntimeState;
};

export class UpdateCenterLocalUpdateError extends Error {
  readonly code: string;
  readonly cause?: unknown;

  constructor(code: string, message: string, cause?: unknown) {
    super(message);
    this.name = 'UpdateCenterLocalUpdateError';
    this.code = code;
    this.cause = cause;
  }
}

export class UpdateCenterUpdateInProgressError extends UpdateCenterLocalUpdateError {
  readonly lockOwner: Record<string, unknown> | null;

  constructor(lockOwner: Record<string, unknown> | null) {
    super('UPDATE_IN_PROGRESS', '已有更新任务正在执行，请稍后再试');
    this.name = 'UpdateCenterUpdateInProgressError';
    this.lockOwner = lockOwner;
  }
}

function normalizeSha256(value: unknown): string | null {
  const normalized = asNullableString(value)?.toLowerCase() || '';
  return /^[a-f0-9]{64}$/.test(normalized) ? normalized : null;
}

function normalizeTaskId(value: unknown): string {
  const normalized = asNullableString(value) || randomUUID();
  if (!isUpdateTaskId(normalized)) {
    throw new UpdateCenterLocalUpdateError('INVALID_TASK_ID', '更新任务 ID 无效');
  }
  return normalized;
}

function nodeMajor(value = process.versions.node): number {
  const parsed = Number.parseInt(value.split('.')[0], 10);
  return Number.isFinite(parsed) ? parsed : 0;
}

function nodeBlockReason(required: number, running = nodeMajor()): string | null {
  return required === running ? null
    : `这个版本需要 Node.js ${required}，当前是 Node.js ${running}。请拉取对应的 Docker 镜像，用原来的 data 和 runtime 目录重建容器`;
}

function isRedirect(status: number): boolean {
  return status >= 300 && status < 400;
}

export function isAllowedUpdateCenterHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/\.$/, '');
  return RELEASE_HOST_SET.has(normalized);
}

export function validateUpdateCenterDownloadUrl(input: string | URL): URL {
  let url: URL;
  try {
    url = input instanceof URL ? new URL(input.href) : new URL(input);
  } catch (error) {
    throw new UpdateCenterLocalUpdateError('INVALID_DOWNLOAD_URL', '发布包下载地址无效', error);
  }
  if (url.protocol !== 'https:') {
    throw new UpdateCenterLocalUpdateError('INSECURE_DOWNLOAD_URL', '发布包下载地址必须使用 HTTPS');
  }
  if (url.username || url.password || url.port) {
    throw new UpdateCenterLocalUpdateError('INVALID_DOWNLOAD_URL', '发布包下载地址不能包含认证信息或自定义端口');
  }
  if (!isAllowedUpdateCenterHost(url.hostname)) {
    throw new UpdateCenterLocalUpdateError('UNTRUSTED_DOWNLOAD_HOST', `发布包下载域名不在允许列表中：${url.hostname}`);
  }
  return url;
}

export async function acquireUpdateCenterLock(runtimeDir: string, taskId: string): Promise<() => Promise<void>> {
  try {
    const release = await acquireRuntimeUpdateLockAsync(resolveUpdateCenterRuntimeDir(runtimeDir), taskId);
    return async () => release();
  } catch (error) {
    const failure = error as { code?: string; owner?: Record<string, unknown> };
    if (failure.code === 'UPDATE_IN_PROGRESS') throw new UpdateCenterUpdateInProgressError(failure.owner || null);
    throw new UpdateCenterLocalUpdateError('LOCK_FAILED', '无法初始化更新锁，请检查 runtime 目录权限', error);
  }
}

export async function withUpdateCenterLock<T>(
  runtimeDir: string,
  taskId: string,
  callback: () => Promise<T>,
): Promise<T> {
  const release = await acquireUpdateCenterLock(runtimeDir, taskId);
  try {
    return await callback();
  } finally {
    await release();
  }
}

async function assertWritableDirectory(root: string): Promise<boolean> {
  try {
    await mkdir(root, { recursive: true });
    await access(root, fsConstants.W_OK | fsConstants.X_OK);
    const probe = join(root, `.write-probe-${process.pid}-${Math.random().toString(16).slice(2)}`);
    await writeFile(probe, '', { mode: 0o600 });
    await unlink(probe);
    return true;
  } catch {
    return false;
  }
}

async function isSafeRuntimeLayout(root: string): Promise<boolean> {
  const paths = [root, join(root, 'releases'), join(root, 'staging')];
  for (const path of paths) {
    try {
      const details = await lstat(path);
      if (!details.isDirectory() || details.isSymbolicLink()) return false;
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') return false;
    }
  }
  for (const pointer of ['current', 'previous'] as const) {
    const pointerPath = join(root, pointer);
    try {
      const details = await lstat(pointerPath);
      if (!details.isSymbolicLink() || !readUpdateCenterPointer(root, pointer)) return false;
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') return false;
    }
  }
  return true;
}

function pointerVersion(root: string, pointer: 'current' | 'previous'): string | null {
  const target = readUpdateCenterPointer(root, pointer);
  if (!target) return null;
  const releasesRoot = resolve(root, 'releases');
  if (!isPathInside(releasesRoot, target)) return null;
  const relativeTarget = relative(releasesRoot, target).replaceAll('\\', '/');
  return parseReleaseVersion(relativeTarget)?.normalized || null;
}

export async function getUpdateCenterRuntimeCapability(input?: {
  runtimeDir?: string;
  platform?: NodeJS.Platform;
  architecture?: string;
  persistent?: boolean;
}): Promise<UpdateCenterRuntimeCapability> {
  const runtimeDir = resolveUpdateCenterRuntimeDir(input?.runtimeDir);
  const platform = input?.platform || process.platform;
  const architecture = getCurrentUpdateCenterArchitecture(input?.architecture || process.arch);
  const persistent = input?.persistent ?? isUpdateCenterRuntimePersistent(runtimeDir);
  const safeLayout = await isSafeRuntimeLayout(runtimeDir);
  const writable = safeLayout && await assertWritableDirectory(runtimeDir);
  const runningNodeMajor = nodeMajor();
  let reason: string | null = null;
  if (platform !== 'linux') reason = '应用内升级只支持 Linux 上的服务器部署';
  else if (!architecture) reason = '应用内升级只支持 amd64 和 arm64 架构';
  else if (!persistent) reason = 'runtime 目录没有声明为持久化。请挂载这个目录，并设置 UPDATE_CENTER_RUNTIME_PERSISTENT=true';
  else if (!safeLayout) reason = 'runtime 目录里的文件或链接不符合要求';
  else if (!writable) reason = 'runtime 目录不可写，请检查目录权限';
  else if (runningNodeMajor !== UPDATE_CENTER_REQUIRED_NODE_MAJOR) reason = `应用内升级需要 Node.js ${UPDATE_CENTER_REQUIRED_NODE_MAJOR}，请拉取新的 Docker 镜像并重建容器`;
  return {
    supported: !reason,
    mode: reason ? 'unsupported' : 'local-bundle',
    reason,
    runtimeDir,
    architecture,
    platform,
    nodeMajor: runningNodeMajor,
    persistent,
    writable,
    currentVersion: (() => {
      const value = pointerVersion(runtimeDir, 'current');
      return parseReleaseVersion(value)?.normalized || value;
    })(),
  };
}

async function assertRuntimeReady(input: {
  runtimeDir: string;
  platform?: NodeJS.Platform;
  architecture?: 'amd64' | 'arm64';
  enforcePersistent?: boolean;
}): Promise<{ root: string; architecture: 'amd64' | 'arm64'; nodeMajor: number }> {
  const root = resolveUpdateCenterRuntimeDir(input.runtimeDir);
  const capability = await getUpdateCenterRuntimeCapability({
    runtimeDir: root,
    platform: input.platform,
    architecture: input.architecture,
  });
  if (capability.platform !== 'linux') {
    throw new UpdateCenterLocalUpdateError('UNSUPPORTED_PLATFORM', capability.reason || '当前操作系统不支持应用内升级');
  }
  if (!capability.architecture) {
    throw new UpdateCenterLocalUpdateError('UNSUPPORTED_ARCHITECTURE', capability.reason || '当前系统架构不支持应用内升级');
  }
  if (input.enforcePersistent !== false && !capability.persistent) {
    throw new UpdateCenterLocalUpdateError('RUNTIME_NOT_PERSISTENT', capability.reason || 'runtime 目录未配置为持久化存储');
  }
  if (!await isSafeRuntimeLayout(root)) {
    throw new UpdateCenterLocalUpdateError('RUNTIME_PATH_UNSAFE', 'runtime 目录里的文件或链接不符合要求');
  }
  if (!capability.writable) {
    throw new UpdateCenterLocalUpdateError('RUNTIME_NOT_WRITABLE', capability.reason || 'runtime 目录不可写，请检查目录权限');
  }
  if (input.enforcePersistent !== false && capability.persistent && capability.nodeMajor !== UPDATE_CENTER_REQUIRED_NODE_MAJOR) {
    throw new UpdateCenterLocalUpdateError(
      'NODE_VERSION_MISMATCH',
      capability.reason || `应用内升级需要 Node.js ${UPDATE_CENTER_REQUIRED_NODE_MAJOR}`,
    );
  }
  await ensureUpdateCenterRuntimeDirectories(root);
  return { root, architecture: capability.architecture, nodeMajor: capability.nodeMajor };
}

function safeArchivePath(entryPath: string): boolean {
  if (!entryPath || entryPath.includes('\0') || entryPath.includes('\\')) return false;
  const withoutLeadingDot = entryPath.replace(/^\.\/+/, '');
  if (!withoutLeadingDot) return true;
  if (withoutLeadingDot.startsWith('/') || /^[a-zA-Z]:[\\/]/.test(withoutLeadingDot)) return false;
  const normalized = posix.normalize(withoutLeadingDot);
  if (normalized === '.' || normalized.startsWith('../') || normalized.includes('/../') || normalized === '..') return false;
  return normalized === withoutLeadingDot;
}

function validateTarEntry(entry: { path: string; type: string; size?: number }): void {
  if (!safeArchivePath(entry.path)) {
    throw new UpdateCenterLocalUpdateError('UNSAFE_ARCHIVE', `压缩包包含不安全路径：${entry.path}`);
  }
  if (!ALLOWED_TAR_METADATA_TYPES.has(entry.type) && entry.type !== 'File' && entry.type !== 'Directory') {
    throw new UpdateCenterLocalUpdateError('UNSAFE_ARCHIVE', `压缩包包含不支持的条目类型：${entry.type}`);
  }
  if (entry.type === 'File' && (typeof entry.size !== 'number' || !Number.isFinite(entry.size) || entry.size < 0)) {
    throw new UpdateCenterLocalUpdateError('ARCHIVE_INVALID', '压缩包中存在大小异常的文件');
  }
  if (typeof entry.size === 'number' && entry.size > UPDATE_CENTER_MAX_EXTRACTED_BYTES) {
    throw new UpdateCenterLocalUpdateError('ARCHIVE_TOO_LARGE', '压缩包中存在超出大小限制的条目');
  }
}

export async function extractUpdateCenterArchive(archivePath: string, destination: string): Promise<void> {
  let entryCount = 0;
  let extractedBytes = 0;
  let preflightError: UpdateCenterLocalUpdateError | null = null;
  try {
    await tarList({
      file: archivePath,
      strict: true,
      maxDecompressionRatio: 100,
      onentry: (entry) => {
        entryCount += 1;
        if (entryCount > UPDATE_CENTER_MAX_ARCHIVE_ENTRIES) {
          preflightError ||= new UpdateCenterLocalUpdateError('ARCHIVE_TOO_LARGE', '压缩包内文件数量超过上限');
          return;
        }
        try {
          validateTarEntry(entry);
        } catch (error) {
          if (error instanceof UpdateCenterLocalUpdateError) preflightError ||= error;
          else preflightError ||= new UpdateCenterLocalUpdateError('UNSAFE_ARCHIVE', summarizeError(error, '更新失败'), error);
          return;
        }
        if (entry.type === 'File') extractedBytes += entry.size;
        if (extractedBytes > UPDATE_CENTER_MAX_EXTRACTED_BYTES) {
          preflightError ||= new UpdateCenterLocalUpdateError('ARCHIVE_TOO_LARGE', '压缩包解压后体积超过上限');
        }
      },
    });
    if (preflightError) throw preflightError;
    await mkdir(destination, { recursive: true });
    const destinationDetails = await lstat(destination);
    if (!destinationDetails.isDirectory() || destinationDetails.isSymbolicLink()) {
      throw new UpdateCenterLocalUpdateError('UNSAFE_ARCHIVE', '暂存目标路径必须是真实目录');
    }
    let extractionFilterError: UpdateCenterLocalUpdateError | null = null;
    await tarExtract({
      file: archivePath,
      cwd: destination,
      strict: true,
      preservePaths: false,
      preserveOwner: false,
      unlink: true,
      maxDepth: 64,
      maxDecompressionRatio: 100,
      filter: (entryPath, entry) => {
        const entryType = 'type' in entry ? entry.type : 'File';
        const entrySize = 'size' in entry && typeof entry.size === 'number' ? entry.size : 0;
        try {
          validateTarEntry({ path: entryPath, type: entryType, size: entrySize });
        } catch (error) {
          if (error instanceof UpdateCenterLocalUpdateError) extractionFilterError ||= error;
          else extractionFilterError ||= new UpdateCenterLocalUpdateError('UNSAFE_ARCHIVE', summarizeError(error, '更新失败'), error);
          return false;
        }
        const resolvedEntry = resolve(destination, entryPath);
        if (!isPathInside(destination, resolvedEntry)) {
          extractionFilterError ||= new UpdateCenterLocalUpdateError('UNSAFE_ARCHIVE', `压缩包条目越界到暂存目录之外：${entryPath}`);
          return false;
        }
        return true;
      },
    });
    if (extractionFilterError) throw extractionFilterError;
  } catch (error) {
    await rm(destination, { recursive: true, force: true }).catch(() => undefined);
    if (error instanceof UpdateCenterLocalUpdateError) throw error;
    throw new UpdateCenterLocalUpdateError('ARCHIVE_INVALID', `无法解压发布包：${summarizeError(error, '更新失败')}`, error);
  }
}

function normalizeManifest(input: unknown): UpdateCenterReleaseManifest | null {
  const record = asRecordOrEmpty(input);
  const version = asNullableString(record.version);
  const entrypoint = asNullableString(record.entrypoint);
  const migrationEntrypoint = asNullableString(record.migrationEntrypoint);
  const arch = record.arch === 'amd64' || record.arch === 'arm64' ? record.arch : null;
  const channel = record.channel === 'stable' || record.channel === 'development' ? record.channel : null;
  const platform = record.platform === 'linux' ? 'linux' : null;
  const parsedNodeMajor = typeof record.nodeMajor === 'number' && Number.isSafeInteger(record.nodeMajor)
    ? record.nodeMajor
    : null;
  const schemaVersion = typeof record.schemaVersion === 'number' && Number.isSafeInteger(record.schemaVersion)
    ? record.schemaVersion
    : null;
  const artifactShaInput = asNullableString(record.artifactSha256);
  const parsedVersion = version ? parseReleaseVersion(version) : null;
  if (!parsedVersion || !entrypoint || !migrationEntrypoint || !arch || !channel || !platform || parsedNodeMajor === null || parsedNodeMajor <= 0 || schemaVersion !== 1) return null;
  if (parsedVersion.channel !== channel) return null;
  const databaseCompatibility = normalizeDatabaseCompatibility(record.databaseCompatibility);
  if (record.databaseCompatibility != null && !databaseCompatibility) return null;
  if (channel === 'development' && !databaseCompatibility) return null;
  if (artifactShaInput && !normalizeSha256(artifactShaInput)) return null;
  const rawArtifactSha256 = record.artifactSha256;
  if (rawArtifactSha256 !== undefined && rawArtifactSha256 !== null && normalizeSha256(rawArtifactSha256) === null) {
    return null;
  }
  return {
    schemaVersion,
    version: parsedVersion.normalized,
    channel,
    databaseCompatibility,
    platform,
    arch,
    nodeMajor: parsedNodeMajor,
    entrypoint,
    migrationEntrypoint,
    artifactName: asNullableString(record.artifactName),
    artifactSha256: normalizeSha256(rawArtifactSha256),
    gitSha: asNullableString(record.gitSha),
  };
}

function assertRelativeBundlePath(value: string, label: string): string {
  if (!safeArchivePath(value) || value.startsWith('./')) {
    throw new UpdateCenterLocalUpdateError('INVALID_MANIFEST', `清单字段 ${label} 必须是安全的相对路径`);
  }
  return posix.normalize(value);
}

async function assertRegularFile(bundleRoot: string, relativePath: string, label: string): Promise<void> {
  const target = resolve(bundleRoot, relativePath);
  if (!isPathInside(bundleRoot, target)) {
    throw new UpdateCenterLocalUpdateError('INVALID_MANIFEST', `清单字段 ${label} 超出发布包目录范围`);
  }
  try {
    const details = await lstat(target);
    if (!details.isFile()) throw new Error('目标不是普通文件');
  } catch (error) {
    throw new UpdateCenterLocalUpdateError('INVALID_MANIFEST', `清单字段 ${label} 指向的文件不存在`, error);
  }
}

async function validateNoSymlinks(root: string, current = root): Promise<void> {
  const entries = await readdir(current, { withFileTypes: true });
  for (const entry of entries) {
    const target = join(current, entry.name);
    if (entry.isSymbolicLink()) {
      throw new UpdateCenterLocalUpdateError('UNSAFE_ARCHIVE', `发布包包含不允许的符号链接：${relative(root, target)}`);
    }
    if (entry.isDirectory()) await validateNoSymlinks(root, target);
  }
}

async function findNativeModules(root: string, current = root, result: string[] = []): Promise<string[]> {
  const entries = await readdir(current, { withFileTypes: true });
  for (const entry of entries) {
    const target = join(current, entry.name);
    if (entry.isDirectory()) await findNativeModules(root, target, result);
    else if (entry.isFile() && entry.name.endsWith('.node')) result.push(target);
  }
  return result;
}

async function updateBundlePayloadHash(root: string, current: string, hash: ReturnType<typeof createHash>): Promise<void> {
  const entries = (await readdir(current, { withFileTypes: true }))
    .filter((entry) => entry.name !== MANIFEST_FILE || current !== root)
    .sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
  for (const entry of entries) {
    const target = join(current, entry.name);
    const relativePath = relative(root, target).replaceAll('\\', '/');
    if (entry.isSymbolicLink()) {
      throw new UpdateCenterLocalUpdateError('UNSAFE_ARCHIVE', `发布包包含不允许的符号链接：${relativePath}`);
    }
    if (entry.isDirectory()) {
      await updateBundlePayloadHash(root, target, hash);
      continue;
    }
    if (!entry.isFile()) continue;
    hash.update(relativePath);
    hash.update('\0');
    hash.update(await readFile(target));
    hash.update('\0');
  }
}

async function hashBundlePayload(root: string): Promise<string> {
  const hash = createHash('sha256');
  await updateBundlePayloadHash(root, root, hash);
  return hash.digest('hex');
}

async function validateNativeAddons(root: string): Promise<void> {
  for (const modulePath of await findNativeModules(root)) {
    try {
      requireFromBundle(modulePath);
    } catch (error) {
      throw new UpdateCenterLocalUpdateError(
        'NATIVE_MODULE_INVALID',
        `无法加载原生扩展模块：${relative(root, modulePath)}`,
        error,
      );
    }
  }
}

export async function validateUpdateCenterBundle(input: {
  bundleDir: string;
  targetVersion?: string;
  architecture?: 'amd64' | 'arm64';
  expectedNodeMajor?: number;
  artifactName?: string | null;
  validateNativeModules?: boolean;
}): Promise<UpdateCenterReleaseManifest> {
  const bundleDir = resolve(input.bundleDir);
  try {
    const bundleDetails = await lstat(bundleDir);
    if (!bundleDetails.isDirectory() || bundleDetails.isSymbolicLink()) {
      throw new UpdateCenterLocalUpdateError('UNSAFE_ARCHIVE', '发布包根目录必须是真实目录');
    }
  } catch (error) {
    if (error instanceof UpdateCenterLocalUpdateError) throw error;
    throw new UpdateCenterLocalUpdateError('INVALID_MANIFEST', '缺少发布包目录', error);
  }
  let manifestPayload: unknown;
  try {
    const manifestPath = join(bundleDir, MANIFEST_FILE);
    const manifestDetails = await lstat(manifestPath);
    if (!manifestDetails.isFile() || manifestDetails.isSymbolicLink()) {
      throw new UpdateCenterLocalUpdateError('UNSAFE_ARCHIVE', 'release.json 必须是普通文件');
    }
    manifestPayload = JSON.parse(await readFile(manifestPath, 'utf8')) as unknown;
  } catch (error) {
    if (error instanceof UpdateCenterLocalUpdateError) throw error;
    throw new UpdateCenterLocalUpdateError('INVALID_MANIFEST', 'release.json 缺失或格式无效', error);
  }
  const manifest = normalizeManifest(manifestPayload);
  if (!manifest) throw new UpdateCenterLocalUpdateError('INVALID_MANIFEST', 'release.json 不符合发布清单格式要求');
  const parsedVersion = parseReleaseVersion(manifest.version);
  if (!parsedVersion) throw new UpdateCenterLocalUpdateError('INVALID_MANIFEST', '发布版本号不是有效的发布版 SemVer');
  if (input.targetVersion) {
    const target = parseReleaseVersion(input.targetVersion);
    if (!target || target.normalized !== parsedVersion.normalized) {
      throw new UpdateCenterLocalUpdateError('VERSION_MISMATCH', '发布清单版本与目标版本不一致');
    }
  }
  if (input.architecture && manifest.arch !== input.architecture) {
    throw new UpdateCenterLocalUpdateError('ARCHITECTURE_MISMATCH', `发布包架构为 ${manifest.arch}，与当前架构 ${input.architecture} 不匹配`);
  }
  const nodeBlock = nodeBlockReason(manifest.nodeMajor, input.expectedNodeMajor);
  if (nodeBlock) throw new UpdateCenterLocalUpdateError('NODE_VERSION_MISMATCH', nodeBlock);
  if (input.artifactName && manifest.artifactName !== input.artifactName) {
    throw new UpdateCenterLocalUpdateError('ARTIFACT_MISMATCH', '发布清单中的安装包名称与下载文件不一致');
  }
  if (input.artifactName && (!manifest.artifactName || !manifest.artifactSha256)) {
    throw new UpdateCenterLocalUpdateError('INVALID_MANIFEST', '已下载的发布清单缺少安装包校验元数据');
  }
  const entrypoint = assertRelativeBundlePath(manifest.entrypoint, 'entrypoint');
  await assertRegularFile(bundleDir, entrypoint, 'entrypoint');
  if (manifest.migrationEntrypoint) {
    await assertRegularFile(bundleDir, assertRelativeBundlePath(manifest.migrationEntrypoint, 'migrationEntrypoint'), 'migrationEntrypoint');
  }
  await validateNoSymlinks(bundleDir);
  if (manifest.artifactSha256 && manifest.artifactSha256 !== await hashBundlePayload(bundleDir)) {
    throw new UpdateCenterLocalUpdateError('CHECKSUM_MISMATCH', '发布清单内容校验和与实际文件不一致');
  }
  if (input.validateNativeModules !== false) await validateNativeAddons(bundleDir);
  return manifest;
}

async function fetchWithRedirects(
  initialUrl: string,
  init: UndiciRequestInit,
  fetchImpl: typeof fetch,
): Promise<Awaited<ReturnType<typeof fetch>>> {
  let url = validateUpdateCenterDownloadUrl(initialUrl);
  for (let redirectCount = 0; redirectCount <= UPDATE_CENTER_MAX_REDIRECTS; redirectCount += 1) {
    const response = await fetchImpl(url.href, { ...init, redirect: 'manual' });
    if (!isRedirect(response.status)) return response;
    const location = response.headers.get('location');
    await response.body?.cancel().catch(() => undefined);
    if (!location) throw new UpdateCenterLocalUpdateError('DOWNLOAD_REDIRECT', '发布服务器返回了缺少目标地址的重定向');
    if (redirectCount === UPDATE_CENTER_MAX_REDIRECTS) {
      throw new UpdateCenterLocalUpdateError('DOWNLOAD_REDIRECT', '发布包下载重定向次数超过上限');
    }
    url = validateUpdateCenterDownloadUrl(new URL(location, url));
  }
  throw new UpdateCenterLocalUpdateError('DOWNLOAD_REDIRECT', '发布包下载重定向失败');
}

async function streamResponseToFile(
  response: Awaited<ReturnType<typeof fetch>>,
  destination: string,
  expectedSha256: string | null,
  signal: AbortSignal | undefined,
  onProgress: ((progress: UpdateCenterDownloadProgress) => void) | undefined,
  maxBytes = UPDATE_CENTER_MAX_DOWNLOAD_BYTES,
): Promise<{ sha256: string; size: number }> {
  let output: Awaited<ReturnType<typeof open>> | undefined;
  const createReader = () => response.body!.getReader();
  let reader: ReturnType<typeof createReader> | undefined;
  let created = false;
  try {
    if (!response.ok) throw new UpdateCenterLocalUpdateError('DOWNLOAD_FAILED', `发布包下载失败（HTTP ${response.status}）`);
    const declaredLength = Number.parseInt(response.headers.get('content-length') || '', 10);
    const totalBytes = Number.isFinite(declaredLength) && declaredLength >= 0 ? declaredLength : null;
    if (totalBytes !== null && totalBytes > maxBytes) throw new UpdateCenterLocalUpdateError('DOWNLOAD_TOO_LARGE', `发布包大小超过 ${maxBytes} 字节上限`);
    if (!response.body) throw new UpdateCenterLocalUpdateError('DOWNLOAD_FAILED', '发布包下载响应缺少正文内容');
    await mkdir(dirname(destination), { recursive: true });
    try { output = await open(destination, 'wx', 0o600); created = true; } catch (error) {
      throw new UpdateCenterLocalUpdateError('DOWNLOAD_WRITE_FAILED', '无法创建发布包暂存文件，请检查目录权限', error);
    }
    const hash = createHash('sha256');
    let downloadedBytes = 0;
    reader = response.body.getReader();
    while (true) {
      if (signal?.aborted) throw new UpdateCenterLocalUpdateError('DOWNLOAD_ABORTED', '发布包下载已取消');
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = Buffer.from(value);
      if (downloadedBytes + chunk.byteLength > maxBytes) throw new UpdateCenterLocalUpdateError('DOWNLOAD_TOO_LARGE', `发布包大小超过 ${maxBytes} 字节上限`);
      for (let offset = 0; offset < chunk.byteLength;) {
        const { bytesWritten } = await output.write(chunk, offset, chunk.byteLength - offset);
        if (bytesWritten <= 0) throw new Error('下载写入未产生进度');
        offset += bytesWritten;
      }
      downloadedBytes += chunk.byteLength;
      hash.update(chunk);
      onProgress?.({ downloadedBytes, totalBytes });
    }
    await output.sync();
    await output.close();
    output = undefined;
    const sha256 = hash.digest('hex');
    if (expectedSha256 && sha256 !== expectedSha256) throw new UpdateCenterLocalUpdateError('CHECKSUM_MISMATCH', '发布包校验和与 checksums.txt 不一致');
    return { sha256, size: downloadedBytes };
  } catch (error) {
    if (reader) await reader.cancel(undefined).catch(() => undefined);
    else await response.body?.cancel().catch(() => undefined);
    await output?.close().catch(() => undefined);
    if (created) await unlink(destination).catch(() => undefined);
    throw error;
  } finally {
    reader?.releaseLock();
  }
}

export async function downloadUpdateCenterAsset(input: {
  url: string;
  destination: string;
  expectedSha256?: string | null;
  signal?: AbortSignal;
  onProgress?: (progress: UpdateCenterDownloadProgress) => void;
  fetchImpl?: typeof fetch;
  maxBytes?: number;
}): Promise<{ sha256: string; size: number }> {
  const expectedSha256 = input.expectedSha256 ? normalizeSha256(input.expectedSha256) : null;
  if (input.expectedSha256 && !expectedSha256) {
    throw new UpdateCenterLocalUpdateError('INVALID_CHECKSUM', '预期校验和必须是 64 位 SHA-256 十六进制字符串');
  }
  try {
    const response = await fetchWithRedirects(
      input.url,
      {
        headers: {
          accept: 'application/octet-stream',
          'user-agent': 'metapi-update-center/2.0',
        },
        signal: input.signal,
      },
      input.fetchImpl || fetch,
    );
    return await streamResponseToFile(response, input.destination, expectedSha256, input.signal, input.onProgress, input.maxBytes);
  } catch (error) {
    if (input.signal?.aborted || (error instanceof Error && error.name === 'AbortError')) {
      throw new UpdateCenterLocalUpdateError('DOWNLOAD_ABORTED', '发布包下载已取消', error);
    }
    if (error instanceof UpdateCenterLocalUpdateError) throw error;
    throw new UpdateCenterLocalUpdateError('DOWNLOAD_FAILED', summarizeError(error, '更新失败'), error);
  }
}

function parseChecksums(text: string, assetName: string): string | null {
  let checksum: string | null = null;
  for (const line of text.split(/\r?\n/)) {
    const match = line.trim().match(/^([a-fA-F0-9]{64})\s+(?:\*?)(\S+)$/);
    if (!match || (match[2] !== assetName && !match[2].endsWith(`/${assetName}`))) continue;
    const digest = match[1].toLowerCase();
    if (checksum !== null && checksum !== digest) {
      throw new UpdateCenterLocalUpdateError('CHECKSUM_CONFLICT', '校验清单中同一发布包的校验和不一致，已停止更新');
    }
    checksum = digest;
  }
  return checksum;
}

async function resolveInstallTarget(input: UpdateCenterInstallInput, architecture: 'amd64' | 'arm64') {
  const requestedVersion = asNullableString(input.targetVersion || input.version);
  let candidate = input.candidate || null;
  if (!candidate && input.archivePath && requestedVersion) {
    const parsed = parseReleaseVersion(requestedVersion);
    if (!parsed) throw new UpdateCenterLocalUpdateError('VERSION_MISMATCH', '请求的目标版本号无效');
    candidate = {
      source: 'github-release',
      channel: parsed.channel,
      prerelease: parsed.channel === 'development',
      rawVersion: parsed.raw,
      normalizedVersion: parsed.normalized,
      url: null,
      tagName: `v${parsed.normalized}`,
      digest: null,
      displayVersion: parsed.normalized,
      publishedAt: null,
      assets: [],
    };
  }
  if (!candidate) {
    candidate = requestedVersion ? await fetchGitHubRelease(requestedVersion, input.channel) : await fetchLatestGitHubRelease(input.channel);
  }
  if (!candidate) throw new UpdateCenterLocalUpdateError('RELEASE_NOT_FOUND', '未找到可用的官方 GitHub Release');
  if (candidate.source !== 'github-release') {
    throw new UpdateCenterLocalUpdateError('UNSUPPORTED_RELEASE_SOURCE', '仅支持安装官方 GitHub Release');
  }
  const parsed = parseReleaseVersion(requestedVersion || candidate.normalizedVersion);
  if (!parsed || parsed.normalized !== candidate.normalizedVersion) {
    throw new UpdateCenterLocalUpdateError('VERSION_MISMATCH', '请求的目标版本号无效或与候选版本不一致');
  }
  if (candidate.tagName !== `v${parsed.normalized}` || (candidate.channel && candidate.channel !== parsed.channel)
    || (candidate.prerelease !== undefined && candidate.prerelease !== (parsed.channel === 'development'))
    || (input.channel === 'stable' && parsed.channel !== 'stable')) {
    throw new UpdateCenterLocalUpdateError('CHANNEL_MISMATCH', '发布版本、通道与预发布标记不匹配');
  }
  const asset = input.asset || findServerReleaseAsset(candidate, architecture);
  const expectedAssetName = buildServerReleaseAssetName(parsed.normalized, architecture);
  if (asset && asset.name !== expectedAssetName) {
    throw new UpdateCenterLocalUpdateError('ASSET_MISMATCH', `发布安装包文件名必须是 ${expectedAssetName}`);
  }
  if (asset?.size !== null && asset?.size !== undefined && asset.size > UPDATE_CENTER_MAX_DOWNLOAD_BYTES) {
    throw new UpdateCenterLocalUpdateError('DOWNLOAD_TOO_LARGE', '发布安装包超过 512 MiB 大小限制');
  }
  if (input.checksumAsset && input.checksumAsset.name !== 'checksums.txt') {
    throw new UpdateCenterLocalUpdateError('CHECKSUM_ASSET_INVALID', '校验文件名称必须是 checksums.txt');
  }
  if (input.checksumAsset?.size !== null && input.checksumAsset?.size !== undefined && input.checksumAsset.size > UPDATE_CENTER_MAX_DOWNLOAD_BYTES) {
    throw new UpdateCenterLocalUpdateError('DOWNLOAD_TOO_LARGE', '校验文件超过 512 MiB 大小限制');
  }
  if (!input.archivePath && !asset) {
    throw new UpdateCenterLocalUpdateError('ASSET_NOT_FOUND', `缺少服务端安装包 ${buildServerReleaseAssetName(parsed.normalized, architecture)}`);
  }
  if (!input.archivePath && !asNullableString(asset?.downloadUrl)) {
    throw new UpdateCenterLocalUpdateError('ASSET_INVALID', '发布安装包缺少下载地址');
  }
  if (input.checksumAsset && !asNullableString(input.checksumAsset.downloadUrl)) {
    throw new UpdateCenterLocalUpdateError('CHECKSUM_ASSET_INVALID', '校验文件缺少下载地址');
  }
  return { candidate, version: parsed.normalized, asset, checksumAsset: input.checksumAsset || findChecksumsAsset(candidate) };
}

async function copyAndHashLocalArchive(source: string, destination: string, expectedSha256: string | null): Promise<{ sha256: string; size: number }> {
  let details;
  try {
    details = await lstat(source);
  } catch (error) {
    throw new UpdateCenterLocalUpdateError('ARCHIVE_NOT_FOUND', '本地发布包文件不存在', error);
  }
  if (!details.isFile()) throw new UpdateCenterLocalUpdateError('ARCHIVE_NOT_FOUND', '本地发布包路径不是普通文件');
  if (details.size > UPDATE_CENTER_MAX_DOWNLOAD_BYTES) throw new UpdateCenterLocalUpdateError('DOWNLOAD_TOO_LARGE', '本地发布包超过 512 MiB 大小限制');
  await copyFile(source, destination, fsConstants.COPYFILE_EXCL);
  const hash = createHash('sha256');
  let size = 0;
  for await (const chunk of createReadStream(destination)) {
    const buffer = Buffer.from(chunk as Uint8Array);
    size += buffer.length;
    if (size > UPDATE_CENTER_MAX_DOWNLOAD_BYTES) {
      throw new UpdateCenterLocalUpdateError('DOWNLOAD_TOO_LARGE', '本地发布包超过 512 MiB 大小限制');
    }
    hash.update(buffer);
  }
  const sha256 = hash.digest('hex');
  if (expectedSha256 && sha256 !== expectedSha256) throw new UpdateCenterLocalUpdateError('CHECKSUM_MISMATCH', '发布包校验和与预期摘要不一致');
  return { sha256, size };
}

function relativePointerTarget(root: string, releasePath: string): string {
  const resolvedReleasePath = resolve(releasePath);
  const releasesRoot = resolve(root, 'releases');
  if (!isPathInside(releasesRoot, resolvedReleasePath) || resolvedReleasePath === releasesRoot) {
    throw new UpdateCenterLocalUpdateError('INVALID_RELEASE_PATH', '目标版本目录超出 runtime/releases 范围');
  }
  const target = relative(root, resolvedReleasePath);
  if (!target || target.startsWith('../') || isAbsolute(target)) throw new UpdateCenterLocalUpdateError('INVALID_RELEASE_PATH', '目标版本目录超出 runtime 目录范围');
  const relativeRelease = relative(releasesRoot, resolvedReleasePath).replaceAll('\\', '/');
  const version = parseReleaseVersion(relativeRelease)?.normalized;
  if (!version || relativeRelease !== version || target !== `releases/${version}`) {
    throw new UpdateCenterLocalUpdateError('INVALID_RELEASE_PATH', '目标版本目录不是规范的版本路径');
  }
  return target;
}

async function atomicallySetPointer(root: string, pointer: 'current' | 'previous', releasePath: string): Promise<void> {
  const target = relativePointerTarget(root, releasePath);
  const temporary = join(root, `.${pointer}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`);
  await unlink(temporary).catch(() => undefined);
  await symlink(target, temporary, 'dir');
  try {
    await rename(temporary, join(root, pointer));
  } catch (error) {
    await unlink(temporary).catch(() => undefined);
    throw new UpdateCenterLocalUpdateError('POINTER_SWITCH_FAILED', `切换版本指针 ${pointer} 失败`, error);
  }
}

async function switchCurrentPointer(root: string, targetPath: string): Promise<{ previousVersion: string | null }> {
  const currentPath = readUpdateCenterPointer(root, 'current');
  const previousPath = readUpdateCenterPointer(root, 'previous');
  const previousVersion = pointerVersion(root, 'current');
  try {
    if (currentPath && currentPath !== targetPath) await atomicallySetPointer(root, 'previous', currentPath);
    else if (!currentPath) await unlink(join(root, 'previous')).catch(() => undefined);
    await atomicallySetPointer(root, 'current', targetPath);
    return { previousVersion };
  } catch (error) {
    // Reconcile the two-link update if the second rename fails. This keeps a
    // failed install from leaving `previous` pointing at a candidate that was
    // never made current.
    await Promise.allSettled([restorePointer(root, 'current', currentPath), restorePointer(root, 'previous', previousPath)]);
    throw error;
  }
}

async function restorePointer(root: string, pointer: 'current' | 'previous', targetPath: string | null): Promise<void> {
  if (targetPath) {
    await atomicallySetPointer(root, pointer, targetPath);
    return;
  }
  await unlink(join(root, pointer)).catch((error) => { if (error?.code !== 'ENOENT') throw error; });
}

async function refreshState(root: string, patch: Partial<UpdateCenterRuntimeState>): Promise<UpdateCenterRuntimeState> {
  const installed = await listInstalledUpdateCenterVersions(root);
  return patchUpdateCenterRuntimeState({
    ...patch,
    currentVersion: patch.currentVersion ?? pointerVersion(root, 'current'),
    previousVersion: patch.previousVersion ?? pointerVersion(root, 'previous'),
    installedVersions: patch.installedVersions ?? installed.map((entry) => entry.version),
    updatedAt: new Date().toISOString(),
  }, root);
}

function buildPending(input: {
  taskId: string;
  targetVersion: string;
  previousVersion: string | null;
  phase: UpdateCenterPendingPhase;
  reason?: UpdateCenterPendingState['reason'];
  rollbackBudget?: number;
  createdAt?: string;
}): UpdateCenterPendingState {
  const now = new Date().toISOString();
  return {
    schemaVersion: 1,
    taskId: input.taskId,
    targetVersion: input.targetVersion,
    previousVersion: input.previousVersion,
    phase: input.phase,
    rollbackBudget: input.rollbackBudget ?? 1,
    createdAt: input.createdAt || now,
    updatedAt: now,
    reason: input.reason || 'install',
  };
}

async function assertNoPendingUpdate(root: string): Promise<void> {
  const pending = await loadUpdateCenterPendingState(root);
  if (pending) {
    throw new UpdateCenterLocalUpdateError('RESTART_PENDING', '已有更新待重启生效，请先等待重启完成');
  }
}

async function assertReleasePathAvailable(root: string, releasePath: string): Promise<void> {
  let details;
  try {
    details = await lstat(releasePath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === 'ENOENT') return;
    throw new UpdateCenterLocalUpdateError('RELEASE_PATH_UNAVAILABLE', '无法检查目标版本目录', error);
  }
  if (details.isSymbolicLink()) {
    throw new UpdateCenterLocalUpdateError('RUNTIME_PATH_UNSAFE', '目标版本目录不能是符号链接');
  }
  if (!details.isDirectory()) {
    throw new UpdateCenterLocalUpdateError('RELEASE_PATH_UNAVAILABLE', '目标版本路径不是目录');
  }
  const currentPath = readUpdateCenterPointer(root, 'current');
  const previousPath = readUpdateCenterPointer(root, 'previous');
  if (currentPath === resolve(releasePath) || previousPath === resolve(releasePath)) {
    throw new UpdateCenterLocalUpdateError('VERSION_ALREADY_INSTALLED', '目标版本已安装且受保护，无需重复安装');
  }
  throw new UpdateCenterLocalUpdateError('VERSION_ALREADY_INSTALLED', '目标版本已安装');
}

export async function listInstalledUpdateCenterVersions(runtimeDir?: string): Promise<UpdateCenterInstalledVersion[]> {
  const root = resolveUpdateCenterRuntimeDir(runtimeDir);
  const releasesRoot = join(root, 'releases');
  if (!await isSafeRuntimeLayout(root)) return [];
  try {
    const rootDetails = await lstat(root);
    const releasesDetails = await lstat(releasesRoot);
    if (!rootDetails.isDirectory() || rootDetails.isSymbolicLink() || !releasesDetails.isDirectory() || releasesDetails.isSymbolicLink()) {
      return [];
    }
    const realRoot = realpathSync(root);
    const realReleasesRoot = realpathSync(releasesRoot);
    if (!isPathInside(realRoot, realReleasesRoot)) return [];
  } catch {
    return [];
  }
  const currentPath = readUpdateCenterPointer(root, 'current');
  const previousPath = readUpdateCenterPointer(root, 'previous');
  let entries;
  try {
    entries = await readdir(releasesRoot, { withFileTypes: true });
  } catch {
    return [];
  }
  const result: UpdateCenterInstalledVersion[] = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
    const directoryVersion = parseReleaseVersion(entry.name)?.normalized;
    if (!directoryVersion || directoryVersion !== entry.name) continue;
    const path = join(releasesRoot, entry.name);
    try {
      const manifestPath = join(path, MANIFEST_FILE);
      const manifestDetails = await lstat(manifestPath);
      if (!manifestDetails.isFile() || manifestDetails.isSymbolicLink()) continue;
      const payload = JSON.parse(await readFile(manifestPath, 'utf8')) as unknown;
      const manifest = normalizeManifest(payload);
      if (!manifest || manifest.version !== directoryVersion) continue;
      result.push({
        version: directoryVersion,
        path,
        manifest,
        current: currentPath === resolve(path),
        previous: previousPath === resolve(path),
      });
    } catch {
      // Ignore an incomplete/invalid directory left by an interrupted staging
      // operation.  It is never exposed as an installed version.
    }
  }
  result.sort((left, right) => {
    const a = parseReleaseVersion(left.version);
    const b = parseReleaseVersion(right.version);
    if (a && b) return compareReleaseVersions(b, a)!;
    return right.version.localeCompare(left.version);
  });
  return result;
}

export async function installUpdateCenterRelease(input: UpdateCenterInstallInput): Promise<UpdateCenterInstallResult> {
  const runtimeDir = resolveUpdateCenterRuntimeDir(input.runtimeDir);
  const taskId = normalizeTaskId(input.taskId);
  const ready = await assertRuntimeReady({
    runtimeDir,
    platform: input.platform,
    architecture: input.architecture,
    enforcePersistent: input.enforcePersistent,
  });
  if (!input.archivePath && input.targetVersion) {
    const parsed = parseReleaseVersion(input.targetVersion);
    if (parsed && (input.channel !== 'stable' || parsed.channel === 'stable')) {
      const installed = (await listInstalledUpdateCenterVersions(ready.root)).find((entry) => entry.version === parsed.normalized && !entry.current);
      if (installed) {
        const result = await switchInstalledRelease({ ...input, targetVersion: installed.version }, true);
        return { ...result, releasePath: installed.path, archiveSha256: '' };
      }
    }
  }
  let target: Awaited<ReturnType<typeof resolveInstallTarget>>;
  let releasePath = '';
  const stagingPath = join(ready.root, 'staging', taskId);
  let switched = false;
  let pointerSwitchAttempted = false;
  let currentPointerBeforeSwitch: string | null = null;
  let previousPointerBeforeSwitch: string | null = null;
  let lockAcquired = false;
  let attemptStarted = false;
  let releaseCreated = false;
  let pendingWritten = false;
  let stagingOwned = false;
  let releaseLockRelease: (() => Promise<void>) | null = null;
  try {
    releaseLockRelease = await acquireUpdateCenterLock(ready.root, taskId);
    lockAcquired = true;
    await assertNoPendingUpdate(ready.root);
    target = await resolveInstallTarget(input, ready.architecture);
    releasePath = join(ready.root, 'releases', target.version);
    await assertReleasePathAvailable(ready.root, releasePath);
    attemptStarted = true;
    stagingOwned = true;
    await rm(stagingPath, { recursive: true, force: true });
    await mkdir(stagingPath, { recursive: true });
    const currentVersion = pointerVersion(ready.root, 'current');
    await refreshState(ready.root, {
      updateState: 'downloading',
      taskId,
      restartPending: false,
      lastError: null,
      currentVersion,
      previousVersion: pointerVersion(ready.root, 'previous'),
    });

    const archivePath = join(stagingPath, target.asset?.name || `${target.version}.tar.gz`);
    let expectedSha256 = normalizeSha256(input.expectedSha256);
    if (input.expectedSha256 && !expectedSha256) throw new UpdateCenterLocalUpdateError('INVALID_CHECKSUM', '预期校验和必须是 64 位 SHA-256 十六进制字符串');
    if (!input.archivePath) {
      const signature = target.candidate.assets.find(({ name }) => name === RELEASE_CHECKSUM_SIGNATURE_ASSET);
      if (!target.checksumAsset?.downloadUrl || !signature?.downloadUrl) {
        throw new UpdateCenterLocalUpdateError('SIGNATURE_MISSING', '缺少带签名的校验清单文件，无法验证官方发布包');
      }
      const checksumPath = join(stagingPath, 'checksums.txt');
      const signaturePath = join(stagingPath, RELEASE_CHECKSUM_SIGNATURE_ASSET);
      await downloadUpdateCenterAsset({ url: target.checksumAsset.downloadUrl, destination: checksumPath, signal: input.signal, maxBytes: 64 * 1024 });
      await downloadUpdateCenterAsset({ url: signature.downloadUrl, destination: signaturePath, signal: input.signal, maxBytes: 256 * 1024 });
      try {
        await verifyOfficialReleaseChecksums(checksumPath, signaturePath, target.version, input.signal);
      } catch (error) {
        if (error instanceof ReleaseSignatureVerificationError) throw new UpdateCenterLocalUpdateError(error.code, error.message, error);
        throw error;
      }
      const signedSha256 = parseChecksums(await readFile(checksumPath, 'utf8'), target.asset!.name);
      if (!signedSha256) {
        throw new UpdateCenterLocalUpdateError('CHECKSUM_MISSING', 'checksums.txt 中未包含所选发布包的校验和');
      }
      if (expectedSha256 && expectedSha256 !== signedSha256) {
        throw new UpdateCenterLocalUpdateError('CHECKSUM_MISMATCH', '预期校验和与签名校验清单不一致');
      }
      expectedSha256 = signedSha256;
    }
    const archiveResult = input.archivePath
      ? await copyAndHashLocalArchive(input.archivePath, archivePath, expectedSha256)
      : await downloadUpdateCenterAsset({
        url: target.asset!.downloadUrl,
        destination: archivePath,
        expectedSha256,
        signal: input.signal,
        onProgress: input.onProgress,
      });

    await refreshState(ready.root, { updateState: 'staging', taskId });
    const bundlePath = join(stagingPath, 'bundle');
    await extractUpdateCenterArchive(archivePath, bundlePath);
    const manifest = await validateUpdateCenterBundle({
      bundleDir: bundlePath,
      targetVersion: target.version,
      architecture: ready.architecture,
      expectedNodeMajor: ready.nodeMajor,
      artifactName: target.asset?.name,
      validateNativeModules: input.validateNativeModules,
    });
    if (!input.archivePath && !manifest.databaseCompatibility) {
      throw new UpdateCenterLocalUpdateError('DATABASE_COMPATIBILITY_MISSING', '官方发布包清单缺少数据库兼容性声明');
    }
    const databaseBlockReason = await updateCenterDatabaseBlockReason(ready.root, manifest.databaseCompatibility,
      currentVersion === null || compareReleaseVersions(target.version, currentVersion) === 1);
    if (databaseBlockReason) throw new UpdateCenterLocalUpdateError('DATABASE_INCOMPATIBLE', databaseBlockReason);
    if (existsSync(releasePath)) {
      throw new UpdateCenterLocalUpdateError('VERSION_ALREADY_INSTALLED', `版本 ${target.version} 已安装`);
    }
    await refreshState(ready.root, { updateState: 'switching', taskId });
    await rename(bundlePath, releasePath);
    releaseCreated = true;
    const pending = buildPending({
      taskId,
      targetVersion: target.version,
      previousVersion: currentVersion,
      phase: 'switching',
    });
    await saveUpdateCenterPendingState(pending, ready.root);
    pendingWritten = true;
    currentPointerBeforeSwitch = readUpdateCenterPointer(ready.root, 'current');
    previousPointerBeforeSwitch = readUpdateCenterPointer(ready.root, 'previous');
    pointerSwitchAttempted = true;
    await switchCurrentPointer(ready.root, releasePath);
    await saveUpdateCenterPendingState({ ...pending, phase: 'restarting', updatedAt: new Date().toISOString() }, ready.root);
    const state = await refreshState(ready.root, {
      updateState: 'restarting',
      taskId,
      currentVersion: target.version,
      previousVersion: currentVersion,
      restartPending: true,
      lastError: null,
    });
    switched = true;
    return {
      success: true,
      taskId,
      targetVersion: target.version,
      previousVersion: currentVersion,
      releasePath,
      archiveSha256: archiveResult.sha256,
      restartRequired: true,
      state,
    };
  } catch (error) {
    if (!switched && lockAcquired && attemptStarted) {
      let recovered = true;
      if (pointerSwitchAttempted) {
        await Promise.allSettled([
          restorePointer(ready.root, 'current', currentPointerBeforeSwitch),
          restorePointer(ready.root, 'previous', previousPointerBeforeSwitch),
        ]);
        recovered = readUpdateCenterPointer(ready.root, 'current') === currentPointerBeforeSwitch
          && readUpdateCenterPointer(ready.root, 'previous') === previousPointerBeforeSwitch;
      }
      if (recovered) {
        if (pendingWritten) await clearUpdateCenterPendingState(ready.root);
        if (releaseCreated) await rm(releasePath, { recursive: true, force: true }).catch(() => undefined);
      }
      await refreshState(ready.root, {
        updateState: 'failed', taskId: recovered ? null : taskId,
        restartPending: !recovered, lastError: summarizeError(error, '更新失败'),
      }).catch((stateError) => console.warn('[UpdateCenter] 保存安装失败状态时出错', stateError));
    }

    if (error instanceof UpdateCenterLocalUpdateError || error instanceof UpdateCenterUpdateInProgressError) throw error;
    throw new UpdateCenterLocalUpdateError('UPDATE_FAILED', summarizeError(error, '更新失败'), error);
  } finally {
    if (stagingOwned) await rm(stagingPath, { recursive: true, force: true }).catch(() => undefined);
    await releaseLock(releaseLockRelease);
  }
}

async function releaseLock(release: (() => Promise<void>) | null): Promise<void> {
  if (release) await release().catch((error) => console.warn('[UpdateCenter] 释放更新锁失败', error));
}

export async function rollbackUpdateCenter(input: UpdateCenterRollbackInput = {}): Promise<UpdateCenterRollbackResult> {
  return switchInstalledRelease(input, false);
}

async function switchInstalledRelease(input: UpdateCenterRollbackInput, install: boolean): Promise<UpdateCenterRollbackResult> {
  const runtimeDir = resolveUpdateCenterRuntimeDir(input.runtimeDir);
  const taskId = normalizeTaskId(input.taskId);
  const ready = await assertRuntimeReady({
    runtimeDir,
    platform: input.platform,
    architecture: input.architecture,
    enforcePersistent: input.enforcePersistent,
  });
  try {
    return await withUpdateCenterLock(ready.root, taskId, async () => {
      await assertNoPendingUpdate(ready.root);
      const installed = await listInstalledUpdateCenterVersions(ready.root);
      const requestedTargetVersion = asNullableString(input.targetVersion) || pointerVersion(ready.root, 'previous');
      if (!requestedTargetVersion) throw new UpdateCenterLocalUpdateError('ROLLBACK_UNAVAILABLE', '没有可回滚的上一版本');
      const parsedTargetVersion = parseReleaseVersion(requestedTargetVersion);
      if (!parsedTargetVersion) throw new UpdateCenterLocalUpdateError('INVALID_VERSION', '回滚目标版本必须是有效的发布版 SemVer');
      const target = installed.find((entry) => parseReleaseVersion(entry.version)?.normalized === parsedTargetVersion.normalized);
      if (!target) throw new UpdateCenterLocalUpdateError('ROLLBACK_UNAVAILABLE', `版本 ${requestedTargetVersion} 尚未安装`);
      const currentPath = readUpdateCenterPointer(ready.root, 'current');
      const previousPath = readUpdateCenterPointer(ready.root, 'previous');
      if (target.current || (currentPath && resolve(currentPath) === resolve(target.path))) {
        throw new UpdateCenterLocalUpdateError('ROLLBACK_UNAVAILABLE', '目标版本已经是当前运行版本');
      }

      await validateUpdateCenterBundle({
        bundleDir: target.path,
        targetVersion: parsedTargetVersion.normalized,
        architecture: ready.architecture,
        expectedNodeMajor: ready.nodeMajor,
        validateNativeModules: input.validateNativeModules,
      });

      const databaseBlockReason = await updateCenterDatabaseBlockReason(ready.root, target.manifest.databaseCompatibility, install && (!currentPath || compareReleaseVersions(target.version, pointerVersion(ready.root, 'current')) === 1));
      if (databaseBlockReason) throw new UpdateCenterLocalUpdateError('DATABASE_INCOMPATIBLE', databaseBlockReason);
      const currentVersion = pointerVersion(ready.root, 'current');
      const pending = buildPending({
        taskId,
        targetVersion: parsedTargetVersion.normalized,
        previousVersion: currentVersion,
        phase: 'switching',
        reason: install ? 'install' : 'manual-rollback',
        rollbackBudget: install ? 1 : 0,
      });
      let pendingWritten = false;
      let switched = false;
      try {
        await saveUpdateCenterPendingState(pending, ready.root);
        pendingWritten = true;
        await switchCurrentPointer(ready.root, target.path);
        await saveUpdateCenterPendingState({ ...pending, phase: 'restarting', updatedAt: new Date().toISOString() }, ready.root);
        const state = await refreshState(ready.root, {
          updateState: 'restarting',
          taskId,
          currentVersion: target.version,
          previousVersion: currentVersion,
          restartPending: true,
          lastError: null,
        });
        switched = true;
        return {
          success: true,
          taskId,
          targetVersion: target.version,
          previousVersion: currentVersion,
          restartRequired: true,
          state,
        };
      } catch (error) {
        if (!switched) {
          if (pendingWritten) {
            await Promise.allSettled([
              restorePointer(ready.root, 'current', currentPath), restorePointer(ready.root, 'previous', previousPath),
            ]);
            const recovered = readUpdateCenterPointer(ready.root, 'current') === currentPath
              && readUpdateCenterPointer(ready.root, 'previous') === previousPath;
            if (recovered) await clearUpdateCenterPendingState(ready.root);
            await refreshState(ready.root, {
              updateState: 'failed', taskId: recovered ? null : taskId,
              restartPending: !recovered, lastError: summarizeError(error, '更新失败'),
            }).catch((stateError) => console.warn('[UpdateCenter] 保存版本切换失败状态时出错', stateError));
          }
        }
        throw error;
      }
    });
  } catch (error) {
    if (error instanceof UpdateCenterLocalUpdateError || error instanceof UpdateCenterUpdateInProgressError) throw error;
    throw new UpdateCenterLocalUpdateError('UPDATE_FAILED', summarizeError(error, '更新失败'), error);
  }
}

export async function markUpdateCenterFailed(error: unknown, runtimeDir?: string): Promise<UpdateCenterRuntimeState> {
  const root = resolveUpdateCenterRuntimeDir(runtimeDir);
  return await refreshState(root, {
    updateState: 'failed',
    restartPending: false,
    lastError: summarizeError(error, '更新失败'),
  });
}

/**
 * Recover a candidate selected by the stable runner.  The pending transaction
 * carries a one-shot rollback budget; consuming it here prevents a crash loop
 * when the previous release is also unhealthy.
 */
export async function rollbackPendingUpdateCenter(
  error: unknown = null,
  runtimeDir?: string,
): Promise<UpdateCenterRuntimeState> {
  const root = resolveUpdateCenterRuntimeDir(runtimeDir);
  const initialPending = await loadUpdateCenterPendingState(root);
  if (!initialPending) return await markUpdateCenterFailed(error || new Error('当前没有待生效的更新'), root);
  const taskId = normalizeTaskId(initialPending.taskId);
  return await withUpdateCenterLock(root, taskId, async () => {
    const pending = await loadUpdateCenterPendingState(root);
    if (!pending) return await markUpdateCenterFailed(error || new Error('当前没有待生效的更新'), root);
    if (pending.rollbackBudget <= 0) {
      await clearUpdateCenterPendingState(root);
      return await markUpdateCenterFailed(error || new Error('自动回滚次数已用尽，请手动排查'), root);
    }
    const previousPath = readUpdateCenterPointer(root, 'previous');
    const candidatePath = readUpdateCenterPointer(root, 'current');
    if (!previousPath || !candidatePath) {
      await clearUpdateCenterPendingState(root);
      return await markUpdateCenterFailed(error || new Error('上一版本不可用，无法自动回滚'), root);
    }
    const candidateVersion = pointerVersion(root, 'current');
    const previousVersion = pointerVersion(root, 'previous');
    if (candidateVersion !== pending.targetVersion || (pending.previousVersion && previousVersion !== pending.previousVersion)) {
      await clearUpdateCenterPendingState(root);
      return await markUpdateCenterFailed(error || new Error('待生效更新的版本指针不一致'), root);
    }
    const previousManifest = normalizeManifest(JSON.parse(await readFile(join(previousPath, MANIFEST_FILE), 'utf8')));
    const blockReason = previousManifest
      ? nodeBlockReason(previousManifest.nodeMajor) || await updateCenterDatabaseBlockReason(root, previousManifest.databaseCompatibility)
      : '上一版本的发布清单无效';
    if (blockReason) {
      await clearUpdateCenterPendingState(root);
      return markUpdateCenterFailed(blockReason, root);
    }
    try {
      await switchCurrentPointer(root, previousPath);
    } catch (switchError) {
      throw switchError;
    }
    await clearUpdateCenterPendingState(root);
    return await refreshState(root, {
      updateState: 'rolled_back',
      taskId: pending.taskId,
      currentVersion: pointerVersion(root, 'current'),
      previousVersion: pointerVersion(root, 'previous'),
      restartPending: false,
      lastError: error ? summarizeError(error, 'update failed') : null,
    });
  });
}

export async function getUpdateCenterLocalStatus(runtimeDir?: string): Promise<{
  capability: UpdateCenterRuntimeCapability;
  state: UpdateCenterRuntimeState;
  pending: UpdateCenterPendingState | null;
  installedVersions: UpdateCenterInstalledVersion[];
}> {
  const root = resolveUpdateCenterRuntimeDir(runtimeDir);
  const [capability, state, pending, installedVersions] = await Promise.all([
    getUpdateCenterRuntimeCapability({ runtimeDir: root }),
    loadUpdateCenterRuntimeState(root),
    observeUpdateCenterPendingState(root),
    listInstalledUpdateCenterVersions(root),
  ]);
  await Promise.all(installedVersions.map(async (entry) => {
    entry.switchBlockedReason = nodeBlockReason(entry.manifest.nodeMajor, capability.nodeMajor)
      || await updateCenterDatabaseBlockReason(root, entry.manifest.databaseCompatibility);
  }));
  return { capability, state, pending, installedVersions };
}
