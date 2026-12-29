import { databaseDialect, readDatabaseHighWater, recordDatabaseAttempt, resolveRuntimeSqlitePath } from './database-state.mjs';
import { acquireRuntimeUpdateLock, withRuntimeFileLock, readRuntimeJson, writeJsonAtomic, patchRuntimeState, normalizePending, readPending, writePending, removePending } from './runtime-state.mjs';
import { spawn } from 'node:child_process';
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, renameSync, rmSync, symlinkSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { parseReleaseVersion, compareReleaseVersions, normalizeDatabaseCompatibility, canRunDatabaseContract } from './update-contract.mjs';
import { fileURLToPath } from 'node:url';

export const HEALTH_TIMEOUT_MS = 60_000;
export const HEALTH_INTERVAL_MS = 500;
const CHILD_STOP_GRACE_MS = 5_000;
const RELEASE_SCHEMA_VERSION = 1;
const runningNodeMajor = Number.parseInt(process.versions.node, 10);

function normalize(value) {
  return String(value || '').trim();
}


const compareVersions = compareReleaseVersions;

function expectedArchitecture() {
  return process.arch === 'x64' ? 'amd64' : process.arch === 'arm64' ? 'arm64' : null;
}

function isSafeRelativePath(value) {
  const normalized = normalize(value);
  if (!normalized || normalized.startsWith('/') || normalized.includes('\\')) return false;
  if (/^[a-zA-Z]:[\\/]/.test(normalized)) return false;
  const segments = normalized.split('/');
  return segments.every((segment) => segment && segment !== '.' && segment !== '..');
}

function isPathInside(parent, child) {
  const relativePath = relative(resolve(parent), resolve(child)).replaceAll('\\', '/');
  return relativePath === '' || (!relativePath.startsWith('../') && relativePath !== '..' && !relativePath.startsWith('/'));
}

export function resolveRuntimeDir(env = process.env) {
  return resolve(normalize(env.UPDATE_CENTER_RUNTIME_DIR) || '/app/runtime');
}

export function resolveBootstrapDir(env = process.env) {
  return resolve(normalize(env.METAPI_BOOTSTRAP_DIR) || '/app/bootstrap');
}

function ensureRuntimeLayout(runtime) {
  mkdirSync(runtime, { recursive: true });
  const runtimeDetails = lstatSync(runtime);
  if (!runtimeDetails.isDirectory() || runtimeDetails.isSymbolicLink()) {
    throw new Error('runtime root must be a real directory');
  }
  for (const name of ['releases', 'staging']) {
    const path = join(runtime, name);
    if (existsSync(path)) {
      const details = lstatSync(path);
      if (!details.isDirectory() || details.isSymbolicLink()) {
        throw new Error(`runtime ${name} directory must not be a symbolic link`);
      }
    } else {
      mkdirSync(path);
    }
  }
  for (const name of ['current', 'previous']) {
    const path = pointerPath(runtime, name);
    let details;
    try {
      details = lstatSync(path);
    } catch (error) {
      if (error?.code === 'ENOENT') continue;
      throw new Error(`unable to inspect runtime ${name} pointer`);
    }
    if (!details.isSymbolicLink() || !isCanonicalRuntimePointer(runtime, name)) {
      throw new Error(`runtime ${name} pointer is invalid or unsafe`);
    }
  }
}

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return null;
  }
}

// Inventory may inspect a foreign ABI, but launch and rollback require readManifest.
function inspectManifest(root) {
  const rootDetails = lstatSync(root);
  if (!rootDetails.isDirectory() || rootDetails.isSymbolicLink()) {
    throw new Error(`release root must be a real directory: ${root}`);
  }
  const manifestPath = join(root, 'release.json');
  const manifestDetails = lstatSync(manifestPath);
  if (!manifestDetails.isFile() || manifestDetails.isSymbolicLink()) {
    throw new Error(`release manifest must be a regular file in ${root}`);
  }
  const manifest = readJson(manifestPath);
  if (!manifest || typeof manifest !== 'object') throw new Error(`release manifest is missing in ${root}`);
  if (manifest.schemaVersion !== RELEASE_SCHEMA_VERSION) {
    throw new Error(`release manifest schema is unsupported in ${root}`);
  }
  const version = normalize(manifest.version);
  if (!version) throw new Error(`release manifest has no version in ${root}`);
  const parsedVersion = parseReleaseVersion(version);
  if (!parsedVersion) throw new Error(`release manifest version is not a release SemVer in ${root}`);
  if (manifest.channel !== parsedVersion.channel) throw new Error('release manifest channel does not match version');
  const databaseCompatibility = normalizeDatabaseCompatibility(manifest.databaseCompatibility);
  if ((manifest.databaseCompatibility != null || parsedVersion.channel === 'development') && !databaseCompatibility) {
    throw new Error('release database compatibility is missing or invalid');
  }
  if (manifest.platform !== 'linux') throw new Error('release manifest platform is not linux');
  const expectedArch = expectedArchitecture();
  if (manifest.arch !== expectedArch) {
    throw new Error(`release manifest architecture does not match ${expectedArch || process.arch}`);
  }
  const entrypoint = normalize(manifest.entrypoint);
  const migrationEntrypoint = normalize(manifest.migrationEntrypoint);
  if (!entrypoint || !migrationEntrypoint) {
    throw new Error(`release manifest entrypoints are required in ${root}`);
  }
  for (const [label, value] of [['entrypoint', entrypoint], ['migrationEntrypoint', migrationEntrypoint]]) {
    if (!isSafeRelativePath(value)) {
      throw new Error(`${label} is not a safe relative path`);
    }
  }
  const manifestNodeMajor = manifest.nodeMajor;
  if (!Number.isSafeInteger(manifestNodeMajor) || manifestNodeMajor <= 0) {
    throw new Error('release manifest nodeMajor is required');
  }
  for (const [label, value] of [['entrypoint', entrypoint], ['migrationEntrypoint', migrationEntrypoint]]) {
    const target = join(root, value);
    const details = lstatSync(target);
    if (!details.isFile() || details.isSymbolicLink()) throw new Error(`${label} is not a regular file in ${root}`);
  }
  return {
    ...manifest,
    version: parsedVersion.normalized,
    databaseCompatibility,
    entrypoint,
    migrationEntrypoint,
  };
}

function readManifest(root) {
  const manifest = inspectManifest(root);
  if (manifest.nodeMajor !== runningNodeMajor) {
    throw new Error(`release manifest requires Node ${manifest.nodeMajor}; pull the matching Docker image and recreate the container`);
  }
  return manifest;
}

function pointerPath(runtime, name) {
  return join(runtime, name);
}

function readlinkSafeSync(path) {
  try {
    return readlinkSync(path);
  } catch {
    return null;
  }
}

function isCanonicalRuntimePointer(runtime, name) {
  const target = readlinkSafeSync(pointerPath(runtime, name));
  if (!target || target.startsWith('/') || target.includes('\\') || !target.startsWith('releases/')) return false;
  const version = parseReleaseVersion(target.slice('releases/'.length))?.normalized;
  if (!version || target !== `releases/${version}`) return false;
  const runtimeRoot = resolve(runtime);
  const releaseRoot = resolve(runtimeRoot, target);
  if (!isPathInside(runtimeRoot, releaseRoot)) return false;
  try {
    const releaseDetails = lstatSync(releaseRoot);
    if (!releaseDetails.isDirectory() || releaseDetails.isSymbolicLink()) return false;
    const realRuntimeRoot = realpathSync(runtimeRoot);
    const realReleasesRoot = realpathSync(join(runtimeRoot, 'releases'));
    const realReleaseRoot = realpathSync(releaseRoot);
    return isPathInside(realRuntimeRoot, realReleasesRoot) && isPathInside(realReleasesRoot, realReleaseRoot);
  } catch {
    return false;
  }
}

function inspectPointer(runtime, name) {
  const pointer = pointerPath(runtime, name);
  const target = readlinkSafeSync(pointer);
  if (!target || target.startsWith('/') || target.includes('\\') || !target.startsWith('releases/')) return null;
  const root = resolve(runtime, target);
  const runtimeRoot = resolve(runtime);
  let realRuntimeRoot;
  try {
    realRuntimeRoot = realpathSync(runtimeRoot);
  } catch {
    return null;
  }
  try {
    const releasesDetails = lstatSync(join(runtimeRoot, 'releases'));
    if (!releasesDetails.isDirectory() || releasesDetails.isSymbolicLink()) return null;
  } catch {
    return null;
  }
  let releaseDetails;
  try {
    releaseDetails = lstatSync(root);
  } catch {
    return null;
  }
  if (!releaseDetails.isDirectory() || releaseDetails.isSymbolicLink()) return null;
  if (!isPathInside(runtimeRoot, root)) return null;
  let realRoot;
  let realReleasesRoot;
  try {
    realRoot = realpathSync(root);
    realReleasesRoot = realpathSync(join(runtimeRoot, 'releases'));
  } catch {
    return null;
  }
  if (!isPathInside(realRuntimeRoot, realReleasesRoot) || !isPathInside(realRuntimeRoot, realRoot)) return null;
  const relativeRelease = relative(realReleasesRoot, realRoot).replaceAll('\\', '/');
  const relativeVersion = parseReleaseVersion(relativeRelease)?.normalized;
  if (!relativeVersion || relativeVersion !== relativeRelease || target !== `releases/${relativeVersion}`) return null;
  if (!existsSync(join(realRoot, 'release.json'))) return null;
  try {
    const manifest = inspectManifest(root);
    if (manifest.version !== relativeRelease) return null;
    return { root, manifest };
  } catch {
    return null;
  }
}

function resolveSymlinkPointer(runtime, name) {
  const pointer = inspectPointer(runtime, name);
  return pointer?.manifest.nodeMajor === runningNodeMajor ? pointer.root : null;
}

function atomicPointer(runtime, name, target) {
  const targetVersion = target && target.startsWith('releases/')
    ? parseReleaseVersion(target.slice('releases/'.length))?.normalized
    : null;
  if (!target || target !== `releases/${targetVersion || ''}`) {
    throw new Error(`invalid ${name} pointer target`);
  }
  const temporary = join(runtime, `.${name}.tmp-${process.pid}`);
  rmSync(temporary, { force: true });
  symlinkSync(target, temporary, 'dir');
  renameSync(temporary, pointerPath(runtime, name));
}

export function switchPointers(runtime, nextRoot, previousRoot = null) {
  const runtimeRoot = resolve(runtime);
  const toPointerTarget = (releaseRoot) => {
    const relativePath = relative(runtimeRoot, resolve(releaseRoot)).replaceAll('\\', '/');
    if (!relativePath.startsWith('releases/') || relativePath.split('/').includes('..')) {
      throw new Error('invalid release pointer target');
    }
    return relativePath;
  };
  const relativeNext = toPointerTarget(nextRoot);
  readManifest(nextRoot);
  if (previousRoot) readManifest(previousRoot);
  const currentSnapshot = inspectPointer(runtime, 'current')?.root;
  const previousSnapshot = inspectPointer(runtime, 'previous')?.root;
  try {
    if (previousRoot) {
      atomicPointer(runtime, 'previous', toPointerTarget(previousRoot));
    }
    atomicPointer(runtime, 'current', relativeNext);
  } catch (error) {
    restorePointer(runtime, 'current', currentSnapshot);
    restorePointer(runtime, 'previous', previousSnapshot);
    throw error;
  }
}

function restorePointer(runtime, name, releaseRoot) {
  if (releaseRoot) {
    const target = relative(resolve(runtime), resolve(releaseRoot)).replaceAll('\\', '/');
    atomicPointer(runtime, name, target);
    return;
  }
  rmSync(pointerPath(runtime, name), { force: true });
}

function installBootstrap(runtime, bootstrap, destination, replace) {
  const staging = mkdtempSync(join(runtime, 'staging', '.bootstrap-'));
  const old = join(staging, 'old');
  const removedPointers = [];
  try {
    const next = join(staging, 'next');
    cpSync(bootstrap, next, { recursive: true });
    readManifest(next);
    if (replace) {
      // Never leave a dangling pointer across the two renames. On interruption
      // a fresh runner can resume from the image even without a current link.
      for (const name of ['current', 'previous']) {
        const inspected = inspectPointer(runtime, name);
        if (inspected?.root === destination) {
          removedPointers.push({ name, target: inspected.root });
          rmSync(pointerPath(runtime, name));
        }
      }
      renameSync(destination, old);
    }
    renameSync(next, destination);
  } catch (error) {
    if (existsSync(old)) renameSync(old, destination);
    for (const { name, target } of removedPointers) {
      if (existsSync(target)) restorePointer(runtime, name, target);
    }
    throw error;
  } finally {
    if (existsSync(destination) || !existsSync(old)) {
      try { rmSync(staging, { recursive: true, force: true }); } catch {}
    }
  }
}

function bootstrapRuntime(runtime, bootstrap, onSkipped = (_reason) => {}) {
  ensureRuntimeLayout(runtime);
  const manifest = readManifest(bootstrap);
  const selected = inspectPointer(runtime, 'current');
  const current = selected?.manifest.nodeMajor === runningNodeMajor ? selected.root : null;
  const pending = readPending(runtime);
  if (current && pending) return current;
  if (current) {
    const currentManifest = selected.manifest;
    // A container restart must not opt a user into another release channel.
    if (currentManifest.channel !== manifest.channel) return current;
    const comparison = compareVersions(currentManifest.version, manifest.version);
    if (comparison === null || comparison >= 0) return current;
    // After rollback, previous points to the release the runtime left.
    const previousVersion = pointerVersion(runtime, 'previous');
    if (previousVersion && compareVersions(previousVersion, manifest.version) >= 0) return current;
  }
  try {
    assertDatabaseCompatibility(runtime, manifest, true);
  } catch (error) {
    if (!current) {
      throw new Error(`${error.message}; pull a newer compatible Metapi image and recreate the container, or restore a matching database and runtime backup`);
    }
    assertDatabaseCompatibility(runtime, selected.manifest);
    setState(runtime, { lastError: error.message });
    onSkipped(error.message);
    return current;
  }
  const destination = join(runtime, 'releases', manifest.version);
  let destinationReady = false;
  let destinationExists = false;
  let destinationDetails = null;
  try {
    destinationDetails = lstatSync(destination);
    destinationExists = true;
    if (!destinationDetails.isDirectory() || destinationDetails.isSymbolicLink()) {
      throw new Error('release destination is not a real directory');
    }
    const installedManifest = inspectManifest(destination);
    if (installedManifest.version !== manifest.version
      || JSON.stringify(installedManifest.databaseCompatibility) !== JSON.stringify(manifest.databaseCompatibility)) {
      throw new Error('installed bootstrap destination does not match image manifest');
    }
    destinationReady = installedManifest.nodeMajor === runningNodeMajor;
  } catch (error) {
    if (destinationExists) {
      if (destinationDetails?.isSymbolicLink()
        || ['current', 'previous'].some((name) => {
          const target = readlinkSafeSync(pointerPath(runtime, name));
          if (!target || resolve(runtime, target) !== destination) return false;
          const pointer = inspectPointer(runtime, name);
          return !pointer || pointer.manifest.nodeMajor === runningNodeMajor;
        })) throw error;
    } else if ((error?.code ?? error?.cause?.code) !== 'ENOENT') {
      throw error;
    }
  }
  if (!destinationReady) installBootstrap(runtime, bootstrap, destination, destinationExists);
  // An old transaction must never be confirmed against a new image with the
  // same application version. Staging is not an executable release source.
  if (!current && pending) removePending(runtime);
  if (current) {
    writePending(runtime, {
      schemaVersion: 1,
      taskId: `bootstrap-${process.pid}`,
      targetVersion: manifest.version,
      previousVersion: selected.manifest.version,
      phase: 'health-check',
      rollbackBudget: 1,
      reason: 'bootstrap',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });
    switchPointers(runtime, destination, current);
    return destination;
  }
  switchPointers(runtime, destination);
  return destination;
}

function setState(runtime, patch) { return patchRuntimeState(runtime, patch); }

function finalizePendingFailure(runtime, pending, message) {
  setState(runtime, {
    startupBlocked: true,
    updateState: 'failed',
    currentVersion: pointerVersion(runtime, 'current'),
    previousVersion: pointerVersion(runtime, 'previous'),
    taskId: pending?.taskId || null,
    restartPending: false,
    lastError: message,
  });
}

function inspectInstalledRelease(runtime, version) {
  const normalizedVersion = parseReleaseVersion(version)?.normalized;
  if (!normalizedVersion) return null;
  const root = join(runtime, 'releases', normalizedVersion);
  try {
    const details = lstatSync(root);
    if (!details.isDirectory() || details.isSymbolicLink()) return null;
    const realRoot = realpathSync(root);
    const releasesRoot = realpathSync(join(runtime, 'releases'));
    const relativeRelease = relative(releasesRoot, realRoot).replaceAll('\\', '/');
    if (!relativeRelease || relativeRelease.includes('/') || relativeRelease !== normalizedVersion) return null;
    const manifest = inspectManifest(root);
    if (manifest.version !== normalizedVersion) return null;
    return { root, manifest };
  } catch {
    return null;
  }
}

function pointerVersion(runtime, name) {
  const release = resolveSymlinkPointer(runtime, name);
  if (!release) return null;
  try {
    return readManifest(release).version;
  } catch {
    return null;
  }
}

function pruneRuntimeReleases(runtime, keepCount = 2) {
  const keep = Math.max(2, Math.trunc(Number(keepCount) || 0));
  const releasesRoot = join(runtime, 'releases');
  const protectedPaths = new Set(
    ['current', 'previous']
      .map((name) => inspectPointer(runtime, name)?.root)
      .filter(Boolean)
      .map((path) => resolve(path)),
  );
  const pending = readPending(runtime);
  for (const version of [pending?.targetVersion, pending?.previousVersion]) {
    if (version) protectedPaths.add(resolve(releasesRoot, version));
  }
  const installed = [];
  for (const entry of readdirSync(releasesRoot, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
    const version = parseReleaseVersion(entry.name)?.normalized;
    if (!version || version !== entry.name) continue;
    const path = join(releasesRoot, entry.name);
    try {
      const manifest = readManifest(path);
      if (manifest.version !== version) continue;
      installed.push({ version, path });
    } catch {
      continue;
    }
  }
  installed.sort((left, right) => compareVersions(right.version, left.version) || right.version.localeCompare(left.version));
  const removed = [];
  for (const entry of installed.slice(keep)) {
    if (protectedPaths.has(resolve(entry.path))) continue;
    try {
      rmSync(entry.path, { recursive: true, force: true });
      removed.push(entry.version);
    } catch {
      // One busy or read-only directory must not block the remaining cleanup.
    }
  }
  return removed;
}

function reconcilePending(runtime, current, pending) {
  if (!pending) return { current, pending: null };
  if (!current) return { current, pending: null, invalid: true };
  try {
    const currentManifest = readManifest(current);
    if (currentManifest.version === pending.targetVersion) {
      if (pending.previousVersion) {
        const previous = resolveSymlinkPointer(runtime, 'previous');
        if (!previous || readManifest(previous).version !== pending.previousVersion) {
          return { current, pending: null, invalid: true };
        }
      }
      return { current, pending };
    }
    if (pending.previousVersion && currentManifest.version === pending.previousVersion) {
      const target = inspectInstalledRelease(runtime, pending.targetVersion);
      if (target) {
        if (target.manifest.nodeMajor !== runningNodeMajor) {
          return { current, pending: null, invalid: true, error: 'pending release uses another Node major; pull the matching Docker image' };
        }
        switchPointers(runtime, target.root, current);
        return { current: target.root, pending };
      }
    }
    return { current, pending: null, invalid: true };
  } catch (error) {
    return {
      current,
      pending: null,
      invalid: true,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

export function markPendingHealthCheck(runtime, pending) {
  return withRuntimeFileLock(runtime, 'pending', () => {
    const latestPending = readRuntimeJson(join(runtime, 'pending.json'), normalizePending);
    if (!latestPending || latestPending.taskId !== pending.taskId || latestPending.targetVersion !== pending.targetVersion) {
      throw new Error('pending update transaction changed during startup');
    }
    const nextPending = { ...latestPending, phase: 'health-check', updatedAt: new Date().toISOString() };
    writeJsonAtomic(join(runtime, 'pending.json'), nextPending);
    return nextPending;
  });
}

async function waitForHealth(version, port, timeoutMs = HEALTH_TIMEOUT_MS, intervalMs = HEALTH_INTERVAL_MS, shouldStop = () => false) {
  const deadline = Date.now() + timeoutMs;
  let lastError = 'health check did not return ready';
  while (Date.now() < deadline) {
    if (shuttingDown || shouldStop()) throw new Error('health check was cancelled');
    try {
      const response = await fetch(`http://127.0.0.1:${port}/healthz`, {
        signal: AbortSignal.timeout(Math.max(1, Math.min(deadline - Date.now(), 2_000, intervalMs * 4))),
      });
      if (response.ok) {
        const payload = await response.json();
        if (Date.now() < deadline && payload?.status === 'ok' && payload?.ready === true && normalize(payload.version) === normalize(version)) return payload;
        lastError = `health version mismatch (expected ${version})`;
      } else {
        await response.body?.cancel();
        lastError = `health HTTP ${response.status}`;
      }
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await new Promise((resolvePromise) => setTimeout(resolvePromise, Math.max(0, Math.min(intervalMs, deadline - Date.now()))));
  }
  throw new Error(lastError);
}

function runChild(command, args, options) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env,
      stdio: 'inherit',
    });
    activeChild = child;
    child.once('error', reject);
    child.once('exit', (code, signal) => resolvePromise({ code: code ?? 1, signal: signal || null }));
  });
}

function isActiveChildRunning() {
  return activeChild?.pid !== undefined && activeChild.exitCode === null && activeChild.signalCode === null;
}

function stopActiveChild(signal = 'SIGTERM') {
  if (!isActiveChildRunning()) return;
  try {
    activeChild.kill(signal);
  } catch {}
}

async function waitForChildExit(exitPromise, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      exitPromise.then(() => true, () => true),
      new Promise((resolvePromise) => { timer = setTimeout(resolvePromise, timeoutMs, false); }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function stopAndReap(exitPromise, graceMs) {
  stopActiveChild();
  if (!(await waitForChildExit(exitPromise, graceMs))) {
    stopActiveChild('SIGKILL');
    if (!(await waitForChildExit(exitPromise, graceMs))) {
      activeChild?.unref();
      throw new Error('server did not exit after SIGKILL');
    }
  }
}

let activeChild = null;
let shuttingDown = false;
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => {
    shuttingDown = true;
    stopActiveChild(signal);
  });
}

function assertDatabaseCompatibility(runtime, manifest, allowForward = false, databaseEnv = stableDatabaseEnv(process.env)) {
  const highWater = readDatabaseHighWater(runtime, databaseEnv);
  if (!canRunDatabaseContract(manifest.databaseCompatibility, highWater, allowForward)) {
    throw new Error('DATABASE_INCOMPATIBLE: target cannot run the schema or data migrations already attempted; automatic database restore is not supported');
  }
}

export function stableDatabaseEnv(env, cwd = process.cwd()) {
  const next = { ...env };
  if (env.DATA_DIR) next.DATA_DIR = resolve(cwd, env.DATA_DIR);
  const dialect = databaseDialect(env);
  const url = String(env.DB_URL || '').trim();
  if (dialect === 'sqlite' && url) {
    const path = resolveRuntimeSqlitePath(url, next.DATA_DIR, cwd);
    // 文件 URL 已是稳定地址。传给子进程时保留原编码，避免重复解码。
    if (!url.startsWith('file://')) next.DB_URL = path;
  }
  return next;
}

async function launchVersion(runtime, root, pending, startupError, options) {
  const manifest = readManifest(root);
  if (pending && manifest.version !== pending.targetVersion) {
    throw new Error(`pending update targets ${pending.targetVersion}, but current release is ${manifest.version}`);
  }
  assertDatabaseCompatibility(runtime, manifest, !pending?.rollbackApplied && pending?.reason !== 'manual-rollback', options.databaseEnv);
  const childEnv = {
    ...options.databaseEnv,
    NODE_ENV: 'production',
    METAPI_RELEASE_ROOT: root,
    METAPI_RELEASE_VERSION: manifest.version,
    UPDATE_CENTER_RUNTIME_DIR: runtime,
  };
  const lastState = readJson(join(runtime, 'state.json'));
  const lastRollbackError = pending?.rollbackApplied && lastState?.taskId === pending.taskId
    ? lastState.lastError
    : null;
  const launchError = startupError ?? lastRollbackError;
  const preserveLastResult = !pending && !startupError
    && lastState?.currentVersion === manifest.version && lastState.restartPending === false
    && !!lastState.taskId && ['healthy', 'failed', 'rolled_back'].includes(lastState.updateState);
  if (!preserveLastResult) {
    setState(runtime, {
      updateState: pending ? 'restarting' : 'idle',
      currentVersion: manifest.version,
      restartPending: !!pending,
      taskId: pending?.taskId || null,
      lastError: launchError,
    });
  }

  // Persist before starting DDL: a failed migration may already have changed data.
  recordDatabaseAttempt(runtime, manifest, 'migration-started', options.databaseEnv);
  const migrationPromise = runChild(process.execPath, [join(root, manifest.migrationEntrypoint)], { cwd: root, env: childEnv });
  if (!(await waitForChildExit(migrationPromise, options.migrationTimeoutMs))) {
    await stopAndReap(migrationPromise, options.childStopGraceMs);
    throw new Error('migration timed out');
  }
  const migration = await migrationPromise;
  if (shuttingDown) return migration;
  if (migration.code !== 0 || migration.signal) throw new Error(`migration exited with ${migration.code || migration.signal}`);

  recordDatabaseAttempt(runtime, manifest, 'ready', options.databaseEnv);
  if (pending) {
    pending = markPendingHealthCheck(runtime, pending);
  }

  const serverPromise = runChild(process.execPath, [join(root, manifest.entrypoint)], { cwd: root, env: childEnv });
  let serverExited = false;
  const serverExitPromise = serverPromise.then((result) => {
    serverExited = true;
    return { type: 'exit', result };
  });
  try {
    const startup = await Promise.race([
      waitForHealth(
        manifest.version,
        Number(process.env.PORT || 4000),
        options.healthTimeoutMs,
        Math.min(options.healthTimeoutMs, HEALTH_INTERVAL_MS),
        () => serverExited,
      ).then((payload) => ({ type: 'healthy', payload })),
      serverExitPromise,
    ]);
    if (startup.type === 'exit') {
      throw new Error(`server exited before becoming healthy with ${startup.result.code ?? startup.result.signal ?? 'unknown status'}`);
    }
    // Retention is deliberately best-effort. A cleanup failure must never turn
    // an otherwise healthy candidate into a rollback.
    try {
      const releaseLock = acquireRuntimeUpdateLock(runtime, 'runner-prune');
      try { pruneRuntimeReleases(runtime); } finally { releaseLock(); }
    } catch {}
    if (pending) {
      setState(runtime, {
        updateState: pending?.rollbackApplied ? 'rolled_back' : 'healthy',
        currentVersion: manifest.version,
        previousVersion: pointerVersion(runtime, 'previous'),
        restartPending: false,
        lastError: pending.rollbackApplied ? launchError : null,
      });
      removePending(runtime);
    } else if (preserveLastResult) {
      setState(runtime, { previousVersion: pointerVersion(runtime, 'previous') });
    } else {
      setState(runtime, {
        updateState: startupError ? 'failed' : 'healthy',
        currentVersion: manifest.version,
        previousVersion: pointerVersion(runtime, 'previous'),
        restartPending: false,
        lastError: startupError,
      });
    }
    const result = await serverPromise;
    if (shuttingDown) return result;
    if (readPending(runtime)) return { ...result, restartRequested: true };
    if (result.code !== 0 || result.signal) throw new Error(`server exited with ${result.code || result.signal}`);
    return result;
  } catch (error) {
    await stopAndReap(serverPromise, options.childStopGraceMs);
    throw error;
  }
}

async function run({ healthTimeoutMs = HEALTH_TIMEOUT_MS, childStopGraceMs = CHILD_STOP_GRACE_MS, migrationTimeoutMs = 5 * 60_000 } = {}) {
  const runtime = resolveRuntimeDir();
  const bootstrap = resolveBootstrapDir();
  if (!existsSync(bootstrap)) throw new Error(`bootstrap bundle is missing: ${bootstrap}`);
  // Validate the configured database target before touching update transaction state.
  // An invalid SQLite URL must leave pending recovery metadata intact for a later restart.
  const databaseEnv = stableDatabaseEnv(process.env);
  mkdirSync(runtime, { recursive: true });
  const persisted = withRuntimeFileLock(runtime, 'state', () => readRuntimeJson(join(runtime, 'state.json')));
  if (persisted?.startupBlocked) throw new Error('update transaction exhausted; restore a matched database and runtime snapshot before restarting');
  let startupError = null;
  let current = bootstrapRuntime(runtime, bootstrap, (reason) => { startupError = reason; });
  let pending = readPending(runtime);
  if (pending) {
    const reconciled = reconcilePending(runtime, current, pending);
    current = reconciled.current || current;
    pending = reconciled.pending;
    if (reconciled.invalid) {
      removePending(runtime);
      startupError = reconciled.error || 'pending update transaction does not match the current release';
    }
  }
  while (!shuttingDown) {
    try {
      const result = await launchVersion(runtime, current, pending, startupError, { healthTimeoutMs, childStopGraceMs, migrationTimeoutMs, databaseEnv });
      if (shuttingDown) return;
      if (result?.restartRequested) {
        current = resolveSymlinkPointer(runtime, 'current') || current;
        pending = readPending(runtime);
        const reconciled = reconcilePending(runtime, current, pending);
        current = reconciled.current || current;
        pending = reconciled.pending;
        startupError = reconciled.invalid ? reconciled.error || 'pending update transaction does not match the current release' : null;
        if (reconciled.invalid) removePending(runtime);
        continue;
      }
      return;
    } catch (error) {
      if (shuttingDown) return;
      const message = error instanceof Error ? error.message : String(error);
      pending = readPending(runtime);
      setState(runtime, { updateState: 'failed', restartPending: !!pending, lastError: message });
      if (isActiveChildRunning()) { setState(runtime, { startupBlocked: true }); throw error; }
      const previous = resolveSymlinkPointer(runtime, 'previous');
      if (pending && previous && pending.rollbackBudget > 0) {
        const failed = current;
        try {
          const previousManifest = readManifest(previous);
          assertDatabaseCompatibility(runtime, previousManifest, false, databaseEnv);
          const failedManifest = readManifest(failed);
          const rollbackPending = {
            ...pending,
            targetVersion: previousManifest.version,
            previousVersion: failedManifest.version,
            rollbackBudget: 0,
            phase: 'restarting',
            rollbackApplied: true,
            updatedAt: new Date().toISOString(),
          };
          writePending(runtime, rollbackPending);
          pending = rollbackPending;
          switchPointers(runtime, previous, failed);
          current = previous;
          startupError = message;
          setState(runtime, {
            updateState: 'rolled_back',
            currentVersion: previousManifest.version,
            previousVersion: failedManifest.version,
            restartPending: true,
            lastError: message,
          });
          continue;
        } catch (rollbackError) {
          const rollbackMessage = rollbackError instanceof Error ? rollbackError.message : String(rollbackError);
          try {
            finalizePendingFailure(runtime, pending, `${message}; automatic rollback failed: ${rollbackMessage}`);
          } catch {}
          throw rollbackError;
        }
      }
      if (pending) {
        try {
          finalizePendingFailure(runtime, pending, message);
        } catch {}
      }
      throw error;
    }
  }
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  run().catch((error) => {
    console.error(`[metapi-runner] ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  });
}

export {
  readManifest,
  normalizePending,
  readPending,
  reconcilePending,
  resolveSymlinkPointer,
  waitForHealth,
  bootstrapRuntime,
  pruneRuntimeReleases,
  finalizePendingFailure,
  run,
};
