import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdir, readFile, readlink, rm, symlink, writeFile } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { tmpdir } from 'node:os';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as tar from 'tar';

import {
  bootstrapRuntime,
  finalizePendingFailure,
  markPendingHealthCheck,
  normalizePending,
  pruneRuntimeReleases,
  readPending,
  reconcilePending,
  resolveSymlinkPointer,
  switchPointers,
  stableDatabaseEnv,
  run,
  waitForHealth,
} from './docker-runner.mjs';

const runtimeFaults = vi.hoisted(() => ({ failHealthyWrite: false, busy: '', failBootstrapInstallTo: '' }));
vi.mock('node:fs', async () => {
  const actual = await vi.importActual<typeof import('node:fs')>('node:fs');
  return { ...actual, rmSync: (path: string, options: Parameters<typeof actual.rmSync>[1]) => {
    if (path === runtimeFaults.busy) throw new Error('busy');
    return actual.rmSync(path, options);
  }, renameSync: (from: string, to: string) => {
    if (runtimeFaults.failBootstrapInstallTo && to === runtimeFaults.failBootstrapInstallTo && basename(from) === 'next') {
      throw new Error('bootstrap install rename failed');
    }
    if (runtimeFaults.failHealthyWrite && basename(to) === 'state.json' && JSON.parse(actual.readFileSync(from, 'utf8')).updateState === 'healthy') {
      throw new Error('terminal state write failed');
    }
    return actual.renameSync(from, to);
  } };
});

const roots: string[] = [];

function runtimeArchitecture(): 'amd64' | 'arm64' {
  return process.arch === 'arm64' ? 'arm64' : 'amd64';
}

function runtimeNodeMajor(): number {
  return Number.parseInt(process.versions.node.split('.')[0] || '0', 10);
}

function releaseManifest(version: string, entrypoint = 'server.js') {
  return {
    schemaVersion: 1,
    version,
    channel: 'stable',
    platform: 'linux',
    arch: runtimeArchitecture(),
    nodeMajor: runtimeNodeMajor(),
    entrypoint,
    migrationEntrypoint: 'migrate.js',
  };
}

async function makeRelease(path: string, version: string, nodeMajor = runtimeNodeMajor()) {
  await mkdir(path, { recursive: true });
  await writeFile(join(path, 'release.json'), JSON.stringify({ ...releaseManifest(version), nodeMajor }));
  await writeFile(join(path, 'migrate.js'), '');
  await writeFile(join(path, 'server.js'), `// Node ${nodeMajor}`);
  return path;
}

async function stagePending(runtime: string, targetVersion: string, previousVersion: string | null) {
  await writeFile(join(runtime, 'pending.json'), JSON.stringify({
    schemaVersion: 1, taskId: 'upgrade', targetVersion, previousVersion,
    phase: 'switching', rollbackBudget: 1, reason: 'install',
    createdAt: '2026-01-01', updatedAt: '2026-01-01',
  }));
}

async function tempRoot(): Promise<string> {
  const root = join(tmpdir(), `metapi-runner-${Date.now()}-${Math.random().toString(16).slice(2)}`);
  roots.push(root);
  await mkdir(root, { recursive: true });
  return root;
}

afterEach(async () => {
  runtimeFaults.busy = '';
  runtimeFaults.failHealthyWrite = false;
  runtimeFaults.failBootstrapInstallTo = '';
  vi.unstubAllEnvs();
  while (roots.length) await rm(roots.pop()!, { recursive: true, force: true });
});

describe('docker runner', () => {
  it.each(['1.4.0', '1.4.1', '1.4.2'])('boots the image over a foreign Node current at %s', async (version) => {
    const root = await tempRoot();
    const bootstrap = await makeRelease(join(root, 'bootstrap'), '1.4.1');
    const old = await makeRelease(join(root, 'releases', version), version, runtimeNodeMajor() - 1);
    await writeFile(join(old, 'old.node'), 'foreign ABI');
    await symlink(`releases/${version}`, join(root, 'current'));
    await stagePending(root, version, null);

    const selected = bootstrapRuntime(root, bootstrap);
    expect(await readlink(join(root, 'current'))).toBe('releases/1.4.1');
    expect(await readFile(join(selected, 'server.js'), 'utf8')).toBe(`// Node ${runtimeNodeMajor()}`);
    await expect(readFile(join(selected, 'old.node'))).rejects.toMatchObject({ code: 'ENOENT' });
    expect(readPending(root)).toBeNull();
    expect(resolveSymlinkPointer(root, 'previous')).toBeNull();
    expect(bootstrapRuntime(root, bootstrap)).toBe(selected);
  });

  it('skips an incompatible previous even if it occupies the image version', async () => {
    const root = await tempRoot();
    const bootstrap = await makeRelease(join(root, 'bootstrap'), '1.4.2');
    const current = await makeRelease(join(root, 'releases/1.4.1'), '1.4.1');
    const old = await makeRelease(join(root, 'releases/1.4.2'), '1.4.2', runtimeNodeMajor() - 1);
    await symlink('releases/1.4.1', join(root, 'current'));
    await symlink('releases/1.4.2', join(root, 'previous'));
    expect(resolveSymlinkPointer(root, 'previous')).toBeNull();
    expect(() => switchPointers(root, old, current)).toThrow(/matching Docker image/);
    expect(bootstrapRuntime(root, bootstrap)).toBe(old);
    expect(resolveSymlinkPointer(root, 'previous')).toBe(current);
  });

  it.each(['staging/upgrade/bundle', 'releases/1.4.2'])('does not resume a foreign Node target in %s', async (path) => {
    const root = await tempRoot();
    const current = await makeRelease(join(root, 'releases/1.4.1'), '1.4.1');
    await makeRelease(join(root, path), '1.4.2', runtimeNodeMajor() - 1);
    await symlink('releases/1.4.1', join(root, 'current'));
    await stagePending(root, '1.4.2', '1.4.1');
    const result = reconcilePending(root, current, readPending(root));
    expect(result).toMatchObject({ current, invalid: true, pending: null });
    expect(await readlink(join(root, 'current'))).toBe('releases/1.4.1');
  });

  it('rejects a foreign Node archive before publishing a release or changing pointers', async () => {
    const { installUpdateCenterRelease } = await import('../../src/server/services/updateCenterLocalUpdateService.js');
    const root = await tempRoot();
    const source = await makeRelease(join(root, 'source'), '1.4.2', runtimeNodeMajor() - 1);
    const archivePath = join(root, 'bundle.tar.gz');
    await tar.c({ cwd: source, file: archivePath, gzip: true }, ['.']);
    await makeRelease(join(root, 'releases/1.4.1'), '1.4.1');
    await symlink('releases/1.4.1', join(root, 'current'));
    await expect(installUpdateCenterRelease({
      runtimeDir: root, platform: 'linux', architecture: runtimeArchitecture(),
      archivePath, targetVersion: '1.4.2', enforcePersistent: false,
    })).rejects.toMatchObject({ code: 'NODE_VERSION_MISMATCH', message: expect.stringContaining('请拉取对应的 Docker 镜像') });
    expect(await readlink(join(root, 'current'))).toBe('releases/1.4.1');
    expect(readPending(root)).toBeNull();
    await expect(readFile(join(root, 'releases/1.4.2/release.json'))).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('keeps the selected release channel across container bootstrap changes', async () => {
    const root = await tempRoot();
    const runtime = join(root, 'runtime');
    const bootstrap = join(root, 'bootstrap');
    const current = join(runtime, 'releases', '1.4.0');
    for (const [path, version] of [[bootstrap, '1.5.0-dev.1'], [current, '1.4.0']]) {
      await mkdir(path, { recursive: true });
      await writeFile(join(path, 'release.json'), JSON.stringify({ ...releaseManifest(version),
        channel: version.includes('-dev.') ? 'development' : 'stable',
        databaseCompatibility: { schemaFingerprint: 'a'.repeat(64), migrations: [] },
      }));
      await writeFile(join(path, 'server.js'), 'ok');
      await writeFile(join(path, 'migrate.js'), 'ok');
    }
    switchPointers(runtime, current);
    expect(bootstrapRuntime(runtime, bootstrap)).toBe(current);
    expect(readPending(runtime)).toBeNull();
  });

  it('records attempted migration compatibility before running it and refuses unsafe automatic rollback', async () => {
    const root = await tempRoot();
    const runtime = join(root, 'runtime');
    const bootstrap = join(root, 'bootstrap');
    const prior = { schemaFingerprint: 'a'.repeat(64), migrations: [{ id: '0000_base', hash: 'b'.repeat(64) }] };
    const next = { schemaFingerprint: 'c'.repeat(64), migrations: [...prior.migrations, { id: '0001_next', hash: 'd'.repeat(64) }] };
    await mkdir(bootstrap);
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify({ ...releaseManifest('1.4.0'), databaseCompatibility: prior }));
    await writeFile(join(bootstrap, 'server.js'), `require('node:fs').writeFileSync(${JSON.stringify(join(root, 'unsafe-old-start'))}, 'bad'); process.exit(91);`);
    await writeFile(join(bootstrap, 'migrate.js'), '');
    const previous = bootstrapRuntime(runtime, bootstrap);
    await writeFile(join(runtime, 'database-state.json'), JSON.stringify({ databaseCompatibility: prior }));
    const target = join(runtime, 'releases', '1.5.0-dev.1');
    await mkdir(target);
    await writeFile(join(target, 'release.json'), JSON.stringify({ ...releaseManifest('1.5.0-dev.1'), channel: 'development', databaseCompatibility: next }));
    await writeFile(join(target, 'server.js'), 'process.exit(92)');
    await writeFile(join(target, 'migrate.js'), `
      const fs = require('node:fs');
      const state = JSON.parse(fs.readFileSync(${JSON.stringify(join(runtime, 'database-state.json'))}, 'utf8'));
      if (state.databaseCompatibility.schemaFingerprint !== ${JSON.stringify(next.schemaFingerprint)}) process.exit(93);
      fs.writeFileSync(${JSON.stringify(join(root, 'attempt-recorded'))}, 'yes');
      process.exit(73);
    `);
    const now = new Date().toISOString();
    await writeFile(join(runtime, 'pending.json'), JSON.stringify({ schemaVersion: 1, taskId: 'schema-change', targetVersion: '1.5.0-dev.1', previousVersion: '1.4.0',
      reason: 'install', phase: 'restarting', rollbackBudget: 1, createdAt: now, updatedAt: now }));
    switchPointers(runtime, target, previous);
    const runner = spawn(process.execPath, [fileURLToPath(new URL('./docker-runner.mjs', import.meta.url))], {
      env: { ...process.env, DB_TYPE: 'sqlite', METAPI_BOOTSTRAP_DIR: bootstrap, UPDATE_CENTER_RUNTIME_DIR: runtime },
      stdio: 'ignore',
    });
    const finished = once(runner, 'exit');
    const timer = setTimeout(() => runner.kill('SIGKILL'), 5_000);
    try { expect((await finished)[0]).toBe(1); } finally { clearTimeout(timer); }
    expect(await readFile(join(root, 'attempt-recorded'), 'utf8')).toBe('yes');
    await expect(readFile(join(root, 'unsafe-old-start'))).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.5.0-dev.1');
    const state = JSON.parse(await readFile(join(runtime, 'state.json'), 'utf8'));
    expect(state).toMatchObject({ updateState: 'failed', restartPending: false, lastError: expect.stringContaining('DATABASE_INCOMPATIBLE') });
    expect(readPending(runtime)).toMatchObject({ taskId: 'schema-change' });
    expect(state.startupBlocked).toBe(true);
  });

  it('does not remove an existing update lock during bootstrap startup', async () => {
    const root = await tempRoot();
    const bootstrap = join(root, 'bootstrap');
    const runtime = join(root, 'runtime');
    await mkdir(bootstrap, { recursive: true });
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.0.0')));
    await writeFile(join(bootstrap, 'server.js'), 'ok');
    await writeFile(join(bootstrap, 'migrate.js'), 'ok');
    await mkdir(runtime, { recursive: true });
    const lockPath = join(runtime, '.update.lock');
    await writeFile(lockPath, JSON.stringify({ taskId: 'active-update', pid: process.pid, token: 'active-token' }));

    bootstrapRuntime(runtime, bootstrap);

    expect(JSON.parse(await readFile(lockPath, 'utf8'))).toEqual({
      taskId: 'active-update', pid: process.pid, token: 'active-token',
    });
  });

  it('bootstraps an empty runtime and replaces an invalid existing release', async () => {
    const root = await tempRoot();
    const bootstrap = join(root, 'bootstrap');
    const runtime = join(root, 'runtime');
    await mkdir(bootstrap, { recursive: true });
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.0.0')));
    await writeFile(join(bootstrap, 'server.js'), 'ok');
    await writeFile(join(bootstrap, 'migrate.js'), 'ok');

    const first = bootstrapRuntime(runtime, bootstrap);
    expect(first).toBe(join(runtime, 'releases', '1.0.0'));
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.0.0');

    await rm(join(runtime, 'current'));
    await rm(join(runtime, 'releases', '1.0.0'), { recursive: true, force: true });
    await mkdir(join(runtime, 'releases', '1.0.0'), { recursive: true });
    await writeFile(join(runtime, 'releases', '1.0.0', 'stale.txt'), 'remove me');
    const second = bootstrapRuntime(runtime, bootstrap);
    expect(second).toBe(join(runtime, 'releases', '1.0.0'));
    expect(await readFile(join(second, 'server.js'), 'utf8')).toBe('ok');
    await expect(readFile(join(second, 'stale.txt'), 'utf8')).rejects.toThrow();
    expect(resolveSymlinkPointer(runtime, 'current')).toBe(second);
  });

  it('keeps pointer targets inside releases and switches current/previous atomically', async () => {
    const root = await tempRoot();
    await mkdir(join(root, 'releases', '1.0.0'), { recursive: true });
    await mkdir(join(root, 'releases', '1.1.0'), { recursive: true });
    await writeFile(join(root, 'releases', '1.0.0', 'release.json'), JSON.stringify(releaseManifest('1.0.0')));
    await writeFile(join(root, 'releases', '1.1.0', 'release.json'), JSON.stringify(releaseManifest('1.1.0')));
    await writeFile(join(root, 'releases', '1.0.0', 'server.js'), 'ok');
    await writeFile(join(root, 'releases', '1.0.0', 'migrate.js'), 'ok');
    await writeFile(join(root, 'releases', '1.1.0', 'server.js'), 'ok');
    await writeFile(join(root, 'releases', '1.1.0', 'migrate.js'), 'ok');
    switchPointers(root, join(root, 'releases', '1.0.0'));
    switchPointers(root, join(root, 'releases', '1.1.0'), join(root, 'releases', '1.0.0'));
    expect(await readlink(join(root, 'current'))).toBe('releases/1.1.0');
    expect(await readlink(join(root, 'previous'))).toBe('releases/1.0.0');
    expect(resolveSymlinkPointer(root, 'current')).toBe(join(root, 'releases', '1.1.0'));
  });

  it('promotes a newer image bootstrap without replacing a newer runtime release', async () => {
    const root = await tempRoot();
    const bootstrap = join(root, 'bootstrap');
    const runtime = join(root, 'runtime');
    await mkdir(bootstrap, { recursive: true });
    await mkdir(join(runtime, 'releases', '1.0.0'), { recursive: true });
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.1.0')));
    await writeFile(join(bootstrap, 'server.js'), 'new');
    await writeFile(join(bootstrap, 'migrate.js'), 'ok');
    await writeFile(join(runtime, 'releases', '1.0.0', 'release.json'), JSON.stringify(releaseManifest('1.0.0')));
    await writeFile(join(runtime, 'releases', '1.0.0', 'server.js'), 'old');
    await writeFile(join(runtime, 'releases', '1.0.0', 'migrate.js'), 'ok');
    await symlink('releases/1.0.0', join(runtime, 'current'));

    const selected = bootstrapRuntime(runtime, bootstrap);
    expect(selected).toBe(join(runtime, 'releases', '1.1.0'));
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.1.0');
    expect(await readlink(join(runtime, 'previous'))).toBe('releases/1.0.0');
    expect(JSON.parse(await readFile(join(runtime, 'pending.json'), 'utf8'))).toMatchObject({
      targetVersion: '1.1.0',
      previousVersion: '1.0.0',
      reason: 'bootstrap',
      rollbackBudget: 1,
    });
  });

  it('preserves the manual rollback with the same image and permits a new image upgrade', async () => {
    const root = await tempRoot();
    const bootstrap = join(root, 'bootstrap');
    const runtime = join(root, 'runtime');
    const firstRelease = join(runtime, 'releases', '1.0.0');
    const rolledBackFrom = join(runtime, 'releases', '1.1.0');
    for (const [path, version] of [[bootstrap, '1.1.0'], [firstRelease, '1.0.0'], [rolledBackFrom, '1.1.0']]) {
      await mkdir(path, { recursive: true });
      await writeFile(join(path, 'release.json'), JSON.stringify(releaseManifest(version)));
      await writeFile(join(path, 'server.js'), 'ok');
      await writeFile(join(path, 'migrate.js'), 'ok');
    }
    switchPointers(runtime, firstRelease, rolledBackFrom);
    expect(bootstrapRuntime(runtime, bootstrap)).toBe(firstRelease);
    expect(readPending(runtime)).toBeNull();
    await expect(readlink(join(runtime, 'previous'))).resolves.toBe('releases/1.1.0');

    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.2.0')));
    expect(bootstrapRuntime(runtime, bootstrap)).toBe(join(runtime, 'releases', '1.2.0'));
    expect(readPending(runtime)).toMatchObject({
      targetVersion: '1.2.0',
      previousVersion: '1.0.0',
      reason: 'bootstrap',
      rollbackBudget: 1,
    });
  });

  it('drops malformed pending transactions and accepts only the complete schema', async () => {
    const root = await tempRoot();
    await writeFile(join(root, 'pending.json'), '{not-json');
    expect(readPending(root)).toBeNull();
    await expect(readFile(join(root, 'pending.json'), 'utf8')).rejects.toThrow();
    expect(normalizePending({
      schemaVersion: 1,
      taskId: 'task',
      targetVersion: '1.1.0',
      previousVersion: null,
      phase: 'restarting',
      rollbackBudget: 1,
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    })).toMatchObject({ rollbackBudget: 1 });
    expect(normalizePending({
      taskId: 'task',
      targetVersion: '1.1.0',
      previousVersion: null,
      phase: 'restarting',
      rollbackBudget: 1,
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    })).toBeNull();
    expect(normalizePending({
      schemaVersion: 1,
      taskId: 'task',
      targetVersion: '01.1.0',
      previousVersion: null,
      phase: 'restarting',
      rollbackBudget: 1,
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    })).toBeNull();
    expect(normalizePending({
      schemaVersion: 1,
      taskId: 'task',
      targetVersion: '1.1.0',
      previousVersion: null,
      phase: 'restarting',
      rollbackBudget: '1',
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    })).toBeNull();
    expect(normalizePending({
      schemaVersion: 1,
      taskId: 123,
      targetVersion: '1.1.0',
      previousVersion: null,
      phase: 'restarting',
      rollbackBudget: 1,
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    })).toBeNull();
    expect(normalizePending({
      schemaVersion: 1,
      taskId: 'task',
      targetVersion: '1.1.0+build.1',
      previousVersion: null,
      phase: 'restarting',
      rollbackBudget: 1,
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    })).toBeNull();
    expect(normalizePending({
      schemaVersion: 1,
      taskId: 'task',
      targetVersion: '1.1.0',
      previousVersion: null,
      phase: 'restarting',
      rollbackBudget: 2,
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    })).toBeNull();
    expect(normalizePending({
      schemaVersion: 1,
      taskId: 'task',
      targetVersion: '1.1.0',
      previousVersion: null,
      phase: 'restarting',
      rollbackBudget: 1,
      reason: 'install',
      createdAt: 123,
      updatedAt: '2026-09-04T00:00:00.000Z',
    })).toBeNull();
  });

  it('rejects truncated manifest numeric fields', async () => {
    const root = await tempRoot();
    const bootstrap = join(root, 'bootstrap');
    await mkdir(bootstrap, { recursive: true });
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify({
      ...releaseManifest('1.0.0'),
      nodeMajor: 22.9,
    }));
    await writeFile(join(bootstrap, 'server.js'), 'ok');
    await writeFile(join(bootstrap, 'migrate.js'), 'ok');
    expect(() => bootstrapRuntime(join(root, 'runtime'), bootstrap)).toThrow(/nodeMajor/);
  });

  it('marks a pending transaction as health-check without losing rollback metadata', async () => {
    const root = await tempRoot();
    const pending = normalizePending({
      schemaVersion: 1,
      taskId: 'health-check-task',
      targetVersion: '1.2.0',
      previousVersion: '1.1.0',
      phase: 'restarting',
      rollbackBudget: 0,
      rollbackApplied: true,
      reason: 'manual-rollback',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    });
    expect(pending).not.toBeNull();
    await writeFile(join(root, 'pending.json'), JSON.stringify(pending));

    const updated = markPendingHealthCheck(root, pending!);
    expect(updated).toMatchObject({
      schemaVersion: 1,
      taskId: 'health-check-task',
      targetVersion: '1.2.0',
      previousVersion: '1.1.0',
      phase: 'health-check',
      rollbackBudget: 0,
      rollbackApplied: true,
      reason: 'manual-rollback',
    });
    expect(Date.parse(updated.updatedAt)).toBeGreaterThanOrEqual(Date.parse(updated.createdAt));
    expect(JSON.parse(await readFile(join(root, 'pending.json'), 'utf8'))).toMatchObject({
      phase: 'health-check',
      rollbackBudget: 0,
      rollbackApplied: true,
    });
  });

  it('rejects marking a pending transaction when another task replaced it', async () => {
    const root = await tempRoot();
    const original = normalizePending({
      schemaVersion: 1,
      taskId: 'original-task',
      targetVersion: '1.2.0',
      previousVersion: '1.1.0',
      phase: 'restarting',
      rollbackBudget: 1,
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    });
    const replacement = { ...original, taskId: 'replacement-task' };
    await writeFile(join(root, 'pending.json'), JSON.stringify(replacement));

    expect(() => markPendingHealthCheck(root, original!)).toThrow('pending update transaction changed during startup');
    expect(JSON.parse(await readFile(join(root, 'pending.json'), 'utf8'))).toMatchObject({
      taskId: 'replacement-task',
      phase: 'restarting',
    });
  });

  it('retains an exhausted transaction and blocks startup before the runner exits', async () => {
    const root = await tempRoot();
    const current = join(root, 'releases', '1.2.0');
    const previous = join(root, 'releases', '1.1.0');
    for (const [releasePath, version] of [[current, '1.2.0'], [previous, '1.1.0']] as const) {
      await mkdir(releasePath, { recursive: true });
      await writeFile(join(releasePath, 'release.json'), JSON.stringify(releaseManifest(version)));
      await writeFile(join(releasePath, 'server.js'), 'ok');
      await writeFile(join(releasePath, 'migrate.js'), 'ok');
    }
    await symlink('releases/1.2.0', join(root, 'current'));
    await symlink('releases/1.1.0', join(root, 'previous'));
    const pending = normalizePending({
      schemaVersion: 1,
      taskId: 'exhausted-task',
      targetVersion: '1.1.0',
      previousVersion: '1.2.0',
      phase: 'restarting',
      rollbackBudget: 0,
      rollbackApplied: true,
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    });
    await writeFile(join(root, 'pending.json'), JSON.stringify(pending));

    finalizePendingFailure(root, pending, 'previous release failed health check');

    expect(readPending(root)).toMatchObject({ taskId: 'exhausted-task' });
    expect(JSON.parse(await readFile(join(root, 'state.json'), 'utf8'))).toMatchObject({
      startupBlocked: true,
      updateState: 'failed',
      currentVersion: '1.2.0',
      previousVersion: '1.1.0',
      taskId: 'exhausted-task',
      restartPending: false,
      lastError: 'previous release failed health check',
    });
  });

  it('removes malformed pending directories and dangling links', async () => {
    const root = await tempRoot();
    await mkdir(join(root, 'pending.json'), { recursive: true });
    await writeFile(join(root, 'pending.json', 'stale'), 'stale');
    expect(readPending(root)).toBeNull();
    await expect(readFile(join(root, 'pending.json', 'stale'), 'utf8')).rejects.toThrow();

    await symlink(join(root, 'missing-target'), join(root, 'pending.json'));
    expect(readPending(root)).toBeNull();
    await expect(readlink(join(root, 'pending.json'))).rejects.toThrow();
  });

  it('accepts only a ready health response for the requested version', async () => {
    const server = createServer((request, response) => {
      if (request.url === '/healthz') {
        response.setHeader('content-type', 'application/json');
        response.end(JSON.stringify({ status: 'ok', ready: true, version: '1.1.0' }));
        return;
      }
      response.statusCode = 404;
      response.end();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : 0;
    try {
      await expect(waitForHealth('1.1.0', port, 500, 10)).resolves.toMatchObject({ ready: true, version: '1.1.0' });
      await expect(waitForHealth('1.2.0', port, 100, 10)).rejects.toThrow();
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it.each([
    {
      failure: 'the candidate migration fails',
      migration: 'process.exit(7);',
      server: 'process.exit(8);',
      error: 'migration exited with 7',
    },
    {
      failure: 'the unhealthy candidate ignores SIGTERM',
      migration: '',
      server: `
        const { appendFileSync } = require('node:fs');
        const { createServer } = require('node:http');
        const { join } = require('node:path');
        process.on('SIGTERM', () => appendFileSync(join(process.env.UPDATE_CENTER_RUNTIME_DIR, 'candidate-signals'), 'TERM\\n'));
        createServer((request, response) => {
          response.writeHead(503);
          response.end();
        }).listen(Number(process.env.PORT), '127.0.0.1');
        setTimeout(() => process.exit(8), 8_000);
      `,
      // 最后一次探测可能在收到 503 前耗尽剩余的健康检查预算。
      error: expect.stringMatching(/^(health HTTP 503|The operation was aborted due to timeout)$/),
    },
  ])('rolls back each failed update when $failure', async ({ migration, server, error }) => {
    const root = await tempRoot();
    const previousBootstrap = join(root, 'previous-bootstrap');
    const bootstrap = join(root, 'bootstrap');
    const runtime = join(root, 'runtime');
    const previousServer = `
      const { createServer } = require('node:http');
      const { writeFileSync } = require('node:fs');
      const { join } = require('node:path');
      writeFileSync(join(process.env.UPDATE_CENTER_RUNTIME_DIR, 'fixture-server.pid'), String(process.pid));
      const server = createServer((request, response) => {
        response.setHeader('content-type', 'application/json');
        response.end(JSON.stringify({
          status: 'ok', ready: true, version: process.env.METAPI_RELEASE_VERSION,
        }));
      });
      server.listen(Number(process.env.PORT), '127.0.0.1');
    `;
    for (const [releasePath, version, migrate, serve] of [
      [previousBootstrap, '1.1.0', '', previousServer],
      [bootstrap, '1.2.0', migration, server],
    ]) {
      await mkdir(releasePath, { recursive: true });
      await writeFile(join(releasePath, 'release.json'), JSON.stringify(releaseManifest(version)));
      await writeFile(join(releasePath, 'server.js'), serve);
      await writeFile(join(releasePath, 'migrate.js'), migrate);
    }
    bootstrapRuntime(runtime, previousBootstrap);

    const reservation = createServer();
    await new Promise<void>((resolve) => reservation.listen(0, '127.0.0.1', resolve));
    const address = reservation.address();
    await new Promise<void>((resolve) => reservation.close(() => resolve()));
    if (!address || typeof address === 'string') throw new Error('could not allocate the test port');

    async function runUntilRolledBack(priorTaskId?: string) {
      const runner = spawn(process.execPath, [
        '--input-type=module', '--eval',
        'const { run } = await import(process.argv[1]); await run({ healthTimeoutMs: 2_000, childStopGraceMs: 350 });',
        new URL('./docker-runner.mjs', import.meta.url).href,
      ], {
        env: {
          ...process.env,
          PORT: String(address.port),
          METAPI_BOOTSTRAP_DIR: bootstrap,
          UPDATE_CENTER_RUNTIME_DIR: runtime,
        },
        stdio: ['ignore', 'ignore', 'pipe'],
      });
      const finished = once(runner, 'exit');
      let stderr = '';
      runner.stderr?.on('data', (chunk: Buffer) => { stderr += chunk.toString(); });
      const readState = async () => JSON.parse(await readFile(join(runtime, 'state.json'), 'utf8'));

      async function expectRolledBack(previousVersion: string, taskId: string | RegExp, lastError: unknown) {
        await expect(waitForHealth('1.1.0', address.port, 5_000, 25)).resolves.toMatchObject({ version: '1.1.0' });
        await expect.poll(async () => {
          if (runner.exitCode !== null) throw new Error(stderr || 'runner exited before rollback');
          return readState();
        }, { timeout: 2_500 }).toMatchObject({
          updateState: 'rolled_back',
          currentVersion: '1.1.0',
          previousVersion,
          taskId: typeof taskId === 'string' ? taskId : expect.stringMatching(taskId),
          restartPending: false,
          lastError,
        });
        await expect(readlink(join(runtime, 'current'))).resolves.toBe('releases/1.1.0');
        // Runner 先落盘最终状态，再清理 pending；等待跨进程清理完成。
        await expect.poll(() => readPending(runtime), { timeout: 2_500 }).toBeNull();
      }

      try {
        if (priorTaskId) {
          await expectRolledBack('1.3.0', priorTaskId, 'migration exited with 9');
          return priorTaskId;
        }

        await expectRolledBack('1.2.0', /^bootstrap-/, error);

        const nextRelease = join(runtime, 'releases', '1.3.0');
        await mkdir(nextRelease);
        await writeFile(join(nextRelease, 'release.json'), JSON.stringify(releaseManifest('1.3.0')));
        await writeFile(join(nextRelease, 'server.js'), 'process.exit(10);');
        await writeFile(join(nextRelease, 'migrate.js'), 'process.exit(9);');
        const taskId = 'next-install';
        const timestamp = new Date().toISOString();
        await writeFile(join(runtime, 'pending.json'), JSON.stringify({
          schemaVersion: 1,
          targetVersion: '1.3.0',
          previousVersion: '1.1.0',
          reason: 'install',
          phase: 'restarting',
          rollbackBudget: 1,
          taskId,
          createdAt: timestamp,
          updatedAt: timestamp,
        }));
        // 模拟 pending 已写入但 current 尚未切换时应用退出。Runner 必须先 reconcile。
        const serverPid = Number(await readFile(join(runtime, 'fixture-server.pid'), 'utf8'));
        expect(Number.isSafeInteger(serverPid) && serverPid > 1).toBe(true);
        process.kill(serverPid, 'SIGTERM');
        await expectRolledBack('1.3.0', taskId, 'migration exited with 9');
        return taskId;
      } finally {
        runner.kill();
        const killTimer = setTimeout(() => runner.kill('SIGKILL'), 3_000);
        try {
          await finished;
        } finally {
          clearTimeout(killTimer);
        }
      }
    }

    const rollbackTaskId = await runUntilRolledBack();
    await runUntilRolledBack(rollbackTaskId);
    if (!migration) await expect(readFile(join(runtime, 'candidate-signals'), 'utf8')).resolves.toBe('TERM\n');
  }, 15_000);

  it('does not accept a pending transaction for an unrelated current release', async () => {
    const root = await tempRoot();
    const current = join(root, 'releases', '1.0.0');
    await mkdir(current, { recursive: true });
    await writeFile(join(current, 'release.json'), JSON.stringify(releaseManifest('1.0.0')));
    await writeFile(join(current, 'server.js'), 'ok');
    await writeFile(join(current, 'migrate.js'), 'ok');
    await symlink('releases/1.0.0', join(root, 'current'));
    const result = reconcilePending(root, current, normalizePending({
      schemaVersion: 1,
      taskId: 'task',
      targetVersion: '1.2.0',
      previousVersion: '0.9.0',
      phase: 'restarting',
      rollbackBudget: 1,
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    }));
    expect(result.invalid).toBe(true);
    expect(result.pending).toBeNull();
  });

  it.each(['install', 'bootstrap'])('completes an interrupted %s rollback before pointer switch', async (reason) => {
    const root = await tempRoot();
    const candidate = join(root, 'releases', '1.2.0');
    const previous = join(root, 'releases', '1.1.0');
    await mkdir(candidate, { recursive: true });
    await mkdir(previous, { recursive: true });
    for (const [releasePath, version] of [[candidate, '1.2.0'], [previous, '1.1.0']] as const) {
      await writeFile(join(releasePath, 'release.json'), JSON.stringify(releaseManifest(version)));
      await writeFile(join(releasePath, 'server.js'), 'ok');
      await writeFile(join(releasePath, 'migrate.js'), 'ok');
    }
    await symlink('releases/1.2.0', join(root, 'current'));
    await symlink('releases/1.1.0', join(root, 'previous'));

    const pending = normalizePending({
      schemaVersion: 1,
      taskId: 'rollback-task',
      targetVersion: '1.1.0',
      previousVersion: '1.2.0',
      phase: 'restarting',
      rollbackBudget: 0,
      rollbackApplied: true,
      reason,
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    });
    await writeFile(join(root, 'pending.json'), JSON.stringify(pending));
    const selected = bootstrapRuntime(root, candidate);
    expect(selected).toBe(candidate);
    const result = reconcilePending(root, selected, readPending(root));

    expect(result.pending).toMatchObject({ targetVersion: '1.1.0', rollbackBudget: 0, rollbackApplied: true });
    expect(result.current).toBe(previous);
    expect(await readlink(join(root, 'current'))).toBe('releases/1.1.0');
    expect(await readlink(join(root, 'previous'))).toBe('releases/1.2.0');
  });

  it('turns an unreadable current manifest into an invalid transaction instead of crashing', async () => {
    const root = await tempRoot();
    const current = join(root, 'releases', '1.0.0');
    await mkdir(current, { recursive: true });
    await writeFile(join(current, 'release.json'), '{broken');
    const result = reconcilePending(root, current, normalizePending({
      schemaVersion: 1,
      taskId: 'task',
      targetVersion: '1.1.0',
      previousVersion: '1.0.0',
      phase: 'restarting',
      rollbackBudget: 1,
      reason: 'install',
      createdAt: '2026-09-04T00:00:00.000Z',
      updatedAt: '2026-09-04T00:00:00.000Z',
    }));
    expect(result.invalid).toBe(true);
    expect(result.pending).toBeNull();
    expect(result.error).toContain('release manifest');
  });

  it('rejects a runtime releases symlink before bootstrap writes outside the runtime', async () => {
    const root = await tempRoot();
    const bootstrap = join(root, 'bootstrap');
    const outside = join(root, 'outside');
    await mkdir(bootstrap, { recursive: true });
    await mkdir(outside, { recursive: true });
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.0.0')));
    await writeFile(join(bootstrap, 'server.js'), 'ok');
    await writeFile(join(bootstrap, 'migrate.js'), 'ok');
    await mkdir(root, { recursive: true });
    await symlink(outside, join(root, 'releases'));
    expect(() => bootstrapRuntime(root, bootstrap)).toThrow('runtime releases directory must not be a symbolic link');
  });

  it('rejects a non-canonical current pointer', async () => {
    const root = await tempRoot();
    const release = join(root, 'releases', '1.0.0');
    await mkdir(release, { recursive: true });
    await writeFile(join(release, 'release.json'), JSON.stringify(releaseManifest('1.0.0')));
    await writeFile(join(release, 'server.js'), 'ok');
    await writeFile(join(release, 'migrate.js'), 'ok');
    await symlink('releases/./1.0.0', join(root, 'current'));
    expect(resolveSymlinkPointer(root, 'current')).toBeNull();
  });

  it('rejects existing invalid current or previous pointers before bootstrap can overwrite them', async () => {
    for (const pointer of ['current', 'previous'] as const) {
      const root = await tempRoot();
      const bootstrap = join(root, 'bootstrap');
      await mkdir(bootstrap, { recursive: true });
      await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.0.0')));
      await writeFile(join(bootstrap, 'server.js'), 'ok');
      await writeFile(join(bootstrap, 'migrate.js'), 'ok');
      await mkdir(join(root, 'releases'), { recursive: true });
      await mkdir(join(root, 'staging'), { recursive: true });
      const pointerPath = join(root, pointer);
      await writeFile(pointerPath, 'do not overwrite');

      expect(() => bootstrapRuntime(root, bootstrap)).toThrow(`runtime ${pointer} pointer is invalid or unsafe`);
      await expect(readFile(pointerPath, 'utf8')).resolves.toBe('do not overwrite');
    }
  });

  it('rejects dangling runtime pointers before bootstrap can repair them', async () => {
    const root = await tempRoot();
    const bootstrap = join(root, 'bootstrap');
    await mkdir(bootstrap, { recursive: true });
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.0.0')));
    await writeFile(join(bootstrap, 'server.js'), 'ok');
    await writeFile(join(bootstrap, 'migrate.js'), 'ok');
    await mkdir(join(root, 'releases'), { recursive: true });
    await mkdir(join(root, 'staging'), { recursive: true });
    await symlink('releases/missing', join(root, 'current'));

    expect(() => bootstrapRuntime(root, bootstrap)).toThrow('runtime current pointer is invalid or unsafe');
    await expect(readlink(join(root, 'current'))).resolves.toBe('releases/missing');
  });

  it('leaves a foreign runtime intact and exits once with recovery instructions above the image database floor', async () => {
    const root = await tempRoot();
    const bootstrap = await makeRelease(join(root, 'bootstrap'), '1.4.0');
    const old = await makeRelease(join(root, 'releases/1.4.0'), '1.4.0', runtimeNodeMajor() - 1);
    await symlink('releases/1.4.0', join(root, 'current'));
    await stagePending(root, '1.4.0', null);
    await writeFile(join(root, 'database-state.json'), JSON.stringify({
      databaseCompatibility: { schemaFingerprint: 'a'.repeat(64), migrations: [{ id: 'future', hash: 'b'.repeat(64) }] },
    }));
    const child = spawn(process.execPath, [fileURLToPath(new URL('./docker-runner.mjs', import.meta.url))], {
      env: { ...process.env, DATA_DIR: root, DB_TYPE: 'sqlite', DB_URL: '', METAPI_BOOTSTRAP_DIR: bootstrap, UPDATE_CENTER_RUNTIME_DIR: root },
    });
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    expect((await once(child, 'close'))[0]).toBe(1);
    expect(stderr.trim().split('\n')).toEqual([expect.stringMatching(/DATABASE_INCOMPATIBLE.*pull a newer compatible Metapi image/)]);
    expect(await readlink(join(root, 'current'))).toBe('releases/1.4.0');
    expect(await readFile(join(old, 'server.js'), 'utf8')).toBe(`// Node ${runtimeNodeMajor() - 1}`);
    expect(readPending(root)?.taskId).toBe('upgrade');
  });

  it('protects pending and foreign releases and continues pruning after a failed removal', async () => {
    const root = await tempRoot();
    for (const patch of [0, 1, 2, 3, 4, 5, 6]) {
      const version = `1.4.${patch}`;
      await makeRelease(join(root, 'releases', version), version, patch === 4 ? runtimeNodeMajor() - 1 : runtimeNodeMajor());
    }
    await stagePending(root, '1.4.2', '1.4.0');
    runtimeFaults.busy = join(root, 'releases/1.4.3');
    expect(pruneRuntimeReleases(root)).toEqual(['1.4.1']);
    for (const patch of [0, 2, 3, 4]) {
      await expect(readFile(join(root, `releases/1.4.${patch}/release.json`))).resolves.toBeTruthy();
    }
  });

  it('prunes unprotected old releases while retaining current and previous', async () => {
    const root = await tempRoot();
    for (const version of ['1.0.0', '1.1.0', '1.2.0', '1.3.0']) {
      const release = join(root, 'releases', version);
      await mkdir(release, { recursive: true });
      await writeFile(join(release, 'release.json'), JSON.stringify(releaseManifest(version)));
      await writeFile(join(release, 'server.js'), 'ok');
      await writeFile(join(release, 'migrate.js'), 'ok');
    }
    await symlink('releases/1.3.0', join(root, 'current'));
    await symlink('releases/1.2.0', join(root, 'previous'));
    expect(pruneRuntimeReleases(root)).toEqual(['1.1.0', '1.0.0']);
    await expect(readFile(join(root, 'releases', '1.2.0', 'server.js'), 'utf8')).resolves.toBe('ok');
    await expect(readFile(join(root, 'releases', '1.3.0', 'server.js'), 'utf8')).resolves.toBe('ok');
    await expect(readFile(join(root, 'releases', '1.1.0', 'server.js'), 'utf8')).rejects.toThrow();
  });
  it.each(['version', 'contract'])('recopies a bootstrap destination with the wrong %s', async (mismatch) => {
    const root = await tempRoot(); const runtime = join(root, 'runtime'); const bootstrap = join(root, 'bootstrap');
    const contract = { schemaFingerprint: 'a'.repeat(64), migrations: [] };
    const destination = join(runtime, 'releases', '1.5.0');
    for (const path of [bootstrap, destination]) {
      await mkdir(path, { recursive: true });
      await writeFile(join(path, 'server.js'), ''); await writeFile(join(path, 'migrate.js'), '');
      await writeFile(join(path, 'release.json'), JSON.stringify({ ...releaseManifest(path === destination && mismatch === 'version' ? '1.4.0' : '1.5.0'),
        databaseCompatibility: path === destination && mismatch === 'contract' ? { ...contract, schemaFingerprint: 'b'.repeat(64) } : contract }));
    }
    expect(bootstrapRuntime(runtime, bootstrap)).toBe(destination);
    expect(JSON.parse(await readFile(join(destination, 'release.json'), 'utf8'))).toMatchObject({ version: '1.5.0', databaseCompatibility: contract });
  });
  it('keeps a runnable installed release when the newer image rewrites database history', async () => {
    const root = await tempRoot(); const runtime = join(root, 'runtime'); const bootstrap = join(root, 'bootstrap');
    const current = join(runtime, 'releases', '1.4.0');
    const contract = { schemaFingerprint: 'a'.repeat(64), migrations: [{ id: 'base', hash: 'b'.repeat(64) }] };
    for (const [path, version, dbContract] of [[current, '1.4.0', contract], [bootstrap, '1.5.0', { ...contract, migrations: [{ id: 'base', hash: 'c'.repeat(64) }] }]] as const) {
      await mkdir(path, { recursive: true }); await writeFile(join(path, 'server.js'), ''); await writeFile(join(path, 'migrate.js'), '');
      await writeFile(join(path, 'release.json'), JSON.stringify({ ...releaseManifest(version), databaseCompatibility: dbContract }));
    }
    switchPointers(runtime, current);
    await writeFile(join(runtime, 'database-state.json'), JSON.stringify({ databaseCompatibility: contract }));
    expect(bootstrapRuntime(runtime, bootstrap)).toBe(current);
    expect(JSON.parse(await readFile(join(runtime, 'state.json'), 'utf8')).lastError).toContain('DATABASE_INCOMPATIBLE');
    expect(readPending(runtime)).toBeNull();
  });
  it('does not rerun an exhausted migration after a fresh Runner process starts', async () => {
    const root = await tempRoot(); const runtime = join(root, 'runtime'); const bootstrap = join(root, 'bootstrap');
    await mkdir(bootstrap); await mkdir(runtime);
    const marker = join(root, 'migration-ran');
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.4.0')));
    await writeFile(join(bootstrap, 'server.js'), 'process.exit(1)');
    await writeFile(join(bootstrap, 'migrate.js'), `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'bad');`);
    await writeFile(join(runtime, 'state.json'), JSON.stringify({ startupBlocked: true, updateState: 'failed' }));
    const child = spawn(process.execPath, [fileURLToPath(new URL('./docker-runner.mjs', import.meta.url))], {
      env: { ...process.env, DB_TYPE: 'sqlite', DB_URL: '', METAPI_BOOTSTRAP_DIR: bootstrap, UPDATE_CENTER_RUNTIME_DIR: runtime }, stdio: 'ignore',
    });
    expect((await once(child, 'exit'))[0]).toBe(1);
    await expect(readFile(marker)).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('rejects matching health JSON that settles after the overall deadline', async () => {
    const clock = vi.spyOn(Date, 'now').mockReturnValue(1000);
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue({ ok: true, json: async () => {
      clock.mockReturnValue(1101); return { status: 'ok', ready: true, version: '1.4.0' };
    } } as Response);
    try { await expect(waitForHealth('1.4.0', 1, 100, 10)).rejects.toThrow(); }
    finally { fetchMock.mockRestore(); clock.mockRestore(); }
  });

  it('SQLite 启动前拒绝外部连接串，不转换成工作目录中的文件名', () => {
    const env = { DB_TYPE: 'sqlite', DB_URL: 'postgres://user:private-fixture@127.0.0.1:1/sample' };
    expect(() => stableDatabaseEnv(env, '/app')).toThrow(/SQLite 连接串不能是网络 URL/);
    expect(stableDatabaseEnv({ ...env, DB_TYPE: 'postgres' }, '/app').DB_URL).toBe(env.DB_URL);
    expect(stableDatabaseEnv({ DB_TYPE: 'sqlite', DB_URL: 'file:///tmp/test%20db' }, '/app').DB_URL).toBe('file:///tmp/test%20db');
  });
  it('SQLite file URLs must stay on the local host', () => {
    expect(() => stableDatabaseEnv({ DB_TYPE: 'sqlite', DB_URL: 'file://remote.example/tmp/hub.db' }, '/app')).toThrow('SQLite 文件地址无效');
    expect(stableDatabaseEnv({ DB_TYPE: 'sqlite', DB_URL: 'file://localhost/tmp/hub.db' }, '/app').DB_URL).toBe('file://localhost/tmp/hub.db');
  });
  it('leaves pending update metadata untouched when the SQLite target is invalid', async () => {
    const root = await tempRoot();
    const bootstrap = join(root, 'bootstrap');
    const runtime = join(root, 'runtime');
    await mkdir(bootstrap, { recursive: true });
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.4.0')));
    await writeFile(join(bootstrap, 'server.js'), '');
    await writeFile(join(bootstrap, 'migrate.js'), '');
    const pending = JSON.stringify({ schemaVersion: 1, taskId: 'keep-me', targetVersion: '1.4.0', rollbackBudget: 1 });
    await mkdir(runtime, { recursive: true });
    await writeFile(join(runtime, 'pending.json'), pending);
    vi.stubEnv('METAPI_BOOTSTRAP_DIR', bootstrap);
    vi.stubEnv('UPDATE_CENTER_RUNTIME_DIR', runtime);
    vi.stubEnv('DB_TYPE', 'sqlite');
    vi.stubEnv('DB_URL', 'file://remote.example/tmp/hub.db');
    await expect(run()).rejects.toThrow('SQLite 文件地址无效');
    await expect(readFile(join(runtime, 'pending.json'), 'utf8')).resolves.toBe(pending);
  });

  it.each(['./data/hub.db', 'sqlite://./data/hub.db'])('resolves SQLite %s against a stable cwd', (DB_URL) => {
    const env = stableDatabaseEnv({ DB_TYPE: 'sqlite', DB_URL, DATA_DIR: './data' }, '/app');
    expect(env.DB_URL).toBe('/app/data/hub.db'); expect(env.DATA_DIR).toBe('/app/data');
  });
  it('times out and reaps a stalled migration before persisting terminal failure', async () => {
    const root = await tempRoot(); const runtime = join(root, 'runtime'); const bootstrap = join(root, 'bootstrap');
    await mkdir(bootstrap);
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.4.0')));
    await writeFile(join(bootstrap, 'server.js'), '');
    await writeFile(join(bootstrap, 'migrate.js'), '');
    await writeFile(join(bootstrap, 'server.js'), 'process.exit(99)');
    await writeFile(join(bootstrap, 'migrate.js'), `require('node:fs').writeFileSync(${JSON.stringify(join(root, 'pid'))}, String(process.pid)); setInterval(() => {}, 100);`);
    const runner = spawn(process.execPath, ['--input-type=module', '-e',
      `import { run } from ${JSON.stringify(new URL('./docker-runner.mjs', import.meta.url).href)}; await run({ migrationTimeoutMs: 1_500, childStopGraceMs: 100 });`], {
      env: { ...process.env, DATA_DIR: join(root, 'data'), DB_TYPE: 'sqlite', DB_URL: '', METAPI_BOOTSTRAP_DIR: bootstrap, UPDATE_CENTER_RUNTIME_DIR: runtime }, stdio: 'ignore',
    });
    try {
      expect((await once(runner, 'exit'))[0]).toBe(1);
      const pid = Number(await readFile(join(root, 'pid'), 'utf8'));
      expect(() => process.kill(pid, 0)).toThrow();
      expect(JSON.parse(await readFile(join(runtime, 'state.json'), 'utf8')).lastError).toContain('migration timed out');
    } finally { runner.kill('SIGKILL'); }
  });

  it('does not start a server after shutdown arrives during a migration that exits successfully', async () => {
    const root = await tempRoot(); const runtime = join(root, 'runtime'); const bootstrap = join(root, 'bootstrap');
    await mkdir(bootstrap); await mkdir(join(root, 'data'));
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.4.0')));
    await writeFile(join(bootstrap, 'server.js'), "require('node:fs').writeFileSync(require('node:path').join(process.env.DATA_DIR, 'unexpected-server'), 'started'); setInterval(() => {}, 100);");
    await writeFile(join(bootstrap, 'migrate.js'), "process.on('SIGTERM', () => process.exit(0)); require('node:fs').writeFileSync(require('node:path').join(process.env.DATA_DIR, 'migration.pid'), String(process.pid)); setInterval(() => {}, 100);");
    const runner = spawn(process.execPath, ['--input-type=module', '-e',
      "const { run } = await import(process.argv[1]); await run({ childStopGraceMs: 100 });", new URL('./docker-runner.mjs', import.meta.url).href], {
      env: { ...process.env, DATA_DIR: join(root, 'data'), DB_TYPE: 'sqlite', DB_URL: '', METAPI_BOOTSTRAP_DIR: bootstrap, UPDATE_CENTER_RUNTIME_DIR: runtime }, stdio: 'ignore',
    });
    const exited = once(runner, 'exit');
    try {
      await vi.waitFor(async () => expect(Number(await readFile(join(root, 'data', 'migration.pid'), 'utf8'))).toBeGreaterThan(0), { timeout: 5000 });
      runner.kill('SIGTERM');
      expect((await exited)[0]).toBe(0);
      await expect(readFile(join(root, 'data', 'unexpected-server'))).rejects.toMatchObject({ code: 'ENOENT' });
      const state = JSON.parse(await readFile(join(runtime, 'state.json'), 'utf8'));
      expect(state.updateState).not.toBe('healthy');
    } finally { runner.kill('SIGKILL'); }
  }, 10000);

  it('reaps a healthy server when saving the terminal state fails', async () => {
    const root = await tempRoot(); const runtime = join(root, 'runtime'); const bootstrap = join(root, 'bootstrap');
    await mkdir(bootstrap);
    const reservation = createServer();
    await new Promise<void>((resolve) => reservation.listen(0, '127.0.0.1', resolve));
    const address = reservation.address(); await new Promise<void>((resolve) => reservation.close(() => resolve()));
    if (!address || typeof address === 'string') throw new Error('missing port');
    await writeFile(join(bootstrap, 'release.json'), JSON.stringify(releaseManifest('1.4.0')));
    await writeFile(join(bootstrap, 'migrate.js'), '');
    const marker = join(root, 'server.pid');
    await writeFile(join(bootstrap, 'server.js'), `require('node:fs').writeFileSync(${JSON.stringify(marker)}, String(process.pid));
      require('node:http').createServer((req,res) => res.end(JSON.stringify({ status: 'ok', ready: true, version: '1.4.0' }))).listen(Number(process.env.PORT), '127.0.0.1');`);
    vi.stubEnv('METAPI_BOOTSTRAP_DIR', bootstrap); vi.stubEnv('UPDATE_CENTER_RUNTIME_DIR', runtime);
    vi.stubEnv('PORT', String(address.port)); vi.stubEnv('DATA_DIR', join(root, 'data')); vi.stubEnv('DB_TYPE', 'sqlite'); vi.stubEnv('DB_URL', '');
    runtimeFaults.failHealthyWrite = true;
    try {
      await expect(run({ healthTimeoutMs: 2000, childStopGraceMs: 200 })).rejects.toThrow('terminal state write failed');
      const pid = Number(await readFile(marker, 'utf8')); expect(() => process.kill(pid, 0)).toThrow();
    } finally {
      try { process.kill(Number(await readFile(marker, 'utf8')), 'SIGKILL'); } catch {}
    }
  });

  it('restores current/previous pointers and preserves pending when same-version replacement fails', async () => {
    const root = await tempRoot();
    const runtime = join(root, 'runtime');
    await mkdir(runtime, { recursive: true });
    const bootstrap = await makeRelease(join(root, 'bootstrap'), '1.4.0');
    await makeRelease(join(runtime, 'releases', '1.4.0'), '1.4.0', runtimeNodeMajor() - 1);
    await symlink('releases/1.4.0', join(runtime, 'current'));
    await symlink('releases/1.4.0', join(runtime, 'previous'));
    await stagePending(runtime, '1.4.0', null);

    runtimeFaults.failBootstrapInstallTo = join(runtime, 'releases', '1.4.0');
    expect(() => bootstrapRuntime(runtime, bootstrap)).toThrow('bootstrap install rename failed');
    await expect(readFile(join(runtime, 'releases', '1.4.0', 'release.json'), 'utf8')).resolves.toContain('1.4.0');
    await expect(readFile(join(runtime, 'current', 'release.json'), 'utf8')).resolves.toContain('1.4.0');
    await expect(readFile(join(runtime, 'previous', 'release.json'), 'utf8')).resolves.toContain('1.4.0');
    await expect(readFile(join(runtime, 'pending.json'), 'utf8')).resolves.toContain('1.4.0');
  });

});
