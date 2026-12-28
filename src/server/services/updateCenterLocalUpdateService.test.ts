import { afterEach, describe, expect, it, vi } from 'vitest';
import * as tar from 'tar';
import * as undici from 'undici';
import * as signatureService from './updateCenterReleaseSignature.js';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, readFile, readlink, rm, symlink, writeFile } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { tmpdir } from 'node:os';

import {
  acquireUpdateCenterLock,
  downloadUpdateCenterAsset,
  extractUpdateCenterArchive,
  getUpdateCenterRuntimeCapability,
  getUpdateCenterLocalStatus,
  installUpdateCenterRelease,
  listInstalledUpdateCenterVersions,
  rollbackPendingUpdateCenter,
  rollbackUpdateCenter,
  validateUpdateCenterBundle,
} from './updateCenterLocalUpdateService.js';
import { clearUpdateCenterPendingState, loadUpdateCenterPendingState, loadUpdateCenterRuntimeState } from './updateCenterRuntimeStateService.js';

vi.mock('undici', async (original) => ({ ...await original<typeof import('undici')>(), fetch: vi.fn() }));

const faults = vi.hoisted(() => ({ shortWrite: false, ownerWrite: false, stateWrite: false, restorePointer: false, pointerWrites: 0, failedSwitch: false, previousWrites: 0, readonlyRoot: '' }));
vi.mock('node:fs/promises', async () => {
  const actual = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises');
  return { ...actual,
    mkdir: async (...args: Parameters<typeof actual.mkdir>) => {
      if (faults.readonlyRoot && String(args[0]).startsWith(faults.readonlyRoot)) throw Object.assign(new Error('read-only runtime'), { code: 'EROFS' });
      return actual.mkdir(...args);
    },
    writeFile: async (...args: Parameters<typeof actual.writeFile>) => {
      if (faults.ownerWrite && String(args[0]).includes('.update.lock.tmp-')) throw Object.assign(new Error('owner write failed'), { code: 'ENOSPC' });
      return actual.writeFile(...args);
    },
    rename: async (from: string, to: string) => {
      if (faults.stateWrite && basename(to) === 'state.json' && JSON.parse(await actual.readFile(from, 'utf8')).updateState === 'restarting') throw new Error('state write failed');
      if (faults.failedSwitch && ((basename(to) === 'previous' && ++faults.previousWrites > 1) || basename(to) === 'current')) throw new Error('pointer failure');
      if (faults.restorePointer && basename(to) === 'current' && ++faults.pointerWrites > 1) throw new Error('restore failed');
      return actual.rename(from, to);
    },
    open: async (...args: Parameters<typeof actual.open>) => {
      const handle = await actual.open(...args);
      if (faults.shortWrite) {
        const write = handle.write.bind(handle);
        handle.write = ((buffer: Buffer, offset: number, length: number) => write(buffer, offset, Math.min(length, 2))) as typeof handle.write;
      }
      return handle;
    },
  };
});

const temporaryRoots: string[] = [];
const compatibleDatabase = { schemaFingerprint: 'a'.repeat(64), migrations: [{ id: '0000_base', hash: 'b'.repeat(64) }] };

const runtimeNodeMajor = Number.parseInt(process.versions.node.split('.')[0] || '0', 10);

async function makeTempRoot(): Promise<string> {
  const root = join(tmpdir(), `metapi-update-center-local-${Date.now()}-${Math.random().toString(16).slice(2)}`);
  temporaryRoots.push(root);
  await mkdir(root, { recursive: true });
  return root;
}

async function makeArchive(root: string, version: string, nodeMajor = runtimeNodeMajor, databaseCompatibility?: typeof compatibleDatabase): Promise<string> {
  const source = join(root, `source-${version}`);
  await mkdir(join(source, 'dist/server'), { recursive: true });
  await writeFile(join(source, 'dist/server/index.js'), `console.log(${JSON.stringify(version)});\n`);
  await writeFile(join(source, 'dist/server/migrate.js'), 'module.exports = {};\n');
  await writeFile(join(source, 'release.json'), JSON.stringify({
    schemaVersion: 1,
    version,
    channel: version.includes('-dev.') ? 'development' : 'stable',
    ...(databaseCompatibility ? { databaseCompatibility } : {}),
    platform: 'linux',
    arch: 'amd64',
    nodeMajor,
    entrypoint: 'dist/server/index.js',
    migrationEntrypoint: 'dist/server/migrate.js',
  }));
  const archive = join(root, `metapi-server-v${version}-linux-amd64.tar.gz`);
  await tar.c({ cwd: source, file: archive, gzip: true, portable: true }, ['.']);
  return archive;
}

afterEach(async () => {
  Object.assign(faults, { shortWrite: false, ownerWrite: false, stateWrite: false, restorePointer: false, pointerWrites: 0, failedSwitch: false, previousWrites: 0, readonlyRoot: '' });
  while (temporaryRoots.length) {
    await rm(temporaryRoots.pop()!, { recursive: true, force: true });
  }
});

describe('updateCenterLocalUpdateService', () => {
  it.each(['.', '..'])('rejects taskId %s without deleting runtime directories', async (taskId) => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    await mkdir(join(runtime, 'staging'), { recursive: true });
    const marker = join(runtime, 'keep.txt');
    await writeFile(marker, 'preserved');
    await expect(installUpdateCenterRelease({ taskId, runtimeDir: runtime, platform: 'linux', architecture: 'amd64',
      enforcePersistent: false, archivePath: join(root, 'missing.tar.gz'), targetVersion: '1.4.0',
    })).rejects.toMatchObject({ code: 'INVALID_TASK_ID' });
    expect(await readFile(marker, 'utf8')).toBe('preserved');
  });

  it('installs full development versions and explicitly switches back to an installed compatible stable release', async () => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    const options = { runtimeDir: runtime, platform: 'linux', architecture: 'amd64', enforcePersistent: false, validateNativeModules: false } as const;
    for (const version of ['1.4.0', '1.4.1-dev.1', '1.4.1-dev.2']) {
      const archive = await makeArchive(root, version, runtimeNodeMajor, compatibleDatabase);
      await installUpdateCenterRelease({ ...options, channel: 'development', archivePath: archive, targetVersion: version });
      expect(await readlink(join(runtime, 'current'))).toBe(`releases/${version}`);
      expect((await loadUpdateCenterPendingState(runtime))?.targetVersion).toBe(version);
      await clearUpdateCenterPendingState(runtime);
    }
    const result = await installUpdateCenterRelease({ ...options, channel: 'stable', targetVersion: '1.4.0' });
    expect(result.targetVersion).toBe('1.4.0');
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.4.0');
    expect(await readlink(join(runtime, 'previous'))).toBe('releases/1.4.1-dev.2');
  });

  it('rejects incompatible switching after a newer database migration was attempted', async () => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    const options = { runtimeDir: runtime, platform: 'linux', architecture: 'amd64', enforcePersistent: false, validateNativeModules: false } as const;
    const nextDatabase = { schemaFingerprint: 'c'.repeat(64), migrations: [...compatibleDatabase.migrations, { id: '0001_next', hash: 'd'.repeat(64) }] };
    for (const [version, contract] of [['1.4.0', compatibleDatabase], ['1.5.0-dev.1', compatibleDatabase]] as const) {
      const archive = await makeArchive(root, version, runtimeNodeMajor, contract);
      await installUpdateCenterRelease({ ...options, channel: 'development', archivePath: archive, targetVersion: version });
      await clearUpdateCenterPendingState(runtime);
    }
    await writeFile(join(runtime, 'database-state.json'), JSON.stringify({ databaseCompatibility: nextDatabase, phase: 'attempting' }));
    await expect(rollbackUpdateCenter({ ...options, targetVersion: '1.4.0' })).rejects.toMatchObject({ code: 'DATABASE_INCOMPATIBLE' });
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.5.0-dev.1');
    expect(await loadUpdateCenterPendingState(runtime)).toBeNull();
  });

  it('rejects a development archive in stable mode without changing the runtime pointer', async () => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    const archive = await makeArchive(root, '1.4.1-dev.1', runtimeNodeMajor, compatibleDatabase);
    await expect(installUpdateCenterRelease({ runtimeDir: runtime, platform: 'linux', architecture: 'amd64', enforcePersistent: false,
      validateNativeModules: false, channel: 'stable', targetVersion: '1.4.1-dev.1', archivePath: archive,
    })).rejects.toMatchObject({ code: 'CHANNEL_MISMATCH' });
    await expect(readlink(join(runtime, 'current'))).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('allowlists HTTPS GitHub release hosts and rejects arbitrary URLs', async () => {
    const root = await makeTempRoot();
    const payload = Buffer.from('metapi');
    const digest = createHash('sha256').update(payload).digest('hex');
    let fetchCount = 0;
    const fetchImpl = async (url: string) => {
      fetchCount += 1;
      if (fetchCount === 1) return new Response(null, { status: 302, headers: { location: 'https://objects.githubusercontent.com/release' } });
      expect(url).toBe('https://objects.githubusercontent.com/release');
      return new Response(payload, { status: 200, headers: { 'content-length': String(payload.length) } });
    };
    await expect(downloadUpdateCenterAsset({
      url: 'https://github.com/release',
      destination: join(root, 'asset'),
      expectedSha256: digest,
      fetchImpl: fetchImpl as never,
    })).resolves.toMatchObject({ sha256: digest, size: payload.length });
    await expect(downloadUpdateCenterAsset({
      url: 'http://github.com/release',
      destination: join(root, 'insecure'),
      fetchImpl: fetchImpl as never,
    })).rejects.toMatchObject({ code: 'INSECURE_DOWNLOAD_URL' });
    await expect(downloadUpdateCenterAsset({
      url: 'https://evil.example/release',
      destination: join(root, 'evil'),
      fetchImpl: fetchImpl as never,
    })).rejects.toMatchObject({ code: 'UNTRUSTED_DOWNLOAD_HOST' });
  });

  it('bounds metadata downloads even without a content-length header', async () => {
    const root = await makeTempRoot();
    const destination = join(root, 'checksums.txt');
    await expect(downloadUpdateCenterAsset({
      url: 'https://github.com/release',
      destination,
      maxBytes: 4,
      fetchImpl: vi.fn().mockResolvedValue(new Response('over limit')),
    })).rejects.toMatchObject({ code: 'DOWNLOAD_TOO_LARGE' });
    await expect(readFile(destination)).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('requires a signature asset before downloading a remote archive', async () => {
    const root = await makeTempRoot();
    const version = '1.4.0';
    await expect(installUpdateCenterRelease({
      runtimeDir: root,
      platform: 'linux',
      architecture: 'amd64',
      enforcePersistent: false,
      validateNativeModules: false,
      targetVersion: version,
      candidate: {
        source: 'github-release',
        rawVersion: version,
        normalizedVersion: version,
        displayVersion: version,
        url: null,
        tagName: `v${version}`,
        digest: null,
        publishedAt: null,
        assets: [{
          name: `metapi-server-v${version}-linux-amd64.tar.gz`,
          downloadUrl: 'https://github.com/release',
          size: null,
          contentType: null,
        }],
      },
    })).rejects.toMatchObject({ code: 'SIGNATURE_MISSING' });
  });

  it.each([
    ['checksum-duplicate', 'CHECKSUM_CONFLICT'],
    ['checksum-missing', 'CHECKSUM_MISSING'],
    ['swapped', 'CHECKSUM_MISMATCH'],
  ] as const)('checks signed entries before switching the runtime (%s)', async (scenario, code) => {
    const root = await makeTempRoot();
    const version = '1.4.0';
    const name = `metapi-server-v${version}-linux-amd64.tar.gz`;
    const asset = (file: string) => ({ name: file, downloadUrl: `https://github.com/${file}`, size: null, contentType: null });
    const signature = signatureService.RELEASE_CHECKSUM_SIGNATURE_ASSET;
    const digest = 'a'.repeat(64);
    const other = 'b'.repeat(64);
    const manifest = {
      'checksum-duplicate': `${digest}  ${name}\n${other} *./${name}\n`,
      'checksum-missing': `${other}  other.tar.gz\n`,
      // 等值重复和大小写差异不影响下载，仍需核对归档内容。
      swapped: `${digest}  ${name}\r\n${digest.toUpperCase()} *./${name}\r\n`,
    }[scenario];
    const options = {
      runtimeDir: join(root, 'runtime'), platform: 'linux', architecture: 'amd64',
      enforcePersistent: false, validateNativeModules: false,
    } as const;
    await installUpdateCenterRelease({ ...options, targetVersion: '1.3.0', archivePath: await makeArchive(root, '1.3.0') });
    await clearUpdateCenterPendingState(options.runtimeDir);
    const verify = vi.spyOn(signatureService, 'verifyOfficialReleaseChecksums').mockResolvedValue();
    const download = vi.mocked(undici.fetch).mockImplementation(async (url) => {
      if (String(url).endsWith('/checksums.txt')) return new undici.Response(manifest);
      if (String(url).endsWith('/' + signature)) return new undici.Response('fixture');
      return new undici.Response('changed archive');
    });
    try {
      await expect(installUpdateCenterRelease({
        ...options,
        candidate: {
          source: 'github-release', rawVersion: version, normalizedVersion: version, displayVersion: version,
          url: null, tagName: `v${version}`, digest: null, publishedAt: null,
          assets: [asset(name), asset('checksums.txt'), asset(signature)],
        },
      })).rejects.toMatchObject({ code });
      expect(verify).toHaveBeenCalledOnce();
      expect(download).toHaveBeenCalledTimes(scenario === 'swapped' ? 3 : 2);
      expect(await readlink(join(options.runtimeDir, 'current'))).toBe('releases/1.3.0');
      expect(await loadUpdateCenterPendingState(options.runtimeDir)).toBeNull();
    } finally {
      verify.mockRestore();
      download.mockReset();
    }
  });

  it('rejects symbolic links in release archives before extraction', async () => {
    const root = await makeTempRoot();
    const source = join(root, 'source');
    await mkdir(source, { recursive: true });
    await symlink('/tmp', join(source, 'escape'));
    const archive = join(root, 'unsafe.tar.gz');
    await tar.c({ cwd: source, file: archive, gzip: true }, ['escape']);
    await expect(extractUpdateCenterArchive(archive, join(root, 'out'))).rejects.toMatchObject({
      code: 'UNSAFE_ARCHIVE',
    });
  });

  it('installs atomically, persists pending state, and rolls back to a local version', async () => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    const first = await makeArchive(root, '1.2.3');
    const second = await makeArchive(root, '1.3.0');
    const options = {
      runtimeDir: runtime,
      platform: 'linux' as const,
      architecture: 'amd64' as const,
      enforcePersistent: false,
      validateNativeModules: false,
    };
    await installUpdateCenterRelease({ ...options, archivePath: first, targetVersion: '1.2.3' });
    // A real runner clears the bootstrap transaction after health confirmation
    // before accepting another install request.
    await clearUpdateCenterPendingState(runtime);
    const result = await installUpdateCenterRelease({ ...options, archivePath: second, targetVersion: '1.3.0' });
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.3.0');
    expect(await readlink(join(runtime, 'previous'))).toBe('releases/1.2.3');
    expect(result.state.updateState).toBe('restarting');
    expect((await loadUpdateCenterPendingState(runtime))?.targetVersion).toBe('1.3.0');
    expect((await loadUpdateCenterRuntimeState(runtime)).restartPending).toBe(true);
    await clearUpdateCenterPendingState(runtime);
    await rollbackUpdateCenter({ ...options, targetVersion: '1.2.3' });
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.2.3');
    expect((await listInstalledUpdateCenterVersions(runtime)).filter((entry) => entry.current)).toHaveLength(1);
  });

  it('does not delete an already-installed release when a duplicate install is requested', async () => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    const archive = await makeArchive(root, '1.2.3');
    const options = {
      runtimeDir: runtime,
      archivePath: archive,
      targetVersion: '1.2.3',
      platform: 'linux' as const,
      architecture: 'amd64' as const,
      enforcePersistent: false,
      validateNativeModules: false,
    };

    await installUpdateCenterRelease(options);
    await clearUpdateCenterPendingState(runtime);
    await expect(installUpdateCenterRelease(options)).rejects.toMatchObject({ code: 'VERSION_ALREADY_INSTALLED' });
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.2.3');
    expect(await readFile(join(runtime, 'releases', '1.2.3', 'dist/server/index.js'), 'utf8')).toContain('1.2.3');
  });

  it('rejects a new install while a persisted restart transaction is pending', async () => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    const first = await makeArchive(root, '1.2.3');
    const second = await makeArchive(root, '1.3.0');
    const options = {
      runtimeDir: runtime,
      platform: 'linux' as const,
      architecture: 'amd64' as const,
      enforcePersistent: false,
      validateNativeModules: false,
    };

    await installUpdateCenterRelease({ ...options, archivePath: first, targetVersion: '1.2.3' });
    await expect(installUpdateCenterRelease({ ...options, archivePath: second, targetVersion: '1.3.0' })).rejects.toMatchObject({
      code: 'RESTART_PENDING',
    });
    expect((await loadUpdateCenterPendingState(runtime))?.targetVersion).toBe('1.2.3');
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.2.3');
  });

  it('refuses a second writer while the update lock is held', async () => {
    const root = await makeTempRoot();
    const release = await acquireUpdateCenterLock(root, 'first');
    await expect(acquireUpdateCenterLock(root, 'second')).rejects.toMatchObject({
      code: 'UPDATE_IN_PROGRESS',
    });
    await release();
  });

  it('reclaims a lock owned by a process that no longer exists', async () => {
    const root = await makeTempRoot();
    await writeFile(join(root, '.update.lock'), JSON.stringify({ pid: 999999, taskId: 'dead' }));
    const release = await acquireUpdateCenterLock(root, 'replacement');
    expect(JSON.parse(await readFile(join(root, '.update.lock'), 'utf8'))).toMatchObject({
      taskId: 'replacement', pid: process.pid,
    });
    await release();
  });

  it('does not release a lock that has been replaced by another owner', async () => {
    const root = await makeTempRoot();
    const release = await acquireUpdateCenterLock(root, 'first');
    await writeFile(join(root, '.update.lock'), JSON.stringify({ taskId: 'second', pid: process.pid, token: 'replacement' }));
    await release();
    expect(await readFile(join(root, '.update.lock'), 'utf8')).toContain('replacement');
  });

  it('does not overwrite runtime state when a concurrent install cannot acquire the lock', async () => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    const archive = await makeArchive(root, '1.3.0');
    const release = await acquireUpdateCenterLock(runtime, 'first');
    await expect(installUpdateCenterRelease({
      runtimeDir: runtime,
      archivePath: archive,
      targetVersion: '1.3.0',
      platform: 'linux',
      architecture: 'amd64',
      enforcePersistent: false,
      validateNativeModules: false,
    })).rejects.toMatchObject({ code: 'UPDATE_IN_PROGRESS' });
    expect((await loadUpdateCenterRuntimeState(runtime)).updateState).toBe('idle');
    await release();
  });

  it('reports unsupported capability when persistence is not opted in', async () => {
    const root = await makeTempRoot();
    const capability = await getUpdateCenterRuntimeCapability({
      runtimeDir: root,
      platform: 'linux',
      architecture: 'amd64',
      persistent: false,
    });
    expect(capability.supported).toBe(false);
    expect(capability.reason).toContain('UPDATE_CENTER_RUNTIME_PERSISTENT=true');
  });

  it('reports an unsafe runtime layout before writable checks', async () => {
    const root = await makeTempRoot();
    const outside = join(root, 'outside');
    await mkdir(outside, { recursive: true });
    const runtime = join(root, 'runtime');
    await mkdir(runtime, { recursive: true });
    await symlink(outside, join(runtime, 'releases'));

    await expect(installUpdateCenterRelease({
      runtimeDir: runtime,
      archivePath: await makeArchive(root, '1.2.3'),
      targetVersion: '1.2.3',
      platform: 'linux',
      architecture: 'amd64',
      enforcePersistent: false,
      validateNativeModules: false,
    })).rejects.toMatchObject({ code: 'RUNTIME_PATH_UNSAFE' });
    await expect(listInstalledUpdateCenterVersions(runtime)).resolves.toEqual([]);
  });

  it('rejects existing invalid current or previous pointers instead of overwriting them', async () => {
    for (const pointer of ['current', 'previous'] as const) {
      const root = await makeTempRoot();
      const runtime = join(root, 'runtime');
      await mkdir(join(runtime, 'releases'), { recursive: true });
      await mkdir(join(runtime, 'staging'), { recursive: true });
      const pointerPath = join(runtime, pointer);
      await writeFile(pointerPath, 'do not overwrite');

      await expect(installUpdateCenterRelease({
        runtimeDir: runtime,
        archivePath: await makeArchive(root, '1.2.3'),
        targetVersion: '1.2.3',
        platform: 'linux',
        architecture: 'amd64',
        enforcePersistent: false,
        validateNativeModules: false,
      })).rejects.toMatchObject({ code: 'RUNTIME_PATH_UNSAFE' });
      await expect(readFile(pointerPath, 'utf8')).resolves.toBe('do not overwrite');
    }
  });

  it('reports platform and architecture failures before persistence checks', async () => {
    const root = await makeTempRoot();
    await expect(installUpdateCenterRelease({
      runtimeDir: join(root, 'runtime'),
      platform: 'darwin',
      architecture: 'amd64',
      validateNativeModules: false,
    })).rejects.toMatchObject({ code: 'UNSUPPORTED_PLATFORM' });
  });

  it('validates manifest entrypoint and Node major', async () => {
    const root = await makeTempRoot();
    const bundle = join(root, 'bundle');
    await mkdir(join(bundle, 'dist/server'), { recursive: true });
    await writeFile(join(bundle, 'dist/server/index.js'), '');
    await writeFile(join(bundle, 'dist/server/migrate.js'), '');
    await writeFile(join(bundle, 'release.json'), JSON.stringify({
      schemaVersion: 1,
      version: '1.2.3',
      channel: 'stable',
      platform: 'linux',
      arch: 'amd64',
      nodeMajor: 99,
      entrypoint: 'dist/server/index.js',
      migrationEntrypoint: 'dist/server/migrate.js',
    }));
    await expect(validateUpdateCenterBundle({
      bundleDir: bundle,
      architecture: 'amd64',
      expectedNodeMajor: 22,
      validateNativeModules: false,
    })).rejects.toMatchObject({ code: 'NODE_VERSION_MISMATCH' });

    await writeFile(join(bundle, 'release.json'), JSON.stringify({
      schemaVersion: 1.9,
      version: '1.2.3',
      channel: 'stable',
      platform: 'linux',
      arch: 'amd64',
      nodeMajor: 22,
      entrypoint: 'dist/server/index.js',
      migrationEntrypoint: 'dist/server/migrate.js',
    }));
    await expect(validateUpdateCenterBundle({
      bundleDir: bundle,
      architecture: 'amd64',
      expectedNodeMajor: 22,
      validateNativeModules: false,
    })).rejects.toMatchObject({ code: 'INVALID_MANIFEST' });

    for (const nodeMajor of [22.5, '22foo']) {
      await writeFile(join(bundle, 'release.json'), JSON.stringify({
        schemaVersion: 1,
        version: '1.2.3',
        channel: 'stable',
        platform: 'linux',
        arch: 'amd64',
        nodeMajor,
        entrypoint: 'dist/server/index.js',
        migrationEntrypoint: 'dist/server/migrate.js',
      }));
      await expect(validateUpdateCenterBundle({
        bundleDir: bundle,
        architecture: 'amd64',
        expectedNodeMajor: 22,
        validateNativeModules: false,
      })).rejects.toMatchObject({ code: 'INVALID_MANIFEST' });
    }
  });

  it('rejects a symlinked bundle root or manifest before reading it', async () => {
    const root = await makeTempRoot();
    const realBundle = join(root, 'real-bundle');
    const linkedBundle = join(root, 'linked-bundle');
    await mkdir(realBundle, { recursive: true });
    await writeFile(join(realBundle, 'release.json'), '{}');
    await symlink(realBundle, linkedBundle);

    await expect(validateUpdateCenterBundle({
      bundleDir: linkedBundle,
      architecture: 'amd64',
      expectedNodeMajor: 22,
      validateNativeModules: false,
    })).rejects.toMatchObject({ code: 'UNSAFE_ARCHIVE' });

    const manifestTarget = join(root, 'manifest-outside.json');
    const regularBundle = join(root, 'regular-bundle');
    await mkdir(regularBundle, { recursive: true });
    await writeFile(manifestTarget, '{}');
    await symlink(manifestTarget, join(regularBundle, 'release.json'));
    await expect(validateUpdateCenterBundle({
      bundleDir: regularBundle,
      architecture: 'amd64',
      expectedNodeMajor: 22,
      validateNativeModules: false,
    })).rejects.toMatchObject({ code: 'UNSAFE_ARCHIVE' });
  });

  it('loads a bundled better-sqlite3 native addon before installation', async () => {
    const root = await makeTempRoot();
    const bundle = join(root, 'bundle-native');
    const addonDirectory = join(bundle, 'node_modules/better-sqlite3/build/Release');
    await mkdir(join(bundle, 'dist/server'), { recursive: true });
    await mkdir(addonDirectory, { recursive: true });
    await writeFile(join(bundle, 'dist/server/index.js'), '');
    await writeFile(join(bundle, 'dist/server/migrate.js'), '');
    await copyFile(
      join(process.cwd(), 'node_modules/better-sqlite3/build/Release/better_sqlite3.node'),
      join(addonDirectory, 'better_sqlite3.node'),
    );
    await writeFile(join(bundle, 'release.json'), JSON.stringify({
      schemaVersion: 1,
      version: '1.2.3',
      channel: 'stable',
      platform: 'linux',
      arch: process.arch === 'arm64' ? 'arm64' : 'amd64',
      nodeMajor: runtimeNodeMajor,
      entrypoint: 'dist/server/index.js',
      migrationEntrypoint: 'dist/server/migrate.js',
    }));

    await expect(validateUpdateCenterBundle({
      bundleDir: bundle,
      architecture: process.arch === 'arm64' ? 'arm64' : 'amd64',
    })).resolves.toMatchObject({ version: '1.2.3' });
  });

  it('does not treat the archive checksum as the manifest payload checksum', async () => {
    const root = await makeTempRoot();
    const archive = await makeArchive(root, '1.2.3');
    const source = join(root, 'source-1.2.3');
    const archiveDigest = createHash('sha256').update(await readFile(archive)).digest('hex');
    await writeFile(join(source, 'release.json'), JSON.stringify({
      schemaVersion: 1,
      version: '1.2.3',
      channel: 'stable',
      platform: 'linux',
      arch: 'amd64',
      nodeMajor: runtimeNodeMajor,
      entrypoint: 'dist/server/index.js',
      migrationEntrypoint: 'dist/server/migrate.js',
      artifactName: 'metapi-server-v1.2.3-linux-amd64.tar.gz',
      artifactSha256: archiveDigest,
    }));
    await tar.c({ cwd: source, file: archive, gzip: true, portable: true }, ['.']);

    await expect(installUpdateCenterRelease({
      runtimeDir: join(root, 'runtime'),
      archivePath: archive,
      targetVersion: '1.2.3',
      platform: 'linux',
      architecture: 'amd64',
      enforcePersistent: false,
      validateNativeModules: false,
    })).rejects.toMatchObject({ code: 'CHECKSUM_MISMATCH' });
  });

  it('blocks an incompatible previous in status, pending recovery and manual rollback', async () => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    const first = await makeArchive(root, '1.2.3');
    const second = await makeArchive(root, '1.3.0');
    const options = {
      runtimeDir: runtime,
      platform: 'linux' as const,
      architecture: 'amd64' as const,
      enforcePersistent: false,
      validateNativeModules: false,
    };
    await installUpdateCenterRelease({ ...options, archivePath: first, targetVersion: '1.2.3' });
    await clearUpdateCenterPendingState(runtime);
    await installUpdateCenterRelease({ ...options, archivePath: second, targetVersion: '1.3.0' });
    await writeFile(join(runtime, 'releases', '1.2.3', 'release.json'), JSON.stringify({
      ...JSON.parse(await readFile(join(runtime, 'releases', '1.2.3', 'release.json'), 'utf8')),
      nodeMajor: runtimeNodeMajor - 1,
    }));

    const { installedVersions } = await getUpdateCenterLocalStatus(runtime);
    expect(installedVersions.find(entry => entry.previous)?.switchBlockedReason).toContain('Docker 镜像');
    await expect(rollbackPendingUpdateCenter(new Error('candidate failed'), runtime)).resolves.toMatchObject({
      updateState: 'failed', restartPending: false, lastError: expect.stringContaining('Docker 镜像'),
    });
    expect(await loadUpdateCenterPendingState(runtime)).toBeNull();
    await expect(rollbackUpdateCenter({ ...options, targetVersion: '1.2.3' })).rejects.toMatchObject({
      code: 'NODE_VERSION_MISMATCH',
    });
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.3.0');
  });

  it('re-reads and validates the pending transaction while holding the rollback lock', async () => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    const first = await makeArchive(root, '1.2.3');
    const second = await makeArchive(root, '1.3.0');
    const options = {
      runtimeDir: runtime,
      platform: 'linux' as const,
      architecture: 'amd64' as const,
      enforcePersistent: false,
      validateNativeModules: false,
    };
    await installUpdateCenterRelease({ ...options, archivePath: first, targetVersion: '1.2.3' });
    await clearUpdateCenterPendingState(runtime);
    await installUpdateCenterRelease({ ...options, archivePath: second, targetVersion: '1.3.0' });
    expect(await loadUpdateCenterPendingState(runtime)).toBeTruthy();
    await expect(rollbackPendingUpdateCenter(new Error('candidate failed'), runtime)).resolves.toMatchObject({
      updateState: 'rolled_back',
      currentVersion: '1.2.3',
    });
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.2.3');
    expect(await readlink(join(runtime, 'previous'))).toBe('releases/1.3.0');
    expect(await loadUpdateCenterPendingState(runtime)).toBeNull();
  });

  it('does not overwrite an existing pending transaction during manual rollback', async () => {
    const root = await makeTempRoot();
    const runtime = join(root, 'runtime');
    const first = await makeArchive(root, '1.2.3');
    const second = await makeArchive(root, '1.3.0');
    const options = {
      runtimeDir: runtime,
      platform: 'linux' as const,
      architecture: 'amd64' as const,
      enforcePersistent: false,
      validateNativeModules: false,
    };
    await installUpdateCenterRelease({ ...options, archivePath: first, targetVersion: '1.2.3' });
    await clearUpdateCenterPendingState(runtime);
    await installUpdateCenterRelease({ ...options, archivePath: second, targetVersion: '1.3.0' });
    const pending = await loadUpdateCenterPendingState(runtime);
    await expect(rollbackUpdateCenter({ ...options, targetVersion: '1.2.3' })).rejects.toMatchObject({ code: 'RESTART_PENDING' });
    await expect(loadUpdateCenterPendingState(runtime)).resolves.toMatchObject({ taskId: pending?.taskId, targetVersion: '1.3.0' });
  });
  it('writes every byte when the filesystem accepts only part of each chunk', async () => {
    const root = await makeTempRoot(); const destination = join(root, 'download'); faults.shortWrite = true;
    const payload = 'short writes need a loop';
    await expect(downloadUpdateCenterAsset({ url: 'https://github.com/release', destination, fetchImpl: vi.fn().mockResolvedValue(new Response(payload)) })).resolves.toMatchObject({ size: payload.length });
    expect(await readFile(destination, 'utf8')).toBe(payload);
  });
  it.each(['existing', 'large', 'http'])('cancels the body and preserves existing files on early %s rejection', async (failure) => {
    const root = await makeTempRoot(); const destination = join(root, 'download');
    if (failure === 'existing') await writeFile(destination, 'keep');
    const cancel = vi.fn();
    const response = new Response(new ReadableStream({ cancel }), { status: failure === 'http' ? 500 : 200, headers: failure === 'large' ? { 'content-length': '100' } : {} });
    await expect(downloadUpdateCenterAsset({ url: 'https://github.com/release', destination, maxBytes: 10, fetchImpl: vi.fn().mockResolvedValue(response) })).rejects.toMatchObject({ code: failure === 'existing' ? 'DOWNLOAD_WRITE_FAILED' : failure === 'large' ? 'DOWNLOAD_TOO_LARGE' : 'DOWNLOAD_FAILED' });
    expect(cancel).toHaveBeenCalledTimes(1);
    if (failure === 'existing') expect(await readFile(destination, 'utf8')).toBe('keep');
    else await expect(readFile(destination)).rejects.toMatchObject({ code: 'ENOENT' });
  });
  it('removes its incomplete owner file when lock initialization fails', async () => {
    const root = await makeTempRoot(); faults.ownerWrite = true;
    await expect(acquireUpdateCenterLock(root, 'failed')).rejects.toMatchObject({ code: 'LOCK_FAILED' });
    await expect(readFile(join(root, '.update.lock'))).rejects.toMatchObject({ code: 'ENOENT' });
    faults.ownerWrite = false; const release = await acquireUpdateCenterLock(root, 'retry'); await release();
  });
  it('does not clean the staging directory owned by an install with the same task ID', async () => {
    const root = await makeTempRoot(); const taskId = 'same-task';
    const staging = join(root, 'staging', taskId); await mkdir(staging, { recursive: true }); await writeFile(join(staging, 'keep'), 'first-owner');
    const release = await acquireUpdateCenterLock(root, taskId);
    try {
      await expect(installUpdateCenterRelease({ taskId, runtimeDir: root, platform: 'linux', architecture: 'amd64', enforcePersistent: false, targetVersion: '1.2.0' })).rejects.toMatchObject({ code: 'UPDATE_IN_PROGRESS' });
      expect(await readFile(join(staging, 'keep'), 'utf8')).toBe('first-owner');
    } finally { await release(); }
  });
  it('retains the selected candidate and pending record if compensation cannot restore current', async () => {
    const root = await makeTempRoot(); const runtime = join(root, 'runtime');
    const options = { runtimeDir: runtime, platform: 'linux', architecture: 'amd64', enforcePersistent: false, validateNativeModules: false } as const;
    await installUpdateCenterRelease({ ...options, archivePath: await makeArchive(root, '1.2.0'), targetVersion: '1.2.0' });
    await clearUpdateCenterPendingState(runtime);
    faults.stateWrite = true; faults.restorePointer = true;
    await expect(installUpdateCenterRelease({ ...options, archivePath: await makeArchive(root, '1.3.0'), targetVersion: '1.3.0' })).rejects.toThrow('state write failed');
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.3.0');
    expect(JSON.parse(await readFile(join(runtime, 'releases', '1.3.0', 'release.json'), 'utf8')).version).toBe('1.3.0');
    expect(await loadUpdateCenterPendingState(runtime)).toMatchObject({ targetVersion: '1.3.0' });
    expect(await loadUpdateCenterRuntimeState(runtime)).toMatchObject({ restartPending: true, updateState: 'failed' });
  });

  it('retains pending when the failed first switch changed previous and its restore also fails', async () => {
    const root = await makeTempRoot(); const runtime = join(root, 'runtime');
    const options = { runtimeDir: runtime, platform: 'linux', architecture: 'amd64', enforcePersistent: false, validateNativeModules: false } as const;
    for (const version of ['1.2.0', '1.3.0', '1.4.0']) {
      await installUpdateCenterRelease({ ...options, archivePath: await makeArchive(root, version), targetVersion: version });
      await clearUpdateCenterPendingState(runtime);
    }
    faults.failedSwitch = true;
    await expect(rollbackUpdateCenter({ ...options, targetVersion: '1.2.0' })).rejects.toMatchObject({ code: 'POINTER_SWITCH_FAILED' });
    expect(await readlink(join(runtime, 'current'))).toBe('releases/1.4.0');
    expect(await readlink(join(runtime, 'previous'))).toBe('releases/1.4.0');
    expect(await loadUpdateCenterPendingState(runtime)).toMatchObject({ targetVersion: '1.2.0' });
    expect(await loadUpdateCenterRuntimeState(runtime)).toMatchObject({ restartPending: true, updateState: 'failed' });
  });

  it('reuses a staged forward release without applying the manual rollback database gate', async () => {
    const root = await makeTempRoot(); const runtime = join(root, 'runtime');
    const options = { runtimeDir: runtime, platform: 'linux', architecture: 'amd64', enforcePersistent: false, validateNativeModules: false } as const;
    await installUpdateCenterRelease({ ...options, archivePath: await makeArchive(root, '1.4.0', runtimeNodeMajor, compatibleDatabase), targetVersion: '1.4.0' });
    await clearUpdateCenterPendingState(runtime);
    await writeFile(join(runtime, 'database-state.json'), JSON.stringify({ databaseCompatibility: compatibleDatabase }));
    const next = { schemaFingerprint: 'c'.repeat(64), migrations: [...compatibleDatabase.migrations, { id: 'next', hash: 'd'.repeat(64) }] };
    const archive = await makeArchive(root, '1.5.0', runtimeNodeMajor, next);
    await extractUpdateCenterArchive(archive, join(runtime, 'releases', '1.5.0'));
    await expect(rollbackUpdateCenter({ ...options, targetVersion: '1.5.0' })).rejects.toMatchObject({ code: 'DATABASE_INCOMPATIBLE' });
    await expect(installUpdateCenterRelease({ ...options, targetVersion: '1.5.0' })).resolves.toMatchObject({ targetVersion: '1.5.0', restartRequired: true });
    expect(await loadUpdateCenterPendingState(runtime)).toMatchObject({ reason: 'install', rollbackBudget: 1 });
  });
  it('installs an already-staged forward contract when current is absent', async () => {
    const root = await makeTempRoot(); const runtime = join(root, 'runtime');
    const options = { runtimeDir: runtime, platform: 'linux', architecture: 'amd64', enforcePersistent: false, validateNativeModules: false } as const;
    await mkdir(runtime);
    await writeFile(join(runtime, 'database-state.json'), JSON.stringify({ databaseCompatibility: compatibleDatabase }));
    const next = { schemaFingerprint: 'c'.repeat(64), migrations: [...compatibleDatabase.migrations, { id: 'next', hash: 'd'.repeat(64) }] };
    await extractUpdateCenterArchive(await makeArchive(root, '1.5.0', runtimeNodeMajor, next), join(runtime, 'releases', '1.5.0'));
    await expect(installUpdateCenterRelease({ ...options, targetVersion: '1.5.0' })).resolves.toMatchObject({ targetVersion: '1.5.0', restartRequired: true });
  });

  it('validates a correct payload digest independently from the finalized archive digest', async () => {
    const root = await makeTempRoot(); const archive = await makeArchive(root, '1.2.3'); const source = join(root, 'source-1.2.3');
    const payloadHash = createHash('sha256');
    for (const path of ['dist/server/index.js', 'dist/server/migrate.js']) {
      payloadHash.update(path); payloadHash.update('\0'); payloadHash.update(await readFile(join(source, path))); payloadHash.update('\0');
    }
    const manifest = JSON.parse(await readFile(join(source, 'release.json'), 'utf8'));
    manifest.artifactSha256 = payloadHash.digest('hex');
    await writeFile(join(source, 'release.json'), JSON.stringify(manifest));
    await tar.c({ cwd: source, file: archive, gzip: true, portable: true }, ['.']);
    const expectedSha256 = createHash('sha256').update(await readFile(archive)).digest('hex');
    expect(expectedSha256).not.toBe(manifest.artifactSha256);
    await expect(installUpdateCenterRelease({ runtimeDir: join(root, 'runtime'), archivePath: archive, targetVersion: '1.2.3',
      platform: 'linux', architecture: 'amd64', enforcePersistent: false, validateNativeModules: false, expectedSha256,
    })).resolves.toMatchObject({ targetVersion: '1.2.3', archiveSha256: expectedSha256 });
  });

  it('reports readable runtime snapshots when the runtime rejects all lock writes', async () => {
    const root = await makeTempRoot(); const runtime = join(root, 'runtime');
    await mkdir(runtime);
    await writeFile(join(runtime, 'state.json'), JSON.stringify({ updateState: 'failed', currentVersion: '1.4.0', lastError: 'visible failure' }));
    await writeFile(join(runtime, 'pending.json'), JSON.stringify({ schemaVersion: 1, taskId: 'read-only', targetVersion: '1.5.0', previousVersion: '1.4.0', phase: 'switching', rollbackBudget: 1, reason: 'install', createdAt: '2026-01-01', updatedAt: '2026-01-01' }));
    faults.readonlyRoot = runtime;
    const status = await getUpdateCenterLocalStatus(runtime);
    expect(status.capability).toMatchObject({ supported: false, writable: false });
    expect(status.state).toMatchObject({ currentVersion: '1.4.0', lastError: 'visible failure' });
    expect(status.pending).toMatchObject({ taskId: 'read-only' });
  });
});
