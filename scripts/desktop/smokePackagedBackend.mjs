import { adminAccountSchemas } from '../../src/shared/adminAccountSchemas.js';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyServedWebRelease } from '../release/smoke-web-release.mjs';

export function findPackagedBackends(root) {
  const result = [];
  for (const directory of readdirSync(root, { withFileTypes: true }).filter((entry) => entry.isDirectory())) {
    const path = join(root, directory.name);
    const macApps = directory.name.endsWith('.app') ? [path] : readdirSync(path).filter((name) => name.endsWith('.app')).map((name) => join(path, name));
    for (const app of macApps) {
      const executable = join(app, 'Contents', 'MacOS', basename(app, '.app'));
      const resources = join(app, 'Contents', 'Resources');
      if (existsSync(executable)) result.push({ executable, resources });
    }
    const resources = join(path, 'resources');
    if (existsSync(resources)) {
      const executable = ['Metapi.exe', 'metapi', 'Metapi'].map((name) => join(path, name)).find(existsSync);
      if (executable) result.push({ executable, resources });
    }
  }
  return result;
}

async function freePort() {
  const server = createServer();
  await new Promise((resolveListen, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolveListen); });
  const address = server.address();
  await new Promise((done) => server.close(done));
  return address.port;
}

export async function smokePackagedBackend(target) {
  const entry = join(target.resources, 'app', 'dist', 'server', 'index.js');
  if (!existsSync(entry)) throw new Error('Packaged backend entry is missing');
  const webDir = join(target.resources, 'app', 'dist', 'web');
  if (existsSync(join(target.resources, 'app', 'dist', 'web-demo', 'index.html')) || existsSync(join(webDir, 'mockServiceWorker.js'))) {
    throw new Error('Demo frontend found in packaged desktop application');
  }
  const expectedVersion = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).version;
  const packagedVersion = JSON.parse(readFileSync(join(target.resources, 'app', 'package.json'), 'utf8')).version;
  if (packagedVersion !== expectedVersion) throw new Error(`Packaged version ${packagedVersion} does not match release ${expectedVersion}`);
  const port = await freePort();
  const data = mkdtempSync(join(tmpdir(), 'metapi-package-smoke-'));
  let output = '';
  const child = spawn(target.executable, [entry], {
    cwd: target.resources, windowsHide: true,
    env: { ...process.env, ELECTRON_RUN_AS_NODE: '1', NODE_ENV: 'production', METAPI_DESKTOP: '1', METAPI_RELEASE_VERSION: expectedVersion,
      HOST: '127.0.0.1', PORT: String(port), DATA_DIR: data, DB_TYPE: 'sqlite', DB_URL: '',
      AUTH_TOKEN: 'local-package-smoke', PROXY_TOKEN: 'local-package-proxy',
      CHECKIN_CRON: '0 0 1 1 *', BALANCE_REFRESH_CRON: '0 0 1 1 *', UPDATE_CENTER_RUNTIME_DIR: join(data, 'runtime') },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (chunk) => { output = (output + chunk).slice(-8000); });
  child.stderr.on('data', (chunk) => { output = (output + chunk).slice(-8000); });
  let spawnError;
  child.on('error', (error) => { spawnError = error; });
  const exited = once(child, 'exit').catch(() => undefined);
  try {
    const deadline = Date.now() + 45_000;
    while (Date.now() < deadline) {
      if (spawnError) throw spawnError;
      if (child.exitCode !== null || child.signalCode !== null) throw new Error(`Packaged backend exited before health: ${output}`);
      const health = await fetch(`http://127.0.0.1:${port}/healthz`, { signal: AbortSignal.timeout(1000) }).catch(() => null);
      const healthStatus = health?.ok ? await health.json() : null;
      if (healthStatus?.ready) {
        if (healthStatus.version !== expectedVersion) throw new Error('Packaged runtime version does not match package.json');
        const response = await fetch(`http://127.0.0.1:${port}/api/sites`, { headers: { Authorization: 'Bearer local-package-smoke' }, signal: AbortSignal.timeout(1000) });
        if (response.status !== 200 || !adminAccountSchemas.listSites.response.safeParse(await response.json()).success) throw new Error('Packaged database API failed');
        const origin = 'http://127.0.0.1:' + port;
        const desktop = await fetch(origin + '/api/desktop/health', { signal: AbortSignal.timeout(1000) });
        if (!desktop.ok || (await desktop.json()).ok !== true) throw new Error('Packaged desktop health check failed');
        const workspace = origin + '/api/trpc/settings.workspace';
        const anonymous = await fetch(workspace, { signal: AbortSignal.timeout(1000) });
        if (anonymous.status !== 401) throw new Error('Packaged management API must require authentication');
        const settings = await fetch(workspace, {
          headers: { Authorization: 'Bearer local-package-smoke' }, signal: AbortSignal.timeout(1000),
        });
        if (!settings.ok || typeof (await settings.json()).result?.data?.workspaceName !== 'string') {
          throw new Error('Packaged management RPC failed');
        }
        await verifyServedWebRelease(`http://127.0.0.1:${port}`, webDir, expectedVersion);
        return;
      }
      await new Promise((done) => setTimeout(done, 150));
    }
    throw new Error(`Packaged backend health timed out: ${output}`);
  } finally {
    child.kill('SIGTERM');
    const force = setTimeout(() => child.kill('SIGKILL'), 3000);
    await exited;
    clearTimeout(force);
    rmSync(data, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const index = process.argv.indexOf('--release-dir');
  const targets = findPackagedBackends(resolve(index >= 0 ? process.argv[index + 1] : 'release'));
  if (!targets.length) throw new Error('No unpacked desktop application found');
  for (const target of targets) {
    await smokePackagedBackend(target);
    console.log('Packaged backend version, SQLite API, frontend deep link, module asset and shutdown passed.');
  }
}
