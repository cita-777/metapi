import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { access, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import getPort from 'get-port';
import { startMockUpstream } from '../../fixtures/upstream/mock-upstream.mjs';
import { registerStagingUpstream } from './register-staging-upstream.mjs';

const HOST = '127.0.0.1';
const TAGS = 'smoke,auth,proxy,stream,billing';

export function parseOptions(args) {
  const { values } = parseArgs({
    args,
    options: {
      report: { type: 'string', default: 'tmp/e2e-proxy/report.json' },
      cases: { type: 'string' },
    },
  });
  if (!values.report || values.cases === '') throw new Error('expected a non-empty path');
  return { report: resolve(values.report), cases: values.cases && resolve(values.cases) };
}

export async function selectEndpoint(findPort = getPort) {
  const port = await findPort({ host: HOST });
  return { port, base: `http://${HOST}:${port}` };
}

export async function stopChild(child) {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, 'exit');
  child.kill('SIGTERM');
  const timer = setTimeout(() => child.kill('SIGKILL'), 3_000);
  try {
    await exited;
  } finally {
    clearTimeout(timer);
  }
}

async function waitForHealth(base, signal) {
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(60_000)]);
  while (!deadline.aborted) {
    try {
      const response = await fetch(`${base}/healthz`, {
        redirect: 'error',
        signal: AbortSignal.any([deadline, AbortSignal.timeout(2_000)]),
      });
      if (response.ok && (await response.json()).ready === true) return;
    } catch {
      // The port may still be closed during database bootstrap.
    }
    await delay(200);
  }
  signal.throwIfAborted();
  throw new Error('server did not become ready within 60s');
}

async function run({ report, cases }) {
  const entry = 'dist/server/index.js';
  await Promise.all([access(entry), access('dist/web/index.html')]).catch(() => {
    throw new Error('run npm run build:server and npm run build:web first');
  });
  const controller = new AbortController();
  const { signal } = controller;
  const interrupt = () => controller.abort(new Error('E2E interrupted'));
  const resources = new AsyncDisposableStack();
  process.on('SIGINT', interrupt);
  process.on('SIGTERM', interrupt);
  resources.defer(() => {
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', interrupt);
  });
  try {
    const dataDir = await mkdtemp(join(tmpdir(), 'metapi-proxy-e2e-'));
    resources.defer(() => rm(dataDir, { recursive: true, force: true }));
    const { port, base } = await selectEndpoint();
    const tokens = { AUTH_TOKEN: randomUUID(), PROXY_TOKEN: randomUUID() };
    const server = spawn(process.execPath, ['--import', './test/scripts/e2e/loopback-only.mjs', entry], {
      stdio: ['ignore', 'ignore', 'inherit'],
      env: {
        ...tokens, HOST, PORT: String(port), DB_TYPE: 'sqlite', DATA_DIR: dataDir,
        DOTENV_CONFIG_PATH: join(dataDir, '.env'), UPDATE_CENTER_RUNTIME_DIR: join(dataDir, 'runtime'),
      },
    });
    resources.defer(() => stopChild(server));
    server.once('error', (error) => controller.abort(error));
    server.once('exit', (code) => controller.abort(new Error(`server exited (${code})`)));
    await waitForHealth(base, signal);
    const mock = await startMockUpstream({ host: HOST });
    resources.defer(mock.close);
    await registerStagingUpstream({
      base, upstream: mock.url, token: tokens.AUTH_TOKEN,
      fetchImpl: (url, init) => fetch(url, { ...init, signal: AbortSignal.any([signal, AbortSignal.timeout(30_000)]) }),
    });
    signal.throwIfAborted();
    const args = ['test/scripts/e2e/box-staging-runner.mjs', '--base', base, '--tag', TAGS, '--report', report];
    if (cases) args.push('--cases', cases);
    const runner = spawn(process.execPath, args, { env: tokens, stdio: 'inherit' });
    resources.defer(() => stopChild(runner));
    const [code] = await once(runner, 'exit', { signal: AbortSignal.any([signal, AbortSignal.timeout(120_000)]) });
    return code ?? 1;
  } finally {
    await resources.disposeAsync();
  }
}

if (import.meta.main) {
  try {
    process.exitCode = await run(parseOptions(process.argv.slice(2)));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
