import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { MOCK_FALLBACK_503_MODEL, MOCK_MODEL, startMockUpstream } from '../../fixtures/upstream/mock-upstream.mjs';
import { LOOPBACK_HOST } from '../../../scripts/dev/loopback-endpoint.mjs';
import { assertBuilt, startMetapiServer, stopChild, withE2eRun } from './metapi-server.mjs';
import { registerStagingUpstream } from './register-staging-upstream.mjs';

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

async function run({ report, cases }) {
  await assertBuilt(['dist/server/index.js', 'dist/web/index.html'], 'npm run build:server and npm run build:web');
  return withE2eRun(async ({ controller, signal, resources }) => {
    const { base, tokens } = await startMetapiServer({ resources, controller, dataDirPrefix: 'metapi-proxy-e2e-' });
    const mock = await startMockUpstream({ host: LOOPBACK_HOST, models: [MOCK_MODEL, MOCK_FALLBACK_503_MODEL] });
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
  });
}

if (import.meta.main) {
  try {
    process.exitCode = await run(parseOptions(process.argv.slice(2)));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
