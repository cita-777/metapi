import { randomUUID } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import { MOCK_MODEL, startMockUpstream } from '../../fixtures/upstream/mock-upstream.mjs';
import { assertBuilt, SERVER_ENTRY, startMetapiServer, withE2eRun } from './metapi-server.mjs';
import { registerSiteAccount } from './register-staging-upstream.mjs';
import {
  aggregate, checkAccounting, checkResponse, configuration, HUMAN, inferenceRequest, isCooldownAfterLimit, parseLiveEnv, protocols,
  upstreamError,
} from './live-checks.mjs';

async function findLogs({ base, tokens }, client, signal) {
  const url = new URL('/api/trpc/usage.page', base);
  const deadline = Date.now() + 5_000;
  do {
    const response = await fetch(url, {
      method: 'POST', redirect: 'error', signal,
      headers: { authorization: 'Bearer ' + tokens.AUTH_TOKEN, 'content-type': 'application/json' },
      body: JSON.stringify({ limit: 2, clientAppId: client }),
    });
    if (!response.ok) throw new Error('log query failed');
    const rows = (await response.json()).result.data.items.filter(row => row.clientAppId === client);
    if (rows.length) return rows;
    await delay(100, undefined, { signal });
  } while (Date.now() < deadline);
  return [];
}

async function probe(server, protocol, model, stream, signal, mock, previous) {
  const client = 'metapi-live-' + randomUUID();
  const { path, body } = inferenceRequest(protocol, model, stream);
  const before = mock?.requests.length;
  const row = { name: protocol.name, stream };
  let reason = '代理请求失败或超时';
  try {
    const response = await fetch(server.base + path, {
      method: 'POST', redirect: 'error', signal: AbortSignal.any([signal, AbortSignal.timeout(60_000)]),
      headers: {
        authorization: 'Bearer ' + server.tokens.PROXY_TOKEN,
        'content-type': 'application/json',
        'x-openai-client-user-agent': client,
        ...(protocol.name === 'ANTHROPIC' && { 'anthropic-version': '2023-06-01' }),
      },
      body: JSON.stringify(body),
    });
    row.status = response.status;
    const text = await response.text();
    reason = '响应格式错误';
    const failure = checkResponse(protocol.name, stream, response.status, response.headers.get('content-type'), text);
    if (failure && (failure.verdict === HUMAN || response.ok)) return { ...row, ...failure };
    if (mock && !failure) {
      const requests = mock.requests.slice(before);
      if (requests.length !== 1 || requests[0].path !== path || requests[0].stream !== stream || requests[0].model !== model) {
        return { ...row, verdict: 'stop', reason: 'Fake 收到的协议、模型或次数不符' };
      }
    }
    reason = '代理日志读取失败';
    const logs = await findLogs(server, client, AbortSignal.any([signal, AbortSignal.timeout(7_000)]));
    const log = logs.length === 1 ? logs[0] : undefined;
    // 只有一个可用渠道时，限流可能在下游表现为 503。按本次请求的日志核对原始状态。
    if (failure) {
      const cause = upstreamError(log?.httpStatus, log?.errorMessage ?? '');
      if (Number.isInteger(log?.httpStatus)) row.upstreamStatus = log.httpStatus;
      if (cause.verdict === HUMAN || cause.errorSummary !== '[redacted]') return { ...row, ...cause };
      if (isCooldownAfterLimit(previous, response.status, text, logs.length)) {
        return { ...row, verdict: HUMAN, reason: '上一条请求被上游限流，渠道仍在冷却' };
      }
      return { ...row, ...failure };
    }
    return { ...row, ...checkAccounting(log, model, stream) };
  } catch {
    return { ...row, verdict: 'stop', reason };
  }
}

function syntheticEnv(name, url, scenario) {
  const prefix = 'METAPI_LIVE_' + name + '_';
  const env = {
    [prefix + 'BASE_URL']: url,
    [prefix + 'API_KEY']: 'synthetic-live-key',
    [prefix + 'MODEL']: MOCK_MODEL,
  };
  if (name === 'RESPONSES') {
    if (scenario === 'missing') delete env[prefix + 'API_KEY'];
    if (scenario === 'no-usage') env[prefix + 'MODEL'] = 'mock-no-usage';
    if (scenario === 'quota') env[prefix + 'MODEL'] = 'mock-429';
  }
  if (name === 'CHAT' && scenario === 'cooldown') env[prefix + 'MODEL'] = 'mock-429';
  return env;
}

// 每个协议独立一个 SQLite 和实例，同名模型、相同站点、不同 key 都不会串路由。
async function runProtocol(protocol, fileEnv, scenario, context) {
  const { name, platform, streams } = protocol;
  const { resources, signal } = context;
  const mock = scenario && await startMockUpstream();
  if (mock) resources.defer(mock.close);
  const config = configuration(name, mock ? syntheticEnv(name, mock.url, scenario) : process.env, fileEnv);
  if (config.missing || config.invalid) {
    return [{ name, verdict: HUMAN, reason: config.missing ? '缺少 ' + config.missing.join(', ') : '无效 ' + config.invalid }];
  }
  const { url, apiKey, model } = config;
  await assertBuilt([SERVER_ENTRY], 'npm run build:server');
  const server = await startMetapiServer({ ...context, loopbackOnly: config.loopback, quiet: true, dataDirPrefix: 'metapi-live-e2e-' });
  const fetchImpl = (target, init) => fetch(target, { ...init, signal: AbortSignal.any([signal, AbortSignal.timeout(30_000)]) });
  try {
    const registration = {
      base: server.base, token: server.tokens.AUTH_TOKEN, apiKey, model,
      site: { name: 'live-' + name, url, platform }, fetchImpl,
    };
    // 模拟实例已预置相同站点：先占用平台和地址，正式登记必须复用它。
    if (scenario === 'preset-site') {
      const preset = await fetchImpl(new URL('/api/sites', server.base), {
        method: 'POST', redirect: 'error', body: JSON.stringify({ ...registration.site, name: 'preset' }),
        headers: { authorization: 'Bearer ' + server.tokens.AUTH_TOKEN, 'content-type': 'application/json' },
      });
      if (preset.status !== 201) throw new Error('preset site failed');
    }
    await registerSiteAccount({ ...registration, reuseExistingSite: true });
  } catch (error) {
    signal.throwIfAborted();
    return [{ name, verdict: 'stop', reason: '登记站点、账户或模型失败', status: error.status }];
  }
  const rows = [];
  for (const stream of streams) {
    signal.throwIfAborted();
    rows.push(await probe(server, protocol, model, stream, signal, mock, rows.at(-1)));
    signal.throwIfAborted();
  }
  return rows;
}

async function run(args) {
  const { values } = parseArgs({ args, options: { 'self-test': { type: 'boolean' }, scenario: { type: 'string' } } });
  const scenario = values['self-test'] ? values.scenario ?? 'pass' : undefined;
  if (values.scenario !== undefined && !['pass', 'preset-site', 'missing', 'no-usage', 'quota', 'cooldown'].includes(scenario)) {
    throw new Error('invalid scenario');
  }
  const file = !scenario && process.env.METAPI_LIVE_ENV_FILE;
  const fileEnv = file ? parseLiveEnv(await readFile(file, 'utf8')) : {};
  const rows = [];
  for (const protocol of protocols) {
    try {
      rows.push(...await withE2eRun(context => runProtocol(protocol, fileEnv, scenario, context)));
    } catch {
      rows.push({ name: protocol.name, verdict: 'stop', reason: '启动、清理失败或运行中断，请先执行 npm run build:server' });
      break;
    }
  }
  return { mode: scenario ?? 'live', rows };
}

if (import.meta.main) {
  const startedAt = new Date().toISOString();
  const path = 'tmp/live-e2e/' + startedAt.replaceAll(':', '-');
  try {
    const result = await run(process.argv.slice(2)).catch(() => ({
      mode: 'invalid', rows: [{ name: 'config', verdict: 'stop', reason: '请检查参数或 METAPI_LIVE_ENV_FILE 格式和路径' }],
    }));
    const verdict = aggregate(result.rows);
    await mkdir('tmp/live-e2e', { recursive: true, mode: 0o700 });
    await mkdir(path, { mode: 0o700 });
    await writeFile(path + '/report.json', JSON.stringify({ startedAt, verdict, ...result }, null, 2) + '\n', { mode: 0o600 });
    console.table(result.rows);
    console.log(verdict, path + '/report.json');
    process.exitCode = verdict === 'stop' ? 1 : 0;
  } catch {
    console.error('stop：无法写入本地 Live E2E 报告');
    process.exitCode = 1;
  }
}
