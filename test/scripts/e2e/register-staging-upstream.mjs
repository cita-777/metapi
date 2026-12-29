import { createTRPCClient, httpLink } from '@trpc/client';
import { backgroundTaskEventSchema, backgroundTaskWatchSchema } from '../../../src/shared/backgroundTaskEvents.js';
import { parseSseBlock } from '../../../src/web/domain/sse.ts';
import { adminAccountSchemas } from '../../../src/shared/adminAccountSchemas.js';
import { analyzePrimarySiteUrl } from '../../../src/shared/sitePrimaryUrl.js';
import { stripTrailingSlashes } from '../../../src/shared/urlNormalization.js';
// Register a staging-only site, account, and route refresh against a loopback mock upstream.
// This talks to a running staging server. It does not write a committed seed.
// AUTH_TOKEN is read from the environment and is never printed.
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { assertLoopbackUrl } from '../loopback-url.mjs';

export function assertLoopbackUpstream(upstream) {
  return assertLoopbackUrl(upstream, 'staging helper only accepts a loopback mock upstream').origin;
}

export function assertLoopbackBase(base) {
  assertLoopbackUrl(base, 'staging helper only accepts a loopback --base');
}

// 平台决定上游协议：openai 走 Responses，claude 走 Messages，new-api 等网关按下游协议选端点。
export function siteBody(upstream, name, platform = 'openai') {
  if (typeof platform !== 'string' || !platform.trim()) throw new Error('--platform must not be empty');
  return {
    name,
    url: assertLoopbackUpstream(upstream),
    platform: platform.trim(),
  };
}

export function accountBody(siteId, apiKey) {
  return {
    siteId,
    username: 'staging-mock',
    accessToken: apiKey,
    credentialMode: 'apikey',
    checkinEnabled: false,
  };
}

async function send(fetchImpl, base, token, method, path, body) {
  const response = await fetchImpl(`${stripTrailingSlashes(base)}${path}`, {
    redirect: 'error',
    method,
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json',
    },
    ...(body !== undefined && { body: JSON.stringify(body) }),
  });
  const text = typeof response.text === 'function' ? await response.text() : '';
  let payload = null;
  try {
    payload = text ? JSON.parse(text) : null;
  } catch {
    payload = null;
  }
  if (response.status >= 400) {
    // 异常不携带响应正文，避免回显账户信息。
    throw Object.assign(new Error(`${method} ${path} returned ${response.status}`), {
      status: response.status,
      ...(path === '/api/sites' && payload?.code === 'DUPLICATE_SITE' && { existingSiteId: payload.existingSiteId }),
    });
  }
  if (path === '/api/sites') {
    const create = method === 'POST';
    const schema = create ? adminAccountSchemas.createSite : adminAccountSchemas.listSites;
    const result = schema.response.safeParse(payload);
    if (response.status !== (create ? 201 : 200) || !result.success) {
      throw new Error(`${method} ${path} returned an invalid receipt`);
    }
    return result.data;
  }
  if (path === '/api/accounts') {
    const result = adminAccountSchemas.createAccount.response.safeParse(payload);
    if (response.status !== 201 || !result.success) throw new Error('Account creation unconfirmed. Check the account list before retrying.');
    return result.data;
  }
  if (path === '/api/trpc/accounts.addModels' && (response.status !== 200 || payload?.result?.data?.id !== body.id)) {
    throw new Error('Model registration unconfirmed. Check the saved account before retrying.');
  }
  return payload;
}

// 全新实例预置了 OpenAI、Claude、Gemini 官方站点，同平台同地址不能重复登记，此时改用已有站点。
async function findExistingSite(fetchImpl, base, token, { platform, url }) {
  const sites = await send(fetchImpl, base, token, 'GET', '/api/sites');
  // 服务端保存前会去掉 /v1 等已知后缀，这里用同一规则比较。
  const wanted = analyzePrimarySiteUrl(url).persistedUrl;
  return sites.find((site) => site.platform === platform && analyzePrimarySiteUrl(site.url).persistedUrl === wanted);
}

/**
 * 在运行中的本地 metapi 上登记一个站点和 API key 账户。只校验 base 是回环地址；
 * 上游地址由调用方决定：staging 只允许回环 Fake 上游，e2e:live 使用维护者显式配置的真实上游。
 * reuseExistingSite 仅供一次性实例使用：站点已存在（409）时把账户挂到平台和地址都相同的站点下。
 */
export async function registerSiteAccount({
  base, token, site, apiKey, model, reuseExistingSite = false, fetchImpl = fetch,
}) {
  assertLoopbackBase(base);
  if (!token) throw new Error('AUTH_TOKEN is required');
  if (!apiKey) throw new Error('API key is required');
  const created = await send(fetchImpl, base, token, 'POST', '/api/sites', site).catch(async (error) => {
    const existing = reuseExistingSite && error.status === 409 && Number.isSafeInteger(error.existingSiteId)
      && await findExistingSite(fetchImpl, base, token, site);
    if (!existing || existing.id !== error.existingSiteId) throw error;
    return existing;
  });
  const siteId = Number(created?.id);
  if (!Number.isInteger(siteId) || siteId <= 0) {
    throw new Error('POST /api/sites did not return an id');
  }
  const body = accountBody(siteId, apiKey);
  // live 只为显式模型建路由，避免刷新整个上游的模型列表。
  if (model) body.skipModelFetch = true;
  const account = await send(fetchImpl, base, token, 'POST', '/api/accounts', body);
  const { accountId } = account;
  if (model) {
    await send(fetchImpl, base, token, 'POST', '/api/trpc/accounts.addModels', { id: accountId, models: [model] });
  }
  return { siteId, accountId };
}

// 受理并不等于完成。只提交一次，订阅到同一任务的成功终态才允许继续。
async function refreshAndWait(fetchImpl, base, token) {
  const url = stripTrailingSlashes(base) + '/api/trpc';
  const headers = { authorization: `Bearer ${token}` };
  const signal = AbortSignal.timeout(120_000);
  /** @type {import('@trpc/client').TRPCClient<import('../../../src/server/trpc/router.js').AppRouter>} */
  const client = createTRPCClient({ links: [httpLink({
    url, headers,
    fetch: (path, init) => fetchImpl(path, { ...init, redirect: 'error', signal }),
  })] });
  try {
    const accepted = await client.routes.refreshAndRebuild.mutate({});
    const input = backgroundTaskWatchSchema.parse({ taskId: accepted.taskId });
    if (typeof accepted.reused !== 'boolean') throw new Error();
    const response = await fetchImpl(url + '/tasks.watch?input=' + encodeURIComponent(JSON.stringify(input)), {
      method: 'GET', headers: { ...headers, accept: 'text/event-stream' }, redirect: 'error', signal,
    });
    if (!response.ok || response.headers.get('content-type')?.split(';')[0] !== 'text/event-stream') throw new Error();
    // tasks.watch 发送终态后关闭。半帧、断流和其他任务的事件都不能确认本次重建。
    const frames = (await response.text()).split(/\r?\n\r?\n/);
    if (frames.pop()?.trim()) throw new Error();
    for (const frame of frames) {
      const { event, data } = parseSseBlock(frame);
      if (event === 'connected' || event === 'ping' || event === 'return') continue;
      if (event !== 'message' || data === null) throw new Error();
      const update = backgroundTaskEventSchema.parse(JSON.parse(data));
      if (update.type !== 'snapshot' || update.snapshot.id !== input.taskId || update.snapshot.status === 'failed') throw new Error();
      if (update.snapshot.status === 'succeeded') return;
    }
  } catch {
    // 不输出 RPC 原文或任务详情。
  }
  throw new Error('Could not confirm route refresh');
}

export async function registerStagingUpstream({
  base,
  upstream,
  name = 'metapi-staging-mock',
  platform = 'openai',
  token = process.env.AUTH_TOKEN,
  fetchImpl = fetch,
}) {
  assertLoopbackBase(base);
  assertLoopbackUpstream(upstream);
  const body = siteBody(upstream, name, platform);
  const { siteId, accountId } = await registerSiteAccount({
    base, token, site: body, apiKey: 'staging-mock-key', fetchImpl,
  });
  await refreshAndWait(fetchImpl, base, token);
  return { siteId, accountId, name, platform: body.platform, upstream: body.url };
}

function requireOptionValue(argv, index, flag) {
  const value = argv[index + 1];
  if (!value || !value.trim() || value.startsWith('--')) {
    throw new Error(`${flag} requires a value`);
  }
  return value;
}

export function parseArgs(argv) {
  const options = { name: 'metapi-staging-mock', platform: 'openai', dryRun: false, base: '', upstream: '' };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--base') {
      options.base = requireOptionValue(argv, index, arg);
      index += 1;
    } else if (arg === '--upstream') {
      options.upstream = requireOptionValue(argv, index, arg);
      index += 1;
    } else if (arg === '--name') {
      options.name = requireOptionValue(argv, index, arg);
      index += 1;
    } else if (arg === '--platform') {
      options.platform = requireOptionValue(argv, index, arg);
      index += 1;
    } else if (arg === '--dry-run') options.dryRun = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  if (!options.upstream) throw new Error('--upstream is required');
  if (!options.dryRun && !options.base) throw new Error('--base is required');
  return options;
}

const isMain = process.argv[1]
  && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);

if (isMain) {
  Promise.resolve().then(async () => {
    const options = parseArgs(process.argv.slice(2));
    if (options.base) assertLoopbackBase(options.base);
    const site = siteBody(options.upstream, options.name, options.platform);
    if (options.dryRun) {
      console.log(`POST /api/sites ${JSON.stringify(site)}`);
      console.log('POST /api/accounts after the site id is returned');
      console.log('POST /api/trpc/routes.refreshAndRebuild {} then GET /api/trpc/tasks.watch');
      return;
    }
    const created = await registerStagingUpstream(options);
    console.log(`site=${created.siteId} account=${created.accountId} platform=${created.platform} upstream=${created.upstream}`);
  }).catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
