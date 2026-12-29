import { createKeyAdminApi } from './keyAdminApi.js';
export { tokenTarget, type DownstreamApiKeyTrendBucket, type DownstreamApiKeyTrendResponse } from './keyAdminApi.js';
import { checkinLogOperation, type checkinTriggerSchema } from '../shared/checkinAdminContracts.js';
import { taskReceiptSchema } from '../shared/adminOverviewContract.js';
import { oauthSessionNotFoundMessage } from '../shared/oauthRecovery.js';
import { oauthCommands, oauthOperations } from '../shared/oauthOperations.js';
import { oauthSessionEventSchema, oauthSessionIdSchema, type OAuthSessionSnapshot } from '../shared/oauthSession.js';
import {
  accountOperations, accountIdSchema, accountModelsSchema, identityResultSchema, coverageResultSchema,
  editResultSchema, loginResultSchema, healthResultSchema, balanceResultSchema, balanceConversionsSchema,
} from '../shared/accountOperations.js';
import { z } from 'zod';
import {
  playgroundLookupSchema, playgroundSnapshotSchema, type playgroundCancellationSchema, type playgroundRequestSchema,
} from '../shared/playgroundJobs.js';
import {
  playgroundCreatedSchema, playgroundDetailSchema, playgroundFrameSchema, playgroundOutcomeSchema,
} from '../shared/playgroundResults.js';
import type {
  backupExportSchema, backupWebdavSchema, databaseMigrationSchema, databaseTargetSchema, webdavTransferSchema,
  notificationTestSchema, proxyTestSettingsSchema, runtimeSettingsPatchSchema,
} from '../shared/adminOperations.js';
import * as results from '../shared/operationResults.js';
import { createTRPCClient, httpLink, isTRPCClientError, type TRPCClient } from '@trpc/client';
import type { AppRouter } from '../server/trpc/router.js';
import { resolveOfficialBalanceProvider } from '../shared/officialBalance.js';
import { routeDefaultsSchema } from '../shared/routeDefaults.js';
import { usageLogExportMetadataSchema, type UsageLogPage } from '../shared/adminDataContract.js';
import { createAdminDataApi } from './adminDataApi.js';
export type { ProxyLogBillingDetails, ProxyDebugTraceDetail, ProxyDebugTraceListItem } from './adminDataApi.js';
import { probeMessage, readProbeResult, siteProbeStream } from './domain/siteProbe.js';
import { reconnectDelay, createPlaygroundWatcher, createTaskWatcher, TaskUnverifiedError } from './domain/taskSubscription.js';
import { parseSseBlock } from './domain/sse.js';
import { ZOD_RESPONSE_ERROR_MESSAGE } from './domain/errorMessage.js';
import { isRecord } from './valueHelpers.js';
import {
  type SiteProbeDetail, parseContract,
} from './domain/operationsContracts';
export type { InsightLog, InsightLogQuery, InsightLogsResponse, DashboardInsightResponse } from '../shared/routingInsights';
import { batchOutcomeSchema, parseBatchResult, runIdBatches, type BatchOutcome, type BatchResult } from '../shared/batchWrite.js';
import * as routing from '../shared/routingManagement.js';
export type { RouteSummary, RoutingStrategy, RoutingPreset, RoutingWeights, RouteRoutingConfig, ManagedRoute, ManagedRouteChannel, RouteWritePayload, RouteDraftPreview } from '../shared/routingManagement';
export type { ModelsMarketplaceResponse, MarketplaceModel, MarketplaceAccount, ModelPricingSource } from '../shared/modelsMarketplace';
import type { ManagementAccountsResponse } from '../shared/managementResources.js';
import type { AdminHttpOperations } from '../shared/generated/adminHttp.js';
import { adminAccountSchemas } from '../shared/adminAccountSchemas.js';
import { siteModelsSchema, siteOperations } from '../shared/siteOperations.js';
import { clearAuthSessionIfCurrent, getAuthSession, isCurrentAuthSession, persistAuthSession, type AuthSession } from './authSession.js';
import { ApiError, fetchApiResponse, responseError, withApiResponse, type ApiRequestOptions } from './apiTransport.js';
export { ApiError } from './apiTransport.js';
export type { ApiRequestOptions } from './apiTransport.js';

async function requestRpc<T>(
  options: ApiRequestOptions,
  call: (client: TRPCClient<AppRouter>) => Promise<T>,
  candidateToken?: string,
): Promise<T> {
  // httpLink 会先异步准备请求头，必须在这个间隙之前确定会话代次。
  const session = getAuthSession();
  const assertCurrent = () => {
    if (options.signal?.aborted || !isCurrentAuthSession(session)) {
      throw new DOMException('请求已取消', 'AbortError');
    }
  };
  const client = createTRPCClient<AppRouter>({
    links: [httpLink({
      url: '/api/trpc',
      fetch: (url, init) => {
        assertCurrent();
        return withApiResponse(String(url), { ...init, ...options }, async (response) => {
          if (!response.ok) throw await responseError(response);
          // 正文也要在会话和超时保护内读完。
          const data: unknown = await response.json();
          if (!isRecord(data) || !isRecord(data.result) || !Object.hasOwn(data.result, 'data')) {
            throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
          }
          return { ok: true, json: async () => data };
        }, candidateToken);
      },
    })],
  });
  try {
    const result = await call(client);
    assertCurrent();
    return result;
  } catch (error) {
    const cause = isTRPCClientError(error) ? error.cause : error;
    // 认证拒绝会由 transport 主动结束原会话，仍须向调用方保留状态码。
    if (cause instanceof ApiError && (cause.status === 401 || cause.status === 403)) throw cause;
    assertCurrent();
    if (cause instanceof DOMException || (cause instanceof Error && !(cause instanceof SyntaxError))) throw cause;
    throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
  }
}

type RouteClient = TRPCClient<AppRouter>['routes'];
type MutationInput<K extends keyof RouteClient> = RouteClient[K] extends { mutate: (value: infer I) => unknown } ? I : never;

async function routeRpc<T>(
  schema: z.ZodType<T>, options: ApiRequestOptions, call: (routes: RouteClient) => Promise<T>,
  message = ZOD_RESPONSE_ERROR_MESSAGE,
) {
  return parseContract(schema, await requestRpc(options, client => call(client.routes)), message);
}

const invalidReceipt = '无法确认写入结果，请重新读取并核对';

async function routeWrite<T extends { result: BatchResult }>(
  ids: number[], schema: z.ZodType<T>, options: ApiRequestOptions, call: (routes: RouteClient) => Promise<T>,
) {
  const receipt = await routeRpc(schema, options, call, invalidReceipt);
  try {
    parseBatchResult(ids, receipt.result);
  } catch {
    throw new Error(invalidReceipt);
  }
  return receipt;
}

// 原始错误和响应体都可能带凭据，不能交给页面的“查看原文”。
function throwProbeError(error: unknown): never {
  if (error instanceof ApiError) throw new ApiError(error.status, probeMessage(error.message, error.status));
  if (error instanceof Error && (error.name === 'AbortError'
    || (error.name === 'TimeoutError' && /^请求超时（\d+s）$/.test(error.message)))) throw error;
  throw new Error(probeMessage());
}

async function readSse(
  response: Response,
  session: AuthSession,
  signal: AbortSignal | undefined,
  onEvent: (event: string, data: string) => void | boolean,
  incompleteFrameMessage?: string,
  hasTerminalFrame?: () => boolean,
) {
  if (!response.ok) throw await responseError(response);
  if (!response.body) throw new Error("响应未返回流式内容");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  const dispatch = (frame: string) => {
    if (!isCurrentAuthSession(session) || signal?.aborted) {
      throw new DOMException('请求已取消', 'AbortError');
    }
    const { event, data } = parseSseBlock(frame);
    if (data !== null) return onEvent(event, data);
  };

  try {
    while (true) {
      let chunk;
      try {
        chunk = await reader.read();
      } catch (error) {
        // 只有读取断开能沿用已确认的终态。仍要检查尾部是否残留半帧，取消和解析错误照常上报。
        if (!hasTerminalFrame?.() || signal?.aborted || !isCurrentAuthSession(session)) throw error;
        buffer += decoder.decode();
        break;
      }
      const { done, value } = chunk;
      buffer = (buffer + decoder.decode(value, { stream: !done })).replace(/\r\n/g, "\n");
      const frames = buffer.split("\n\n");
      buffer = frames.pop() ?? "";
      for (const frame of frames) if (dispatch(frame) === true) return;
      if (done) break;
    }
    if (buffer.trim()) {
      if (incompleteFrameMessage) throw new Error(incompleteFrameMessage);
      dispatch(buffer);
    }
  } finally {
    // 已出错的流会在 cancel 时再次抛出同一异常，不能让它覆盖业务结果。
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

// 浏览器 EventSource 不能带管理鉴权头。沿用同一 fetch、会话和正文取消边界，按 tRPC SSE 帧读取。
async function readSubscription(
  path: 'tasks.watch' | 'playground.watch',
  params: object, session: AuthSession, signal: AbortSignal,
  receive: (event: string, data: string) => boolean,
) {
  const response = await fetchApiResponse('/api/trpc/' + path + '?input=' + encodeURIComponent(JSON.stringify(params)), {
    method: 'GET', signal, cache: 'no-store', headers: { Accept: 'text/event-stream' },
  });
  if (!response.ok || response.headers.get('content-type')?.split(';')[0].trim() !== 'text/event-stream') {
    void response.body?.cancel().catch(() => {});
    if (response.status >= 500) throw new Error();
    throw new TaskUnverifiedError();
  }
  await readSse(response, session, signal, receive, '任务事件不完整');
}

const watchTask = createTaskWatcher((input, session, signal, receive) => readSubscription(
  'tasks.watch', input satisfies Parameters<TRPCClient<AppRouter>['tasks']['watch']['subscribe']>[0],
  session, signal, receive,
));
const watchPlayground = createPlaygroundWatcher((input, session, signal, receive) => readSubscription(
  'playground.watch', input satisfies Parameters<TRPCClient<AppRouter>['playground']['watch']['subscribe']>[0],
  session, signal, receive,
));

// 正常连接只接收事件。断流后只核实当前会话，绝不重新发起授权、回填或确认。
async function watchOAuthSession(sessionId: string, options: ApiRequestOptions & {
  onPrepared?: (snapshot: Extract<OAuthSessionSnapshot, { status: 'prepared' }>) => void;
} = {}): Promise<OAuthSessionSnapshot> {
  const auth = getAuthSession();
  const signal = options.signal ? AbortSignal.any([options.signal, auth.signal]) : auth.signal;
  const invalid = oauthSessionNotFoundMessage;
  if (!oauthSessionIdSchema.safeParse(sessionId).success) throw new Error(invalid);
  let afterRevision = 0;
  const check = () => {
    if (signal.aborted || !isCurrentAuthSession(auth)) throw new DOMException('请求已取消', 'AbortError');
  };
  // prepared 仍有截止时间。提醒表单可以保存后继续等确认或到期，回填和断线核实走同一条路径。
  const receive = (next: OAuthSessionSnapshot) => {
    check();
    if (next.sessionId !== sessionId || next.revision < afterRevision) return;
    if (next.revision === afterRevision && next.status !== 'error') return;
    afterRevision = next.revision;
    if (next.status === 'pending') return;
    if (next.status === 'prepared' && options.onPrepared) {
      options.onPrepared(next);
      return;
    }
    return next;
  };
  const delays = [500, 1500, 3000];
  for (let attempt = 0; ; attempt++) {
    check();
    const input = { sessionId, afterRevision } satisfies Parameters<TRPCClient<AppRouter>['oauth']['watch']['subscribe']>[0];
    const idle = new AbortController();
    const streamSignal = AbortSignal.any([signal, idle.signal]);
    let timeout: ReturnType<typeof setTimeout>;
    const heartbeat = () => {
      clearTimeout(timeout);
      timeout = setTimeout(() => idle.abort(), 45_000);
    };
    let result: OAuthSessionSnapshot | undefined;
    let missing = false;
    heartbeat();
    try {
      const response = await fetchApiResponse('/api/trpc/oauth.watch?input=' + encodeURIComponent(JSON.stringify(input)), {
        method: 'GET', signal: streamSignal, cache: 'no-store', headers: { Accept: 'text/event-stream' },
      });
      if (!response.headers.get('content-type')?.startsWith('text/event-stream')) {
        await response.body?.cancel();
        throw new Error();
      }
      await readSse(response, auth, streamSignal, (event, data) => {
        heartbeat();
        if (event === 'connected' || event === 'ping') return false;
        if (event === 'return') return true;
        if (event === 'serialized-error') {
          if ([401, 403].includes(JSON.parse(data)?.data?.httpStatus)) clearAuthSessionIfCurrent(auth);
          return true;
        }
        if (event !== 'message') return true;
        const parsed = oauthSessionEventSchema.safeParse(JSON.parse(data));
        if (!parsed.success) return true;
        if (parsed.data.type === 'not_found') { missing = true; return true; }
        result = receive(parsed.data.session);
        return result !== undefined;
      }, invalid);
    } catch {
      check();
    } finally {
      clearTimeout(timeout!);
      idle.abort();
    }
    check();
    if (missing) throw new Error(invalid);
    if (result) return result;
    if (attempt >= delays.length) throw new Error('无法确认授权结果，请先刷新连接列表核对');
    await reconnectDelay(delays[attempt], signal);
    check();
    try {
      const current = await api.getOAuthSession(sessionId, { signal });
      check();
      const terminal = receive(current);
      if (terminal) return terminal;
    } catch (error) {
      check();
      if (error instanceof ApiError && error.status === 404) throw new Error(invalid);
      if (error instanceof ApiError && error.status < 500) throw error;
    }
  }
}

function buildQueryString(
  params?: Record<string, string | number | boolean | null | undefined>,
) {
  if (!params) return "";
  const searchParams = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    searchParams.set(key, String(value));
  }
  const serialized = searchParams.toString();
  return serialized ? `?${serialized}` : "";
}

type PlaygroundInput = z.input<typeof playgroundRequestSchema>;
export type ProxyTestRequestEnvelope = PlaygroundInput & Required<Pick<PlaygroundInput, 'method' | 'requestKind'>>;
export type ProxyTestMultipartFile = NonNullable<PlaygroundInput['multipartFiles']>[number];

const DEFAULT_PROXY_TEST_TIMEOUT_MS = 30_000;
const LONG_RUNNING_PROXY_TEST_TIMEOUT_MS = 150_000;

function resolveProxyTestTimeoutMs(data: ProxyTestRequestEnvelope) {
  if (data.jobMode) return LONG_RUNNING_PROXY_TEST_TIMEOUT_MS;
  if (data.path === "/v1/images/generations")
    return LONG_RUNNING_PROXY_TEST_TIMEOUT_MS;
  if (data.path === "/v1/images/edits")
    return LONG_RUNNING_PROXY_TEST_TIMEOUT_MS;
  if (data.path === "/v1/videos" && data.method === "POST")
    return LONG_RUNNING_PROXY_TEST_TIMEOUT_MS;
  return DEFAULT_PROXY_TEST_TIMEOUT_MS;
}

const playgroundFileSchema = z.object({
  filename: z.string().nullable(), mimeType: z.string().min(1),
  data: z.string().regex(/^data:[^,;]+;base64,[A-Za-z0-9+/]*={0,2}$/),
});

function runPlayground(data: ProxyTestRequestEnvelope, options: ApiRequestOptions = {}) {
  return operation(playgroundOutcomeSchema, {
    ...options, timeoutMs: options.timeoutMs ?? resolveProxyTestTimeoutMs(data),
  }, client => client.playground.run.mutate(data));
}

async function streamPlayground(
  data: ProxyTestRequestEnvelope,
  options: { signal: AbortSignal; onEvent: (payload: unknown) => void },
) {
  const session = getAuthSession();
  // 这次 POST 会启动请求。禁止使用自动重连的 EventSource，也不能把提示词或附件放到地址里。
  const input = { ...data, stream: true } satisfies Parameters<TRPCClient<AppRouter>['playground']['stream']['subscribe']>[0];
  const response = await fetchApiResponse('/api/trpc/playground.stream', {
    method: 'POST', signal: options.signal, timeoutMs: 0, cache: 'no-store',
    headers: { Accept: 'text/event-stream' }, body: JSON.stringify(input),
  });
  const interrupted = '流式响应已中断';
  if (response.ok && response.headers.get('content-type')?.split(';')[0].trim() !== 'text/event-stream') {
    void response.body?.cancel().catch(() => {});
    throw new Error(interrupted);
  }
  let ended = false;
  await readSse(response, session, options.signal, (event, text) => {
    if (event === 'connected' || event === 'ping') return;
    if (event === 'return') return true;
    if (event !== 'message' || ended) throw new Error(interrupted);
    let value: unknown;
    try { value = JSON.parse(text); } catch { throw new Error(interrupted); }
    const frame = parseContract(playgroundFrameSchema, value, interrupted);
    if (frame.type === 'event') options.onEvent(frame.payload);
    else {
      if (frame.status === 'incomplete') throw new Error('上游返回的内容不完整');
      ended = true;
    }
  }, interrupted, () => ended);
  if (!ended) throw new Error(interrupted);
}

export type RuntimeSettingsPayload = z.input<typeof runtimeSettingsPatchSchema>;
export type UpdateCenterConfig = z.output<typeof results.updatePreferencesSchema>;
const healthSchema = z.object({ status: z.string(), ready: z.boolean(), version: z.string() });
export type UpdateCenterStatus = z.output<typeof results.updateStatusSchema>;
type BackupType = z.input<typeof backupExportSchema>['type'];
type DatabaseTarget = z.input<typeof databaseTargetSchema>;

export type OAuthProvidersResponse = AdminResponse<'listOAuthProviders'>;
export type OAuthRouteUnitStrategy = 'round_robin' | 'stick_until_unavailable';
export type OAuthStartResponse = AdminResponse<'startOAuthSession'>;
export type OAuthSessionInfo = OAuthSessionSnapshot;
export type OAuthConnectionsResponse = AdminResponse<'listOAuthConnections'>;
export type OAuthConnectionInfo = OAuthConnectionsResponse['items'][number];
type OAuthInput<K extends keyof typeof oauthCommands> = Parameters<TRPCClient<AppRouter>['oauth'][K]['mutate']>[0];

type AccountRpc = TRPCClient<AppRouter>['accounts'];
type AccountInput<K extends Exclude<keyof AccountRpc, 'models'>> = Parameters<AccountRpc[K]['mutate']>[0];
const adminOperations = { ...siteOperations, ...accountOperations, ...oauthOperations, listCheckinLogs: checkinLogOperation };
const adminSchemas = { ...adminAccountSchemas, listCheckinLogs: checkinLogOperation };
type AdminOperation = Exclude<keyof typeof adminOperations, 'streamSiteProbe' | 'deleteOAuthConnection'>;
type SiteBody<K extends 'createSite' | 'patchSite' | 'probeSite' | 'streamSiteProbe'> = AdminHttpOperations[K]['input']['body'];
type AdminResponse<K extends AdminOperation> = AdminHttpOperations[K]['responses'][keyof AdminHttpOperations[K]['responses'] & (200 | 201)];
type SiteBatchAction = Parameters<TRPCClient<AppRouter>['sites']['batch']['mutate']>[0]['action'];
export type SiteCheckinPreset = AdminResponse<'listCheckinPresets'>[number];

async function adminRequest<K extends AdminOperation>(
  name: K, input: AdminHttpOperations[K]['input'], options: ApiRequestOptions,
): Promise<AdminResponse<K>> {
  const { path, method } = adminOperations[name];
  const url = ('params' in input ? Object.entries(input.params).reduce<string>(
    (current, [key, value]) => current.replace('{' + key + '}', encodeURIComponent(String(value))), path,
  ) : path) + ('query' in input ? buildQueryString(input.query) : '');
  return withApiResponse(url, {
    ...options, method, cache: 'no-store',
    ...('body' in input && { body: JSON.stringify(input.body) }),
  }, async response => {
    if (!response.ok) throw await responseError(response);
    const status = ['createSite', 'createAccount', 'startOAuthSession', 'startOAuthRebind'].includes(name) ? 201 : 200;
    if (response.status !== status) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    const parsed = adminSchemas[name].response.safeParse(await response.json());
    if (!parsed.success || ('params' in input && 'sessionId' in input.params && (!('sessionId' in parsed.data) || parsed.data.sessionId !== input.params.sessionId))
      || ('params' in input && 'provider' in input.params && (!('provider' in parsed.data) || parsed.data.provider !== input.params.provider))
      || ('params' in input && 'id' in input.params && (('id' in parsed.data && parsed.data.id !== input.params.id)
      || ('accountId' in parsed.data && parsed.data.accountId !== input.params.id)))) {
      throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    }
    // operationId 同时索引生成类型和共享的运行时 schema。
    return parsed.data as AdminResponse<K>;
  });
}

async function batchOutcomes(ids: number[], send: (chunk: number[]) => Promise<unknown>, options: ApiRequestOptions) {
  const outcomes: BatchOutcome[] = [];
  try {
    for await (const result of runIdBatches(ids, send, options.signal ?? undefined)) outcomes.push(...result.items);
  } catch (error) {
    if (options.signal?.aborted) throw error;
    if (!outcomes.length) {
      if (error instanceof ApiError || (error instanceof Error && error.name === 'AbortError')) throw error;
      throw new Error('服务端未确认完成');
    }
    for (const id of [...new Set(ids)].slice(outcomes.length)) {
      outcomes.push({ id, write: 'failed', reason: '服务端未确认完成', sync: 'notRequired' });
    }
  }
  return outcomes;
}

async function siteModels(id: number, options: ApiRequestOptions, call: (client: TRPCClient<AppRouter>) => Promise<unknown>) {
  const models = parseContract(siteModelsSchema, await requestRpc(options, call), ZOD_RESPONSE_ERROR_MESSAGE);
  if (models.siteId !== id) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
  return models;
}

export type AuthInfo = z.output<typeof results.credentialSchema>;

async function operation<T>(
  schema: z.ZodType<T>,
  options: ApiRequestOptions,
  call: (client: TRPCClient<AppRouter>) => Promise<T>,
  candidateToken?: string,
): Promise<T> {
  const value = await requestRpc(options, call, candidateToken);
  return parseContract(schema, value, ZOD_RESPONSE_ERROR_MESSAGE);
}

export async function readAccounts(refresh = false, options: ApiRequestOptions = {}): Promise<ManagementAccountsResponse> {
  const { accounts, generatedAt } = await api.listAccounts({ refresh: refresh || undefined }, options);
  return { generatedAt, accounts: accounts.map(({ balanceUsd, balanceUsedUsd, ...account }) =>
    ({ ...account, balance: balanceUsd, balanceUsed: balanceUsedUsd })) };
}

export async function readSiteAccounts(refresh: boolean, options: ApiRequestOptions) {
  const page = await readAccounts(refresh, options);
  if (!page.accounts.some(({ site, balance }) => balance != null && resolveOfficialBalanceProvider(site.platform, site.url))) return page;
  const data = await requestRpc(options, client => client.accounts.balanceConversions.query({ generatedAt: page.generatedAt }));
  const conversions = parseContract(balanceConversionsSchema, data, ZOD_RESPONSE_ERROR_MESSAGE);
  const byId = new Map(conversions.map(row => [row.id, row]));
  for (const account of page.accounts) {
    const entry = byId.get(account.id);
    if (entry && entry.identityRevision === account.identityRevision) account.balanceConversion = entry.conversion;
  }
  return page;
}

// 导出与普通 tRPC 请求共用鉴权和取消。传输层直接交付文件，响应头必须与当前页快照相符。
function exportInsightLogs(page: Pick<UsageLogPage, 'snapshot' | 'total'>, options: ApiRequestOptions = {}) {
  const input: Parameters<TRPCClient<AppRouter>['usage']['export']['mutate']>[0] = page.snapshot;
  return withApiResponse('/api/trpc/usage.export', {
    ...options, method: 'POST', body: JSON.stringify(input),
  }, async response => {
    if (!response.ok) throw await responseError(response);
    const header = (name: string) => response.headers.get('x-export-' + name);
    const numeric = (name: string) => Number(header(name) || Number.NaN);
    const metadata = parseContract(usageLogExportMetadataSchema, {
      count: numeric('count'), limit: numeric('limit'), maxId: numeric('maximum-id'),
      from: header('from'), to: header('to'), timezone: header('timezone'), currency: header('currency'),
    }, ZOD_RESPONSE_ERROR_MESSAGE);
    if (!response.headers.get('content-type')?.startsWith('text/csv') ||
      metadata.maxId !== input.maxId || metadata.count !== page.total ||
      metadata.timezone !== input.timezone || metadata.to !== input.to ||
      (input.from && metadata.from !== input.from)) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    return { ...metadata, blob: await response.blob() };
  });
}

const dataApi = createAdminDataApi(requestRpc);

export const api = {
  ...dataApi,
  ...createKeyAdminApi(requestRpc, ApiError),
  exportInsightLogs,
  // Sites
  listSites: (options: ApiRequestOptions = {}) => adminRequest('listSites', { query: {} }, options),
  getSite: (id: number, options: ApiRequestOptions = {}) => adminRequest('getSite', { params: { id } }, options),
  listCheckinPresets: (signal?: AbortSignal) => adminRequest('listCheckinPresets', { query: {} }, { signal }),
  detectSiteCheckin: (id: number, options: ApiRequestOptions = {}) => adminRequest('detectSiteCheckin', { params: { id } }, options),
  detectSite: (url: string, options: ApiRequestOptions = {}) => adminRequest('detectSite', { body: { url } }, options),
  createSite: async (body: SiteBody<'createSite'>, options: ApiRequestOptions = {}) => {
    try {
      return await adminRequest('createSite', { body }, options);
    } catch (error) {
      if (error instanceof ApiError && error.status < 500 && error.status !== 408) throw error;
      if (error instanceof Error && error.name === 'AbortError') throw error;
      throw new Error('无法确认站点是否已创建，请先刷新站点列表核对');
    }
  },
  patchSite: (id: number, body: SiteBody<'patchSite'>, options: ApiRequestOptions = {}) =>
    adminRequest('patchSite', { params: { id }, body }, options),
  probeSite: (id: number, body: SiteBody<'probeSite'>, options: ApiRequestOptions = {}) =>
    adminRequest('probeSite', { params: { id }, body }, {
      ...options, timeoutMs: options.timeoutMs ?? (body.scope === 'all' ? 120_000 : 30_000),
    }).then(result => readProbeResult(result, body.scope)).catch(throwProbeError),
  streamSiteProbe: async (
    id: number,
    body: SiteBody<'streamSiteProbe'>,
    onProgress: (tested: number, total: number, detail?: SiteProbeDetail) => void,
    { signal }: ApiRequestOptions = {},
  ) => {
    const session = getAuthSession();
    const stream = siteProbeStream(body.scope, onProgress);
    const operation = siteOperations.streamSiteProbe;
    try {
      const response = await fetchApiResponse(operation.path.replace('{id}', String(id)), {
        method: operation.method, body: JSON.stringify(body),
        headers: { Accept: 'text/event-stream' }, signal, timeoutMs: 0, cache: 'no-store',
      });
      if (response.ok && response.headers.get('content-type')?.split(';')[0].trim() !== 'text/event-stream') {
        await response.body?.cancel();
        throw new Error(probeMessage());
      }
      await readSse(response, session, signal ?? undefined, stream.accept, probeMessage());
      return stream.finish();
    } catch (error) {
      throwProbeError(error);
    }
  },

  sites: {
    remove: async (id: number, options: ApiRequestOptions = {}) => {
      const response = await requestRpc(options, client => client.sites.remove.mutate({ id }));
      const item = parseContract(batchOutcomeSchema, response, ZOD_RESPONSE_ERROR_MESSAGE);
      if (item.id !== id || item.write === 'failed') throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
      if (item.sync === 'failed') throw new ApiError(500, item.syncReason, { committed: true });
      return item;
    },
    batch: async (ids: number[], action: SiteBatchAction, options: ApiRequestOptions = {}) => {
      const send = (chunk: number[]) => requestRpc(options, client =>
        client.sites.batch.mutate({ ids: chunk, action, scope: 'ordinary' }));
      return batchOutcomes(ids, send, options);
    },
    disabledModels: (id: number, options: ApiRequestOptions = {}) =>
      siteModels(id, options, client => client.sites.disabledModels.query({ id })),
    availableModels: (id: number, options: ApiRequestOptions = {}) =>
      siteModels(id, options, client => client.sites.availableModels.query({ id })),
    replaceDisabledModels: (siteId: number, models: string[], options: ApiRequestOptions = {}, scope: 'ordinary' | 'all' = 'all') =>
      siteModels(siteId, options, client => client.sites.replaceDisabledModels.mutate({ siteId, models, scope })),
  },

  // Accounts
  listAccounts: (query: AdminHttpOperations['listAccounts']['input']['query'] = {}, options: ApiRequestOptions = {}) =>
    adminRequest('listAccounts', { query }, options),
  verifyAccount: (body: AdminHttpOperations['verifyAccount']['input']['body'], options: ApiRequestOptions = {}) =>
    adminRequest('verifyAccount', { body }, options),
  createAccount: async (body: AdminHttpOperations['createAccount']['input']['body'], options: ApiRequestOptions = {}) => {
    try {
      return await adminRequest('createAccount', { body }, options);
    } catch (error) {
      if (error instanceof ApiError && error.status >= 400 && error.status < 500 && error.status !== 408) throw error;
      throw new Error(body.creationId ? '可能已创建，请先到 OpenRouter 核对，勿重复提交' : '服务端未确认完成，请先刷新连接列表核对');
    }
  },
  replaceAccountSession: (id: number, body: AdminHttpOperations['replaceAccountSession']['input']['body'], options: ApiRequestOptions = {}) =>
    adminRequest('replaceAccountSession', { params: { id }, body }, options),
  loginManagementAccount: async (input: AccountInput<'login'>, options: ApiRequestOptions = {}) =>
    parseContract(loginResultSchema, await requestRpc(options, client => client.accounts.login.mutate(input)), ZOD_RESPONSE_ERROR_MESSAGE),
  updateManagementAccount: async (id: number, data: Omit<AccountInput<'edit'>, 'id'>, options: ApiRequestOptions = {}) => {
    const result = parseContract(editResultSchema, await requestRpc(options, client => client.accounts.edit.mutate({ ...data, id })), ZOD_RESPONSE_ERROR_MESSAGE);
    if (result.id !== id) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    return result;
  },
  refreshAccountCoverage: async (id: number, expectedRevision: number, options: ApiRequestOptions = {}) =>
    parseContract(coverageResultSchema, await requestRpc({ timeoutMs: 120_000, ...options },
      client => client.accounts.refreshCoverage.mutate({ id, expectedRevision })), ZOD_RESPONSE_ERROR_MESSAGE),
  changeAccountIdentity: async (id: number, data: Omit<AccountInput<'changeIdentity'>, 'id'>, options: ApiRequestOptions = {}) => {
    const result = parseContract(identityResultSchema, await requestRpc(options,
      client => client.accounts.changeIdentity.mutate({ ...data, id })), ZOD_RESPONSE_ERROR_MESSAGE);
    if (result.resourceId !== id) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    return result;
  },
  batchUpdateAccounts: async ({ ids, action }: AccountInput<'batch'>, options: ApiRequestOptions = {}) => {
    const items = !ids.length ? [] : await batchOutcomes(ids, chunk => requestRpc(options, client => client.accounts.batch.mutate({ ids: chunk, action })), options);
    return {
      successIds: items.filter(row => row.write !== 'failed').map(row => row.id),
      failedItems: items.flatMap(row => row.write === 'failed' ? [{ id: row.id, message: row.reason }] : []),
      syncFailures: items.flatMap(row => row.sync === 'failed' ? [{ id: row.id, message: row.syncReason }] : []),
    };
  },
  refreshBalance: async (id: number, options: ApiRequestOptions = {}) =>
    parseContract(balanceResultSchema, await requestRpc(options, client => client.accounts.refreshBalance.mutate({ id })), ZOD_RESPONSE_ERROR_MESSAGE),
  getManagementAccountModels: async (id: number, options: ApiRequestOptions = {}) =>
    parseContract(accountModelsSchema, await requestRpc(options, client => client.accounts.models.query({ id })), ZOD_RESPONSE_ERROR_MESSAGE),
  addAccountAvailableModels: async (id: number, models: string[], options: ApiRequestOptions = {}) =>
    parseContract(accountIdSchema, await requestRpc(options, client => client.accounts.addModels.mutate({ id, models })), ZOD_RESPONSE_ERROR_MESSAGE),
  removeAccountManualModels: async (id: number, models: string[], options: ApiRequestOptions = {}) =>
    parseContract(accountIdSchema, await requestRpc(options, client => client.accounts.removeModels.mutate({ id, models })), ZOD_RESPONSE_ERROR_MESSAGE),
  refreshAccountHealth: async (input: AccountInput<'refreshHealth'> = {}, options: ApiRequestOptions = {}) =>
    parseContract(healthResultSchema, await requestRpc({ timeoutMs: input.wait ? 150_000 : 30_000, ...options },
      client => client.accounts.refreshHealth.mutate(input)), ZOD_RESPONSE_ERROR_MESSAGE),

  listCheckinLogs: (query: AdminHttpOperations['listCheckinLogs']['input']['query'] = {}, options: ApiRequestOptions = {}) =>
    adminRequest('listCheckinLogs', { query }, options),
  checkin: {
    trigger: async (scope: z.input<typeof checkinTriggerSchema>, options: ApiRequestOptions = {}) => {
      try {
        const receipt = await requestRpc(options, client => client.checkin.trigger.mutate(scope));
        return taskReceiptSchema.parse(receipt);
      } catch (error) {
        if (error instanceof ApiError && error.status < 500 && error.status !== 408) throw error;
        if (error instanceof Error && error.name === 'AbortError') throw error;
        throw new TaskUnverifiedError();
      }
    },
  },

  routes: {
    defaults: (options: ApiRequestOptions = {}) => routeRpc(routeDefaultsSchema, options, rpc => rpc.defaults.query()),
    list: (options: ApiRequestOptions = {}) => routeRpc(routing.routesSchema, options, rpc => rpc.list.query()),
    summary: (options: ApiRequestOptions = {}) => routeRpc(routing.routeSummariesSchema, options, rpc => rpc.summary.query()),
    choices: (options: ApiRequestOptions = {}) => routeRpc(routing.routeChoicesSchema, options, rpc => rpc.choices.query()),
    channels: (id: number, options: ApiRequestOptions = {}) =>
      routeRpc(routing.channelsSchema, options, rpc => rpc.channels.query(id)),
    matchModels: (pattern: string, options: ApiRequestOptions = {}) =>
      routeRpc(routing.matchesSchema, options, rpc => rpc.matchModels.mutate(pattern)),
    preview: (input: MutationInput<'preview'>, options: ApiRequestOptions = {}) =>
      routeRpc(routing.previewResultSchema, options, rpc => rpc.preview.mutate(input)),
    decisions: (input: MutationInput<'decisions'>, options: ApiRequestOptions = {}) =>
      routeRpc(routing.decisionsSchema, options, rpc => rpc.decisions.mutate(input)),
    refreshDecisions: (options: ApiRequestOptions = {}) =>
      routeRpc(routing.routeTaskSchema, options, rpc => rpc.refreshDecisions.mutate({})),
    refreshAndRebuild: (options: ApiRequestOptions = {}) =>
      routeRpc(routing.routeTaskSchema, options, rpc => rpc.refreshAndRebuild.mutate({})),
    rebuild: (options: ApiRequestOptions = {}) =>
      routeRpc(routing.rebuildSchema, { timeoutMs: 150_000, ...options }, rpc => rpc.rebuild.mutate({})),
    clearCooldown: (id: number, options: ApiRequestOptions = {}) =>
      routeRpc(routing.cooldownSchema, options, rpc => rpc.clearCooldown.mutate(id)),
    copy: (id: number, options: ApiRequestOptions = {}) =>
      routeRpc(routing.copiedRouteSchema, options, rpc => rpc.copy.mutate(id)),
    create: (input: MutationInput<'create'>, options: ApiRequestOptions = {}) =>
      routeRpc(routing.createdRouteSchema, options, rpc => rpc.create.mutate(input), '服务器未返回已保存的资源 ID'),
    update: (input: MutationInput<'update'>, options: ApiRequestOptions = {}) =>
      routeWrite([input.id], routing.updatedRouteSchema, options, rpc => rpc.update.mutate(input)),
    remove: (input: MutationInput<'remove'>, options: ApiRequestOptions = {}) =>
      routeWrite([input.id], routing.routeReceiptSchema, options, rpc => rpc.remove.mutate(input)),
    setEnabled: (input: MutationInput<'setEnabled'>, options: ApiRequestOptions = {}) =>
      routeWrite(input.ids, routing.routeReceiptSchema, options, rpc => rpc.setEnabled.mutate(input)),
    createChannels: (input: MutationInput<'createChannels'>, options: ApiRequestOptions = {}) =>
      routeWrite(input.channels.map(item => item.id), routing.createdChannelsSchema, options, rpc => rpc.createChannels.mutate(input)),
    updateChannels: (input: MutationInput<'updateChannels'>, options: ApiRequestOptions = {}) =>
      routeWrite(input.updates.map(item => item.id), routing.routeReceiptSchema, options, rpc => rpc.updateChannels.mutate(input)),
    removeChannel: (input: MutationInput<'removeChannel'>, options: ApiRequestOptions = {}) =>
      routeWrite([input.id], routing.routeReceiptSchema, options, rpc => rpc.removeChannel.mutate(input)),
    retrySync: async (ids: number[], options: ApiRequestOptions = {}) =>
      parseBatchResult(ids, await routeRpc(routing.retrySyncSchema, options, rpc => rpc.retrySync.mutate({ ids }), invalidReceipt)),
  },

  // OAuth
  listOAuthProviders: (options: ApiRequestOptions = {}) => adminRequest('listOAuthProviders', { query: {} }, options),
  startOAuthSession: (provider: string, body: AdminHttpOperations['startOAuthSession']['input']['body'], options: ApiRequestOptions = {}) =>
    adminRequest('startOAuthSession', { params: { provider }, body }, options),
  prepareOAuthIdentity: async (input: OAuthInput<'prepareIdentity'>, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.prepareIdentity.output, await requestRpc(options, client => client.oauth.prepareIdentity.mutate(input)), ZOD_RESPONSE_ERROR_MESSAGE),
  commitOAuthIdentity: async (sessionId: string, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.confirmIdentity.output, await requestRpc(options, client => client.oauth.confirmIdentity.mutate({ sessionId })), ZOD_RESPONSE_ERROR_MESSAGE),
  getOAuthSession: (sessionId: string, options: ApiRequestOptions = {}) =>
    adminRequest('getOAuthSession', { params: { sessionId } }, options),
  watchOAuthSession,
  submitOAuthCallback: (sessionId: string, callbackUrl: string, options: ApiRequestOptions = {}) =>
    adminRequest('submitOAuthCallback', { params: { sessionId }, body: { callbackUrl } }, options),
  listOAuthConnections: (query: AdminHttpOperations['listOAuthConnections']['input']['query'] = {}, options: ApiRequestOptions = {}) =>
    adminRequest('listOAuthConnections', { query }, options),
  refreshOAuthConnectionQuotaBatch: async (accountIds: number[], options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.refreshQuota.output, await requestRpc({ timeoutMs: 120_000, ...options },
      client => client.oauth.refreshQuota.mutate({ accountIds })), ZOD_RESPONSE_ERROR_MESSAGE),
  updateOAuthConnectionProxy: async (accountId: number, data: Omit<OAuthInput<'updateProxy'>, 'accountId'>, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.updateProxy.output, await requestRpc(options,
      client => client.oauth.updateProxy.mutate({ accountId, ...data })), ZOD_RESPONSE_ERROR_MESSAGE),
  startOAuthRebind: (accountId: number, body: AdminHttpOperations['startOAuthRebind']['input']['body'], options: ApiRequestOptions = {}) =>
    adminRequest('startOAuthRebind', { params: { accountId }, body }, options),
  deleteOAuthConnection: (accountId: number, expectedIdentityRevision: number, options: ApiRequestOptions = {}) => {
    const { path, method } = oauthOperations.deleteOAuthConnection;
    const body: AdminHttpOperations['deleteOAuthConnection']['input']['body'] = { expectedIdentityRevision };
    return withApiResponse(path.replace('{accountId}', String(accountId)), {
      ...options, method, body: JSON.stringify(body),
    }, async response => {
      if (!response.ok) {
        const error = await responseError(response);
        const detail = error.payload;
        // 只有 OAuth 写前限流器的完整回执能证明没有执行删除，代理返回的普通 429 不算。
        if (error.status === 429 && isRecord(detail) && Object.keys(detail).length === 1 &&
          detail.error === '请求过于频繁，请稍后再试') {
          const delay = response.headers.get('Retry-After');
          if (delay && /^[1-9]\d*$/.test(delay) && Number(delay) <= 60) {
            return { status: 'rateLimited', seconds: Number(delay) } as const;
          }
        }
        if (error.status === 500 && isRecord(detail) && detail.code === 'OAUTH_DELETED_ROUTE_REBUILD_FAILED'
          && typeof detail.message === 'string') {
          return { status: 'syncFailed' } as const;
        }
        throw error;
      }
      if (response.status !== 204 || await response.text()) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
      return { status: 'deleted' } as const;
    });
  },
  importOAuthConnections: async (input: OAuthInput<'import'>, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.import.output, await requestRpc({ timeoutMs: 120_000, ...options },
      client => client.oauth.import.mutate(input)), ZOD_RESPONSE_ERROR_MESSAGE),
  createOAuthRouteUnit: async (input: OAuthInput<'createUnit'>, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.createUnit.output, await requestRpc(options, client => client.oauth.createUnit.mutate(input)), ZOD_RESPONSE_ERROR_MESSAGE),
  updateOAuthRouteUnit: async (routeUnitId: number, data: Omit<OAuthInput<'updateUnit'>, 'routeUnitId'>, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.updateUnit.output, await requestRpc(options,
      client => client.oauth.updateUnit.mutate({ routeUnitId, ...data })), ZOD_RESPONSE_ERROR_MESSAGE),
  deleteOAuthRouteUnit: async (routeUnitId: number, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.deleteUnit.output, await requestRpc(options, client => client.oauth.deleteUnit.mutate({ routeUnitId })), ZOD_RESPONSE_ERROR_MESSAGE),

  watchTask,

  // 登录时只校验候选令牌。服务端确认轮换后才能结束旧会话。
  credentials: {
    validate: (token: string, options: ApiRequestOptions = {}) =>
      operation(results.credentialSchema, options, client => client.credentials.info.query(), token.trim()),
    info: (options: ApiRequestOptions = {}) =>
      operation(results.credentialSchema, options, client => client.credentials.info.query()),
    rotate: async (oldToken: string, newToken: string, options: ApiRequestOptions = {}) => {
      const session = getAuthSession();
      const receipt = await operation(results.rotatedSchema, options, client =>
        client.credentials.rotate.mutate({ oldToken, newToken }));
      if (isCurrentAuthSession(session)) persistAuthSession(undefined, newToken);
      return receipt;
    },
  },
  settings: {
    workspace: (options: ApiRequestOptions = {}) =>
      operation(results.workspaceSchema, options, client => client.settings.workspace.query()),
    read: (options: ApiRequestOptions = {}) =>
      operation(results.runtimeSettingsSchema, options, client => client.settings.read.query()),
    save: (data: RuntimeSettingsPayload, options: ApiRequestOptions = {}) =>
      operation(results.settingsSavedSchema, { ...options, timeoutMs: options.timeoutMs ?? 0 },
        client => client.settings.save.mutate(data)),
    applyPending: (options: ApiRequestOptions = {}) =>
      operation(results.settingsAppliedSchema, options, client => client.settings.applyPending.mutate({})),
    testProxy: (data: z.input<typeof proxyTestSettingsSchema>, options: ApiRequestOptions = {}) =>
      operation(results.proxyProbeSchema, { ...options, timeoutMs: options.timeoutMs ?? 20_000 },
        client => client.settings.testProxy.mutate(data)),
    testNotification: (channel: z.input<typeof notificationTestSchema>['channel'], options: ApiRequestOptions = {}) =>
      operation(results.notificationResultSchema, options, client => client.settings.testNotification.mutate({ channel })),
    maintain: async (action: 'clear-cache' | 'clear-usage' | 'factory-reset', options: ApiRequestOptions = {}) => {
      const receipt = await operation(results.maintenanceResultSchema, options,
        client => client.settings.maintain.mutate({ action, confirmed: true }));
      if (receipt.action !== action) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
      return receipt;
    },
  },
  database: {
    state: (options: ApiRequestOptions = {}) =>
      operation(results.databaseStateSchema, options, client => client.database.state.query()),
    save: (data: DatabaseTarget, options: ApiRequestOptions = {}) =>
      operation(results.databaseStateSchema, options, client => client.database.save.mutate(data)),
    test: (data: DatabaseTarget, options: ApiRequestOptions = {}) =>
      operation(results.databaseTargetViewSchema, options, client => client.database.test.mutate(data)),
    migrate: (data: z.input<typeof databaseMigrationSchema>, options: ApiRequestOptions = {}) =>
      operation(results.migrationResultSchema, { ...options, timeoutMs: options.timeoutMs ?? 120_000 },
        client => client.database.migrate.mutate(data)),
  },
  updates: {
    health: (options: ApiRequestOptions = {}) =>
      withApiResponse('/healthz', { ...options, cache: 'no-store' }, async response => {
        if (!response.ok) throw await responseError(response);
        return parseContract(healthSchema, await response.json(), ZOD_RESPONSE_ERROR_MESSAGE);
      }),
    status: (options: ApiRequestOptions = {}) =>
      operation(results.updateStatusSchema, options, client => client.updates.status.query()),
    configure: (data: Partial<UpdateCenterConfig>, options: ApiRequestOptions = {}) =>
      operation(results.updatePreferencesSchema, options, client => client.updates.configure.mutate(data)),
    check: (options: ApiRequestOptions = {}) =>
      operation(results.updateStatusSchema, options, client => client.updates.check.mutate({})),
    submit: (action: 'deploy' | 'rollback', targetVersion: string, options: ApiRequestOptions = {}) =>
      operation(results.acceptedTaskSchema, options, client => client.updates.submit.mutate({ action, targetVersion })),
  },
  backup: {
    export: (type: BackupType = 'all', options: ApiRequestOptions = {}) =>
      operation(results.backupFileSchema, options, client => client.backup.export.mutate({ type })),
    import: (data: Record<string, unknown>, options: ApiRequestOptions = {}) =>
      operation(results.importResultSchema, options, client => client.backup.import.mutate({ data })),
    webdav: (options: ApiRequestOptions = {}) =>
      operation(results.webdavSchema, options, client => client.backup.webdav.query()),
    saveWebdav: (data: z.input<typeof backupWebdavSchema>, options: ApiRequestOptions = {}) =>
      operation(results.webdavSchema, options, client => client.backup.saveWebdav.mutate(data)),
    exportWebdav: (target: z.input<typeof webdavTransferSchema>, options: ApiRequestOptions = {}) =>
      operation(results.webdavExportResultSchema, { ...options, timeoutMs: options.timeoutMs ?? 60_000 },
        client => client.backup.exportWebdav.mutate(target)),
    importWebdav: (target: z.input<typeof webdavTransferSchema>, options: ApiRequestOptions = {}) =>
      operation(results.importResultSchema, { ...options, timeoutMs: options.timeoutMs ?? 60_000 },
        client => client.backup.importWebdav.mutate(target)),
  },
  monitor: {
    settings: (options: ApiRequestOptions = {}) =>
      operation(results.monitorConfigSchema, options, client => client.monitor.settings.query()),
    save: (data: { ldohCookie: string | null }, options: ApiRequestOptions = {}) =>
      operation(results.monitorConfigSchema, options, client => client.monitor.save.mutate(data)),
    session: (options: ApiRequestOptions = {}) =>
      operation(results.monitorSessionSchema, options, client => client.monitor.session.mutate({})),
  },

  playground: {
    run: runPlayground,
    stream: streamPlayground,
    watch: watchPlayground,
    start: async (data: ProxyTestRequestEnvelope, options: ApiRequestOptions = {}) => {
      try {
        return await operation(playgroundCreatedSchema, {
          ...options, timeoutMs: options.timeoutMs ?? resolveProxyTestTimeoutMs(data),
        }, client => client.playground.start.mutate(data));
      } catch (error) {
        if (options.signal?.aborted || (error instanceof ApiError
          && error.status >= 400 && error.status < 500 && error.status !== 408)) throw error;
        // 作业可能已在上游执行，但页面没有拿到可核实的编号和所有权凭证。
        throw new Error('测试任务可能已提交，请先核对调用日志，勿重复发送');
      }
    },
    read: async (jobId: string, options: ApiRequestOptions = {}) => {
      const input = parseContract(playgroundLookupSchema, { jobId }, '测试任务编号无效');
      const detail = await operation(playgroundDetailSchema, options, client => client.playground.read.query(input));
      if (detail.snapshot.jobId !== jobId) throw new TaskUnverifiedError();
      return detail;
    },
    cancel: async (input: z.input<typeof playgroundCancellationSchema>, options: ApiRequestOptions = {}) => {
      const result = await operation(playgroundSnapshotSchema, options, client => client.playground.cancel.mutate(input));
      if (result.jobId !== input.jobId || result.status === 'pending') throw new TaskUnverifiedError();
      return result;
    },
    file: async (
      fileId: string,
      identity: Pick<ProxyTestRequestEnvelope, 'downstreamKeyId' | 'forcedChannelId'> = {},
      options: ApiRequestOptions = {},
    ) => {
      const response = await runPlayground({
        method: 'GET', path: '/v1/files/' + encodeURIComponent(fileId) + '/content', requestKind: 'empty', ...identity,
      }, options);
      if (response.status !== 'succeeded') throw new Error('下载失败');
      return parseContract(playgroundFileSchema, response.result, '下载失败');
    },
  },
};
