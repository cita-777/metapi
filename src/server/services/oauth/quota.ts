import { getResponseHeader, type HeaderSource } from '../../shared/headers.js';
import { asFiniteNumber, parseFloatPrefix, parseIntegerPrefix, roundPercent } from '../../shared/numbers.js';
import { asIsoDateTime } from '../../shared/dateTime.js';
import { withTimeout } from '../../shared/async.js';
import { asNonEmptyString, asRecord, parseJsonSafe } from '../../shared/values.js';
import { getRuntimeResponseReader } from '../../proxy-core/executors/types.js';
import { eq } from 'drizzle-orm';
import { fetch } from 'undici';
import { db, schema } from '../../db/index.js';
import { AccountUpdateConflictError, withAccountIdentityTransaction } from '../accountIdentityTransaction.js';
import { mergeAccountExtraConfig } from '../accountExtraConfig.js';
import { runWithSiteApiEndpointPool } from '../siteApiEndpointService.js';
import { withExplicitProxyRequestInit } from '../siteProxy.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import { decodeOauthJwtClaims } from './providerPayload.js';
import {
  buildOauthIdentityBackfillPatch,
  buildStoredOauthStateFromAccount,
  getOauthInfoFromAccount,
  type OauthInfo,
} from './oauthAccount.js';
import { resolveOauthAccountProxyUrl } from './requestProxy.js';
import { refreshOauthAccessTokenSingleflight } from './refreshSingleflight.js';
import type { OauthQuotaSnapshot, OauthQuotaWindowSnapshot } from './quotaTypes.js';
import { CODEX_CLIENT_VERSION, CODEX_DEFAULT_USER_AGENT } from '../../shared/codexClientIdentity.js';

type CodexWindow = {
  usedPercent?: number;
  resetAfterSeconds?: number;
  resetAt?: string;
  windowMinutes?: number;
};

const CODEX_USAGE_TIMEOUT_MS = 10_000;
const CODEX_USAGE_TIMEOUT = '读取 Codex 额度超时';
const CODEX_USAGE_MAX_BYTES = 256 * 1024;
const CODEX_USAGE_UNSUPPORTED = '此站点暂不支持读取 Codex 额度';
const QUOTA_HEADER_SNAPSHOT_DEDUPE_WINDOW_MS = 30_000;
const recentQuotaHeaderSnapshotByAccount = new Map<number, {
  fingerprint: string;
  identityRevision: number;
  recordedAtMs: number;
}>();
const pendingQuotaHeaderSnapshotKeys = new Set<string>();

function buildUnsupportedWindow(message: string): OauthQuotaWindowSnapshot {
  return { supported: false, message };
}

function buildCodexUnsupportedWindows(): OauthQuotaSnapshot['windows'] {
  return {
    fiveHour: buildUnsupportedWindow('尚未获取 Codex 5 小时额度'),
    sevenDay: buildUnsupportedWindow('尚未获取 Codex 7 天额度'),
  };
}

function buildProviderUnsupportedSnapshot(provider: string): OauthQuotaSnapshot {
  return {
    status: 'unsupported',
    source: 'official',
    providerMessage: `当前 ${provider} OAuth 未提供官方额度窗口`,
    windows: {
      fiveHour: buildUnsupportedWindow('该提供方不支持官方 5h 额度窗口'),
      sevenDay: buildUnsupportedWindow('该提供方不支持官方 7d 额度窗口'),
    },
  };
}

function readHeaderWindow(headers: HeaderSource, key: 'primary' | 'secondary'): CodexWindow {
  const prefix = `x-codex-${key}-`;
  return {
    usedPercent: parseFloatPrefix(getResponseHeader(headers, prefix + 'used-percent')),
    resetAfterSeconds: parseIntegerPrefix(getResponseHeader(headers, prefix + 'reset-after-seconds')),
    windowMinutes: parseIntegerPrefix(getResponseHeader(headers, prefix + 'window-minutes')),
  };
}

function readUsageWindow(value: unknown): CodexWindow {
  const window = asRecord(value);
  const seconds = asFiniteNumber(window?.limit_window_seconds);
  if (seconds === undefined || seconds <= 0) return {};
  const used = asFiniteNumber(window?.used_percent);
  const reset = asFiniteNumber(window?.reset_at);
  const absolute = reset !== undefined && reset > 0 ? new Date(reset * 1000) : undefined;
  const after = asFiniteNumber(window?.reset_after_seconds);
  return {
    windowMinutes: seconds / 60,
    usedPercent: used === undefined ? undefined : Math.min(100, Math.max(0, used)),
    resetAt: absolute && Number.isFinite(absolute.getTime()) ? absolute.toISOString() : undefined,
    resetAfterSeconds: after !== undefined && after >= 0 ? after : undefined,
  };
}

function classifyCodexWindows(primary: CodexWindow, secondary: CodexWindow) {
  const minutes = primary.windowMinutes ?? secondary.windowMinutes;
  if (primary.windowMinutes !== undefined && secondary.windowMinutes !== undefined) {
    return primary.windowMinutes < secondary.windowMinutes
      ? { fiveHour: primary, sevenDay: secondary }
      : { fiveHour: secondary, sevenDay: primary };
  }
  if (minutes !== undefined) {
    const single = primary.windowMinutes !== undefined ? primary : secondary;
    return minutes <= 360 ? { fiveHour: single } : { sevenDay: single };
  }
  // 旧响应头可能没有窗口长度，保留原先的顺序。用量接口缺少长度时不猜窗口。
  return { fiveHour: secondary, sevenDay: primary };
}

function buildCodexWindow(
  input: CodexWindow | undefined,
  capturedAt: string,
  source: OauthQuotaSnapshot['source'],
): OauthQuotaWindowSnapshot | undefined {
  if (!input) return undefined;
  const used = input.usedPercent === undefined ? undefined : roundPercent(input.usedPercent, 2);
  let resetAt = input.resetAt;
  if (!resetAt && input.resetAfterSeconds !== undefined) {
    const date = new Date(Date.parse(capturedAt) + Math.max(0, Math.trunc(input.resetAfterSeconds)) * 1000);
    if (Number.isFinite(date.getTime())) resetAt = date.toISOString();
  }
  if (used === undefined && !resetAt) return undefined;
  return {
    supported: true,
    ...(used !== undefined ? { used, limit: 100, remaining: roundPercent(Math.max(0, 100 - used), 2) } : {}),
    ...(resetAt ? { resetAt } : {}),
    message: source === 'official' ? '额度来自 Codex 用量接口'
      : input.windowMinutes !== undefined
        ? `Codex ${Math.max(0, Math.trunc(input.windowMinutes))} 分钟窗口已从限流响应头推断`
        : 'Codex 额度窗口已从限流响应头推断',
  };
}

function normalizeStoredWindow(value: unknown): OauthQuotaWindowSnapshot | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const raw = value as Record<string, unknown>;
  const supported = typeof raw.supported === 'boolean' ? raw.supported : undefined;
  if (supported === undefined) return undefined;
  const pickNumber = (field: string) => {
    const item = raw[field];
    return typeof item === 'number' && Number.isFinite(item) ? item : undefined;
  };
  const normalized: OauthQuotaWindowSnapshot = {
    supported,
  };
  const limit = pickNumber('limit');
  const used = pickNumber('used');
  const remaining = pickNumber('remaining');
  const resetAt = asIsoDateTime(raw.resetAt);
  const message = asNonEmptyString(raw.message);
  if (limit !== undefined) normalized.limit = limit;
  if (used !== undefined) normalized.used = used;
  if (remaining !== undefined) normalized.remaining = remaining;
  if (resetAt) normalized.resetAt = resetAt;
  if (message) normalized.message = message;
  return normalized;
}

function normalizeStoredQuotaSnapshot(value: unknown): OauthQuotaSnapshot | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const raw = value as Record<string, unknown>;
  const status = raw.status === 'supported' || raw.status === 'unsupported' || raw.status === 'error'
    ? raw.status
    : undefined;
  const source = raw.source === 'official' || raw.source === 'reverse_engineered'
    ? raw.source
    : undefined;
  const windowsRaw = raw.windows;
  if (!status || !source || !windowsRaw || typeof windowsRaw !== 'object' || Array.isArray(windowsRaw)) {
    return undefined;
  }
  const windowsObject = windowsRaw as Record<string, unknown>;
  const fiveHour = normalizeStoredWindow(windowsObject.fiveHour);
  const sevenDay = normalizeStoredWindow(windowsObject.sevenDay);
  if (!fiveHour || !sevenDay) return undefined;

  const subscriptionRaw = raw.subscription;
  const subscription = subscriptionRaw && typeof subscriptionRaw === 'object' && !Array.isArray(subscriptionRaw)
    ? {
      planType: asNonEmptyString((subscriptionRaw as Record<string, unknown>).planType),
      activeStart: asIsoDateTime((subscriptionRaw as Record<string, unknown>).activeStart),
      activeUntil: asIsoDateTime((subscriptionRaw as Record<string, unknown>).activeUntil),
    }
    : undefined;

  return {
    status,
    source,
    ...(asIsoDateTime(raw.lastSyncAt) ? { lastSyncAt: asIsoDateTime(raw.lastSyncAt)! } : {}),
    ...(asNonEmptyString(raw.lastError) ? { lastError: asNonEmptyString(raw.lastError)! } : {}),
    ...(asNonEmptyString(raw.providerMessage) ? { providerMessage: asNonEmptyString(raw.providerMessage)! } : {}),
    ...(subscription && (subscription.planType || subscription.activeStart || subscription.activeUntil)
      ? { subscription }
      : {}),
    windows: { fiveHour, sevenDay },
    ...(asIsoDateTime(raw.lastLimitResetAt) ? { lastLimitResetAt: asIsoDateTime(raw.lastLimitResetAt)! } : {}),
  };
}

function buildCodexSnapshot(
  oauth: Pick<OauthInfo, 'provider' | 'planType' | 'idToken' | 'quota'>,
  input: {
    primary: CodexWindow;
    secondary: CodexWindow;
    source: OauthQuotaSnapshot['source'];
    capturedAt: string;
    planType?: string;
  },
): OauthQuotaSnapshot | null {
  const { source, capturedAt, planType } = input;
  const windows = classifyCodexWindows(input.primary, input.secondary);
  const fiveHour = buildCodexWindow(windows.fiveHour, capturedAt, source);
  const sevenDay = buildCodexWindow(windows.sevenDay, capturedAt, source);
  if (!fiveHour && !sevenDay) return null;

  const base = buildStoredCodexSnapshot(oauth);
  const fallback = source === 'official' ? buildCodexUnsupportedWindows() : base.windows;
  return {
    ...base,
    status: 'supported',
    source,
    lastSyncAt: capturedAt,
    lastError: undefined,
    providerMessage: source === 'official' ? '额度来自 Codex 用量接口' : 'Codex 用量窗口已从限流响应头推断',
    ...(planType ? { subscription: { ...base.subscription, planType } } : {}),
    windows: { fiveHour: fiveHour ?? fallback.fiveHour, sevenDay: sevenDay ?? fallback.sevenDay },
    lastLimitResetAt: fiveHour?.resetAt || sevenDay?.resetAt || base.lastLimitResetAt,
  };
}

export function buildCodexQuotaSnapshotFromHeaders(
  oauth: Pick<OauthInfo, 'provider' | 'planType' | 'idToken' | 'quota'>,
  headers: HeaderSource,
  capturedAt = new Date().toISOString(),
): OauthQuotaSnapshot | null {
  if (oauth.provider !== 'codex') return null;
  return buildCodexSnapshot(oauth, {
    primary: readHeaderWindow(headers, 'primary'),
    secondary: readHeaderWindow(headers, 'secondary'),
    source: 'reverse_engineered',
    capturedAt,
  });
}

function buildStoredCodexSnapshot(oauth: Pick<OauthInfo, 'planType' | 'idToken' | 'quota'>): OauthQuotaSnapshot {
  const claims = decodeOauthJwtClaims(oauth.idToken);
  const authClaims = claims?.['https://api.openai.com/auth'];
  const storedQuota = normalizeStoredQuotaSnapshot(oauth.quota);
  const subscription = {
    planType: storedQuota?.subscription?.planType || asNonEmptyString(authClaims?.chatgpt_plan_type) || oauth.planType,
    activeStart: asIsoDateTime(authClaims?.chatgpt_subscription_active_start),
    activeUntil: asIsoDateTime(authClaims?.chatgpt_subscription_active_until),
  };

  return {
    status: storedQuota?.status || 'supported',
    source: storedQuota?.source || 'official',
    ...(storedQuota?.lastSyncAt ? { lastSyncAt: storedQuota.lastSyncAt } : {}),
    ...(storedQuota?.lastError ? { lastError: storedQuota.lastError } : {}),
    providerMessage: storedQuota?.providerMessage || '尚未读取 Codex 额度',
    ...((subscription.planType || subscription.activeStart || subscription.activeUntil) ? { subscription } : {}),
    windows: storedQuota?.windows || buildCodexUnsupportedWindows(),
    ...(storedQuota?.lastLimitResetAt ? { lastLimitResetAt: storedQuota.lastLimitResetAt } : {}),
  };
}

export function buildQuotaSnapshotFromOauthInfo(oauth: Pick<OauthInfo, 'provider' | 'planType' | 'idToken' | 'quota'>): OauthQuotaSnapshot {
  if (oauth.provider === 'codex') {
    return buildStoredCodexSnapshot(oauth);
  }
  return buildProviderUnsupportedSnapshot(oauth.provider);
}

export function parseCodexQuotaResetHint(
  statusCode: number,
  errorBody: string | null | undefined,
  nowMs = Date.now(),
): { resetAt: string; message: string } | null {
  if (statusCode !== 429 || !errorBody) return null;
  try {
    const parsed = JSON.parse(errorBody) as Record<string, any>;
    const error = parsed?.error;
    if (!error || typeof error !== 'object' || error.type !== 'usage_limit_reached') {
      return null;
    }
    if (typeof error.resets_at === 'number' && Number.isFinite(error.resets_at) && error.resets_at > 0) {
      return {
        resetAt: new Date(error.resets_at * 1000).toISOString(),
        message: '已从上游获取 Codex 限额重置时间提示',
      };
    }
    if (typeof error.resets_in_seconds === 'number' && Number.isFinite(error.resets_in_seconds) && error.resets_in_seconds > 0) {
      return {
        resetAt: new Date(nowMs + error.resets_in_seconds * 1000).toISOString(),
        message: '已从上游获取 Codex 限额重置时间提示',
      };
    }
  } catch {
    return null;
  }
  return null;
}

async function persistQuotaSnapshot(
  accountId: number,
  expectedIdentityRevision: number,
  build: (latest: OauthInfo) => OauthQuotaSnapshot,
) {
  return withAccountIdentityTransaction(accountId, expectedIdentityRevision, async (database, account) => {
    const oauth = getOauthInfoFromAccount(account);
    if (!oauth) throw new Error('该连接不是 OAuth 管理账号');
    const snapshot = build(oauth);
    const extraConfig = mergeAccountExtraConfig(account.extraConfig, {
      oauth: buildStoredOauthStateFromAccount(account, { quota: snapshot }),
    });
    await database.update(schema.accounts).set({
      ...buildOauthIdentityBackfillPatch(account),
      extraConfig,
      updatedAt: new Date().toISOString(),
    }).where(eq(schema.accounts.id, accountId)).run();
    return snapshot;
  });
}

export async function recordOauthQuotaHeadersSnapshot(input: {
  accountId: number;
  expectedIdentityRevision?: number;
  headers: HeaderSource;
}): Promise<OauthQuotaSnapshot | null> {
  const account = await db.select().from(schema.accounts).where(eq(schema.accounts.id, input.accountId)).get();
  if (!account || (input.expectedIdentityRevision !== undefined && account.identityRevision !== input.expectedIdentityRevision)) return null;
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth || oauth.provider !== 'codex') return null;

  const primary = readHeaderWindow(input.headers, 'primary');
  const secondary = readHeaderWindow(input.headers, 'secondary');
  if (primary.usedPercent === undefined && primary.resetAfterSeconds === undefined
    && secondary.usedPercent === undefined && secondary.resetAfterSeconds === undefined) return null;
  const fingerprint = JSON.stringify([primary, secondary]);
  const nowMs = Date.now();
  const lastRecorded = recentQuotaHeaderSnapshotByAccount.get(input.accountId);
  if (
    lastRecorded
    && lastRecorded.identityRevision === account.identityRevision
    && lastRecorded.fingerprint === fingerprint
    && nowMs - lastRecorded.recordedAtMs < QUOTA_HEADER_SNAPSHOT_DEDUPE_WINDOW_MS
  ) {
    return buildQuotaSnapshotFromOauthInfo(oauth);
  }
  const pendingKey = `${input.accountId}:${account.identityRevision}:${fingerprint}`;
  if (pendingQuotaHeaderSnapshotKeys.has(pendingKey)) {
    return buildQuotaSnapshotFromOauthInfo(oauth);
  }

  const snapshot = buildCodexQuotaSnapshotFromHeaders(oauth, input.headers, new Date(nowMs).toISOString());
  if (!snapshot) return null;
  pendingQuotaHeaderSnapshotKeys.add(pendingKey);
  try {
    const persisted = await persistQuotaSnapshot(input.accountId, account.identityRevision, () => snapshot);
    recentQuotaHeaderSnapshotByAccount.set(input.accountId, {
      fingerprint,
      identityRevision: account.identityRevision,
      recordedAtMs: nowMs,
    });
    return persisted;
  } finally {
    pendingQuotaHeaderSnapshotKeys.delete(pendingKey);
  }
}

const usageMessages = {
  timeout: CODEX_USAGE_TIMEOUT,
  unsupported: CODEX_USAGE_UNSUPPORTED,
  auth: '读取 Codex 额度时登录被拒绝（HTTP 401），如果调用也失败，请重新授权',
  network: '无法连接 Codex 用量接口，请检查此连接使用的代理',
  size: 'Codex 用量接口响应过大',
  token: 'Codex OAuth 缺少访问令牌，请重新授权',
  site: '没有找到对应的 OAuth 站点',
  json: 'Codex 用量接口未返回有效的 JSON',
  windows: 'Codex 用量接口未返回可用的额度窗口',
  failure: '读取 Codex 额度失败，请稍后重试',
};

class CodexUsageError extends Error {
  constructor(message: string, readonly resetAt?: string) { super(message); }
}

class CodexUsageConnectionError extends CodexUsageError {}

class CodexUsageAuthError extends CodexUsageError {
  constructor(readonly baseUrl: string) {
    super(usageMessages.auth);
  }
}

function codexUsageUrl(base: string): string | null {
  const url = URL.parse(base);
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
  const path = stripTrailingSlashes(url.pathname);
  if (/\/backend-api(?:\/codex)?$/.test(path)) {
    return url.origin + path.replace(/\/codex$/, '') + '/wham/usage';
  }
  if (path.endsWith('/api/codex')) return url.origin + path + '/usage';
  if (path) return null;
  if (url.origin === 'https://chatgpt.com' || url.origin === 'https://chat.openai.com') {
    return url.origin + '/backend-api/wham/usage';
  }
  return url.origin + '/api/codex/usage';
}

async function readUsageText(response: Awaited<ReturnType<typeof fetch>>) {
  const reader = getRuntimeResponseReader(response);
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let length = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) return Buffer.concat(chunks, length).toString('utf8');
    length += value.byteLength;
    if (length > CODEX_USAGE_MAX_BYTES) {
      void reader.cancel().catch(() => {});
      throw new CodexUsageError(usageMessages.size);
    }
    chunks.push(value);
  }
}

function codexUsageFailure(status: number): string {
  if (status === 403) return '没有读取 Codex 额度的权限（HTTP 403）';
  if (status === 404) return '未找到 Codex 用量接口（HTTP 404）';
  if (status === 429) return '读取 Codex 额度过于频繁（HTTP 429），请稍后重试';
  if (status >= 500) return `Codex 用量接口暂时不可用（HTTP ${status}），请稍后重试`;
  return `读取 Codex 额度失败（HTTP ${status}）`;
}

// 存量快照和异常中可能有上游原文。只向管理端发送本地定义的提示。
export function publicQuotaFailure(message?: string): string {
  const status = message?.match(/（HTTP ([1-5]\d{2})）/)?.[1];
  if (status && message === codexUsageFailure(Number(status))) return message;
  return Object.values(usageMessages).find(text => text === message) ?? '刷新 OAuth 额度失败';
}

async function requestCodexUsage(
  url: string, account: typeof schema.accounts.$inferSelect, oauth: OauthInfo, signal: AbortSignal,
) {
  const accessToken = account.accessToken.trim();
  if (!accessToken) throw new CodexUsageError(usageMessages.token);
  const accountId = oauth.accountId || oauth.accountKey;
  const proxyUrl = await resolveOauthAccountProxyUrl(account);
  signal.throwIfAborted();
  return fetch(url, withExplicitProxyRequestInit(proxyUrl, {
    method: 'GET',
    redirect: 'error',
    signal,
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
      Originator: 'codex_cli_rs',
      Version: CODEX_CLIENT_VERSION,
      'User-Agent': CODEX_DEFAULT_USER_AGENT,
      ...(accountId ? { 'Chatgpt-Account-Id': accountId } : {}),
    },
  })).catch((error: unknown) => {
    const cause = error instanceof Error ? error.cause ?? error : error;
    const code = asRecord(cause)?.code;
    if (signal.aborted || code === 'ETIMEDOUT' || code === 'UND_ERR_CONNECT_TIMEOUT' || code === 'UND_ERR_HEADERS_TIMEOUT') {
      throw new CodexUsageError(CODEX_USAGE_TIMEOUT);
    }
    const message = usageMessages.network;
    if (typeof code === 'string' && /^(ECONNREFUSED|ECONNRESET|EHOSTUNREACH|ENETUNREACH|ENOTFOUND|EAI_AGAIN|EPIPE|UND_ERR_SOCKET)$/.test(code)) {
      throw new CodexUsageConnectionError(message);
    }
    throw new CodexUsageError(message);
  });
}

async function readCodexQuotaAt(
  account: typeof schema.accounts.$inferSelect, oauth: OauthInfo, signal: AbortSignal, requiredBaseUrl?: string,
) {
  const site = await db.select().from(schema.sites).where(eq(schema.sites.id, account.siteId)).get();
  if (!site) throw new CodexUsageError(usageMessages.site);
  signal.throwIfAborted();
  return runWithSiteApiEndpointPool(site, async (target) => {
    const url = codexUsageUrl(target.baseUrl);
    if (!url) throw new CodexUsageError(CODEX_USAGE_UNSUPPORTED);
    const response = await requestCodexUsage(url, account, oauth, signal);
    if (!response.ok) {
      if (response.status === 429) {
        const hint = parseCodexQuotaResetHint(429, await readUsageText(response).catch(() => ''));
        throw new CodexUsageError(codexUsageFailure(429), hint?.resetAt);
      }
      void response.body?.cancel().catch(() => {});
      if (response.status === 401) throw new CodexUsageAuthError(target.baseUrl);
      throw new CodexUsageError(codexUsageFailure(response.status));
    }
    const body = parseJsonSafe<unknown>(await readUsageText(response));
    if (body === null) throw new CodexUsageError(usageMessages.json);
    const payload = asRecord(body);
    const limits = asRecord(payload?.rate_limit);
    const plan = asNonEmptyString(payload?.plan_type);
    const snapshot = buildCodexSnapshot(oauth, {
      primary: readUsageWindow(limits?.primary_window),
      secondary: readUsageWindow(limits?.secondary_window),
      source: 'official',
      capturedAt: new Date().toISOString(),
      planType: plan && /^[a-z0-9_-]{1,64}$/i.test(plan) ? plan : undefined,
    });
    if (!snapshot) throw new CodexUsageError(usageMessages.windows);
    return { snapshot, identityRevision: account.identityRevision };
  }, requiredBaseUrl, {
    readOnly: true,
    tryNext: (error) => !requiredBaseUrl && !signal.aborted && error instanceof CodexUsageConnectionError,
  });
}

async function readCodexQuota(account: typeof schema.accounts.$inferSelect, oauth: OauthInfo, signal: AbortSignal) {
  try {
    return await readCodexQuotaAt(account, oauth, signal);
  } catch (error) {
    if (!(error instanceof CodexUsageAuthError) || !oauth.refreshToken) throw error;
    // 换新不占用站点并发名额。即使本次查询超时，共用的换新仍可落库。
    signal.throwIfAborted();
    const refreshed = await refreshOauthAccessTokenSingleflight(account.id, account.identityRevision, {
      preserveStatus: true, skipDisabled: true,
    }).catch(() => null);
    signal.throwIfAborted();
    if (!refreshed) throw error;
    const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const info = getOauthInfoFromAccount(latest);
    if (!latest || latest.identityRevision !== refreshed.identityRevision || info?.provider !== 'codex') throw error;
    return readCodexQuotaAt(latest, info, signal, error.baseUrl);
  }
}

export async function refreshOauthQuotaSnapshot(accountId: number, expectedIdentityRevision?: number): Promise<OauthQuotaSnapshot> {
  const account = await db.select().from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!account) throw new Error('没有找到这个 OAuth 连接，请刷新页面');
  if (expectedIdentityRevision !== undefined && expectedIdentityRevision !== account.identityRevision) {
    throw new AccountUpdateConflictError('连接身份已变更，请重新读取');
  }
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth) throw new Error('该连接不是 OAuth 管理账号');
  if (oauth.provider !== 'codex') {
    return persistQuotaSnapshot(accountId, account.identityRevision, (latest) => ({
      ...buildQuotaSnapshotFromOauthInfo(latest), lastSyncAt: new Date().toISOString(),
    }));
  }
  const controller = new AbortController();
  try {
    const { snapshot, identityRevision } = await withTimeout(
      () => readCodexQuota(account, oauth, controller.signal), CODEX_USAGE_TIMEOUT_MS, CODEX_USAGE_TIMEOUT,
    );
    return persistQuotaSnapshot(accountId, identityRevision, () => snapshot);
  } catch (error) {
    const message = error instanceof CodexUsageError || (error instanceof Error && error.message === CODEX_USAGE_TIMEOUT)
      ? error.message : usageMessages.failure;
    return persistQuotaSnapshot(accountId, account.identityRevision, (latest) => {
      // 请求期间真实调用可能刚更新了窗口。失败只记录原因，不改上次成功的时间和读数。
      const previous = buildStoredCodexSnapshot(latest);
      return {
        ...previous,
        status: message === CODEX_USAGE_UNSUPPORTED ? 'unsupported' : 'error',
        lastError: message,
        providerMessage: previous.lastSyncAt ? previous.providerMessage : message,
        ...(error instanceof CodexUsageError && error.resetAt ? { lastLimitResetAt: error.resetAt } : {}),
      };
    });
  } finally {
    controller.abort();
  }
}

export async function recordOauthQuotaResetHint(input: {
  accountId: number;
  expectedIdentityRevision?: number;
  statusCode: number;
  errorText?: string | null;
}): Promise<OauthQuotaSnapshot | null> {
  const resetHint = parseCodexQuotaResetHint(input.statusCode, input.errorText);
  if (!resetHint) return null;

  const account = await db.select().from(schema.accounts).where(eq(schema.accounts.id, input.accountId)).get();
  if (!account || (input.expectedIdentityRevision !== undefined && account.identityRevision !== input.expectedIdentityRevision)) return null;
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth || oauth.provider !== 'codex') return null;

  return persistQuotaSnapshot(input.accountId, account.identityRevision, (latest) => ({
    ...buildStoredCodexSnapshot(latest),
    ...(!latest.quota && { source: 'reverse_engineered' as const, providerMessage: resetHint.message }),
    lastLimitResetAt: resetHint.resetAt,
  }));
}
