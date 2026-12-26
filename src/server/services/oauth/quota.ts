import { getResponseHeader, type HeaderSource } from '../../shared/headers.js';
import { parseFloatPrefix, parseIntegerPrefix, roundPercent } from '../../shared/numbers.js';
import { asIsoDateTime } from '../../shared/dateTime.js';
import { asNonEmptyString } from '../../shared/values.js';
import { randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { fetch } from 'undici';
import { db, schema } from '../../db/index.js';
import { withAccountIdentityTransaction } from '../accountIdentityTransaction.js';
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
import type { OauthQuotaSnapshot, OauthQuotaWindowSnapshot } from './quotaTypes.js';
import { CODEX_CLIENT_VERSION, CODEX_DEFAULT_USER_AGENT } from '../../shared/codexClientIdentity.js';

type CodexQuotaHeaderSnapshot = {
  primaryUsedPercent?: number;
  primaryResetAfterSeconds?: number;
  primaryWindowMinutes?: number;
  secondaryUsedPercent?: number;
  secondaryResetAfterSeconds?: number;
  secondaryWindowMinutes?: number;
  capturedAt: string;
};

type NormalizedCodexQuotaHeaders = {
  fiveHour?: {
    usedPercent?: number;
    resetAfterSeconds?: number;
    windowMinutes?: number;
  };
  sevenDay?: {
    usedPercent?: number;
    resetAfterSeconds?: number;
    windowMinutes?: number;
  };
};

const CODEX_QUOTA_PROBE_MODEL = 'gpt-5.4';
const CODEX_QUOTA_PROBE_BETA = 'responses-2025-03-11';
const CODEX_QUOTA_PROBE_INSTRUCTIONS = 'You are a helpful assistant.';
const CODEX_QUOTA_PROBE_TIMEOUT_MS = 10_000;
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
    fiveHour: buildUnsupportedWindow('当前 Codex OAuth 未提供官方 5h 额度窗口'),
    sevenDay: buildUnsupportedWindow('当前 Codex OAuth 未提供官方 7d 额度窗口'),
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

function addSecondsToIso(baseIso: string, seconds?: number): string | undefined {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds)) return undefined;
  const parsed = Date.parse(baseIso);
  if (Number.isNaN(parsed)) return undefined;
  const clampedSeconds = Math.max(0, Math.trunc(seconds));
  return new Date(parsed + clampedSeconds * 1000).toISOString();
}

function parseCodexQuotaHeaders(
  headers: HeaderSource,
  capturedAt = new Date().toISOString(),
): CodexQuotaHeaderSnapshot | null {
  const snapshot: CodexQuotaHeaderSnapshot = { capturedAt };
  let hasAnyValue = false;

  const assignField = (
    field: keyof Omit<CodexQuotaHeaderSnapshot, 'capturedAt'>,
    value: number | undefined,
  ) => {
    if (value === undefined) return;
    snapshot[field] = value;
    hasAnyValue = true;
  };

  assignField('primaryUsedPercent', parseFloatPrefix(getResponseHeader(headers, 'x-codex-primary-used-percent')));
  assignField('primaryResetAfterSeconds', parseIntegerPrefix(getResponseHeader(headers, 'x-codex-primary-reset-after-seconds')));
  assignField('primaryWindowMinutes', parseIntegerPrefix(getResponseHeader(headers, 'x-codex-primary-window-minutes')));
  assignField('secondaryUsedPercent', parseFloatPrefix(getResponseHeader(headers, 'x-codex-secondary-used-percent')));
  assignField('secondaryResetAfterSeconds', parseIntegerPrefix(getResponseHeader(headers, 'x-codex-secondary-reset-after-seconds')));
  assignField('secondaryWindowMinutes', parseIntegerPrefix(getResponseHeader(headers, 'x-codex-secondary-window-minutes')));

  return hasAnyValue ? snapshot : null;
}

function normalizeCodexQuotaHeaders(snapshot: CodexQuotaHeaderSnapshot): NormalizedCodexQuotaHeaders | null {
  const primaryWindow = snapshot.primaryWindowMinutes;
  const secondaryWindow = snapshot.secondaryWindowMinutes;

  let fiveHourSource: 'primary' | 'secondary' | null = null;
  let sevenDaySource: 'primary' | 'secondary' | null = null;

  if (primaryWindow !== undefined && secondaryWindow !== undefined) {
    if (primaryWindow < secondaryWindow) {
      fiveHourSource = 'primary';
      sevenDaySource = 'secondary';
    } else {
      fiveHourSource = 'secondary';
      sevenDaySource = 'primary';
    }
  } else if (primaryWindow !== undefined) {
    if (primaryWindow <= 360) {
      fiveHourSource = 'primary';
    } else {
      sevenDaySource = 'primary';
    }
  } else if (secondaryWindow !== undefined) {
    if (secondaryWindow <= 360) {
      fiveHourSource = 'secondary';
    } else {
      sevenDaySource = 'secondary';
    }
  } else {
    sevenDaySource = 'primary';
    fiveHourSource = 'secondary';
  }

  const pickSource = (source: 'primary' | 'secondary' | null) => {
    if (!source) return undefined;
    if (source === 'primary') {
      return {
        usedPercent: snapshot.primaryUsedPercent,
        resetAfterSeconds: snapshot.primaryResetAfterSeconds,
        windowMinutes: snapshot.primaryWindowMinutes,
      };
    }
    return {
      usedPercent: snapshot.secondaryUsedPercent,
      resetAfterSeconds: snapshot.secondaryResetAfterSeconds,
      windowMinutes: snapshot.secondaryWindowMinutes,
    };
  };

  const normalized: NormalizedCodexQuotaHeaders = {
    fiveHour: pickSource(fiveHourSource),
    sevenDay: pickSource(sevenDaySource),
  };

  const hasData = !!(
    normalized.fiveHour?.usedPercent !== undefined
    || normalized.fiveHour?.resetAfterSeconds !== undefined
    || normalized.sevenDay?.usedPercent !== undefined
    || normalized.sevenDay?.resetAfterSeconds !== undefined
  );
  return hasData ? normalized : null;
}

function buildCodexQuotaHeadersFingerprint(headers: HeaderSource): string | null {
  const parsed = parseCodexQuotaHeaders(headers, 'fingerprint');
  if (!parsed) return null;
  const { capturedAt: _capturedAt, ...stableFields } = parsed;
  return JSON.stringify(stableFields);
}

function buildCodexWindowFromNormalized(input: {
  usedPercent?: number;
  resetAfterSeconds?: number;
  windowMinutes?: number;
  capturedAt: string;
}): OauthQuotaWindowSnapshot | null {
  const usedPercent = typeof input.usedPercent === 'number' && Number.isFinite(input.usedPercent)
    ? roundPercent(input.usedPercent, 2)
    : undefined;
  const resetAt = addSecondsToIso(input.capturedAt, input.resetAfterSeconds);
  if (usedPercent === undefined && !resetAt) {
    return null;
  }

  return {
    supported: true,
    ...(usedPercent !== undefined
      ? {
        used: usedPercent,
        limit: 100,
        remaining: roundPercent(Math.max(0, 100 - usedPercent), 2),
      }
      : {}),
    ...(resetAt ? { resetAt } : {}),
    message: typeof input.windowMinutes === 'number' && Number.isFinite(input.windowMinutes)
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

function buildQuotaErrorSnapshot(input: {
  oauth: Pick<OauthInfo, 'provider' | 'planType' | 'idToken' | 'quota'>;
  message: string;
  syncedAt: string;
  lastLimitResetAt?: string;
}): OauthQuotaSnapshot {
  const baseSnapshot = buildQuotaSnapshotFromOauthInfo(input.oauth);
  return {
    ...baseSnapshot,
    status: 'error',
    lastSyncAt: input.syncedAt,
    lastError: input.message,
    providerMessage: input.message,
    ...(input.lastLimitResetAt
      ? { lastLimitResetAt: input.lastLimitResetAt }
      : (baseSnapshot.lastLimitResetAt ? { lastLimitResetAt: baseSnapshot.lastLimitResetAt } : {})),
  };
}

export function buildCodexQuotaSnapshotFromHeaders(
  oauth: Pick<OauthInfo, 'provider' | 'planType' | 'idToken' | 'quota'>,
  headers: HeaderSource,
  capturedAt = new Date().toISOString(),
): OauthQuotaSnapshot | null {
  if (oauth.provider !== 'codex') return null;
  const parsedHeaders = parseCodexQuotaHeaders(headers, capturedAt);
  if (!parsedHeaders) return null;
  const normalizedHeaders = normalizeCodexQuotaHeaders(parsedHeaders);
  if (!normalizedHeaders) return null;

  const baseSnapshot = buildQuotaSnapshotFromOauthInfo(oauth);
  const fiveHour = normalizedHeaders.fiveHour
    ? buildCodexWindowFromNormalized({
      ...normalizedHeaders.fiveHour,
      capturedAt: parsedHeaders.capturedAt,
    })
    : null;
  const sevenDay = normalizedHeaders.sevenDay
    ? buildCodexWindowFromNormalized({
      ...normalizedHeaders.sevenDay,
      capturedAt: parsedHeaders.capturedAt,
    })
    : null;
  if (!fiveHour && !sevenDay) return null;

  const lastLimitResetAt = fiveHour?.resetAt || sevenDay?.resetAt || baseSnapshot.lastLimitResetAt;

  return {
    ...baseSnapshot,
    status: 'supported',
    source: 'reverse_engineered',
    lastSyncAt: parsedHeaders.capturedAt,
    lastError: undefined,
    providerMessage: 'Codex 用量窗口已从限流响应头推断',
    windows: {
      fiveHour: fiveHour || baseSnapshot.windows.fiveHour,
      sevenDay: sevenDay || baseSnapshot.windows.sevenDay,
    },
    ...(lastLimitResetAt ? { lastLimitResetAt } : {}),
  };
}

function buildStoredCodexSnapshot(oauth: Pick<OauthInfo, 'planType' | 'idToken' | 'quota'>): OauthQuotaSnapshot {
  const claims = decodeOauthJwtClaims(oauth.idToken);
  const authClaims = claims?.['https://api.openai.com/auth'];
  const storedQuota = normalizeStoredQuotaSnapshot(oauth.quota);
  const subscription = {
    planType: asNonEmptyString(authClaims?.chatgpt_plan_type) || oauth.planType,
    activeStart: asIsoDateTime(authClaims?.chatgpt_subscription_active_start),
    activeUntil: asIsoDateTime(authClaims?.chatgpt_subscription_active_until),
  };

  return {
    status: storedQuota?.status || 'supported',
    source: storedQuota?.source || 'reverse_engineered',
    ...(storedQuota?.lastSyncAt ? { lastSyncAt: storedQuota.lastSyncAt } : {}),
    ...(storedQuota?.lastError ? { lastError: storedQuota.lastError } : {}),
    providerMessage: storedQuota?.providerMessage || '当前 Codex OAuth 未提供稳定的 5h/7d 剩余额度',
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

async function persistQuotaSnapshot(accountId: number, snapshot: OauthQuotaSnapshot, expectedIdentityRevision: number) {
  return withAccountIdentityTransaction(accountId, expectedIdentityRevision, async (database, account) => {
    if (!getOauthInfoFromAccount(account)) throw new Error('该连接不是 OAuth 管理账号');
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

  const fingerprint = buildCodexQuotaHeadersFingerprint(input.headers);
  if (!fingerprint) return null;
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

  const snapshot = buildCodexQuotaSnapshotFromHeaders(oauth, input.headers);
  if (!snapshot) return null;
  pendingQuotaHeaderSnapshotKeys.add(pendingKey);
  try {
    const persisted = await persistQuotaSnapshot(input.accountId, snapshot, account.identityRevision);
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

function buildCodexQuotaProbePayload(): Record<string, unknown> {
  return {
    model: CODEX_QUOTA_PROBE_MODEL,
    input: [
      {
        role: 'user',
        content: [
          {
            type: 'input_text',
            text: 'hi',
          },
        ],
      },
    ],
    stream: true,
    store: false,
    instructions: CODEX_QUOTA_PROBE_INSTRUCTIONS,
  };
}

function buildCodexQuotaProbeUrl(baseUrl: string): string {
  return `${stripTrailingSlashes(baseUrl)}/responses`;
}

function buildCodexQuotaProbeHeaders(input: {
  accessToken: string;
  accountId?: string;
}): Record<string, string> {
  return {
    Authorization: `Bearer ${input.accessToken.trim()}`,
    'Content-Type': 'application/json',
    Accept: 'text/event-stream',
    Connection: 'Keep-Alive',
    Originator: 'codex_cli_rs',
    Version: CODEX_CLIENT_VERSION,
    'User-Agent': CODEX_DEFAULT_USER_AGENT,
    'OpenAI-Beta': CODEX_QUOTA_PROBE_BETA,
    Session_id: randomUUID(),
    ...(input.accountId ? { 'Chatgpt-Account-Id': input.accountId } : {}),
  };
}

async function probeCodexQuotaSnapshot(input: {
  account: typeof schema.accounts.$inferSelect;
  oauth: OauthInfo;
  syncedAt: string;
}): Promise<OauthQuotaSnapshot> {
  const site = await db.select().from(schema.sites).where(eq(schema.sites.id, input.account.siteId)).get();
  if (!site) {
    throw new Error('没有找到对应的 OAuth 站点');
  }
  const accessToken = input.account.accessToken.trim();
  if (!accessToken) {
    throw new Error('Codex OAuth 缺少访问令牌，请重新授权');
  }
  const proxyUrl = await resolveOauthAccountProxyUrl({
    siteId: input.account.siteId,
    extraConfig: input.account.extraConfig,
  });
  const requestBody = JSON.stringify(buildCodexQuotaProbePayload());

  return runWithSiteApiEndpointPool(site, async (target) => {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), CODEX_QUOTA_PROBE_TIMEOUT_MS);
    let response: Awaited<ReturnType<typeof fetch>>;
    try {
      response = await fetch(
        buildCodexQuotaProbeUrl(target.baseUrl),
        withExplicitProxyRequestInit(proxyUrl, {
          method: 'POST',
          headers: buildCodexQuotaProbeHeaders({
            accessToken,
            accountId: input.oauth.accountId || input.oauth.accountKey,
          }),
          body: requestBody,
          signal: controller.signal,
        }),
      );
    } catch (error) {
      if (controller.signal.aborted) {
        throw new Error(`Codex 额度探测超时（${Math.round(CODEX_QUOTA_PROBE_TIMEOUT_MS / 1000)}s）`);
      }
      throw error;
    } finally {
      clearTimeout(timeout);
    }

    const snapshot = buildCodexQuotaSnapshotFromHeaders(input.oauth, response.headers, input.syncedAt);
    if (snapshot) {
      void response.body?.cancel().catch((error) => {
        console.warn(`[oauth] 账号 ${input.account.id} 的配额已读取，取消剩余响应流失败`, error);
      });
      return snapshot;
    }

    const errorText = await response.text().catch(() => '');
    if (!response.ok) {
      const resetHint = parseCodexQuotaResetHint(response.status, errorText, Date.now());
      return buildQuotaErrorSnapshot({
        oauth: input.oauth,
        message: errorText || `Codex 额度探测失败（HTTP ${response.status}）`,
        syncedAt: input.syncedAt,
        ...(resetHint ? { lastLimitResetAt: resetHint.resetAt } : {}),
      });
    }

    return buildQuotaErrorSnapshot({
      oauth: input.oauth,
      message: 'Codex 额度探测响应未返回 x-codex 限流头',
      syncedAt: input.syncedAt,
    });
  });
}

export async function refreshOauthQuotaSnapshot(accountId: number): Promise<OauthQuotaSnapshot> {
  const account = await db.select().from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!account) {
    throw new Error('没有找到这个 OAuth 连接，请刷新页面');
  }
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth) {
    throw new Error('该连接不是 OAuth 管理账号');
  }
  if (oauth.provider === 'codex') {
    const syncedAt = new Date().toISOString();
    try {
      const snapshot = await probeCodexQuotaSnapshot({
        account,
        oauth,
        syncedAt,
      });
      return persistQuotaSnapshot(accountId, snapshot, account.identityRevision);
    } catch (error) {
      const message = error instanceof Error
        ? (error.message || error.name)
        : String(error || 'Codex 额度探测失败');
      return persistQuotaSnapshot(accountId, buildQuotaErrorSnapshot({
        oauth,
        message,
        syncedAt,
      }), account.identityRevision);
    }
  }
  const baseSnapshot = buildQuotaSnapshotFromOauthInfo(oauth);
  const snapshot: OauthQuotaSnapshot = {
    ...baseSnapshot,
    lastSyncAt: new Date().toISOString(),
    ...(baseSnapshot.status === 'error' ? {} : { lastError: undefined }),
  };
  return persistQuotaSnapshot(accountId, snapshot, account.identityRevision);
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

  const baseSnapshot = buildQuotaSnapshotFromOauthInfo({
    ...oauth,
    quota: {
      ...normalizeStoredQuotaSnapshot(oauth.quota),
      status: 'supported',
      source: 'reverse_engineered',
      lastLimitResetAt: resetHint.resetAt,
      providerMessage: '当前 Codex OAuth 未提供稳定的 5h/7d 剩余额度',
      windows: normalizeStoredQuotaSnapshot(oauth.quota)?.windows || buildCodexUnsupportedWindows(),
    },
  });

  return persistQuotaSnapshot(input.accountId, {
    ...baseSnapshot,
    lastSyncAt: new Date().toISOString(),
    lastLimitResetAt: resetHint.resetAt,
  }, account.identityRevision);
}
