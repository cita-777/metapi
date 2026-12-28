import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { isSiteDisabled } from '../shared/siteStatus.js';
import { withTimeout } from '../shared/async.js';
import { isExactTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';
import { resolveNewRouteRouting } from './routeRoutingPreset.js';
import { isAccountTokenCurrentIdentity, isAccountTokenModelAllowed } from './accountTokenModelPolicy.js';
import { AccountUpdateConflictError, lockAccountIdentity, withAccountIdentityTransaction } from './accountIdentityTransaction.js';
import { sharedOAuthSiteMessage, siteHasOAuthAccounts } from './siteWriteScope.js';
import { and, eq, inArray, isNull, notExists, or } from 'drizzle-orm';
import { errorMessage as getErrorMessage } from '../shared/errors.js';
import { randomUUID } from 'node:crypto';
import { db, schema } from '../db/index.js';
import { getInsertedRowId } from '../db/insertHelpers.js';
import { getAdapter } from './platforms/index.js';
import {
  ACCOUNT_TOKEN_VALUE_STATUS_READY,
  ensureDefaultTokenForAccount,
  getPreferredAccountToken,
  isMaskedPendingAccountToken,
  isMaskedTokenValue,
  isUsableAccountToken,
  syncTokensFromUpstream,
  withAccountTokenSyncLock,
} from './accountTokenService.js';
import {
  hasOauthProvider,
  isApiKeyConnection,
  mergeAccountExtraConfig,
  resolveProxyUrlFromExtraConfig,
  requiresManagedAccountTokens,
  resolvePlatformUserId,
  supportsDirectAccountRoutingConnection,
} from './accountExtraConfig.js';
import { invalidateTokenRouterCache, normalizeModelAlias } from './tokenRouter.js';
import { getBlockedBrandRules, isModelBlockedByBrand } from './brandMatcher.js';
import { config } from '../config.js';
import { setAccountRuntimeHealth } from './accountHealthService.js';
import { clearAllRouteDecisionSnapshots } from './routeDecisionSnapshotStore.js';
import {
  syncPatternRouteChannelsAfterAffectedRouteChanges,
} from './patternRouteChannelSyncService.js';
import { withAccountProxyOverride } from './siteProxy.js';
import { buildOauthIdentityBackfillPatch, buildStoredOauthStateFromAccount, getOauthInfoFromAccount, OauthImportValidationError } from './oauth/oauthAccount.js';
import { refreshOauthAccessTokenSingleflight } from './oauth/refreshSingleflight.js';
import { CODEX_TOKEN_TIMEOUT_MESSAGE } from './oauth/codexProvider.js';
import type { OauthRefreshOptions } from './oauth/service.js';
import { listEnabledOauthRouteUnitsWithMembers } from './oauth/routeUnitService.js';
import {
  buildAccountModelContextLengthScope,
  clearModelContextLengthCache,
  getAllModelContextLengths,
  setModelContextLengths,
} from './modelContextLengthCache.js';
import { requireSiteApiBaseUrl } from './siteApiEndpointService.js';
import { isApiKeyRejected } from './apiKeyRejection.js';
import {
  discoverAntigravityModelsFromCloud,
  discoverClaudeModelsFromCloud,
  discoverCodexModelsFromCloud,
} from './platformDiscoveryRegistry.js';
import { probeRuntimeModel, type RuntimeModelProbeStatus } from './runtimeModelProbe.js';

const API_TOKEN_DISCOVERY_TIMEOUT_MS = 8_000;
export const MODEL_DISCOVERY_TIMEOUT_MS = 12_000;
const MODEL_REFRESH_BATCH_SIZE = 3;

export type RebuildTokenRoutesOptions = {
  /** Rebuild every enabled pattern group even when exact-route topology is unchanged. */
  rebuildPatternRoutes?: boolean;
  /** 主动删除账号或站点时，仅对失去该来源的路由沿用删除清理。 */
  deletedOwnerSourceIds?: ReadonlySet<number>;
};
let inFlightRefreshModelsAndRebuildRoutes: Promise<{
  refresh: ModelRefreshResult[];
  rebuild: Awaited<ReturnType<typeof rebuildTokenRoutesFromAvailability>>;
}> | null = null;

type ModelRefreshErrorCode = 'timeout' | 'unauthorized' | 'empty_models' | 'unknown';
type ModelRefreshSkipCode = 'site_disabled' | 'adapter_or_status';

export type ModelRefreshAccountNotFoundResult = {
  accountId: number;
  refreshed: false;
  status: 'failed';
  errorCode: 'account_not_found';
  errorMessage: '账号不存在';
  modelCount: 0;
  modelsPreview: string[];
  reason: 'account_not_found';
};

export type ModelRefreshSkippedResult = {
  accountId: number;
  refreshed: false;
  status: 'skipped';
  errorCode: ModelRefreshSkipCode;
  errorMessage: string;
  modelCount: 0;
  modelsPreview: string[];
  reason: ModelRefreshSkipCode;
};

export type ModelRefreshFailureResult = {
  accountId: number;
  refreshed: true;
  status: 'failed';
  errorCode: ModelRefreshErrorCode;
  errorMessage: string;
  modelCount: 0;
  modelsPreview: string[];
  tokenScanned: number;
  discoveredByCredential: boolean;
  discoveredApiToken: boolean;
};

export type ModelRefreshSuccessResult = {
  accountId: number;
  catalogGeneration: number;
  refreshed: true;
  status: 'success';
  errorCode: null;
  errorMessage: '';
  modelCount: number;
  modelsPreview: string[];
  tokenScanned: number;
  discoveredByCredential: boolean;
  discoveredApiToken: boolean;
  postProbeResult?: {
    scope: 'single' | 'all';
    probed: number;
    unsupported: number;
    details: Array<{
      modelName: string;
      status: RuntimeModelProbeStatus;
      latencyMs: number | null;
    }>;
  };
};

export type ModelRefreshResult =
  | ModelRefreshAccountNotFoundResult
  | ModelRefreshSkippedResult
  | ModelRefreshFailureResult
  | ModelRefreshSuccessResult;

type ModelDiscoveryAccountRow = typeof schema.accounts.$inferSelect;
const REFRESHED_OAUTH_ACCOUNT = Symbol('refreshedOauthAccount');

function throwWithRefreshedOauthAccount(error: unknown, account: ModelDiscoveryAccountRow): never {
  if (error && typeof error === 'object') {
    Object.defineProperty(error, REFRESHED_OAUTH_ACCOUNT, {
      value: account,
      configurable: true,
    });
    throw error;
  }

  const wrapped = new Error(String(error || 'OAuth 模型发现失败'));
  Object.defineProperty(wrapped, REFRESHED_OAUTH_ACCOUNT, {
    value: account,
    configurable: true,
  });
  throw wrapped;
}

function getRefreshedOauthAccountFromError(error: unknown): ModelDiscoveryAccountRow | null {
  if (!error || typeof error !== 'object') return null;
  return (
    (error as Record<symbol, ModelDiscoveryAccountRow | undefined>)[REFRESHED_OAUTH_ACCOUNT]
    || null
  );
}

function looksLikeHtmlJsonParseError(message: string): boolean {
  const lowered = message.trim().toLowerCase();
  return (
    lowered.includes('unexpected token')
    && lowered.includes('not valid json')
    && (lowered.includes('<html') || lowered.includes('<script'))
  );
}

function looksLikeShieldChallenge(message: string): boolean {
  const lowered = message.trim().toLowerCase();
  return (
    lowered.includes('acw_sc__v2')
    || lowered.includes('var arg1')
    || lowered.includes('captcha')
    || lowered.includes('challenge')
    || lowered.includes('cloudflare tunnel error')
  );
}

function classifyModelDiscoveryError(message: string): ModelRefreshErrorCode {
  const lowered = message.toLowerCase();
  // 状态码最可靠，先看它：“HTTP 403: 登录超时”是凭据问题。只认第一个，后面的可能是响应正文里提到的。
  if (/^40[13]$/.test(/http (\d{3})/.exec(lowered)?.[1] ?? '')) return 'unauthorized';
  if (lowered.includes('timeout') || lowered.includes('timed out') || /(?:请求|发现|验证)超时/.test(lowered)) return 'timeout';
  if (lowered.includes('unauthorized') || lowered.includes('invalid')
    || lowered.includes('无权') || lowered.includes('未提供令牌')) return 'unauthorized';
  return 'unknown';
}

function buildModelFailureMessage(code: ModelRefreshErrorCode, fallback?: string, platform?: string | null) {
  const raw = fallback?.trim() ?? '';
  if (looksLikeHtmlJsonParseError(raw) || looksLikeShieldChallenge(raw)) {
    const normalizedPlatform = normalizePlatformAlias(platform);
    if (normalizedPlatform === 'new-api') {
      return '模型获取失败：站点返回了防护页面，请在目标站点创建 API Key 后再同步模型';
    }
    return '模型获取失败：站点返回了网页而不是 JSON 响应';
  }
  if (code === 'timeout') return '模型获取失败（请求超时）';
  if (code === 'unauthorized') return '模型获取失败，API Key 已无效';
  if (code === 'empty_models') return '模型获取失败：未获取到可用模型';
  return fallback || '模型获取失败';
}

function normalizeModels(models: string[]): string[] {
  const normalizedModels: string[] = [];
  const seen = new Set<string>();

  for (const rawModel of models) {
    if (typeof rawModel !== 'string') continue;
    const modelName = rawModel.trim();
    if (!modelName) continue;

    // Keep app/database behavior stable across SQLite/MySQL by deduping with a
    // case-insensitive key after trimming whitespace.
    const dedupeKey = modelName.toLowerCase();
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    normalizedModels.push(modelName);
  }

  return normalizedModels;
}

type OauthDiscoveryState = {
  checkedAt: string;
  status: 'healthy' | 'abnormal';
  lastModelSyncError?: string;
  lastDiscoveredModels?: string[];
};

async function writeOauthModelDiscoveryState(database: typeof db, latest: ModelDiscoveryAccountRow, input: OauthDiscoveryState) {
  const oauth = getOauthInfoFromAccount(latest);
  if (!oauth) return;
  const extraConfig = mergeAccountExtraConfig(latest.extraConfig, {
    oauth: buildStoredOauthStateFromAccount(latest, {
      provider: oauth.provider,
      modelDiscoveryStatus: input.status,
      lastModelSyncAt: input.checkedAt,
      lastModelSyncError: input.lastModelSyncError,
      lastDiscoveredModels: input.lastDiscoveredModels ?? oauth.lastDiscoveredModels,
    }),
  });
  const saved = await database.update(schema.accounts).set({
    ...buildOauthIdentityBackfillPatch(latest), extraConfig, updatedAt: new Date().toISOString(),
  }).where(eq(schema.accounts.id, latest.id)).run();
  if (saved.changes !== 1) throw new Error('保存模型发现状态失败');
}

function updateOauthModelDiscoveryState(input: OauthDiscoveryState & { account: ModelDiscoveryAccountRow }) {
  return withAccountIdentityTransaction(input.account.id, input.account.identityRevision,
    (database, latest) => writeOauthModelDiscoveryState(database, latest, input));
}

function buildAccountNotFoundRefreshResult(accountId: number): ModelRefreshAccountNotFoundResult {
  return {
    accountId,
    refreshed: false,
    status: 'failed',
    errorCode: 'account_not_found',
    errorMessage: '账号不存在',
    modelCount: 0,
    modelsPreview: [],
    reason: 'account_not_found',
  };
}

function buildSkippedRefreshResult(
  accountId: number,
  code: ModelRefreshSkipCode,
  errorMessage: string,
): ModelRefreshSkippedResult {
  return {
    accountId,
    refreshed: false,
    status: 'skipped',
    errorCode: code,
    errorMessage,
    modelCount: 0,
    modelsPreview: [],
    reason: code,
  };
}

function buildFailedRefreshResult(input: {
  accountId: number;
  errorCode: ModelRefreshErrorCode;
  errorMessage: string;
  tokenScanned: number;
  discoveredByCredential: boolean;
  discoveredApiToken: boolean;
}): ModelRefreshFailureResult {
  return {
    accountId: input.accountId,
    refreshed: true,
    status: 'failed',
    errorCode: input.errorCode,
    errorMessage: input.errorMessage,
    modelCount: 0,
    modelsPreview: [],
    tokenScanned: input.tokenScanned,
    discoveredByCredential: input.discoveredByCredential,
    discoveredApiToken: input.discoveredApiToken,
  };
}

function buildSuccessfulRefreshResult(input: {
  accountId: number;
  catalogGeneration: number;
  modelCount: number;
  modelsPreview: string[];
  tokenScanned: number;
  discoveredByCredential: boolean;
  discoveredApiToken: boolean;
  postProbeResult?: ModelRefreshSuccessResult['postProbeResult'];
}): ModelRefreshSuccessResult {
  return {
    accountId: input.accountId,
    catalogGeneration: input.catalogGeneration,
    refreshed: true,
    status: 'success',
    errorCode: null,
    errorMessage: '',
    modelCount: input.modelCount,
    modelsPreview: input.modelsPreview,
    tokenScanned: input.tokenScanned,
    discoveredByCredential: input.discoveredByCredential,
    discoveredApiToken: input.discoveredApiToken,
    postProbeResult: input.postProbeResult,
  };
}

function shouldRetryModelDiscoveryWithOauthRefresh(error: unknown): boolean {
  const message = getErrorMessage(error, '').toLowerCase();
  return message.includes('http 401')
    || message.includes('unauthorized')
    || message.includes('unauthenticated');
}

async function retryOauthModelDiscoveryWithRefresh<T>(input: {
  account: ModelDiscoveryAccountRow;
  skipRefresh?: boolean;
  assertCurrent?: () => void;
  oauthRefreshOptions?: OauthRefreshOptions;
  onRefreshed?: (account: ModelDiscoveryAccountRow) => void;
  attempt: (account: ModelDiscoveryAccountRow) => Promise<T>;
}): Promise<{ result: T; account: ModelDiscoveryAccountRow }> {
  let discoveryAccount = input.account;

  try {
    return {
      result: await input.attempt(discoveryAccount),
      account: discoveryAccount,
    };
  } catch (error) {
    if (input.skipRefresh || !shouldRetryModelDiscoveryWithOauthRefresh(error)) {
      throw error;
    }

    input.assertCurrent?.();
    const { id, identityRevision } = discoveryAccount;
    const refreshed = await (input.oauthRefreshOptions
      ? refreshOauthAccessTokenSingleflight(id, identityRevision, input.oauthRefreshOptions)
      : refreshOauthAccessTokenSingleflight(id, identityRevision)
    ).catch((refreshError: unknown) => {
      if (refreshError instanceof OauthImportValidationError) throw refreshError;
      if (refreshError instanceof Error && refreshError.message === CODEX_TOKEN_TIMEOUT_MESSAGE) throw refreshError;
      // 保留目录拒绝访问的原因，不把刷新令牌接口的响应变成目录错误。
      if (getOauthInfoFromAccount(discoveryAccount)?.provider === 'codex') throw error;
      throw refreshError;
    });
    // 换新已经提交，即使下一次读取失败，导入回滚也要用新凭据匹配。
    input.onRefreshed?.({
      ...discoveryAccount,
      accessToken: refreshed.accessToken,
      extraConfig: refreshed.extraConfig,
      oauthAccountKey: refreshed.accountKey ?? null,
    });
    input.assertCurrent?.();
    const refreshedAccount = await db.select().from(schema.accounts)
      .where(eq(schema.accounts.id, id))
      .get().catch(() => { throw new Error('换新后读取 OAuth 连接失败，请稍后重试'); });
    if (!refreshedAccount || refreshedAccount.identityRevision !== input.account.identityRevision) {
      throw error;
    }

    discoveryAccount = refreshedAccount;
    try {
      return {
        result: await input.attempt(discoveryAccount),
        account: discoveryAccount,
      };
    } catch (retryError) {
      throwWithRefreshedOauthAccount(retryError, discoveryAccount);
    }
  }
}

export type ProbeSiteModelsResult = {
  success: boolean;
  error?: string;
  conflict?: 'shared_site';
  scope: 'single' | 'all';
  probed: number;
  unsupported: number;
  details: Array<{ modelName: string; status: RuntimeModelProbeStatus; latencyMs: number | null; reason?: string }>;
};

export type ProbeSiteModelsProgress =
  | { type: 'start'; scope: 'single' | 'all'; modelsCount: number; modelsToProbe: string[] }
  | { type: 'model'; modelName: string; status: RuntimeModelProbeStatus; latencyMs: number | null; latencyExceeded?: true; reason?: string }
  | { type: 'action'; modelName: string; action: 'disabled' };

async function disableProbedModels(
  database: typeof db, accountId: number, siteId: number, modelNames: string[], checkedAt: string,
) {
  for (const modelName of modelNames) {
    await database.update(schema.modelAvailability).set({ available: false, checkedAt })
      .where(and(eq(schema.modelAvailability.accountId, accountId), eq(schema.modelAvailability.modelName, modelName)))
      .run();
    await database.insert(schema.siteDisabledModels).values({ siteId, modelName }).onConflictDoNothing().run();
  }
}

export async function probeSiteModels(
  siteId: number,
  options?: { scope?: 'single' | 'all'; modelName?: string; accountId?: number; concurrency?: number; latencyThresholdMs?: number; signal?: AbortSignal; ordinaryOnly?: boolean },
  onProgress?: (event: ProbeSiteModelsProgress) => void,
): Promise<ProbeSiteModelsResult> {
  const empty = (scope: 'single' | 'all', error: string): ProbeSiteModelsResult =>
    ({ success: false, error, scope, probed: 0, unsupported: 0, details: [] });

  const site = await db.select().from(schema.sites).where(eq(schema.sites.id, siteId)).get();
  if (!site) return empty('single', '站点不存在');

  const account = await db.select().from(schema.accounts)
    .where(and(eq(schema.accounts.siteId, siteId), eq(schema.accounts.status, 'active'), options?.accountId === undefined ? undefined : eq(schema.accounts.id, options.accountId)))
    .get();
  if (!account) return empty('single', '该站点没有可用的活跃账号');
  if (options?.ordinaryOnly && hasOauthProvider(account)) {
    return { ...empty('single', sharedOAuthSiteMessage), conflict: 'shared_site' };
  }

  const modelRows = await db.select({ modelName: schema.modelAvailability.modelName })
    .from(schema.modelAvailability)
    .where(and(
      eq(schema.modelAvailability.accountId, account.id),
      eq(schema.modelAvailability.available, true),
    ))
    .all();

  const scope = options?.scope ?? (site.postRefreshProbeScope === 'all' ? 'all' : 'single');
  const availableModels = modelRows.map((r) => r.modelName.trim()).filter((m) => m.length > 0);
  if (availableModels.length === 0) {
    return empty(scope, '该站点暂无已发现模型，请先刷新模型列表');
  }

  let modelsToProbe: string[];
  if (scope === 'all') {
    modelsToProbe = availableModels;
  } else {
    const configModel = ((options?.modelName ?? site.postRefreshProbeModel) || '').trim().toLowerCase();
    const found = configModel
      ? (availableModels.find((m) => m.toLowerCase() === configModel) ?? availableModels[0])
      : availableModels[0];
    modelsToProbe = [found];
  }

  onProgress?.({ type: 'start', scope, modelsCount: modelsToProbe.length, modelsToProbe });

  // Probe models concurrently, limited by modelAvailabilityProbeConcurrency
  const concurrency = Math.max(1, options?.concurrency ?? 10);
  const detailsMap = new Map<string, { modelName: string; status: RuntimeModelProbeStatus; latencyMs: number | null; reason?: string }>();

  let cursor = 0;
  async function worker() {
    while (cursor < modelsToProbe.length) {
      if (options?.signal?.aborted) break;
      const modelName = modelsToProbe[cursor++];
      try {
        const result = await probeRuntimeModel({
          site, account, modelName, timeoutMs: config.modelAvailabilityProbeTimeoutMs,
        });
        const threshold = options?.latencyThresholdMs ?? 0;
        const latencyExceeded = (
          result.status === 'supported'
          && threshold > 0
          && result.latencyMs != null
          && result.latencyMs > threshold
        );
        const effectiveStatus: RuntimeModelProbeStatus = latencyExceeded ? 'unsupported' : result.status;
        const effectiveReason = latencyExceeded
          ? `响应延迟 ${result.latencyMs}ms 超过阈值 ${threshold}ms`
          : result.reason;
        detailsMap.set(modelName, { modelName, status: effectiveStatus, latencyMs: result.latencyMs, reason: effectiveReason });
        onProgress?.(latencyExceeded
          ? { type: 'model', modelName, status: effectiveStatus, latencyMs: result.latencyMs, latencyExceeded: true, reason: effectiveReason }
          : { type: 'model', modelName, status: effectiveStatus, latencyMs: result.latencyMs, reason: effectiveReason },
        );
      } catch (err) {
        const errReason = err instanceof Error ? err.message : '探测异常';
        console.warn(`[probe-site-now] probe failed for site ${siteId} model ${modelName}`, err);
        detailsMap.set(modelName, { modelName, status: 'inconclusive', latencyMs: null, reason: errReason });
        onProgress?.({ type: 'model', modelName, status: 'inconclusive', latencyMs: null, reason: errReason });
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, modelsToProbe.length) }, worker));

  // 按原顺序汇总已完成的探测，中止时尚未开始的模型没有结果。
  const details = modelsToProbe
    .map((modelName) => detailsMap.get(modelName))
    .filter((detail) => detail !== undefined);

  const unsupportedModels = details.filter((d) => d.status === 'unsupported' || d.status === 'inconclusive').map((d) => d.modelName);
  if (unsupportedModels.length > 0) {
    const checkedAt = new Date().toISOString();
    const disabled = await db.transaction(async (database: typeof db) => {
      if (options?.ordinaryOnly && await siteHasOAuthAccounts(siteId, database)) return false;
      await lockAccountIdentity(database, account.id, account.identityRevision);
      await disableProbedModels(database, account.id, siteId, unsupportedModels, checkedAt);
      return true;
    });
    if (!disabled) {
      return { ...empty(scope, sharedOAuthSiteMessage), conflict: 'shared_site' };
    }
    for (const modelName of unsupportedModels) onProgress?.({ type: 'action', modelName, action: 'disabled' });
    const reason = unsupportedModels.length === 1
      ? `手动探测失败：模型 ${unsupportedModels[0]} 不可用`
      : `手动探测失败：${unsupportedModels.length} 个模型不可用（${unsupportedModels.slice(0, 3).join('、')}${unsupportedModels.length > 3 ? '…' : ''}）`;
    await setAccountRuntimeHealth(account.id, {
      expectedIdentityRevision: account.identityRevision,
      state: 'unhealthy', reason, source: 'manual-probe', checkedAt,
    });
    rebuildTokenRoutesFromAvailability().catch((err) => {
      console.warn('[probe-site-now] route rebuild failed', err);
    });
  }

  return { success: true, scope, probed: details.length, unsupported: unsupportedModels.length, details };
}

// 导入激活后的探测在刷新队列外运行。同凭据重导时身份代次不变，目录仍会更新。
const catalogGenerationByAccountId = new Map<number, number>();

async function runPostRefreshProbeIfEnabled(params: {
  account: typeof schema.accounts.$inferSelect;
  site: typeof schema.sites.$inferSelect;
  discoveredModels: string[];
  expectedCatalogGeneration: number;
}): Promise<ModelRefreshSuccessResult['postProbeResult']> {
  if (!params.site.postRefreshProbeEnabled) return undefined;
  if (params.discoveredModels.length === 0) return undefined;
  const { id, identityRevision } = params.account;
  const isCurrent = () => catalogGenerationByAccountId.get(id) === params.expectedCatalogGeneration;

  const scope = params.site.postRefreshProbeScope === 'all' ? 'all' : 'single';

  // Determine which models to probe
  let modelsToProbe: string[];
  if (scope === 'all') {
    modelsToProbe = params.discoveredModels;
  } else {
    const configModel = (params.site.postRefreshProbeModel || '').trim().toLowerCase();
    const found = configModel
      ? (params.discoveredModels.find((m) => m.toLowerCase() === configModel) ?? params.discoveredModels[0])
      : params.discoveredModels[0];
    modelsToProbe = [found];
  }

  // runPostRefreshProbeIfEnabled: apply latency threshold from site config
  const threshold = params.site.postRefreshProbeLatencyThresholdMs ?? 0;
  // Probe each model sequentially
  const details: Array<{ modelName: string; status: RuntimeModelProbeStatus; latencyMs: number | null }> = [];
  for (const modelName of modelsToProbe) {
    if (!isCurrent()) return undefined;
    try {
      const result = await probeRuntimeModel({
        site: params.site,
        account: params.account,
        modelName,
        timeoutMs: config.modelAvailabilityProbeTimeoutMs,
      });
      const latencyExceeded = (
        result.status === 'supported'
        && threshold > 0
        && result.latencyMs != null
        && result.latencyMs > threshold
      );
      const effectiveStatus: RuntimeModelProbeStatus = latencyExceeded ? 'unsupported' : result.status;
      details.push({ modelName, status: effectiveStatus, latencyMs: result.latencyMs });
    } catch (err) {
      console.warn(`[post-refresh-probe] probe failed for account ${params.account.id} model ${modelName}`, err);
      details.push({ modelName, status: 'inconclusive', latencyMs: null });
    }
  }

  // Handle unsupported models
  const unsupportedModels = details.filter((d) => d.status === 'unsupported' || d.status === 'inconclusive').map((d) => d.modelName);
  if (unsupportedModels.length > 0) {
    if (!isCurrent()) return undefined;
    const checkedAt = new Date().toISOString();
    const reason = unsupportedModels.length === 1
      ? `刷新后探测失败：模型 ${unsupportedModels[0]} 不可用`
      : `刷新后探测失败：${unsupportedModels.length} 个模型不可用（${unsupportedModels.slice(0, 3).join('、')}${unsupportedModels.length > 3 ? '…' : ''}）`;
    const disabled = await withAccountIdentityTransaction(id, identityRevision, async (database) => {
      // 目录写入也持有这把账号锁，复核后直到健康状态提交前不会再换代。
      if (!isCurrent()) throw new AccountUpdateConflictError('模型目录已更新，丢弃旧探测结果');
      await disableProbedModels(database, id, params.site.id, unsupportedModels, checkedAt);
      await setAccountRuntimeHealth(id, {
        expectedIdentityRevision: identityRevision,
        state: 'unhealthy', reason, source: 'post-refresh-probe', checkedAt,
      }, database);
      return true;
    }).catch((error: unknown) => {
      if (error instanceof AccountUpdateConflictError) return false;
      throw error;
    });
    if (!disabled) return undefined;
    // Single route rebuild for all changes
    rebuildTokenRoutesFromAvailability().catch((err) => {
      console.warn('[post-refresh-probe] route rebuild failed', err);
    });
  }

  return {
    scope,
    probed: details.length,
    unsupported: unsupportedModels.length,
    details,
  };
}

export function runCodexPostRefreshProbe(
  account: ModelDiscoveryAccountRow,
  site: typeof schema.sites.$inferSelect,
  expectedCatalogGeneration: number,
  discoveredModels = getOauthInfoFromAccount(account)?.lastDiscoveredModels ?? [],
) {
  return runPostRefreshProbeIfEnabled({ account, site, discoveredModels, expectedCatalogGeneration }).catch(() => {
    // 目录已提交，后续探测的写入故障不能把目录刷新报成失败。
    console.warn(`[post-refresh-probe] 账号 ${account.id} 的探测结果保存失败`);
    return undefined;
  });
}

const pendingAccountModelRefreshes = new Map<number, Promise<ModelRefreshResult>>();

type ModelRefreshOptions = {
  allowInactive?: boolean;
  expectedIdentityRevision?: number;
  isCurrent?: () => boolean;
  skipOauthRefresh?: boolean;
  skipPostRefreshProbe?: boolean;
  oauthRefreshOptions?: OauthRefreshOptions;
  onOauthRefreshed?: (account: ModelDiscoveryAccountRow) => void;
};

export async function refreshModelsForAccount(
  accountId: number,
  options?: ModelRefreshOptions,
): Promise<ModelRefreshResult> {
  const previous = pendingAccountModelRefreshes.get(accountId);
  const current = (async () => {
    await previous?.catch((error) => {
      const cause = error instanceof Error && error.cause instanceof Error ? error.cause : error;
      console.warn(`[model-discovery] 账号 ${accountId} 的前次刷新失败`, getErrorMessage(cause));
    });
    try {
      return await refreshAccountModelAvailability(accountId, options);
    } catch (error) {
      if (!(error instanceof AccountUpdateConflictError)) throw error;
      return buildFailedRefreshResult({
        accountId,
        errorCode: 'unknown',
        errorMessage: getErrorMessage(error, '模型发现失败'),
        tokenScanned: 0,
        discoveredByCredential: false,
        discoveredApiToken: false,
      });
    }
  })();
  pendingAccountModelRefreshes.set(accountId, current);
  try {
    return await current;
  } finally {
    if (pendingAccountModelRefreshes.get(accountId) === current) {
      pendingAccountModelRefreshes.delete(accountId);
    }
  }
}

async function refreshAccountModelAvailability(
  accountId: number,
  options?: ModelRefreshOptions,
): Promise<ModelRefreshResult> {
  const row = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId))
    .get();

  if (!row) {
    return buildAccountNotFoundRefreshResult(accountId);
  }

  const account = row.accounts;
  if (options?.expectedIdentityRevision !== undefined && account.identityRevision !== options.expectedIdentityRevision) {
    throw new AccountUpdateConflictError('账号身份已变更，取消旧模型发现任务');
  }
  const site = row.sites;
  const oauth = getOauthInfoFromAccount(account);
  const adapter = getAdapter(site.platform);
  const accountProxyUrl = resolveProxyUrlFromExtraConfig(account.extraConfig);
  const modelContextScope = buildAccountModelContextLengthScope(account.id);

  const withAvailabilityWrite = <T>(operation: (database: typeof db) => Promise<T>): Promise<T> =>
    withAccountIdentityTransaction(accountId, account.identityRevision, operation);

  // Codex 目录可能在授权后才超时。拿到可用目录再在同一个事务里替换，等待期间也保留旧模型。
  const replaceOnSuccess = oauth?.provider === 'codex';
  const restoreAvailabilityOnFailure = !replaceOnSuccess && options?.allowInactive === true;
  const previousModelContextLengths = restoreAvailabilityOnFailure
    ? new Map(getAllModelContextLengths(modelContextScope))
    : null;
  const automaticModels = and(eq(schema.modelAvailability.accountId, accountId), eq(schema.modelAvailability.isManual, false));
  const ownedTokens = and(
    eq(schema.accountTokens.accountId, accountId),
    eq(schema.accountTokens.accountIdentityRevision, account.identityRevision),
    eq(schema.accountTokens.identityStatus, 'active'),
  );
  const lockTokenRevision = async (database: typeof db, token: { id: number; revision: number }) => {
    const locked = await database.update(schema.accountTokens).set({ updatedAt: new Date().toISOString() })
      .where(and(ownedTokens, eq(schema.accountTokens.id, token.id), eq(schema.accountTokens.revision, token.revision))).run();
    return locked.changes === 1;
  };

  const clearAvailability = async (database: typeof db) => {
    const accountRows: Array<typeof schema.modelAvailability.$inferSelect> = restoreAvailabilityOnFailure
      ? await database.select().from(schema.modelAvailability).where(automaticModels).all() : [];
    await database.delete(schema.modelAvailability).where(automaticModels).run();
    const tokens = await database.select({ id: schema.accountTokens.id, revision: schema.accountTokens.revision })
      .from(schema.accountTokens).where(ownedTokens).all();
    const tokenSnapshots: Array<{
      id: number; revision: number; rows: Array<typeof schema.tokenModelAvailability.$inferSelect>;
    }> = [];
    for (const token of tokens) {
      if (!await lockTokenRevision(database, token)) continue;
      const tokenRows = eq(schema.tokenModelAvailability.tokenId, token.id);
      if (restoreAvailabilityOnFailure) {
        const rows = await database.select().from(schema.tokenModelAvailability).where(tokenRows).all();
        tokenSnapshots.push({ ...token, rows });
      }
      await database.delete(schema.tokenModelAvailability).where(tokenRows).run();
    }
    return { accountRows, tokenSnapshots };
  };
  const previous = replaceOnSuccess ? null : await withAvailabilityWrite(clearAvailability);

  const restorePreviousAvailability = async () => {
    if (!restoreAvailabilityOnFailure || !previous) return;
    await withAvailabilityWrite(async (database) => {
      await database.delete(schema.modelAvailability).where(automaticModels).run();
      if (previous.accountRows.length) {
        // 刷新期间新配置的手动模型优先。
        await database.insert(schema.modelAvailability).values(previous.accountRows.map(({ id: _id, ...row }) => row))
          .onConflictDoNothing().run();
      }
      for (const token of previous.tokenSnapshots) {
        if (!await lockTokenRevision(database, token)) continue;
        await database.delete(schema.tokenModelAvailability).where(eq(schema.tokenModelAvailability.tokenId, token.id)).run();
        if (token.rows.length) {
          await database.insert(schema.tokenModelAvailability).values(token.rows.map(({ id: _id, ...row }) => row)).run();
        }
      }
    });
  };

  const previousGeneration = catalogGenerationByAccountId.get(accountId);
  const catalogGeneration = (previousGeneration ?? 0) + 1;
  const withCatalogWrite = async (write: (database: typeof db, latest: ModelDiscoveryAccountRow) => Promise<void>) => {
    try {
      await withAccountIdentityTransaction(accountId, account.identityRevision, write);
    } catch (error) {
      // 持账号锁写目录时已推进代次。事务回滚后，原目录的在途探测仍然有效。
      if (catalogGenerationByAccountId.get(accountId) === catalogGeneration) {
        if (previousGeneration === undefined) catalogGenerationByAccountId.delete(accountId);
        else catalogGenerationByAccountId.set(accountId, previousGeneration);
      }
      throw error;
    }
  };
  const writeDiscoveredModels = async (
    database: typeof db, models: readonly string[], checkedAt: string, latencyFor: (modelName: string) => number | null,
  ) => {
    const manualRows: Array<{ id: number; modelName: string }> = await database.select({
      id: schema.modelAvailability.id, modelName: schema.modelAvailability.modelName,
    }).from(schema.modelAvailability)
      .where(and(eq(schema.modelAvailability.accountId, accountId), eq(schema.modelAvailability.isManual, true))).all();
    const manualByName = new Map(manualRows.map((row) => [row.modelName.toLowerCase(), row.id]));
    const newRows: Array<typeof schema.modelAvailability.$inferInsert> = [];
    for (const modelName of models) {
      const manualId = manualByName.get(modelName.toLowerCase());
      if (manualId !== undefined) {
        await database.update(schema.modelAvailability).set({ available: true, checkedAt })
          .where(eq(schema.modelAvailability.id, manualId)).run();
      } else {
        newRows.push({ accountId, modelName, available: true, latencyMs: latencyFor(modelName), checkedAt });
      }
    }
    if (newRows.length > 0) await database.insert(schema.modelAvailability).values(newRows).run();
    catalogGenerationByAccountId.set(accountId, catalogGeneration);
  };
  const saveDiscoveredModels = (
    models: readonly string[], checkedAt: string, latencyFor: (modelName: string) => number | null,
  ) => withCatalogWrite((database) => writeDiscoveredModels(database, models, checkedAt, latencyFor));

  if (isSiteDisabled(site.status)) {
    return buildSkippedRefreshResult(accountId, 'site_disabled', '站点已禁用');
  }

  if (account.status !== 'active' && !options?.allowInactive) {
    return buildSkippedRefreshResult(accountId, 'adapter_or_status', '平台不可用或账号未激活');
  }

  if (oauth?.provider === 'codex') {
    const assertCurrent = () => {
      if (options?.isCurrent?.() === false) throw new AccountUpdateConflictError('OAuth 连接身份已变更');
    };
    const checkedAt = new Date().toISOString();
    const startedAt = Date.now();
    let discoveryAccount = account;
    let codexModels: string[];
    try {
      const discovery = await retryOauthModelDiscoveryWithRefresh({
        account,
        assertCurrent,
        skipRefresh: options?.skipOauthRefresh || !oauth.refreshToken,
        oauthRefreshOptions: options?.oauthRefreshOptions,
        onRefreshed: options?.onOauthRefreshed,
        attempt: async (candidateAccount) => {
          assertCurrent();
          const controller = new AbortController();
          return withTimeout(
            () => withAccountProxyOverride(accountProxyUrl,
              () => discoverCodexModelsFromCloud({ site, account: candidateAccount, signal: controller.signal })),
            MODEL_DISCOVERY_TIMEOUT_MS,
            '请求超时',
          ).finally(() => controller.abort());
        },
      });
      discoveryAccount = discovery.account;
      codexModels = discovery.result;
      if (codexModels.length === 0) {
        throw new Error('Codex 模型目录未返回可用模型，请稍后重试');
      }
    } catch (err) {
      assertCurrent();
      if (err instanceof OauthImportValidationError) throw err;
      discoveryAccount = getRefreshedOauthAccountFromError(err) || discoveryAccount;
      const rawMessage = getErrorMessage(err, 'Codex 模型目录返回异常，请稍后重试');
      const errorCode = classifyModelDiscoveryError(rawMessage);
      const errorMessage = errorCode === 'timeout'
        ? `读取 Codex 模型超时（${MODEL_DISCOVERY_TIMEOUT_MS / 1000} 秒），请检查此连接使用的代理`
        : rawMessage;
      await withAccountIdentityTransaction(accountId, discoveryAccount.identityRevision, async (database, latest) => {
        assertCurrent();
        await writeOauthModelDiscoveryState(database, latest, {
          checkedAt, status: 'abnormal', lastModelSyncError: errorMessage,
        });
        await setAccountRuntimeHealth(account.id, {
          expectedIdentityRevision: account.identityRevision,
          state: 'unhealthy',
          reason: errorMessage,
          source: 'model-discovery',
          checkedAt,
        }, database);
      }).catch((error) => {
        if (error instanceof AccountUpdateConflictError) throw error;
        console.warn(`[model-discovery] 账号 ${accountId} 的模型发现状态保存失败`);
      });
      return buildFailedRefreshResult({
        accountId,
        errorCode,
        errorMessage,
        tokenScanned: 0,
        discoveredByCredential: false,
        discoveredApiToken: false,
      });
    }

    try {
      await withCatalogWrite(async (database, latest) => {
        assertCurrent();
        await clearAvailability(database);
        await writeDiscoveredModels(database, codexModels, checkedAt, () => Date.now() - startedAt);
        await writeOauthModelDiscoveryState(database, latest, {
          checkedAt, status: 'healthy', lastDiscoveredModels: codexModels,
        });
        await setAccountRuntimeHealth(accountId, {
          expectedIdentityRevision: account.identityRevision,
          state: 'healthy',
          reason: 'Codex 云端模型探测成功',
          source: 'model-discovery',
          checkedAt,
        }, database);
      });
    } catch (error) {
      if (error instanceof AccountUpdateConflictError) throw error;
      // 数据库错误可能包含整段账号配置和凭据。
      return buildFailedRefreshResult({
        accountId, errorCode: 'unknown', errorMessage: '保存 Codex 模型目录失败，原有模型保持不变',
        tokenScanned: 0, discoveredByCredential: false, discoveredApiToken: false,
      });
    }
    const codexPostProbeResult = options?.skipPostRefreshProbe
      ? undefined : await runCodexPostRefreshProbe(discoveryAccount, site, catalogGeneration, codexModels);
    return buildSuccessfulRefreshResult({
      accountId,
      catalogGeneration,
      modelCount: codexModels.length,
      modelsPreview: codexModels.slice(0, 10),
      tokenScanned: 0,
      discoveredByCredential: true,
      discoveredApiToken: false,
      postProbeResult: codexPostProbeResult,
    });
  }

  if (oauth?.provider === 'claude') {
    const checkedAt = new Date().toISOString();
    const startedAt = Date.now();
    let discoveryAccount = account;
    try {
      const { result: claudeModels, account: refreshedAccount } = await retryOauthModelDiscoveryWithRefresh({
        account,
        attempt: async (candidateAccount) => withTimeout(
          () => withAccountProxyOverride(accountProxyUrl,
            () => discoverClaudeModelsFromCloud({ site, account: candidateAccount })),
          MODEL_DISCOVERY_TIMEOUT_MS,
          `Claude OAuth 模型发现超时（${Math.round(MODEL_DISCOVERY_TIMEOUT_MS / 1000)}s）`,
        ),
      });
      discoveryAccount = refreshedAccount;
      if (claudeModels.length === 0) {
        throw new Error('未获取到可用模型');
      }
      await saveDiscoveredModels(claudeModels, checkedAt, () => Date.now() - startedAt);
      await updateOauthModelDiscoveryState({
        account: discoveryAccount,
        checkedAt,
        status: 'healthy',
        lastDiscoveredModels: claudeModels,
      });
      await setAccountRuntimeHealth(accountId, {
        expectedIdentityRevision: account.identityRevision,
        state: 'healthy',
        reason: 'Claude OAuth 模型探测成功',
        source: 'model-discovery',
        checkedAt,
      });
      const claudePostProbeResult = await runPostRefreshProbeIfEnabled({
        account: discoveryAccount,
        site,
        discoveredModels: claudeModels,
        expectedCatalogGeneration: catalogGeneration,
      });
      return buildSuccessfulRefreshResult({
        accountId,
        catalogGeneration,
        modelCount: claudeModels.length,
        modelsPreview: claudeModels.slice(0, 10),
        tokenScanned: 0,
        discoveredByCredential: true,
        discoveredApiToken: false,
        postProbeResult: claudePostProbeResult,
      });
    } catch (err) {
      discoveryAccount = getRefreshedOauthAccountFromError(err) || discoveryAccount;
      const rawMessage = getErrorMessage(err, 'Claude OAuth 模型发现失败');
      const errorCode = classifyModelDiscoveryError(rawMessage);
      const errorMessage = `Claude OAuth 模型获取失败（${rawMessage}）`;
      await updateOauthModelDiscoveryState({
        account: discoveryAccount,
        checkedAt,
        status: 'abnormal',
        lastModelSyncError: errorMessage,
        lastDiscoveredModels: [],
      });
      await setAccountRuntimeHealth(account.id, {
        expectedIdentityRevision: account.identityRevision,
        state: 'unhealthy',
        reason: errorMessage,
        source: 'model-discovery',
        checkedAt,
      });
      await restorePreviousAvailability();
      return buildFailedRefreshResult({
        accountId,
        errorCode,
        errorMessage,
        tokenScanned: 0,
        discoveredByCredential: false,
        discoveredApiToken: false,
      });
    }
  }

  if (oauth?.provider === 'antigravity') {
    const checkedAt = new Date().toISOString();
    const startedAt = Date.now();
    let discoveryAccount = account;
    try {
      const { result: antigravityModels, account: refreshedAccount } = await retryOauthModelDiscoveryWithRefresh({
        account,
        attempt: async (candidateAccount) => withTimeout(
          () => withAccountProxyOverride(accountProxyUrl,
            () => discoverAntigravityModelsFromCloud({ site, account: candidateAccount })),
          MODEL_DISCOVERY_TIMEOUT_MS,
          `Antigravity 模型发现超时（${Math.round(MODEL_DISCOVERY_TIMEOUT_MS / 1000)}s）`,
        ),
      });
      discoveryAccount = refreshedAccount;
      if (antigravityModels.length === 0) {
        throw new Error('未获取到可用模型');
      }

      await saveDiscoveredModels(antigravityModels, checkedAt, () => Date.now() - startedAt);
      await updateOauthModelDiscoveryState({
        account: discoveryAccount,
        checkedAt,
        status: 'healthy',
        lastDiscoveredModels: antigravityModels,
      });
      await setAccountRuntimeHealth(accountId, {
        expectedIdentityRevision: account.identityRevision,
        state: 'healthy',
        reason: 'Antigravity OAuth 健康探测成功',
        source: 'model-discovery',
        checkedAt,
      });
      const antigravityPostProbeResult = await runPostRefreshProbeIfEnabled({
        account: discoveryAccount,
        site,
        discoveredModels: antigravityModels,
        expectedCatalogGeneration: catalogGeneration,
      });
      return buildSuccessfulRefreshResult({
        accountId,
        catalogGeneration,
        modelCount: antigravityModels.length,
        modelsPreview: antigravityModels.slice(0, 10),
        tokenScanned: 0,
        discoveredByCredential: true,
        discoveredApiToken: false,
        postProbeResult: antigravityPostProbeResult,
      });
    } catch (err) {
      discoveryAccount = getRefreshedOauthAccountFromError(err) || discoveryAccount;
      const rawMessage = getErrorMessage(err, 'Antigravity 模型发现失败');
      const errorCode = classifyModelDiscoveryError(rawMessage);
      const errorMessage = `Antigravity 模型获取失败（${rawMessage}）`;
      await updateOauthModelDiscoveryState({
        account: discoveryAccount,
        checkedAt,
        status: 'abnormal',
        lastModelSyncError: errorMessage,
        lastDiscoveredModels: [],
      });
      await setAccountRuntimeHealth(account.id, {
        expectedIdentityRevision: account.identityRevision,
        state: 'unhealthy',
        reason: errorMessage,
        source: 'model-discovery',
        checkedAt,
      });
      await restorePreviousAvailability();
      return buildFailedRefreshResult({
        accountId,
        errorCode,
        errorMessage,
        tokenScanned: 0,
        discoveredByCredential: false,
        discoveredApiToken: false,
      });
    }
  }

  if (!adapter) {
    return buildSkippedRefreshResult(accountId, 'adapter_or_status', '平台不可用或账号未激活');
  }

  const platformUserId = resolvePlatformUserId(account.extraConfig, account.username);
  let discoveredApiToken: string | null = null;

  const managementKey = usesManagementKey(site.platform);
  if (!managementKey && !account.apiToken && account.accessToken) {
    try {
      const readUpstream = <T>(read: () => Promise<T>) => withTimeout(
        () => withAccountProxyOverride(accountProxyUrl, read),
        API_TOKEN_DISCOVERY_TIMEOUT_MS,
        `API 令牌发现超时（${Math.round(API_TOKEN_DISCOVERY_TIMEOUT_MS / 1000)}s）`,
      );
      discoveredApiToken = await withAccountTokenSyncLock(account.id, async () => {
        const localTokens: (typeof schema.accountTokens.$inferSelect)[] = await db.select().from(schema.accountTokens).where(ownedTokens).all();
        if (localTokens.some(isMaskedPendingAccountToken)) {
          // 有待补全的令牌时，要靠名称和分组对上原来那一行，才能保留停用选择和模型范围。
          const upstreamTokens = await readUpstream(() => adapter.getApiTokens(site.url, account.accessToken, platformUserId));
          if (upstreamTokens.length === 0) return null;
          await syncTokensFromUpstream(account.id, upstreamTokens, account.identityRevision);
          return (await getPreferredAccountToken(account.id))?.token ?? null;
        }
        const upstreamToken = await readUpstream(() => adapter.getApiToken(site.url, account.accessToken, platformUserId));
        if (!upstreamToken || isMaskedTokenValue(upstreamToken)) return null;
        await ensureDefaultTokenForAccount(account.id, upstreamToken, { name: 'default', source: 'sync', expectedIdentityRevision: account.identityRevision });
        return upstreamToken.trim();
      }, API_TOKEN_DISCOVERY_TIMEOUT_MS);
    } catch (error) {
      if (error instanceof AccountUpdateConflictError) throw error;
      const cause = error instanceof Error && error.cause instanceof Error ? error.cause : error;
      console.warn(`[model-discovery] 账号 ${account.id} 的 API 令牌发现或保存失败`, getErrorMessage(cause));
    }
  }

  const usesManagedTokens = requiresManagedAccountTokens(account);
  const readOwnedTokens = () => db.select().from(schema.accountTokens).where(ownedTokens).all();
  let ownedTokenRows: (typeof schema.accountTokens.$inferSelect)[] = usesManagedTokens ? await readOwnedTokens() : [];

  // Last fallback: if still no managed token but account has a legacy apiToken, mirror it into token table.
  if (usesManagedTokens && account.apiToken && (managementKey
    ? !ownedTokenRows.length && account.apiToken.trim() !== account.accessToken.trim()
    : !ownedTokenRows.some(isUsableAccountToken))) {
    await ensureDefaultTokenForAccount(account.id, account.apiToken, { name: 'default', source: 'legacy', expectedIdentityRevision: account.identityRevision });
    ownedTokenRows = await readOwnedTokens();
  }
  const enabledTokens = ownedTokenRows.filter((token) => isUsableAccountToken(token)
    && (!managementKey || token.token.trim() !== account.accessToken.trim()));
  if (managementKey && usesManagedTokens && !enabledTokens.length) {
    return buildSkippedRefreshResult(accountId, 'adapter_or_status', '还没有可用于转发的模型 Key');
  }
  const candidateApiToken = account.apiToken?.trim() || discoveredApiToken;
  const matchingTokens = ownedTokenRows.filter((token) => token.token === candidateApiToken);
  const canScanApiToken = matchingTokens.length > 0
    ? matchingTokens.some(isUsableAccountToken)
    : !usesManagedTokens || !discoveredApiToken;

  let aiBaseUrl: string;
  try {
    aiBaseUrl = await requireSiteApiBaseUrl(site);
  } catch (err) {
    const rawMessage = getErrorMessage(err, '模型获取失败');
    const errorCode = classifyModelDiscoveryError(rawMessage);
    const errorMessage = rawMessage;
    await setAccountRuntimeHealth(account.id, {
      expectedIdentityRevision: account.identityRevision,
      state: 'unhealthy',
      reason: errorMessage,
      source: 'model-discovery',
      checkedAt: new Date().toISOString(),
    });
    await restorePreviousAvailability();
    return buildFailedRefreshResult({
      accountId,
      errorCode,
      errorMessage,
      tokenScanned: 0,
      discoveredByCredential: false,
      discoveredApiToken: !!discoveredApiToken,
    });
  }

  const accountModels = new Map<string, string>();   // lowercase key → original name (first-wins)
  const modelLatency = new Map<string, number | null>();
  const modelContextRefreshScope = `${modelContextScope}:refresh:${randomUUID()}`;
  const discoveredContextLengths = new Map<string, number>();
  let modelContextScanCounter = 0;
  let scannedTokenCount = 0;
  let discoveredByCredential = false;
  const attemptedCredentials = new Set<string>();
  const failureMessages: string[] = [];
  const recordFailure = (err: unknown) => {
    const message = getErrorMessage(err);
    if (message) failureMessages.push(message);
  };

  const mergeDiscoveredModels = (models: string[], latencyMs: number | null) => {
    for (const modelName of models) {
      const key = modelName.toLowerCase();
      if (!accountModels.has(key)) accountModels.set(key, modelName);
      const prev = modelLatency.get(key);
      if (prev === undefined || prev === null) {
        modelLatency.set(key, latencyMs);
        continue;
      }
      if (latencyMs === null) continue;
      if (latencyMs < prev) modelLatency.set(key, latencyMs);
    }
  };

  const beginModelContextScanScope = () => `${modelContextRefreshScope}:scan:${modelContextScanCounter += 1}`;

  const collectModelContextLengthsFromScope = (sourceScope: string) => {
    for (const [modelName, contextLength] of getAllModelContextLengths(sourceScope)) {
      const previous = discoveredContextLengths.get(modelName);
      discoveredContextLengths.set(
        modelName,
        previous === undefined ? contextLength : Math.min(previous, contextLength),
      );
    }
    clearModelContextLengthCache(sourceScope);
  };

  const discoverModelsWithCredential = async (credentialRaw: string | null | undefined) => {
    const credential = (credentialRaw || '').trim();
    if (!credential || (managementKey && credential === account.accessToken.trim())) return;
    if (isMaskedTokenValue(credential)) return;
    if (attemptedCredentials.has(credential)) return;
    attemptedCredentials.add(credential);

    const startedAt = Date.now();
    const credentialContextScope = beginModelContextScanScope();
    let models: string[] = [];
    try {
      models = normalizeModels(
        await withTimeout(
          () => withAccountProxyOverride(accountProxyUrl,
            () => adapter.getModels(aiBaseUrl, credential, platformUserId, credentialContextScope, site)),
          MODEL_DISCOVERY_TIMEOUT_MS,
          `模型发现超时（${Math.round(MODEL_DISCOVERY_TIMEOUT_MS / 1000)}s）`,
          { onLateSettlement: () => clearModelContextLengthCache(credentialContextScope) },
        ),
      );
    } catch (err) {
      recordFailure(err);
      models = [];
    } finally {
      collectModelContextLengthsFromScope(credentialContextScope);
    }
    if (models.length === 0) return;
    discoveredByCredential = true;
    const latencyMs = Date.now() - startedAt;
    mergeDiscoveredModels(models, latencyMs);
  };

  // Prefer account-level credential discovery so model availability does not rely on managed tokens.
  if (canScanApiToken && !(managementKey && usesManagedTokens)) await discoverModelsWithCredential(candidateApiToken);
  if (!managementKey) await discoverModelsWithCredential(account.accessToken);

  for (const token of enabledTokens) {
    const startedAt = Date.now();
    const tokenContextScope = beginModelContextScanScope();
    let models: string[] = [];

    try {
      models = normalizeModels(
        await withTimeout(
          () => withAccountProxyOverride(accountProxyUrl,
            () => adapter.getModels(aiBaseUrl, token.token, platformUserId, tokenContextScope, site)),
          MODEL_DISCOVERY_TIMEOUT_MS,
          `模型发现超时（${Math.round(MODEL_DISCOVERY_TIMEOUT_MS / 1000)}s）`,
          { onLateSettlement: () => clearModelContextLengthCache(tokenContextScope) },
        ),
      );
    } catch (err) {
      recordFailure(err);
      models = [];
    } finally {
      collectModelContextLengthsFromScope(tokenContextScope);
    }

    if (models.length === 0) continue;

    const latencyMs = Date.now() - startedAt;
    const checkedAt = new Date().toISOString();

    await withAvailabilityWrite(async (database) => {
      if (!await lockTokenRevision(database, token)) {
        throw new AccountUpdateConflictError('令牌归属或版本已变化，丢弃旧模型发现结果');
      }
      await database.insert(schema.tokenModelAvailability).values(models.map((modelName) => ({
        tokenId: token.id, modelName, available: true, latencyMs, checkedAt,
      }))).run();
    });

    scannedTokenCount++;
    mergeDiscoveredModels(models, latencyMs);
  }

  if (accountModels.size === 0) {
    // A failed refresh must not leave context lengths from a previous scan in
    // the account scope. The model list is rebuilt from scratch above, so any
    // metadata from a no-longer-available model would otherwise be advertised
    // on the next /v1/models response.
    await withAvailabilityWrite(async () => {
      setModelContextLengths(previousModelContextLengths ?? new Map(), modelContextScope);
    });
    const firstMessage = failureMessages[0] || '';
    const apiKey = !managementKey && !firstMessage && isApiKeyConnection(account) && account.apiToken?.trim();
    const rejected = apiKey && await withAccountProxyOverride(accountProxyUrl, () => isApiKeyRejected(site, apiKey));
    const errorCode = rejected ? 'unauthorized' : firstMessage ? classifyModelDiscoveryError(firstMessage) : 'empty_models';
    const errorMessage = buildModelFailureMessage(errorCode, firstMessage, site.platform);
    await setAccountRuntimeHealth(account.id, {
      expectedIdentityRevision: account.identityRevision,
      state: 'unhealthy',
      reason: errorMessage,
      source: 'model-discovery',
      checkedAt: new Date().toISOString(),
    });
    await restorePreviousAvailability();
    return buildFailedRefreshResult({
      accountId,
      errorCode,
      errorMessage,
      tokenScanned: scannedTokenCount,
      discoveredByCredential,
      discoveredApiToken: !!discoveredApiToken,
    });
  }

  const checkedAt = new Date().toISOString();
  const discoveredModels = Array.from(accountModels.values());
  await saveDiscoveredModels(discoveredModels, checkedAt, (modelName) => modelLatency.get(modelName.toLowerCase()) ?? null);
  await withAvailabilityWrite(async () => {
    setModelContextLengths(discoveredContextLengths, modelContextScope);
  });

  await setAccountRuntimeHealth(account.id, {
    expectedIdentityRevision: account.identityRevision,
    state: 'healthy',
    reason: '模型探测成功',
    source: 'model-discovery',
    checkedAt,
  });

  const modelsPreview = discoveredModels.slice(0, 10);
  const standardPostProbeResult = await runPostRefreshProbeIfEnabled({
    account,
    site,
    discoveredModels,
    expectedCatalogGeneration: catalogGeneration,
  });
  return buildSuccessfulRefreshResult({
    accountId,
    catalogGeneration,
    modelCount: accountModels.size,
    modelsPreview,
    tokenScanned: scannedTokenCount,
    discoveredByCredential,
    discoveredApiToken: !!discoveredApiToken,
    postProbeResult: standardPostProbeResult,
  });
}

async function refreshModelsForAllActiveAccounts(): Promise<ModelRefreshResult[]> {
  const accounts = await db.select({ id: schema.accounts.id }).from(schema.accounts)
    .where(eq(schema.accounts.status, 'active'))
    .all();

  const results: ModelRefreshResult[] = [];
  for (let offset = 0; offset < accounts.length; offset += MODEL_REFRESH_BATCH_SIZE) {
    const batch = accounts.slice(offset, offset + MODEL_REFRESH_BATCH_SIZE);
    const batchResults = await Promise.all(batch.map(async (account) => refreshModelsForAccount(account.id)));
    results.push(...batchResults);
  }
  return results;
}

/** 清理旧通道后复核路由仍为空，避免级联删除另一轮重建刚补回的通道。 */
async function deleteUnusedExactRoute(routeId: number, modelName: string, ownerDeleted = false): Promise<number> {
  const { tokenRoutes, routeChannels, routeGroupSources, modelAvailability, tokenModelAvailability } = schema;
  // 主动删除账号或站点后，其他暂时不可用的账号仍可能提供同一模型。
  const unused = ownerDeleted
    ? and(
      notExists(db.select({ id: modelAvailability.id }).from(modelAvailability).where(eq(modelAvailability.modelName, modelName))),
      notExists(db.select({ id: tokenModelAvailability.id }).from(tokenModelAvailability).where(eq(tokenModelAvailability.modelName, modelName))),
    )
    : and(
      notExists(db.select({ id: routeGroupSources.id }).from(routeGroupSources).where(eq(routeGroupSources.sourceRouteId, routeId))),
      notExists(db.select({ id: modelAvailability.id }).from(modelAvailability).where(and(
        eq(modelAvailability.modelName, modelName), eq(modelAvailability.isManual, true),
      ))),
    );
  const result = await db.delete(tokenRoutes).where(and(
    eq(tokenRoutes.id, routeId),
    unused,
    notExists(db.select({ id: routeChannels.id }).from(routeChannels).where(eq(routeChannels.routeId, routeId))),
  )).run();
  return result.changes;
}

export async function rebuildTokenRoutesFromAvailability(
  options: RebuildTokenRoutesOptions = {},
) {
  const tokenRows = await db.select().from(schema.tokenModelAvailability)
    .innerJoin(schema.accountTokens, eq(schema.tokenModelAvailability.tokenId, schema.accountTokens.id))
    .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(
      and(
        eq(schema.tokenModelAvailability.available, true),
        eq(schema.accountTokens.enabled, true),
        eq(schema.accountTokens.valueStatus, ACCOUNT_TOKEN_VALUE_STATUS_READY),
        eq(schema.accounts.status, 'active'),
        eq(schema.sites.status, 'active'),
      ),
    )
    .all();
  const usableTokenRows = tokenRows.filter((row) => (
    isUsableAccountToken(row.account_tokens)
    && requiresManagedAccountTokens(row.accounts)
  ));

  const accountRows = await db.select().from(schema.modelAvailability)
    .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(
      and(
        eq(schema.modelAvailability.available, true),
        eq(schema.accounts.status, 'active'),
        eq(schema.sites.status, 'active'),
      ),
    )
    .all();

  // Load site-level disabled models
  const disabledModelRows = await db.select().from(schema.siteDisabledModels).all();
  const disabledModelsBySite = new Map<number, Set<string>>();
  for (const row of disabledModelRows) {
    const disabled = disabledModelsBySite.get(row.siteId);
    const model = row.modelName.toLowerCase();
    if (disabled) disabled.add(model);
    else disabledModelsBySite.set(row.siteId, new Set([model]));
  }

  function isModelDisabledForSite(siteId: number, modelName: string): boolean {
    const disabled = disabledModelsBySite.get(siteId);
    return !!disabled && disabled.has(modelName.toLowerCase());
  }

  // Load global brand filter
  const blockedBrandRules = getBlockedBrandRules(config.globalBlockedBrands);

  // Load global allowed models whitelist
  const globalAllowedModels = new Set(
    config.globalAllowedModels.map((m) => m.toLowerCase().trim()).filter(Boolean),
  );

  function isModelAllowedByWhitelist(modelName: string): boolean {
    // If whitelist is empty, allow all models (backward compatible)
    if (globalAllowedModels.size === 0) return true;
    // Check if model is in whitelist (case-insensitive)
    return globalAllowedModels.has(modelName.toLowerCase().trim());
  }

  const enabledOauthRouteUnits = await listEnabledOauthRouteUnitsWithMembers();
  const routeUnitByAccountId = new Map<number, {
    routeUnitId: number;
    representativeAccountId: number;
  }>();
  for (const routeUnit of enabledOauthRouteUnits) {
    const representativeAccountId = routeUnit.members[0]?.account.id;
    if (!representativeAccountId) continue;
    for (const member of routeUnit.members) {
      routeUnitByAccountId.set(member.account.id, {
        routeUnitId: routeUnit.unit.id,
        representativeAccountId,
      });
    }
  }

  const modelCandidates = new Map<string, Map<string, {
    accountId: number;
    tokenId: number | null;
    oauthRouteUnitId: number | null;
  }>>();
  const buildCandidateKey = (input: {
    accountId: number;
    tokenId: number | null;
    oauthRouteUnitId: number | null;
  }) => (
    input.oauthRouteUnitId
      ? `route-unit:${input.oauthRouteUnitId}`
      : `${input.accountId}:${input.tokenId ?? 'account'}`
  );
  const buildChannelKey = (channel: typeof schema.routeChannels.$inferSelect) => (
    channel.oauthRouteUnitId
      ? `route-unit:${channel.oauthRouteUnitId}`
      : `${channel.accountId}:${channel.tokenId ?? 'account'}`
  );
  const addModelCandidate = (
    modelNameRaw: string | null | undefined,
    accountId: number,
    tokenId: number | null,
    siteId: number,
    oauthRouteUnitId: number | null = null,
  ) => {
    const modelName = (modelNameRaw || '').trim();
    if (!modelName) return;
    if (!isModelAllowedByWhitelist(modelName)) return;
    if (isModelDisabledForSite(siteId, modelName)) return;
    if (blockedBrandRules.length > 0 && isModelBlockedByBrand(modelName, blockedBrandRules)) return;
    const candidate = { accountId, tokenId, oauthRouteUnitId };
    const key = buildCandidateKey(candidate);
    const candidates = modelCandidates.get(modelName);
    if (candidates) candidates.set(key, candidate);
    else modelCandidates.set(modelName, new Map([[key, candidate]]));
  };

  for (const row of usableTokenRows) {
    if (!isAccountTokenCurrentIdentity(row.account_tokens, row.accounts)) continue;
    if (!isAccountTokenModelAllowed(row.account_tokens.modelAllowlist, row.token_model_availability.modelName)) continue;
    addModelCandidate(row.token_model_availability.modelName, row.accounts.id, row.account_tokens.id, row.accounts.siteId);
  }

  for (const row of accountRows) {
    if (!supportsDirectAccountRoutingConnection(row.accounts)) continue;
    const routeUnit = routeUnitByAccountId.get(row.accounts.id);
    if (routeUnit) {
      addModelCandidate(
        row.model_availability.modelName,
        routeUnit.representativeAccountId,
        null,
        row.accounts.siteId,
        routeUnit.routeUnitId,
      );
      continue;
    }
    addModelCandidate(row.model_availability.modelName, row.accounts.id, null, row.accounts.siteId);
  }

  const routes = await db.select().from(schema.tokenRoutes).all();
  const channels = await db.select().from(schema.routeChannels).all();
  const routesByModel = new Map<string, typeof schema.tokenRoutes.$inferSelect>();
  for (const route of routes) {
    if (route.routeMode !== 'explicit_group' && !routesByModel.has(route.modelPattern)) {
      routesByModel.set(route.modelPattern, route);
    }
  }
  // 需要新建路由时，先校验本轮共用的预设，避免中途失败只写入一部分通道。
  const modelNames = [...modelCandidates.keys()];
  const newRouteRouting = modelNames.some((name) => !routesByModel.has(name))
    ? await resolveNewRouteRouting()
    : undefined;

  let createdRoutes = 0;
  let createdChannels = 0;
  let removedChannels = 0;
  let removedRoutes = 0;
  const affectedExactRouteIds = new Set<number>();
  const removedExactRouteSnapshots: Array<{
    modelPattern: string;
    routeMode: string | null;
    enabled: boolean;
  }> = [];

  // 本轮只评估过快照中的通道，删除时还要复核用户是否已经手动调整。
  async function removeStaleChannels(routeId: number, channelIds: number[]) {
    if (!channelIds.length) return;
    const { routeChannels } = schema;
    const removed = await db.delete(routeChannels).where(and(
      eq(routeChannels.routeId, routeId),
      inArray(routeChannels.id, channelIds),
      or(eq(routeChannels.manualOverride, false), isNull(routeChannels.manualOverride)),
    )).run();
    if (removed.changes > 0) {
      removedChannels += removed.changes;
      affectedExactRouteIds.add(routeId);
    }
  }

  for (const [modelName, candidateMap] of modelCandidates.entries()) {
    let route = routesByModel.get(modelName);
    if (!route) {
      const inserted = await db.insert(schema.tokenRoutes).values({
        modelPattern: modelName,
        ...newRouteRouting,
        enabled: true,
      }).run();
      const insertedId = getInsertedRowId(inserted);
      route = insertedId != null
        ? await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, insertedId)).get()
        : undefined;
      if (!route) continue;
      routes.push(route);
      createdRoutes++;
      affectedExactRouteIds.add(route.id);
    }

    const routeChannels = channels.filter((channel) => channel.routeId === route.id);
    const desiredKeys = new Set(Array.from(candidateMap.keys()));

    for (const [candidateKey, candidate] of candidateMap.entries()) {
      const exists = routeChannels.some((channel) => buildChannelKey(channel) === candidateKey);
      if (exists) continue;

      const inserted = await db.insert(schema.routeChannels).values({
        routeId: route.id,
        accountId: candidate.accountId,
        tokenId: candidate.tokenId,
        oauthRouteUnitId: candidate.oauthRouteUnitId,
        priority: 0,
        weight: 10,
        enabled: true,
        manualOverride: false,
      }).run();
      const insertedId = getInsertedRowId(inserted);
      if (insertedId == null) continue;
      const created = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, insertedId)).get();
      if (!created) continue;
      channels.push(created);
      createdChannels++;
      affectedExactRouteIds.add(route.id);
      desiredKeys.add(candidateKey);
    }

    const staleChannelIds: number[] = [];
    for (const channel of routeChannels) {
      const channelKey = buildChannelKey(channel);
      if (desiredKeys.has(channelKey)) {
        continue;
      }

      if (!channel.tokenId) {
        const preferred = await getPreferredAccountToken(channel.accountId);
        if (preferred && desiredKeys.has(`${channel.accountId}:${preferred.id}`)) {
          await db.update(schema.routeChannels)
            .set({ tokenId: preferred.id })
            .where(eq(schema.routeChannels.id, channel.id))
            .run();
          affectedExactRouteIds.add(route.id);
          continue;
        }
      }

      if (!channel.manualOverride) staleChannelIds.push(channel.id);
    }
    await removeStaleChannels(route.id, staleChannelIds);
  }

  for (const route of routes) {
    if (route.routeMode === 'explicit_group') continue;
    const modelPattern = route.modelPattern.trim();
    if (!modelPattern || !isExactTokenRouteModelPattern(modelPattern) || modelCandidates.has(modelPattern)) continue;

    // 映射别名本来就可能没有同名上游模型。
    if (route.modelMapping) continue;
    const staleChannelIds = channels
      .filter((channel) => channel.routeId === route.id && !channel.manualOverride)
      .map((channel) => channel.id);
    await removeStaleChannels(route.id, staleChannelIds);
    const deleted = await deleteUnusedExactRoute(route.id, modelPattern, options.deletedOwnerSourceIds?.has(route.id));
    if (deleted > 0) {
      removedRoutes += deleted;
      affectedExactRouteIds.delete(route.id);
      removedExactRouteSnapshots.push({ modelPattern, routeMode: route.routeMode, enabled: !!route.enabled });
    }
  }

  const exactRouteTopologyChanged = createdRoutes > 0 || createdChannels > 0 || removedChannels > 0 || removedRoutes > 0;
  const patternRouteSync = exactRouteTopologyChanged || options.rebuildPatternRoutes
    ? await syncPatternRouteChannelsAfterAffectedRouteChanges({
      affectedRouteIds: [...affectedExactRouteIds],
      removedRoutes: removedExactRouteSnapshots,
      allowedModelNames: modelNames,
      allowedAvailabilityCandidateKeys: Array.from(modelCandidates.entries()).flatMap(([modelName, candidates]) => (
        Array.from(candidates.values())
          .filter((candidate) => candidate.tokenId != null)
          .map((candidate) => `${candidate.accountId}:${candidate.tokenId}:${normalizeModelAlias(modelName)}`)
      )),
      rebuildAllPatternRoutes: options.rebuildPatternRoutes === true,
    })
    : {
      rebuiltRoutes: 0,
      routeIds: [],
      removedChannels: 0,
      createdChannels: 0,
    };
  createdChannels += patternRouteSync.createdChannels;
  removedChannels += patternRouteSync.removedChannels;

  // 主动删除时通道已被级联清理，即使没有群组来源，重建计数也可能看不到这次变更。
  if (options.deletedOwnerSourceIds !== undefined || exactRouteTopologyChanged
    || patternRouteSync.createdChannels > 0 || patternRouteSync.removedChannels > 0) {
    await clearAllRouteDecisionSnapshots();
  }

  invalidateTokenRouterCache();

  return {
    models: modelCandidates.size,
    createdRoutes,
    createdChannels,
    removedChannels,
    removedRoutes,
    rebuiltPatternRoutes: patternRouteSync.rebuiltRoutes,
    patternRouteCreatedChannels: patternRouteSync.createdChannels,
    patternRouteRemovedChannels: patternRouteSync.removedChannels,
  };
}

async function runRefreshModelsAndRebuildRoutes(options: RebuildTokenRoutesOptions = {}) {
  const refresh = await refreshModelsForAllActiveAccounts();
  const rebuild = await rebuildTokenRoutesFromAvailability(options);
  return { refresh, rebuild };
}

export async function refreshModelsAndRebuildRoutes(options: RebuildTokenRoutesOptions = {}) {
  if (inFlightRefreshModelsAndRebuildRoutes) {
    return inFlightRefreshModelsAndRebuildRoutes;
  }

  inFlightRefreshModelsAndRebuildRoutes = (async () => {
    try {
      return await runRefreshModelsAndRebuildRoutes(options);
    } finally {
      inFlightRefreshModelsAndRebuildRoutes = null;
    }
  })();

  return inFlightRefreshModelsAndRebuildRoutes;
}
