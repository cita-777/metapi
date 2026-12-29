import { usesManagementKey } from '../../../shared/siteConnectionModes.js';
import { manageOpenRouterKeys, OpenRouterKeyRefreshError, restoreOpenRouterToken } from '../../services/openRouterKeyManagement.js';
import { verifyModelKey } from '../../services/accountTokenVerification.js';
import { createManagedModelKey, requireModelKeyCreationOptions } from '../../services/managedModelKeyService.js';
import { isSiteDisabled } from '../../shared/siteStatus.js';
import { withTimeout } from '../../shared/async.js';
import { parsePositiveInteger, parseBatchIds } from '../../shared/numbers.js';
import { asNonEmptyString } from '../../shared/values.js';
import { FastifyInstance } from 'fastify';
import { invalidateTokenRouterCache } from '../../services/tokenRouter.js';
import { parseTokenReassign } from '../../contracts/resourceIdentityPayloads.js';
import { reassignAccountToken, ResourceIdentityError } from '../../services/accountIdentityService.js';
import { isAccountTokenCurrentIdentity, serializeAccountTokenModelAllowlist } from '../../services/accountTokenModelPolicy.js';
import { and, eq } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../../db/index.js';
import { exactTextMatch } from '../../db/textComparison.js';
import { AccountUpdateConflictError } from '../../services/accountIdentityTransaction.js';
import {
  ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED,
  ACCOUNT_TOKEN_SOURCE_CREATION_PENDING,
  ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING,
  ACCOUNT_TOKEN_VALUE_STATUS_READY,
  externalAccountTokenSource,
  hasPanelTokenPolicy,
  hasPanelTokenRestrictions,
  insertManualAccountToken,
  isMaskedPendingAccountToken,
  isMaskedTokenValue,
  listTokensWithRelations,
  normalizeTokenForDisplay,
  maskToken,
  type NewAccountTokenOptions,
  repairDefaultToken,
  resolveAccountTokenValueStatus,
  setDefaultToken,
  staleTokenMessage,
  syncTokensFromUpstreamInTransaction,
  tokenVersionWhere,
  updateManualAccountToken,
  withAccountTokenSyncLock,
  AccountTokenSyncBusyError,
} from '../../services/accountTokenService.js';
import { getAdapter } from '../../services/platforms/index.js';
import { createPanelToken, withPanelTokenOwner } from '../../services/panelTokenCreation.js';
import { ApiTokenCreationError, DEFAULT_API_TOKEN_NAME } from '../../services/platforms/base.js';
import {
  getProxyUrlFromExtraConfig,
  resolvePlatformUserId,
  isApiKeyConnection,
} from '../../services/accountExtraConfig.js';
import { startBackgroundTask } from '../../services/backgroundTaskService.js';
import { withAccountProxyOverride } from '../../services/siteProxy.js';
import { type ModelRefreshResult } from '../../services/modelService.js';
import {
  type CoverageBatchRebuildResult,
  convergeAccountMutation,
  refreshAccountCoverageBatch,
} from '../../services/accountMutationWorkflow.js';
import {
  parseOpenRouterKeyCommand,
  parseAccountTokenBatchPayload,
  parseAccountTokenCreatePayload,
  parseAccountTokenSyncAllPayload,
  parseAccountTokenUpdatePayload,
} from '../../contracts/accountTokensRoutePayloads.js';

type AccountWithSiteRow = {
  accounts: typeof schema.accounts.$inferSelect;
  sites: typeof schema.sites.$inferSelect;
};

type AccountTokenRow = typeof schema.accountTokens.$inferSelect;

function managementTokenReceipt(token: AccountTokenRow) {
  return { success: true, id: token.id, accountId: token.accountId, revision: token.revision };
}

const inactiveIdentityMessage = '旧身份令牌已隔离，需通过所属连接迁移验证后才能启用';

type SyncExecutionResult = {
  accountId: number;
  accountName: string;
  accountStatus: string | null;
  siteId: number;
  siteName: string;
  siteStatus: string | null;
  status: 'synced' | 'skipped' | 'failed';
  reason?: string;
  message?: string;
  synced: boolean;
  created: number;
  updated: number;
  deferred?: number;
  maskedPending?: number;
  pendingTokenIds?: number[];
  createdTokenIds?: number[];
  total: number;
  defaultTokenId?: number | null;
};

type CoverageRefreshFailureItem = {
  accountId: number;
  refreshed: false;
  status: 'failed';
  errorCode: 'coverage_refresh_failed';
  errorMessage: string;
  modelCount: 0;
  modelsPreview: string[];
  reason: 'coverage_refresh_failed';
  tokenScanned: 0;
  discoveredByCredential: false;
  discoveredApiToken: false;
};

type CoverageRefreshItem = ModelRefreshResult | CoverageRefreshFailureItem;
type CoverageRefreshRebuildResult = CoverageBatchRebuildResult;

const TOKEN_SYNC_TIMEOUT_MS = 15_000;
const SYNC_ALL_BATCH_SIZE = 3;

function buildSyncAccountLabel(item: SyncExecutionResult): string {
  const account = (item.accountName || `#${item.accountId}`).trim();
  const site = (item.siteName || 'unknown-site').trim();
  return `${account} @ ${site}`;
}

function buildSyncReason(item: SyncExecutionResult): string {
  const message = String(item.message || item.reason || '').trim();
  if (!message) return '';
  if (message.length <= 32) return message;
  return `${message.slice(0, 32)}...`;
}

function buildTokenSyncTaskDetailMessage(results: SyncExecutionResult[]): string {
  if (!Array.isArray(results) || results.length === 0) return '';

  const synced = results.filter((item) => item.status === 'synced');
  const skipped = results.filter((item) => item.status === 'skipped');
  const failed = results.filter((item) => item.status === 'failed');

  const renderRows = (rows: SyncExecutionResult[], withReason = false) => {
    const sliced = rows.slice(0, 12).map((item) => {
      const base = buildSyncAccountLabel(item);
      if (!withReason) return base;
      const reason = buildSyncReason(item);
      return reason ? `${base}(${reason})` : base;
    });
    if (rows.length > 12) sliced.push(`...等${rows.length}个`);
    return sliced.join('、');
  };

  const segments: string[] = [
    `成功(${synced.length}): ${synced.length > 0 ? renderRows(synced) : '-'}`,
    `跳过(${skipped.length}): ${skipped.length > 0 ? renderRows(skipped, true) : '-'}`,
    `失败(${failed.length}): ${failed.length > 0 ? renderRows(failed, true) : '-'}`,
  ];
  return segments.join('\n');
}

function parseOptionalBoolean(value: unknown): boolean | undefined {
  if (typeof value === 'boolean') return value;
  if (typeof value !== 'string') return undefined;
  const normalized = value.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1') return true;
  if (normalized === 'false' || normalized === '0') return false;
  return undefined;
}

function parseExpiredTime(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) {
    const normalized = Math.trunc(value);
    return normalized > 0 ? normalized : undefined;
  }
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;

  if (/^\d+$/.test(trimmed)) {
    const numericValue = Number.parseInt(trimmed, 10);
    if (!Number.isNaN(numericValue) && numericValue > 0) return numericValue;
  }

  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs)) return undefined;
  const seconds = Math.trunc(parsedMs / 1000);
  return seconds > 0 ? seconds : undefined;
}

function describeSyncTarget(row: AccountWithSiteRow) {
  return {
    accountId: row.accounts.id,
    accountName: row.accounts.username || `account-${row.accounts.id}`,
    accountStatus: row.accounts.status,
    siteId: row.sites.id,
    siteName: row.sites.name,
    siteStatus: row.sites.status,
  };
}

async function executeAccountTokenSync(row: AccountWithSiteRow): Promise<SyncExecutionResult> {
  try {
    return await withAccountTokenSyncLock(row.accounts.id, () => syncAccountTokens(row));
  } catch (error) {
    if (!(error instanceof AccountTokenSyncBusyError)) throw error;
    return {
      ...describeSyncTarget(row),
      status: 'failed',
      reason: 'sync_busy',
      message: error.message,
      synced: false,
      created: 0,
      updated: 0,
      total: 0,
      defaultTokenId: null,
    };
  }
}

/** 调用方要持有 `withAccountTokenSyncLock`。 */
async function syncAccountTokens(row: AccountWithSiteRow, newTokenOptions?: NewAccountTokenOptions): Promise<SyncExecutionResult> {
  const accountId = row.accounts.id;
  const base = describeSyncTarget(row);

  if (isSiteDisabled(row.sites.status)) {
    return {
      ...base,
      status: 'skipped',
      reason: 'site_disabled',
      message: '站点已禁用',
      synced: false,
      created: 0,
      updated: 0,
      total: 0,
      defaultTokenId: null,
    };
  }

  if (isApiKeyConnection(row.accounts)) {
    return {
      ...base,
      status: 'skipped',
      reason: 'apikey_connection',
      message: 'API Key 连接不支持账号令牌',
      synced: false,
      created: 0,
      updated: 0,
      total: 0,
      defaultTokenId: null,
    };
  }

  if (usesManagementKey(row.sites.platform)) {
    return {
      ...base, status: 'skipped', reason: 'metadata_only', synced: false,
      message: 'OpenRouter 不返回已有 Key 的完整内容，已跳过同步，保留本地令牌',
      created: 0, updated: 0, total: 0,
    };
  }

  if (!row.accounts.accessToken) {
    if (row.accounts.apiToken) {
      try {
        const convergence = await convergeAccountMutation({
          accountId,
          expectedIdentityRevision: row.accounts.identityRevision,
          holdsTokenSyncLock: true,
          preferredApiToken: row.accounts.apiToken,
          defaultTokenSource: 'legacy',
        });
        if (convergence.defaultTokenId != null) {
          return {
            ...base,
            status: 'synced',
            reason: 'legacy_default_token_restored',
            message: '已从旧版 API 令牌恢复本地默认令牌',
            synced: true,
            created: 0,
            updated: 0,
            total: 0,
            defaultTokenId: convergence.defaultTokenId,
          };
        }
      } catch (error: any) {
        return {
          ...base,
          status: 'failed',
          reason: 'sync_error',
          message: error?.message || '令牌同步失败',
          synced: false,
          created: 0,
          updated: 0,
          total: 0,
          defaultTokenId: null,
        };
      }
    }
    return {
      ...base,
      status: 'skipped',
      reason: 'missing_access_token',
      synced: false,
      created: 0,
      updated: 0,
      total: 0,
      defaultTokenId: null,
    };
  }

  const adapter = getAdapter(row.sites.platform);
  if (!adapter) {
    return {
      ...base,
      status: 'failed',
      reason: 'unsupported_platform',
      message: `不支持的平台: ${row.sites.platform}`,
      synced: false,
      created: 0,
      updated: 0,
      total: 0,
      defaultTokenId: null,
    };
  }

  try {
    const platformUserId = resolvePlatformUserId(row.accounts.extraConfig, row.accounts.username);
    const accountProxyUrl = getProxyUrlFromExtraConfig(row.accounts.extraConfig);
    let tokens = await withTimeout(
      () => withAccountProxyOverride(accountProxyUrl,
        () => adapter.getApiTokens(row.sites.url, row.accounts.accessToken, platformUserId)),
      TOKEN_SYNC_TIMEOUT_MS,
      `令牌同步超时（${Math.round(TOKEN_SYNC_TIMEOUT_MS / 1000)}s）`,
    ).catch((error) => {
      if (!newTokenOptions) throw error;
      return null;
    });

    if (tokens?.length === 0 && !newTokenOptions) {
      const fallback = await withTimeout(
        () => withAccountProxyOverride(accountProxyUrl,
          () => adapter.getApiToken(row.sites.url, row.accounts.accessToken, platformUserId)),
        TOKEN_SYNC_TIMEOUT_MS,
        `令牌同步超时（${Math.round(TOKEN_SYNC_TIMEOUT_MS / 1000)}s）`,
      );
      if (fallback?.trim() && !isMaskedTokenValue(fallback)) {
        // 回退只能证明拿到了一个完整值，不提供名称、分组或启停状态。
        tokens = [{ name: '', key: fallback, availabilityInferred: true }];
      }
    }

    const imported = newTokenOptions && (tokens?.length || hasPanelTokenRestrictions(newTokenOptions))
      ? await withPanelTokenOwner(row.accounts, row.sites, (tx, current) =>
        syncTokensFromUpstreamInTransaction(accountId, tokens ?? [], tx, current, newTokenOptions))
      : null;
    if (imported && newTokenOptions && !newTokenOptions.evidence.returnedKey && hasPanelTokenRestrictions(newTokenOptions)) {
      return {
        ...base, ...imported, status: !tokens ? 'failed' : tokens.length ? 'synced' : 'skipped',
        synced: !!tokens?.length, reason: 'creation_pending',
        message: '上游已创建，限制已保留。请到站点核对后补全令牌，勿重复创建。补全前此连接暂缓自动导入未核实的新令牌。',
      };
    }
    // 仅保存回执上的限制不能证明清单同步成功。
    if (!tokens) throw new Error('令牌同步失败');
    if (tokens.length === 0) {
      return {
        ...base,
        status: 'skipped',
        reason: 'no_upstream_tokens',
        message: '上游未返回任何 API 令牌',
        synced: false,
        created: 0,
        updated: 0,
        total: 0,
        defaultTokenId: null,
      };
    }

    const synced = imported ?? (await convergeAccountMutation({
      accountId,
      expectedIdentityRevision: row.accounts.identityRevision,
      holdsTokenSyncLock: true,
      upstreamTokens: tokens,
    })).tokenSync!;
    if (synced.deferred) {
      return {
        ...base, ...synced, status: 'synced', synced: true, reason: 'deferred_tokens',
        message: '此连接有待核实的创建记录。请核对并补全令牌，再同步未导入的新令牌。',
      };
    }
    if ((synced.maskedPending || 0) > 0) {
      return {
        ...base,
        status: 'synced',
        reason: 'upstream_masked_tokens',
        message: `上游返回 ${synced.maskedPending} 条脱敏令牌，已保存为待补全记录，请手动补全明文 token。`,
        synced: true,
        ...synced,
      };
    }
    return {
      ...base,
      status: 'synced',
      synced: true,
      ...synced,
    };
  } catch (error: any) {
    return {
      ...base,
      status: 'failed',
      reason: 'sync_error',
      message: newTokenOptions ? '令牌同步失败' : error?.message || '令牌同步失败',
      synced: false,
      created: 0,
      updated: 0,
      total: 0,
      defaultTokenId: null,
    };
  }
}

async function appendTokenSyncEvent(result: SyncExecutionResult) {
  const title = result.status === 'synced'
    ? '令牌同步成功'
    : (result.status === 'skipped' ? '令牌同步跳过' : '令牌同步失败');
  const level = result.status === 'synced'
    ? 'info'
    : (result.status === 'skipped' ? 'warning' : 'error');
  const detail = result.status === 'synced'
    ? `新增 ${result.created}，更新 ${result.updated}，待补全 ${result.maskedPending || 0}，总数 ${result.total}`
      + (result.deferred ? `，暂缓导入 ${result.deferred} 个` : '')
    : (result.message || result.reason || '已跳过同步');

  try {
    await db.insert(schema.events).values({
      type: 'token',
      title,
      message: `${result.accountName} @ ${result.siteName}: ${detail}`,
      level,
      relatedId: result.accountId,
      relatedType: 'account',
      createdAt: new Date().toISOString(),
    }).run();
  } catch {}
}

async function executeSyncAllAccountTokens() {
  const rows = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.status, 'active'))
    .all();

  const results: SyncExecutionResult[] = [];
  for (let offset = 0; offset < rows.length; offset += SYNC_ALL_BATCH_SIZE) {
    const batch = rows.slice(offset, offset + SYNC_ALL_BATCH_SIZE);
    const batchResults = await Promise.all(
      batch.map(async (row) => {
        const result = await executeAccountTokenSync(row);
        appendTokenSyncEvent(result);
        return result;
      }),
    );
    results.push(...batchResults);
  }

  const coverageRefresh = await refreshCoverageForAccounts(
    results
      .filter((item) => item.status === 'synced')
      .map((item) => item.accountId),
  );

  const summary = {
    total: results.length,
    synced: results.filter((item) => item.status === 'synced').length,
    skipped: results.filter((item) => item.status === 'skipped').length,
    failed: results.filter((item) => item.status === 'failed').length,
    created: results.reduce((acc, item) => acc + item.created, 0),
    updated: results.reduce((acc, item) => acc + item.updated, 0),
    deferred: results.reduce((acc, item) => acc + (item.deferred ?? 0), 0),
  };

  return { summary, results, coverageRefresh };
}

async function refreshCoverageForAccounts(accountIds: number[]) {
  const result = await refreshAccountCoverageBatch({
    accountIds,
    batchSize: SYNC_ALL_BATCH_SIZE,
    mapFailure: buildCoverageRefreshFailureItem,
  });

  result.refresh.forEach((item) => {
    if ((item as CoverageRefreshFailureItem).reason === 'coverage_refresh_failed') {
      const failed = item as CoverageRefreshFailureItem;
      console.warn(`[account-tokens] coverage refresh failed for account ${failed.accountId}: ${failed.errorMessage}`);
    }
  });
  if (result.rebuild && !result.rebuild.success) {
    console.warn(`[account-tokens] token route rebuild failed after coverage refresh: ${result.rebuild.error}`);
  }

  return {
    refresh: result.refresh as CoverageRefreshItem[],
    rebuild: result.rebuild as CoverageRefreshRebuildResult | null,
  };
}

function buildCoverageRefreshFailureItem(
  accountId: number,
  errorMessage: string,
): CoverageRefreshFailureItem {
  return {
    accountId,
    refreshed: false,
    status: 'failed',
    errorCode: 'coverage_refresh_failed',
    errorMessage,
    modelCount: 0,
    modelsPreview: [],
    reason: 'coverage_refresh_failed',
    tokenScanned: 0,
    discoveredByCredential: false,
    discoveredApiToken: false,
  };
}

export async function accountTokensRoutes(app: FastifyInstance) {
  app.post('/api/account-tokens/openrouter', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    const parsed = parseOpenRouterKeyCommand(request.body);
    if (!parsed.success) return reply.code(400).send({ success: false, message: parsed.error });
    try {
      return { success: true, ...await manageOpenRouterKeys(parsed.data) };
    } catch (error) {
      if (error instanceof ResourceIdentityError) return reply.code(error.statusCode).send({
        success: false, message: error.message, refreshRequired: error instanceof OpenRouterKeyRefreshError,
      });
      throw error;
    }
  });

  app.post<{ Params: { id: string }; Body: unknown }>('/api/account-tokens/:id/reassign', async (request, reply) => {
    const tokenId = Number(request.params.id);
    const parsed = parseTokenReassign(request.body);
    if (!Number.isSafeInteger(tokenId) || tokenId <= 0 || !parsed.success) return reply.code(400).send({ message: '令牌迁移参数无效' });
    try {
      return await reassignAccountToken(tokenId, parsed.data);
    } catch (error) {
      if (error instanceof ResourceIdentityError) return reply.code(error.statusCode).send({ message: error.message });
      throw error;
    }
  });
  app.get<{ Querystring: { accountId?: string } }>('/api/account-tokens', async (request) => {
    const accountId = request.query.accountId ? Number.parseInt(request.query.accountId, 10) : undefined;
    return listTokensWithRelations(Number.isFinite(accountId as number) ? accountId : undefined);
  });

  app.post<{ Body: unknown; Querystring: { view?: string } }>('/api/account-tokens', async (request, reply) => {
    const parsedBody = parseAccountTokenCreatePayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ success: false, message: parsedBody.error });
    }

    const body = parsedBody.data;
    if (body.isDefault && body.enabled === false) {
      return reply.code(400).send({ success: false, message: '停用的令牌不能设为默认' });
    }
    const row = await db.select()
      .from(schema.accounts)
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .where(eq(schema.accounts.id, body.accountId))
      .get();
    if (!row) {
      return reply.code(404).send({ success: false, message: '账号不存在' });
    }

    const managed = usesManagementKey(row.sites.platform);
    if (body.expectedIdentityRevision !== undefined
      && body.expectedIdentityRevision !== row.accounts.identityRevision) {
      return reply.code(409).send({ success: false, message: '连接身份已变更，请重新读取并验证' });
    }
    if (isApiKeyConnection(row.accounts)) {
      return reply.code(400).send({ success: false, message: 'API Key 连接不支持创建账号令牌' });
    }

    const tokenValue = (body.token || '').trim();
    if (managed && body.token !== undefined && !tokenValue) {
      return reply.code(400).send({ success: false, message: '请填写模型 Key' });
    }
    if (tokenValue) {
      if (managed) {
        try {
          await verifyModelKey(row.sites, tokenValue, getProxyUrlFromExtraConfig(row.accounts.extraConfig));
        } catch (error) {
          return reply.code(400).send({ success: false, message: error instanceof Error ? error.message : 'OpenRouter Key 验证失败' });
        }
      }
      let tokenId: number;
      try {
        tokenId = await insertManualAccountToken(row.accounts, {
          verifiedSite: managed ? row.sites : undefined, token: tokenValue, name: body.name, group: body.group, source: body.source,
          enabled: body.enabled, isDefault: body.isDefault,
          modelAllowlist: serializeAccountTokenModelAllowlist(body.modelAllowlist ?? null),
        });
      } catch (error) {
        if (error instanceof AccountUpdateConflictError) {
          return reply.code(error.statusCode).send({ success: false, message: error.message });
        }
        throw error;
      }
      const coverageRefresh = await refreshCoverageForAccounts([body.accountId]);
      const created = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, tokenId)).get();
      if (!created) {
        return reply.code(500).send({ success: false, message: '创建令牌失败' });
      }
      if (managed || request.query.view === 'management') {
        return { ...managementTokenReceipt(created), coverageRefresh };
      }
      return { success: true, token: created, coverageRefresh };
    }

    const account = row.accounts;
    const site = row.sites;

    if (!managed && isSiteDisabled(site.status)) {
      return reply.code(400).send({ success: false, message: '站点已禁用，无法创建令牌' });
    }

    if (!account.accessToken?.trim()) {
      return reply.code(400).send({ success: false, message: '账号缺少访问令牌，无法创建站点令牌' });
    }

    const adapter = getAdapter(site.platform);
    if (!adapter) {
      return reply.code(400).send({ success: false, message: `不支持的平台: ${site.platform}` });
    }

    if (managed) {
      let created;
      try {
        const creation = requireModelKeyCreationOptions(body, 'token');
        created = await withAccountProxyOverride(getProxyUrlFromExtraConfig(account.extraConfig), () =>
          createManagedModelKey({
            account, site, adapter, managementKey: account.accessToken, name: body.name,
            ...creation, enabled: body.enabled, isDefault: body.isDefault,
            modelAllowlist: serializeAccountTokenModelAllowlist(body.modelAllowlist ?? null),
          }));
      } catch (error) {
        if (error instanceof AccountUpdateConflictError) {
          return reply.code(error.statusCode).send({ success: false, message: error.message });
        }
        return reply.code(400).send({ success: false, message: error instanceof Error ? error.message : '可能已创建，请先到 OpenRouter 核对，勿重复提交' });
      }
      invalidateTokenRouterCache();
      const coverage = await refreshCoverageForAccounts([account.id]).catch(() => null);
      const coverageRefresh = !coverage || coverage.rebuild?.success === false || coverage.refresh.some((row) => row.status === 'failed')
        ? { refresh: [buildCoverageRefreshFailureItem(account.id, '模型 Key 已保存，模型或路由刷新未完成，请单独刷新模型')], rebuild: null }
        : coverage;
      return { ...managementTokenReceipt(created.token), committed: true, createdViaUpstream: true, coverageRefresh };
    }

    const unlimitedQuota = body.unlimitedQuota === undefined
      ? undefined
      : parseOptionalBoolean(body.unlimitedQuota);
    if (body.unlimitedQuota !== undefined && unlimitedQuota === undefined) {
      return reply.code(400).send({ success: false, message: 'unlimitedQuota 参数无效' });
    }

    const remainQuota = body.remainQuota === undefined
      ? undefined
      : parsePositiveInteger(body.remainQuota);
    if (body.remainQuota !== undefined && remainQuota === undefined) {
      return reply.code(400).send({ success: false, message: 'remainQuota 必须是正整数' });
    }
    if (unlimitedQuota === false && remainQuota === undefined) {
      return reply.code(400).send({ success: false, message: '有限额度令牌必须填写 remainQuota' });
    }

    const expiredTime = body.expiredTime === undefined
      ? undefined
      : parseExpiredTime(body.expiredTime);
    if (body.expiredTime !== undefined && expiredTime === undefined) {
      return reply.code(400).send({ success: false, message: 'expiredTime 参数无效' });
    }

    const modelLimitsEnabled = body.modelLimitsEnabled === undefined
      ? undefined
      : parseOptionalBoolean(body.modelLimitsEnabled);
    if (body.modelLimitsEnabled !== undefined && modelLimitsEnabled === undefined) {
      return reply.code(400).send({ success: false, message: 'modelLimitsEnabled 参数无效' });
    }

    const name = asNonEmptyString(body.name);
    const group = asNonEmptyString(body.group);
    const managementView = request.query.view === 'management';
    const syncing = withAccountTokenSyncLock(account.id, async () => {
      const evidence = await createPanelToken(account, site, adapter, {
        name, group, unlimitedQuota, remainQuota, expiredTime,
        allowIps: asNonEmptyString(body.allowIps), modelLimitsEnabled, modelLimits: asNonEmptyString(body.modelLimits),
      });
      if (!evidence) return null;
      return syncAccountTokens(row, {
        evidence,
        name: name ?? DEFAULT_API_TOKEN_NAME,
        group,
        modelAllowlist: body.modelAllowlist === undefined ? undefined : serializeAccountTokenModelAllowlist(body.modelAllowlist),
        enabled: body.enabled, isDefault: body.isDefault,
      });
    });
    let syncResult: SyncExecutionResult | null;
    try {
      syncResult = await syncing;
    } catch (error) {
      if (error instanceof AccountUpdateConflictError) return reply.code(409).send({ success: false, message: error.message });
      if (error instanceof ApiTokenCreationError) {
        return reply.code(502).send({ success: false, message: '未确认上游创建结果，请先同步核对，勿重复创建' });
      }
      if (!(error instanceof AccountTokenSyncBusyError)) throw error;
      return reply.code(409).send({ success: false, message: '这个账号正在新建或同步令牌，本次没有新建，请稍后再试' });
    }
    if (!syncResult) {
      return reply.code(502).send({ success: false, message: '站点创建令牌失败' });
    }
    await appendTokenSyncEvent(syncResult);

    const receipt = { committed: true, createdViaUpstream: true, accountId: account.id, synced: syncResult.synced };
    if (syncResult.reason === 'creation_pending') {
      invalidateTokenRouterCache();
      return reply.code(syncResult.synced ? 409 : 502).send({
        ...receipt, success: false, local: 'unconfirmed', message: syncResult.message,
      });
    }
    if (syncResult.status !== 'synced') {
      const message = syncResult.message || (syncResult.status === 'failed' ? '同步站点令牌失败' : '站点未返回可用令牌');
      return reply.code(502).send({
        ...receipt, success: false, local: 'unconfirmed', message: `${message}；上游已创建，请先同步核对，勿重复创建`,
      });
    }

    invalidateTokenRouterCache();
    const ids = syncResult.createdTokenIds ?? [];
    const createdToken: AccountTokenRow | undefined = ids.length === 1 ? await db.select().from(schema.accountTokens).where(and(
      eq(schema.accountTokens.id, ids[0]),
      eq(schema.accountTokens.accountId, account.id),
      eq(schema.accountTokens.accountIdentityRevision, account.identityRevision),
      eq(schema.accountTokens.identityStatus, 'active'),
    )).get() : undefined;
    if (!createdToken) {
      // 普通创建并同步无需认领某个本地 ID。定向的启停、默认或范围没有落实时仍提示核对。
      if (!hasPanelTokenPolicy(body)) {
        return {
          ...(managementView ? {} : syncResult), ...receipt, success: true, local: 'unconfirmed',
          message: '上游已创建令牌并同步列表，但无法确认对应的本地令牌。请核对列表，勿重复创建。',
          coverageRefresh: await refreshCoverageForAccounts([account.id]),
        };
      }
      return reply.code(409).send({
        ...receipt, success: false, local: 'unconfirmed',
        message: '上游已创建，但无法唯一定位新令牌。请同步并核对后启用，勿重复创建。',
      });
    }
    if (body.enabled !== false && !createdToken.enabled) {
      return reply.code(409).send({
        ...receipt, success: false, local: 'saved', id: createdToken.id,
        message: '上游已创建，但令牌尚不可用，未能启用或设为默认。请同步核对，勿重复创建。',
      });
    }
    const coverageRefresh = await refreshCoverageForAccounts([account.id]);
    if (managementView) {
      return { ...managementTokenReceipt(createdToken), ...receipt, local: 'saved', coverageRefresh };
    }
    return {
      success: true, ...receipt, local: 'saved', ...syncResult, coverageRefresh,
      token: { id: createdToken.id, accountId: account.id, revision: createdToken.revision, tokenMasked: maskToken(createdToken.token) },
    };
  });

  const deleteAccountTokenById = async (tokenId: number): Promise<{ success: boolean; message?: string }> => {
    const row = await db.select()
      .from(schema.accountTokens)
      .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .where(eq(schema.accountTokens.id, tokenId))
      .get();
    if (!row) {
      return { success: false, message: '令牌不存在' };
    }

    if (isApiKeyConnection(row.accounts)) {
      return { success: false, message: 'API Key 连接不支持管理账号令牌' };
    }

    const existing = row.account_tokens;
    const account = row.accounts;
    const site = row.sites;
    const adapter = getAdapter(site.platform);
    const localOnly = usesManagementKey(site.platform);
    const shouldDeleteUpstream = !localOnly && isAccountTokenCurrentIdentity(existing, account)
      && !isMaskedPendingAccountToken(existing)
      && !isSiteDisabled(site.status)
      && !!account.accessToken?.trim()
      && !!adapter;

    if (shouldDeleteUpstream) {
      const platformUserId = resolvePlatformUserId(account.extraConfig, account.username);
      const upstreamDeleted = await withAccountProxyOverride(
        getProxyUrlFromExtraConfig(account.extraConfig),
        () => adapter!.deleteApiToken(
          site.url,
          account.accessToken,
          existing.token,
          platformUserId,
        ),
      );
      if (!upstreamDeleted) {
        return { success: false, message: '站点删除令牌失败，本地未删除' };
      }
    }

    // 上面按读到的 Key 决定要不要删除站点上的令牌。期间 Key 被补全就不能只删本地。
    const deleted = await db.delete(schema.accountTokens).where(and(
      tokenVersionWhere(existing), exactTextMatch(schema.accountTokens.token, existing.token, runtimeDbDialect),
    )).run();
    if (deleted.changes !== 1) return { success: false, message: staleTokenMessage };
    if (existing.isDefault) await repairDefaultToken(existing.accountId);

    return localOnly ? { success: true, message: '仅移除本地记录，OpenRouter 上的 Key 仍然存在' } : { success: true };
  };

  app.post<{ Body: unknown }>('/api/account-tokens/batch', async (request, reply) => {
    const parsedBody = parseAccountTokenBatchPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ message: parsedBody.error });
    }

    const ids = parseBatchIds(parsedBody.data.ids);
    const action = String(parsedBody.data.action || '').trim();
    if (ids.length === 0) {
      return reply.code(400).send({ message: '请先选择要操作的令牌' });
    }
    if (!['enable', 'disable', 'delete'].includes(action)) {
      return reply.code(400).send({ message: '不支持的批量操作类型' });
    }

    const successIds: number[] = [];
    const failedItems: Array<{ id: number; message: string }> = [];

    for (const id of ids) {
      try {
        const existing = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, id)).get();
        if (!existing) {
          failedItems.push({ id, message: '令牌不存在' });
          continue;
        }

        const connection = await db.select().from(schema.accounts)
          .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
          .where(eq(schema.accounts.id, existing.accountId)).get();
        if (!connection) {
          failedItems.push({ id, message: '连接不存在' });
          continue;
        }
        const { accounts: owner, sites: site } = connection;
        if (isApiKeyConnection(owner)) {
          failedItems.push({ id, message: 'API Key 连接不支持管理账号令牌' });
          continue;
        }

        if (action === 'delete') {
          const result = await deleteAccountTokenById(id);
          if (!result.success) {
            failedItems.push({ id, message: result.message || '批量操作失败' });
            continue;
          }
        } else {
          if (isMaskedPendingAccountToken(existing)) {
            failedItems.push({ id, message: '待补全令牌不能修改启用状态，请先补全明文 token' });
            continue;
          }
          if (action === 'enable' && !isAccountTokenCurrentIdentity(existing, owner)) {
            failedItems.push({ id, message: inactiveIdentityMessage });
            continue;
          }
          const updates = {
            enabled: action === 'enable',
            source: externalAccountTokenSource(existing.source),
            revision: existing.revision + 1,
            updatedAt: new Date().toISOString(),
          };
          if (updates.enabled && !existing.enabled && usesManagementKey(site.platform)) {
            await restoreOpenRouterToken(owner, existing, site, updates);
          } else {
            const updated = await db.update(schema.accountTokens).set(updates).where(tokenVersionWhere(existing)).run();
            if (updated.changes !== 1) {
              failedItems.push({ id, message: staleTokenMessage });
              continue;
            }
            if (existing.isDefault && action === 'disable') await repairDefaultToken(existing.accountId);
          }
        }

        successIds.push(id);
      } catch (error: any) {
        failedItems.push({ id, message: error?.message || '批量操作失败' });
      }
    }

    if (successIds.length) invalidateTokenRouterCache();
    return {
      success: true,
      successIds,
      failedItems,
    };
  });

  app.put<{ Params: { id: string }; Body: unknown; Querystring: { view?: string } }>('/api/account-tokens/:id', async (request, reply) => {
    const parsedBody = parseAccountTokenUpdatePayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ success: false, message: parsedBody.error });
    }

    const tokenId = Number.parseInt(request.params.id, 10);
    if (Number.isNaN(tokenId)) {
      return reply.code(400).send({ success: false, message: '令牌 ID 无效' });
    }

    const existing = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, tokenId)).get();
    if (!existing) {
      return reply.code(404).send({ success: false, message: '令牌不存在' });
    }

    const owner = await db.select().from(schema.accounts).where(eq(schema.accounts.id, existing.accountId)).get();
    if (!owner) {
      return reply.code(404).send({ success: false, message: '账号不存在' });
    }
    if (isApiKeyConnection(owner)) {
      return reply.code(400).send({ success: false, message: 'API Key 连接不支持管理账号令牌' });
    }

    const site = await db.select().from(schema.sites).where(eq(schema.sites.id, owner.siteId)).get();
    const managed = usesManagementKey(site?.platform);
    const body = parsedBody.data;
    if ((body.expectedRevision !== undefined && body.expectedRevision !== existing.revision)
      || (body.accountId !== undefined && body.accountId !== existing.accountId)) {
      return reply.code(409).send({ success: false, message: staleTokenMessage });
    }
    const updates: Partial<typeof schema.accountTokens.$inferInsert> = {
      updatedAt: new Date().toISOString(),
      revision: existing.revision + 1,
    };
    if (body.modelAllowlist !== undefined) updates.modelAllowlist = serializeAccountTokenModelAllowlist(body.modelAllowlist);
    let nextValueStatus = resolveAccountTokenValueStatus(existing);

    if (body.name !== undefined) {
      updates.name = (body.name || '').trim() || existing.name;
    }

    if (body.token !== undefined) {
      const tokenValue = body.token.trim();
      if (!tokenValue) {
        return reply.code(400).send({ success: false, message: '令牌不能为空' });
      }
      if (managed && site) {
        try {
          await verifyModelKey(site, tokenValue, getProxyUrlFromExtraConfig(owner.extraConfig));
        } catch (error) {
          return reply.code(400).send({ success: false, message: error instanceof Error ? error.message : 'OpenRouter Key 验证失败' });
        }
      }
      updates.token = tokenValue;
      nextValueStatus = isMaskedTokenValue(tokenValue)
        ? ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING
        : ACCOUNT_TOKEN_VALUE_STATUS_READY;
      updates.valueStatus = nextValueStatus;
    }

    if (body.group !== undefined) {
      updates.tokenGroup = (body.group || '').trim() || null;
    }

    if (nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING) {
      updates.enabled = false;
      updates.isDefault = false;
    } else {
      if (body.isDefault && !(body.enabled ?? existing.enabled)) {
        return reply.code(400).send({ success: false, message: '停用的令牌不能设为默认' });
      }
      if (body.enabled !== undefined) updates.enabled = body.enabled;
      if (body.isDefault === false || body.enabled === false) updates.isDefault = false;
    }
    if (existing.source === ACCOUNT_TOKEN_SOURCE_CREATION_PENDING && isMaskedPendingAccountToken(existing)) {
      updates.source = nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING ? existing.source : 'manual';
    } else if (body.enabled !== undefined || (updates.token !== undefined && updates.token !== existing.token)) {
      updates.source = nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING && (body.enabled ?? existing.enabled) === false
        ? ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED
        : externalAccountTokenSource(body.source ?? existing.source);
    } else if (body.source !== undefined) {
      updates.source = externalAccountTokenSource(body.source, existing.source);
    }

    if ((body.enabled === true || body.isDefault === true) && !isAccountTokenCurrentIdentity(existing, owner)) {
      return reply.code(409).send({ success: false, message: inactiveIdentityMessage });
    }
    let latest: AccountTokenRow | undefined;
    try {
      const restoring = managed && body.enabled && !existing.enabled && (updates.token ?? existing.token) === existing.token;
      latest = restoring && site
        ? await restoreOpenRouterToken(owner, existing, site, updates, body.isDefault)
        : await updateManualAccountToken(owner, existing, updates, body.isDefault, managed && updates.token !== undefined ? site : undefined);
    } catch (error) {
      if (error instanceof AccountTokenSyncBusyError) return reply.code(409).send({ success: false, message: error.message });
      if (error instanceof AccountUpdateConflictError || error instanceof ResourceIdentityError) {
        return reply.code(error.statusCode).send({ success: false, message: error.message });
      }
      throw error;
    }
    invalidateTokenRouterCache();
    if (!latest) {
      return reply.code(500).send({ success: false, message: '更新失败' });
    }

    if (managed || request.query.view === 'management') return managementTokenReceipt(latest);
    return { success: true, token: latest };
  });

  app.post<{ Params: { id: string } }>('/api/account-tokens/:id/default', async (request, reply) => {
    const tokenId = Number.parseInt(request.params.id, 10);
    if (Number.isNaN(tokenId)) {
      return reply.code(400).send({ success: false, message: '令牌 ID 无效' });
    }
    const tokenRow = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, tokenId)).get();
    if (!tokenRow) {
      return reply.code(404).send({ success: false, message: '令牌不存在' });
    }
    const owner = await db.select().from(schema.accounts).where(eq(schema.accounts.id, tokenRow.accountId)).get();
    if (!owner) {
      return reply.code(404).send({ success: false, message: '账号不存在' });
    }
    if (isApiKeyConnection(owner)) {
      return reply.code(400).send({ success: false, message: 'API Key 连接不支持管理账号令牌' });
    }
    if (isMaskedPendingAccountToken(tokenRow)) {
      return reply.code(400).send({ success: false, message: '待补全令牌不能设为默认，请先补全明文 token' });
    }
    if (!isAccountTokenCurrentIdentity(tokenRow, owner)) {
      return reply.code(409).send({ success: false, message: inactiveIdentityMessage });
    }
    const success = await setDefaultToken(tokenId);
    if (!success) {
      return reply.code(404).send({ success: false, message: '令牌不存在' });
    }
    return { success: true };
  });

  app.get<{ Params: { id: string } }>('/api/account-tokens/:id/value', async (request, reply) => {
    const tokenId = Number.parseInt(request.params.id, 10);
    if (Number.isNaN(tokenId)) {
      return reply.code(400).send({ success: false, message: '令牌 ID 无效' });
    }

    const row = await db.select()
      .from(schema.accountTokens)
      .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .where(eq(schema.accountTokens.id, tokenId))
      .get();
    if (!row) {
      return reply.code(404).send({ success: false, message: '令牌不存在' });
    }

    if (isApiKeyConnection(row.accounts)) {
      return reply.code(400).send({ success: false, message: 'API Key 连接不支持管理账号令牌' });
    }

    if (isMaskedPendingAccountToken(row.account_tokens) || isMaskedTokenValue(row.account_tokens.token)) {
      return reply.code(409).send({
        success: false,
        message: '当前仅保存了脱敏令牌，无法展开/复制。请在站点重新生成并同步，或手动更新为完整令牌。',
      });
    }

    reply.header("Cache-Control", "no-store");
    if (usesManagementKey(row.sites.platform)) {
      return reply.code(400).send({ success: false, message: 'OpenRouter 模型 Key 仅供转发，不支持查看或复制' });
    }
    const tokenValue = normalizeTokenForDisplay(row.account_tokens.token, row.sites.platform);
    return {
      success: true,
      id: row.account_tokens.id,
      name: row.account_tokens.name,
      token: tokenValue,
      tokenMasked: maskToken(row.account_tokens.token, row.sites.platform),
    };
  });

  app.get<{ Params: { accountId: string } }>('/api/account-tokens/groups/:accountId', async (request, reply) => {
    const accountId = Number.parseInt(request.params.accountId, 10);
    if (Number.isNaN(accountId)) {
      return reply.code(400).send({ success: false, message: '账号 ID 无效' });
    }

    const row = await db.select()
      .from(schema.accounts)
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .where(eq(schema.accounts.id, accountId))
      .get();
    if (!row) {
      return reply.code(404).send({ success: false, message: '账号不存在' });
    }

    if (isApiKeyConnection(row.accounts)) {
      return reply.code(400).send({ success: false, message: 'API Key 连接不支持拉取账号令牌分组' });
    }

    const account = row.accounts;
    const site = row.sites;
    const adapter = getAdapter(site.platform);
    if (!adapter) {
      return reply.code(400).send({ success: false, message: `不支持的平台: ${site.platform}` });
    }
    if (!account.accessToken?.trim()) {
      return reply.code(400).send({ success: false, message: '账号缺少访问令牌，无法拉取分组' });
    }

    try {
      const platformUserId = resolvePlatformUserId(account.extraConfig, account.username);
      const groups = await withAccountProxyOverride(
        getProxyUrlFromExtraConfig(account.extraConfig),
        () => adapter.getUserGroups(site.url, account.accessToken, platformUserId),
      );
      const normalized = Array.from(new Set((groups || []).map((item) => String(item || '').trim()).filter(Boolean)));
      return { success: true, groups: normalized.length > 0 ? normalized : ['default'] };
    } catch (error: any) {
      return reply.code(502).send({
        success: false,
        message: error?.message || '拉取分组失败',
      });
    }
  });

  app.delete<{ Params: { id: string } }>('/api/account-tokens/:id', async (request, reply) => {
    const tokenId = Number.parseInt(request.params.id, 10);
    if (Number.isNaN(tokenId)) {
      return reply.code(400).send({ success: false, message: '令牌 ID 无效' });
    }
    const result = await deleteAccountTokenById(tokenId);
    if (!result.success) {
      if (result.message === staleTokenMessage) return reply.code(409).send(result);
      const statusCode = result.message === '令牌不存在'
        ? 404
        : (result.message === 'API Key 连接不支持管理账号令牌' ? 400 : 502);
      return reply.code(statusCode).send({ success: false, message: result.message });
    }
    invalidateTokenRouterCache();
    return result;
  });

  app.post<{ Params: { accountId: string } }>('/api/account-tokens/sync/:accountId', async (request, reply) => {
    const accountId = Number.parseInt(request.params.accountId, 10);
    if (Number.isNaN(accountId)) {
      return reply.code(400).send({ success: false, message: '账号 ID 无效' });
    }

    const row = await db.select().from(schema.accounts)
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .where(eq(schema.accounts.id, accountId))
      .get();

    if (!row) {
      return reply.code(404).send({ success: false, message: '账号不存在' });
    }

    const result = await executeAccountTokenSync(row);
    appendTokenSyncEvent(result);
    if (result.reason === 'metadata_only') return { success: true, ...result };
    if (result.status === 'skipped' && result.reason === 'apikey_connection') {
      return reply.code(400).send({ success: false, message: 'API Key 连接不支持同步账号令牌' });
    }
    if (result.status === 'failed' && result.reason === 'unsupported_platform') {
      return reply.code(400).send({ success: false, message: result.message });
    }
    if (result.status === 'failed') {
      return reply.code(502).send({ success: false, message: result.message || '同步失败' });
    }
    const coverageRefresh = await refreshCoverageForAccounts([accountId]);
    return { success: true, ...result, coverageRefresh };
  });

  app.post<{ Body: unknown }>('/api/account-tokens/sync-all', async (request, reply) => {
    const parsedBody = parseAccountTokenSyncAllPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ success: false, message: parsedBody.error });
    }

    if (parsedBody.data.wait) {
      const syncResult = await executeSyncAllAccountTokens();
      return { success: true, ...syncResult };
    }

    const { task, reused } = startBackgroundTask(
      {
        type: 'token',
        title: '同步全部账号令牌',
        dedupeKey: 'sync-all-account-tokens',
        notifyOnFailure: true,
        successTitle: (currentTask) => {
          const summary = (currentTask.result as any)?.summary;
          if (!summary) return '同步全部账号令牌已完成';
          return `同步全部账号令牌已完成（成功${summary.synced}/跳过${summary.skipped}/失败${summary.failed}）`;
        },
        failureTitle: () => '同步全部账号令牌失败',
        successMessage: (currentTask) => {
          const summary = (currentTask.result as any)?.summary;
          const results = (currentTask.result as any)?.results as SyncExecutionResult[] | undefined;
          if (!summary) return '全部账号令牌同步任务已完成';
          const detail = buildTokenSyncTaskDetailMessage(Array.isArray(results) ? results : []);
          return detail
            ? `全部账号令牌同步完成：成功 ${summary.synced}，跳过 ${summary.skipped}，失败 ${summary.failed}\n${detail}`
            : `全部账号令牌同步完成：成功 ${summary.synced}，跳过 ${summary.skipped}，失败 ${summary.failed}`;
        },
        failureMessage: (currentTask) => `全部账号令牌同步失败：${currentTask.error || '未知错误'}`,
      },
      async () => executeSyncAllAccountTokens(),
    );

    return reply.code(202).send({
      success: true,
      queued: true,
      reused,
      jobId: task.id,
      status: task.status,
      message: reused
        ? '令牌同步任务执行中，请稍后查看程序日志'
        : '已开始全部账号令牌同步，请稍后查看程序日志',
    });
  });

  app.get<{ Params: { accountId: string } }>('/api/account-tokens/account/:accountId/default', async (request, reply) => {
    const accountId = Number.parseInt(request.params.accountId, 10);
    if (Number.isNaN(accountId)) {
      return reply.code(400).send({ success: false, message: '账号 ID 无效' });
    }

    const row = await db.select()
      .from(schema.accountTokens)
      .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .where(and(eq(schema.accountTokens.accountId, accountId), eq(schema.accountTokens.isDefault, true)))
      .get();

    return {
      success: true,
      token: row
        ? (() => {
          if (isApiKeyConnection(row.accounts)) return null;
          const { token: rawToken, ...meta } = row.account_tokens;
          return { ...meta, tokenMasked: maskToken(rawToken, row.sites.platform) };
        })()
        : null,
    };
  });
}
