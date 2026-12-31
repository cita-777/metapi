import { and, eq } from 'drizzle-orm';
import type { z } from 'zod';
import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { makeBatchResult, type BatchOutcome } from '../../shared/batchWrite.js';
import type { accountBatchSchema, accountEditSchema, accountLoginSchema } from '../../shared/accountOperations.js';
import { db, schema } from '../db/index.js';
import { withTimeout } from '../shared/async.js';
import { refreshBalance } from './balanceService.js';
import { balanceFailureMessage, balanceSkipMessages, type BalanceSkipReason } from './failureReasonService.js';
import { getAdapter } from './platforms/index.js';
import { listOwnerSourceRouteIds, rebuildRoutesBestEffort } from './routeRefreshWorkflow.js';
import {
  isApiKeyConnection, getSub2ApiAuthFromExtraConfig, hasOauthProvider, mergeAccountExtraConfig, mergeSavedOauthProxySettings,
  resolveProxyUrlFromExtraConfig,
} from './accountExtraConfig.js';
import { loginAndPersistAccount } from './accountLoginWorkflow.js';
import { AccountUpdateConflictError, applyAccountUpdateWorkflow } from './accountUpdateWorkflow.js';
import { withAccountIdentityTransaction } from './accountIdentityTransaction.js';
import { isOauthAccountImportStaged, keepStagedOauthAccountDisabled } from './oauth/credentials.js';
import { startBackgroundTask } from './backgroundTaskService.js';
import { buildRuntimeHealthForAccount, recordHealthRefreshFailure, setAccountRuntimeHealth, type RuntimeHealthState } from './accountHealthService.js';
import { parseSiteProxyUrlInput } from './siteProxy.js';
import { buildCapabilitiesForAccount } from './accountsOverviewService.js';
import { updateAccountSessionCredentials } from './accountCredentialUpdateService.js';
import { verifyModelKey } from './accountTokenVerification.js';
import { ResourceIdentityError, refreshAccountIdentityCoverage } from './accountIdentityService.js';
import { invalidateSiteCaches } from './siteConfigurationService.js';
import type { ModelRefreshResult } from './modelService.js';

type AccountWithSiteRow = {
  accounts: typeof schema.accounts.$inferSelect;
  sites: typeof schema.sites.$inferSelect;
};

function coordinateOauthImportStatus(accountId: number, status: string) {
  if (!isOauthAccountImportStaged(accountId)) return;
  if (status !== 'disabled') {
    throw new AccountUpdateConflictError('OAuth 授权或导入尚未完成，请稍后刷新连接列表再操作');
  }
  keepStagedOauthAccountDisabled(accountId);
}

type AccountHealthRefreshResult = {
  accountId: number;
  username: string | null;
  siteName: string;
  status: "success" | "failed" | "skipped";
  state: RuntimeHealthState;
  reason?: BalanceSkipReason;
  message: string;
};

const ACCOUNT_HEALTH_REFRESH_TIMEOUT_MS = 10_000;

function summarizeAccountHealthRefresh(results: AccountHealthRefreshResult[]) {
  return {
    total: results.length,
    healthy: results.filter((item) => item.state === "healthy").length,
    unhealthy: results.filter((item) => item.state === "unhealthy").length,
    degraded: results.filter((item) => item.state === "degraded").length,
    disabled: results.filter((item) => item.state === "disabled").length,
    unknown: results.filter((item) => item.state === "unknown").length,
    success: results.filter((item) => item.status === "success").length,
    failed: results.filter((item) => item.status === "failed").length,
    skipped: results.filter((item) => item.status === "skipped").length,
  };
}

async function refreshRuntimeHealthForRow(
  row: AccountWithSiteRow,
): Promise<AccountHealthRefreshResult> {
  const accountId = row.accounts.id;
  const username = row.accounts.username;
  const siteName = row.sites.name;
  const capabilities = buildCapabilitiesForAccount(row.accounts, row.sites);

  if (
    (row.accounts.status || "active") === "disabled" ||
    (row.sites.status || "active") === "disabled"
  ) {
    setAccountRuntimeHealth(accountId, {
      expectedIdentityRevision: row.accounts.identityRevision,
      state: "disabled",
      reason: "账号或站点已禁用",
      source: "health-refresh",
    });
    return {
      accountId,
      username,
      siteName,
      status: "skipped",
      state: "disabled",
      message: "账号或站点已禁用",
    };
  }

  if (!capabilities.canCheckin) {
    return {
      accountId,
      username,
      siteName,
      status: "skipped",
      state: "unknown",
      message: usesManagementKey(row.sites.platform) ? "OpenRouter 的余额权限与模型转发状态独立"
        : capabilities.canRefreshBalance ? "余额权限与模型转发状态独立" : "仅代理账号不支持会话健康检查",
    };
  }

  const skipped = (reason: BalanceSkipReason): AccountHealthRefreshResult => ({
    accountId,
    username,
    siteName,
    status: "skipped",
    state: reason === "site_disabled" ? "disabled" : "unknown",
    reason,
    message: balanceSkipMessages[reason],
  });
  const timeoutMessage = `站点健康检查超时（${Math.max(1, Math.round(ACCOUNT_HEALTH_REFRESH_TIMEOUT_MS / 1000))}s）`;
  try {
    const balance = await withTimeout(
      () => refreshBalance(accountId, row.accounts.identityRevision, row.sites),
      ACCOUNT_HEALTH_REFRESH_TIMEOUT_MS,
      timeoutMessage,
    );
    if (!balance) return skipped("identity_changed");
    if (balance.skipped) return skipped(balance.reason);
    const refreshedAccount = await db
      .select()
      .from(schema.accounts)
      .where(and(
        eq(schema.accounts.id, accountId),
        eq(schema.accounts.identityRevision, row.accounts.identityRevision),
        eq(schema.accounts.siteId, row.sites.id),
      ))
      .get();
    if (!refreshedAccount) return skipped("identity_changed");
    const runtimeHealth = buildRuntimeHealthForAccount({
      accountStatus: refreshedAccount.status,
      siteStatus: row.sites.status,
      extraConfig: refreshedAccount.extraConfig,
      sessionCapable: capabilities.canCheckin,
    });

    return {
      accountId,
      username,
      siteName,
      status: runtimeHealth.state === "unhealthy" ? "failed" : "success",
      state: runtimeHealth.state,
      message: runtimeHealth.reason,
    };
  } catch (error) {
    const message = error instanceof Error && error.message === timeoutMessage ? timeoutMessage : balanceFailureMessage(error);
    try {
      const saved = await recordHealthRefreshFailure(row.accounts, row.sites, message);
      if (saved === null) return skipped("identity_changed");
    } catch (writeError) {
      if (writeError instanceof AccountUpdateConflictError) return skipped("identity_changed");
      throw writeError;
    }
    return {
      accountId,
      username,
      siteName,
      status: "failed",
      state: "unhealthy",
      message,
    };
  }
}

async function executeRefreshAccountRuntimeHealth(accountId?: number) {
  const rows: AccountWithSiteRow[] = await db
    .select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .all();

  const targetRows = Number.isFinite(accountId as number)
    ? rows.filter((row) => row.accounts.id === accountId)
    : rows;

  const results: AccountHealthRefreshResult[] = [];
  for (const row of targetRows) {
    results.push(await refreshRuntimeHealthForRow(row));
  }

  return {
    summary: summarizeAccountHealthRefresh(results),
    results,
  };
}

export async function refreshHealth(accountId?: number, wait?: boolean) {
  if (wait) {
    const result = await executeRefreshAccountRuntimeHealth(accountId);
    if (accountId && result.summary.total === 0) throw new ResourceIdentityError(404, '账号不存在');
    return result;
  }
  const taskTitle = accountId
    ? `刷新账号运行健康状态 #${accountId}`
    : "刷新全部账号运行健康状态";
  const dedupeKey = accountId
    ? `refresh-account-runtime-health-${accountId}`
    : "refresh-all-account-runtime-health";

  const { task, reused } = startBackgroundTask(
    {
      type: "status",
      title: taskTitle,
      dedupeKey,
      notifyOnFailure: true,
      successMessage: (currentTask) => {
        const summary = (
          currentTask.result as {
            summary?: ReturnType<typeof summarizeAccountHealthRefresh>;
          }
        )?.summary;
        if (!summary) return `${taskTitle}已完成`;
        return `${taskTitle}完成：健康 ${summary.healthy}，异常 ${summary.unhealthy}，禁用 ${summary.disabled}`;
      },
      failureMessage: (currentTask) =>
        `${taskTitle}失败：${currentTask.error || "未知错误"}`,
    },
    async () => executeRefreshAccountRuntimeHealth(accountId),
  );

  return { taskId: task.id, reused };
}

function discovery(result: ModelRefreshResult) {
  return {
    accountId: result.accountId, status: result.status, modelCount: result.modelCount,
    ...(result.status !== 'success' && { errorMessage: result.errorMessage }),
  };
}

function coverage(accountId: number, result?: ModelRefreshResult | null) {
  return result && { refresh: [{ ...discovery(result), accountId }], rebuild: null };
}

export async function refreshCoverage(id: number, revision: number) {
  const { success, result } = await refreshAccountIdentityCoverage(id, revision);
  return { success, result: discovery(result), ...(!success && { message: result.errorMessage }) };
}

export async function login(input: z.output<typeof accountLoginSchema>) {
  const result = await loginAndPersistAccount(input);
  if (!result.success || !result.account || !result.initialization) {
    const shieldBlocked = result.shieldBlocked === true;
    return { success: false as const, shieldBlocked, message: shieldBlocked
      ? '该站点开启了反爬验证，无法使用账号密码登录，请在目标站点创建 API Key 后导入' : '登录失败' };
  }
  return {
    success: true as const, accountId: result.account.id, identityRevision: result.account.identityRevision,
    reusedAccount: result.reusedAccount, tokenCount: result.tokenCount, initialization: result.initialization,
    coverageRefresh: coverage(result.account.id, result.modelRefreshResult) || undefined,
  };
}

export async function editAccount({ id, expectedIdentityRevision, ...body }: z.output<typeof accountEditSchema>) {
  const row = await db.select().from(schema.accounts).innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, id)).get();
  if (!row) throw new ResourceIdentityError(404, '连接不存在');
  const { accounts: account, sites: site } = row;
  if (expectedIdentityRevision !== account.identityRevision) throw new AccountUpdateConflictError('连接身份已变更');
  const { proxyUrl, displayName, note, refreshToken, tokenExpiresAt, ...updates } = body;
  const oauth = hasOauthProvider(account);
  if (oauth && ((proxyUrl !== undefined && body.status === undefined) || body.accessToken !== undefined || refreshToken !== undefined || tokenExpiresAt !== undefined || body.apiToken !== undefined)) {
    throw new ResourceIdentityError(400, '请使用授权连接操作');
  }
  const proxy = parseSiteProxyUrlInput(proxyUrl);
  if (!proxy.valid) throw new ResourceIdentityError(400, '代理地址无效');
  const authPatch = site.platform === 'sub2api' && (refreshToken !== undefined || tokenExpiresAt !== undefined);
  const stored = getSub2ApiAuthFromExtraConfig(account.extraConfig);
  const nextToken = refreshToken === undefined ? stored?.refreshToken : refreshToken;
  const expiry = tokenExpiresAt === undefined ? stored?.tokenExpiresAt : tokenExpiresAt;
  const extraConfig = mergeAccountExtraConfig(oauth && proxy.present ? mergeSavedOauthProxySettings(account.extraConfig, { proxyUrl: proxy.proxyUrl ?? undefined }) : account.extraConfig, {
    ...(proxy.present && { proxyUrl: proxy.proxyUrl ?? undefined }),
    ...(displayName !== undefined && { displayName }), ...(note !== undefined && { note }),
    ...(authPatch && { sub2apiAuth: nextToken ? { refreshToken: nextToken, ...(expiry && { tokenExpiresAt: expiry }) } : undefined }),
  });
  const managed = usesManagementKey(site.platform);
  if (managed) {
    updates.checkinEnabled = false;
    if (body.apiToken) {
      try { await verifyModelKey(site, body.apiToken, resolveProxyUrlFromExtraConfig(extraConfig)); }
      catch { throw new ResourceIdentityError(400, 'OpenRouter Key 验证失败'); }
    }
  }
  const apiKey = isApiKeyConnection(account);
  if (body.accessToken) {
    if (apiKey) throw new ResourceIdentityError(400, '请使用 API Key 字段更新模型 Key');
    // 编辑器的名称、开关、代理与新凭据必须一起验证并保存。单独绑定平台 ID 使用脚本会话操作。
    const { account: saved, convergence } = await updateAccountSessionCredentials(account, site, {
      accessToken: body.accessToken, updates: { ...updates, extraConfig },
      reactivate: account.status === 'expired' && body.status !== 'disabled',
      refreshToken: refreshToken ?? undefined, tokenExpiresAt: tokenExpiresAt ?? undefined,
    });
    invalidateSiteCaches();
    return { id, identityRevision: saved.identityRevision, coverageRefresh: coverage(id, convergence.modelRefreshResult) || undefined };
  }
  if (apiKey && body.apiToken && getAdapter(site.platform)?.describeApiKeyMisuse?.(body.apiToken)) {
    throw new ResourceIdentityError(422, '请使用 API Key');
  }
  const expired = account.status === 'expired' && updates.status !== 'disabled';
  const refreshModels = body.apiToken !== undefined || proxy.present || authPatch;
  const recovery = apiKey && expired && refreshModels;
  const { account: saved, convergence } = await applyAccountUpdateWorkflow({
    accountId: id, expectedIdentityRevision, expectedAccount: account, expectedSite: managed && body.apiToken ? site : undefined,
    updates: { ...updates, ...((proxy.present || authPatch || note !== undefined || displayName !== undefined) && { extraConfig }) },
    onStatusWrite: coordinateOauthImportStatus,
    preferredApiToken: !apiKey && body.apiToken !== undefined ? body.apiToken : null,
    preferredApiTokenChosenByUser: body.apiToken !== undefined,
    refreshModels, preserveExpiredStatus: expired, allowInactiveModelRefresh: recovery,
    reactivateAfterSuccessfulModelRefresh: recovery, continueOnError: true,
  });
  invalidateSiteCaches();
  return { id, identityRevision: saved.identityRevision, coverageRefresh: coverage(id, convergence.modelRefreshResult) || undefined };
}

export class BalanceReadError extends ResourceIdentityError {}

export async function readBalance(id: number) {
  const result = await refreshBalance(id).catch(error => {
    throw new BalanceReadError(422, balanceFailureMessage(error));
  });
  if (!result) throw new ResourceIdentityError(404, '连接不存在或当前平台不支持刷新余额');
  if (result.skipped && result.reason === 'identity_changed') throw new BalanceReadError(409, balanceSkipMessages[result.reason]);
  return {
    id, balanceUsd: result.balance ?? null, usedUsd: result.used ?? null, quotaUsd: result.quota ?? null,
    ...(result.skipped ? { skipped: true as const, reason: result.reason, message: balanceSkipMessages[result.reason] } : { skipped: false as const }),
  };
}

export async function batchAccounts({ ids, action }: z.output<typeof accountBatchSchema>) {
  const items: BatchOutcome[] = [];
  const deletedOwnerSourceIds = new Set<number>();
  for (const id of ids) {
    try {
      if (action === 'refreshBalance') {
        const result = await readBalance(id);
        items.push(result.skipped
          ? { id, write: 'failed', reason: result.message ?? '刷新余额失败', sync: 'notRequired' }
          : { id, write: 'updated', sync: 'notRequired' });
        continue;
      }
      const current = await db.select().from(schema.accounts).where(eq(schema.accounts.id, id)).get();
      if (!current) throw new ResourceIdentityError(404, '连接不存在');
      const result = await withAccountIdentityTransaction(id, current.identityRevision, async (tx, latest) => {
        if (action === 'delete') {
          if (hasOauthProvider(latest)) throw new ResourceIdentityError(409, '请从授权页面删除此连接');
          const sourceIds = await listOwnerSourceRouteIds({ accountId: id }, tx);
          await tx.delete(schema.accounts).where(eq(schema.accounts.id, id)).run();
          return { changed: true, sourceIds };
        }
        const status = action === 'enable' ? 'active' : 'disabled';
        coordinateOauthImportStatus(id, status);
        if (latest.status === 'expired' && status === 'active') throw new ResourceIdentityError(409, '凭据已失效，请先更新凭据');
        if (latest.status === status) return { changed: false };
        await tx.update(schema.accounts).set({ status }).where(eq(schema.accounts.id, id)).run();
        return { changed: true };
      });
      for (const sourceId of result.sourceIds ?? []) deletedOwnerSourceIds.add(sourceId);
      items.push({ id, write: result.changed ? 'updated' : 'unchanged', sync: 'notRequired' });
    } catch (error) {
      const reason = error instanceof ResourceIdentityError || error instanceof AccountUpdateConflictError
        ? error.message : '批量操作失败';
      items.push({ id, write: 'failed', reason, sync: 'notRequired' });
    }
  }
  // 上次启停可能已写入但重建失败，重试时状态未变的连接也要同步路由。
  const syncItems = action === 'refreshBalance' ? [] : items.filter(item => item.write !== 'failed');
  if (syncItems.length > 0) {
    if (syncItems.some(item => item.write === 'updated')) invalidateSiteCaches();
    const rebuilt = await rebuildRoutesBestEffort({ deletedOwnerSourceIds });
    for (const item of syncItems) {
      item.sync = rebuilt ? 'succeeded' : 'failed';
      if (!rebuilt) item.syncReason = '资源已保存，路由重建失败';
    }
  }
  return makeBatchResult(ids, items);
}

export async function readAccountModels(accountId: number) {
  const account = await db
    .select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId))
    .get();

  if (!account) {
    throw new ResourceIdentityError(404, '账号不存在');
  }

  const siteId = account.accounts.siteId;

  // Get available models for this account
  const modelRows: Pick<typeof schema.modelAvailability.$inferSelect, "modelName" | "available" | "latencyMs" | "isManual">[] = await db
    .select({
      modelName: schema.modelAvailability.modelName,
      available: schema.modelAvailability.available,
      latencyMs: schema.modelAvailability.latencyMs,
      isManual: schema.modelAvailability.isManual,
    })
    .from(schema.modelAvailability)
    .where(eq(schema.modelAvailability.accountId, accountId))
    .all();

  // Get disabled models for this site
  const disabledRows: { modelName: string }[] = await db
    .select({
      modelName: schema.siteDisabledModels.modelName,
    })
    .from(schema.siteDisabledModels)
    .where(eq(schema.siteDisabledModels.siteId, siteId))
    .all();

  const disabledSet = new Set(disabledRows.map((r) => r.modelName));

  const models = modelRows
    .filter((r) => r.available)
    .map((r) => ({
      name: r.modelName,
      latencyMs: r.latencyMs,
      disabled: disabledSet.has(r.modelName),
      isManual: !!r.isManual,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  return {
    siteId,
    siteName: account.sites.name,
    models,
    totalCount: models.length,
    disabledCount: models.filter((m) => m.disabled).length,
  };
}
