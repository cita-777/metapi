import { resolveApiKeyBalanceSource } from './platforms/base.js';
import { modelKeyRebuildWarning, usesManagementKey } from '../../shared/siteConnectionModes.js';
import { withUnchangedSite } from './siteWriteScope.js';
import { savePastedModelKey } from './accountTokenService.js';
import {
  assertModelKeyCreationAllowed, createManagedModelKey, requireModelKeyCreationOptions,
  withModelKeyCreationLock, type ModelKeyCreationOptions,
} from './managedModelKeyService.js';
import { withTimeout } from '../shared/async.js';
import { isMaskedTokenValue } from '../shared/maskedToken.js';
import { ACCOUNT_VERIFY_TIMEOUT_MS, buildAccountVerifyTimeoutMessage, prepareAccountTokenVerification, verifyTypedKey } from './accountTokenVerification.js';
import { getNextAccountSortOrder } from './accountSortOrder.js';
import { and, eq } from 'drizzle-orm';
import type { AccountInitialization } from '../../shared/adminAccountSchemas.js';
import { db, schema } from '../db/index.js';
import { insertAndGetById } from '../db/insertHelpers.js';
import { startBackgroundTask } from './backgroundTaskService.js';
import { getAdapter } from './platforms/index.js';
import {
  resolveVerifiedPlatformUserId,
  mergeAccountExtraConfig,
  type AccountCredentialMode,
} from './accountExtraConfig.js';
import { API_KEY_REJECTED_MESSAGE, isApiKeyRejected } from './apiKeyRejection.js';
import { runWithSiteApiEndpointPool } from './siteApiEndpointService.js';
import { type AccountCreatePayload } from '../contracts/accountsRoutePayloads.js';
import { accountInitializationResult } from './accountInitializationService.js';
import { convergeAccountMutation } from './accountMutationWorkflow.js';
import { projectCoverageRefresh } from './managementResourceProjection.js';
import { parseSiteProxyUrlInput, withAccountProxyOverride } from './siteProxy.js';

type AccountInitializationParams = {
  accountId: number;
  expectedIdentityRevision: number;
  site: typeof schema.sites.$inferSelect;
  adapter: NonNullable<ReturnType<typeof getAdapter>>;
  tokenType: 'session' | 'apikey' | 'unknown';
  accessToken: string;
  apiToken: string;
  platformUserId?: number;
  skipModelFetch?: boolean;
};

export type CreateManualAccountParams = {
  body: AccountCreatePayload;
  site: typeof schema.sites.$inferSelect;
  adapter: NonNullable<ReturnType<typeof getAdapter>>;
  credentialMode: AccountCredentialMode;
  rawAccessToken: string;
  expectedPlatformUserId?: number;
  usernameOverride?: string;
};

export type CreateManualAccountResult = {
  account: typeof schema.accounts.$inferSelect;
  tokenType: 'session' | 'apikey' | 'unknown';
  modelCount: number;
  apiTokenFound: boolean;
  usernameDetected: boolean;
  initialization: AccountInitialization;
  queued: boolean;
  jobId?: string;
  message?: string;
};

export async function getModelsWithSiteApiEndpointPool(
  site: typeof schema.sites.$inferSelect,
  adapter: NonNullable<ReturnType<typeof getAdapter>>,
  accessToken: string,
  platformUserId?: number,
  onEndpoint?: (baseUrl: string) => void,
): Promise<string[]> {
  const timeoutMessage = buildAccountVerifyTimeoutMessage();
  const deadline = Date.now() + ACCOUNT_VERIFY_TIMEOUT_MS;
  return runWithSiteApiEndpointPool(site, (target) => {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(timeoutMessage);
    }
    onEndpoint?.(target.baseUrl);
    return withTimeout(
      () => adapter.getModels(target.baseUrl, accessToken, platformUserId, undefined, site),
      remainingMs,
      timeoutMessage,
    );
  });
}

async function initializeAccountInBackground({
  accountId,
  expectedIdentityRevision,
  site,
  adapter,
  tokenType,
  accessToken,
  apiToken,
  platformUserId,
  skipModelFetch,
}: AccountInitializationParams) {
  const summary = {
    accountId,
    syncedTokenCount: 0,
    refreshedBalance: false,
    refreshedModels: false,
    rebuiltRoutes: false,
  };

  let fetchedUpstreamTokens: Array<{ name?: string | null; key?: string | null; enabled?: boolean | null; tokenGroup?: string | null }> = [];
  let tokenSyncFailed = false;
  const managed = usesManagementKey(site.platform);
  if (!managed && tokenType === 'session' && accessToken) {
    try {
      fetchedUpstreamTokens = await adapter.getApiTokens(site.url, accessToken, platformUserId);
      summary.syncedTokenCount = fetchedUpstreamTokens.length;
    } catch (error) {
      tokenSyncFailed = true;
      console.warn(`[AccountInit] 账号 #${accountId} 的令牌列表读取失败`, error instanceof Error ? error.name : typeof error);
    }
  }

  const refreshRequested = skipModelFetch !== true;
  const balance = tokenType === 'session' || resolveApiKeyBalanceSource(adapter, site.url) !== null;
  const convergence = await convergeAccountMutation({
    accountId,
    expectedIdentityRevision,
    preferredApiToken: !managed && tokenType === 'session' ? apiToken : null,
    defaultTokenSource: 'manual',
    ensurePreferredTokenBeforeSync: tokenType === 'session',
    upstreamTokens: fetchedUpstreamTokens,
    initializing: true,
    refreshBalance: balance,
    refreshModels: refreshRequested,
    rebuildRoutes: refreshRequested,
    continueOnError: true,
  });
  summary.refreshedBalance = convergence.refreshedBalance;
  summary.refreshedModels = convergence.refreshedModels;
  summary.rebuiltRoutes = convergence.rebuiltRoutes;

  const rebuild = refreshRequested && !convergence.rebuiltRoutes
    ? { success: false as const, error: managed && tokenType === 'session' && apiToken ? modelKeyRebuildWarning : '重建路由失败' }
    : null;
  const initialization = accountInitializationResult(convergence, {
    balance, models: refreshRequested,
    tokenSyncFailed: tokenSyncFailed || convergence.defaultTokenSaveFailed
      || (fetchedUpstreamTokens.length > 0 && !convergence.tokenSync),
  });
  return {
    ...summary, initialization,
    ...(convergence.defaultTokenSaveFailed && { defaultTokenSaveFailed: true }),
    ...projectCoverageRefresh(convergence.modelRefreshResult, rebuild, convergence.balanceWarning),
  };
}

function buildQueuedAccountInitializationMessage(
  tokenType: 'session' | 'apikey' | 'unknown',
  skipModelFetch?: boolean,
) {
  if (tokenType === 'session' && skipModelFetch === true) {
    return '账号已添加，后台正在同步令牌和余额信息。';
  }
  if (tokenType === 'session') {
    return '账号已添加，后台正在同步令牌、余额和模型信息。';
  }
  if (skipModelFetch === true) {
    return '已添加为 API Key 账号（可用于代理转发）。';
  }
  return '已添加为 API Key 账号，后台正在同步模型和路由信息。';
}

export async function createManualAccount(input: CreateManualAccountParams): Promise<CreateManualAccountResult> {
  const parsedProxy = parseSiteProxyUrlInput(input.body.proxyUrl);
  if (!parsedProxy.valid) throw new Error('代理地址无效');
  const run = (creation?: ModelKeyCreationOptions) => withAccountProxyOverride(
    parsedProxy.proxyUrl, () => createManualAccountWithProxy(input, parsedProxy.proxyUrl, creation),
  );
  const { body } = input;
  if (!usesManagementKey(input.site.platform) || body.autoCreateModelKey !== true) return run();
  // 新连接在进入创建服务前就会请求上游验证管理 Key。
  const creation = requireModelKeyCreationOptions(body, 'account');
  assertModelKeyCreationAllowed(input.site);
  return withModelKeyCreationLock(input.rawAccessToken, () => run(creation));
}

async function createManualAccountWithProxy({
  body,
  site,
  adapter,
  credentialMode,
  rawAccessToken,
  usernameOverride,
  expectedPlatformUserId,
}: CreateManualAccountParams, proxyUrl: string | null, creation?: ModelKeyCreationOptions): Promise<CreateManualAccountResult> {
  let username = typeof usernameOverride === 'string'
    ? usernameOverride.trim()
    : (body.username || '').trim();
  let accessToken = rawAccessToken;
  let apiToken = (body.apiToken || '').trim();
  let tokenType: 'session' | 'apikey' | 'unknown' = 'unknown';
  let verifiedModels: string[] = [];
  let verifiedPlatformUserId: number | undefined;

  const managed = usesManagementKey(site.platform);
  let managementPrincipal: string | undefined;
  if (managed) {
    const result = await verifyTypedKey(site, adapter, rawAccessToken, credentialMode);
    tokenType = result.tokenType;
    managementPrincipal = result.managementPrincipal;
    if (tokenType === 'apikey') {
      if (creation) throw new Error('新建模型 Key 需要管理 Key');
      accessToken = '';
      apiToken = rawAccessToken;
    } else if (apiToken) {
      if (creation) throw new Error('请在新建和粘贴模型 Key 中选择一种');
      await verifyTypedKey(site, adapter, apiToken, 'apikey');
    }
  } else if (credentialMode === 'apikey') {
    const misuse = adapter.describeApiKeyMisuse?.(rawAccessToken);
    if (misuse) throw new Error(misuse);
    if (body.skipModelFetch === true) {
      tokenType = 'apikey';
      accessToken = '';
      if (!apiToken) apiToken = rawAccessToken;
    } else {
      const models = await getModelsWithSiteApiEndpointPool(
        site,
        adapter,
        rawAccessToken,
        body.platformUserId,
      );
      verifiedModels = models.filter((item) => typeof item === 'string' && item.trim().length > 0);
      if (verifiedModels.length === 0) {
        const error = new Error(await isApiKeyRejected(site, rawAccessToken)
          ? API_KEY_REJECTED_MESSAGE
          : 'API Key 验证失败：未获取到可用模型');
        (error as Error & { requiresVerification?: boolean }).requiresVerification = true;
        throw error;
      }

      tokenType = 'apikey';
      accessToken = '';
      if (!apiToken) apiToken = rawAccessToken;
    }
  } else {
    const verifyResult = await prepareAccountTokenVerification(site, adapter, rawAccessToken, body.platformUserId, expectedPlatformUserId).verify();
    tokenType = verifyResult.tokenType;
    verifiedPlatformUserId = verifyResult.platformUserId;
    if (tokenType === 'unknown') {
      const error = new Error('Token 验证失败，请先点击“验证 Token”，验证成功后再绑定账号');
      (error as Error & { requiresVerification?: boolean }).requiresVerification = true;
      throw error;
    }

    if (credentialMode === 'session' && tokenType !== 'session') {
      throw new Error('当前凭证是 API Key，请切换到 API Key 模式，或改用 Session Token');
    }

    if (tokenType === 'session') {
      if (!username && verifyResult.userInfo?.username) username = String(verifyResult.userInfo.username).trim();
      if (!apiToken && verifyResult.apiToken) apiToken = verifyResult.apiToken.trim();
    } else if (tokenType === 'apikey') {
      accessToken = '';
      if (!apiToken) apiToken = rawAccessToken;
      verifiedModels = Array.isArray(verifyResult.models)
        ? verifyResult.models.filter((item: unknown) => typeof item === 'string' && item.trim().length > 0)
        : [];
    }
  }

  const resolvedPlatformUserId = managed ? undefined : resolveVerifiedPlatformUserId(verifiedPlatformUserId, body.platformUserId, username);
  const resolvedCredentialMode: AccountCredentialMode = tokenType === 'apikey' ? 'apikey' : 'session';
  const extraConfigPatch: Record<string, unknown> = { credentialMode: resolvedCredentialMode, proxyUrl: proxyUrl ?? undefined };
  if (managementPrincipal) extraConfigPatch.managementPrincipal = managementPrincipal;
  if (resolvedPlatformUserId) {
    extraConfigPatch.platformUserId = resolvedPlatformUserId;
  }
  if (site.platform.toLowerCase() === 'sub2api') {
    const managedRefreshToken = typeof body.refreshToken === 'string' ? body.refreshToken.trim() : '';
    const managedTokenExpiresAt = typeof body.tokenExpiresAt === 'number'
      ? Math.trunc(body.tokenExpiresAt)
      : (typeof body.tokenExpiresAt === 'string' ? Number.parseInt(body.tokenExpiresAt.trim(), 10) : undefined);
    if (managedRefreshToken) {
      extraConfigPatch.sub2apiAuth = managedTokenExpiresAt && Number.isFinite(managedTokenExpiresAt) && managedTokenExpiresAt > 0
        ? { refreshToken: managedRefreshToken, tokenExpiresAt: managedTokenExpiresAt }
        : { refreshToken: managedRefreshToken };
    }
  }
  const extraConfig = mergeAccountExtraConfig(undefined, { ...extraConfigPatch, displayName: body.displayName, note: body.note });

  const sortOrder = body.sortOrder ?? await getNextAccountSortOrder();
  // 初始化仍需知道默认令牌保存失败。账号字段只放可用值，否则后续模型发现不会再尝试读取完整 Key。
  const maskedDefault = !managed && tokenType === 'session' && isMaskedTokenValue(apiToken);
  const insertAccount = (txDb: typeof db) => insertAndGetById<typeof schema.accounts.$inferSelect>({
    txDb,
    table: schema.accounts,
    idColumn: schema.accounts.id,
    values: {
      siteId: body.siteId,
      status: body.status ?? 'active',
      username: username || undefined,
      accessToken,
      apiToken: maskedDefault ? undefined : apiToken || undefined,
      checkinEnabled: !managed && tokenType === 'session' ? (body.checkinEnabled ?? true) : false,
      extraConfig,
      isPinned: body.isPinned ?? false,
      sortOrder,
      unitCost: body.unitCost,
    },
    insertErrorMessage: '创建账号失败',
    loadErrorMessage: '创建账号失败',
  });

  const created = creation && tokenType === 'session'
    ? await createManagedModelKey({ site, adapter, managementKey: accessToken, insertAccount, ...creation })
    : undefined;
  const result = created?.account ?? await withUnchangedSite(site, async (tx) => {
    const owner = await insertAccount(tx);
    if (managed && tokenType === 'session' && apiToken) await savePastedModelKey(tx, owner, apiToken);
    return owner;
  });
  if (created) apiToken = created.token.token;
  const shouldQueueInitialization = tokenType === 'session' || body.skipModelFetch !== true || resolveApiKeyBalanceSource(adapter, site.url) !== null;
  let initialization: AccountInitialization = { status: 'skipped' };
  let queuedMessage: string | undefined;
  if (shouldQueueInitialization) {
    const taskTitle = `初始化连接 #${result.id}`;
    try {
      const { task, reused } = startBackgroundTask(
        {
          type: 'account-init',
          title: taskTitle,
          dedupeKey: `account-init-${result.id}`,
          notifyOnFailure: true,
          successMessage: () => `${taskTitle}已完成`,
          warningMessage: ({ result }) => {
            const receipt = result as Awaited<ReturnType<typeof initializeAccountInBackground>>;
            return [
              receipt.defaultTokenSaveFailed && '连接已保存，但默认令牌未保存，无需重新添加连接。若上游始终只返回打码的 Key，单靠刷新无法补全。请在「账号令牌」中找到原连接，点「补全令牌」。没有对应记录时点「创建令牌」，选择原连接和「填写已有令牌」。填入完整 Key，按需设为默认并保存，再重新读取模型',
              receipt.coverageRefresh?.balance?.error,
            ].filter(Boolean).join('\n');
          },
          failureMessage: (currentTask) => `${taskTitle}失败：${currentTask.error || '未知错误'}`,
        },
        async () => withAccountProxyOverride(proxyUrl, () => initializeAccountInBackground({
          accountId: result.id,
          expectedIdentityRevision: result.identityRevision,
          site,
          adapter,
          tokenType,
          accessToken,
          apiToken,
          platformUserId: resolvedPlatformUserId,
          skipModelFetch: body.skipModelFetch || (managed && !apiToken),
        })),
      );
      initialization = { status: 'queued', taskId: task.id, reused: reused === true };
      queuedMessage = managed
        ? apiToken ? '连接已保存，正在刷新余额和模型' : '还没有可用于转发的模型 Key，请到令牌页新建或粘贴'
        : buildQueuedAccountInitializationMessage(tokenType, body.skipModelFetch);
    } catch {
      // 账号事务已经提交，队列异常不能引导调用方再次创建账号或上游 Key。
      initialization = { status: 'failed', failedSteps: ['schedule'] };
      queuedMessage = '连接已保存，但未能启动初始化，请单独刷新';
    }
  }

  const account: typeof schema.accounts.$inferSelect | undefined = await db.select().from(schema.accounts).where(and(eq(schema.accounts.id, result.id), eq(schema.accounts.identityRevision, result.identityRevision))).get();
  if (!account) {
    throw new Error(created ? 'OpenRouter 已创建模型 Key「metapi」，连接身份随后已变化，请先核对' : '创建账号失败');
  }
  return {
    account,
    initialization,
    tokenType,
    modelCount: verifiedModels.length,
    apiTokenFound: !!apiToken && !maskedDefault,
    usernameDetected: !!(!body.username && username),
    queued: initialization.status === 'queued',
    jobId: initialization.status === 'queued' ? initialization.taskId : undefined,
    message: queuedMessage,
  };
}
