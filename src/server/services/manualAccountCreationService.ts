import { withTimeout } from '../shared/async.js';
import { getNextAccountSortOrder } from './accountSortOrder.js';
import { and, eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { insertAndGetById } from '../db/insertHelpers.js';
import { startBackgroundTask } from './backgroundTaskService.js';
import { isAnyRouterPanelCredential } from './platforms/anyrouter.js';
import { getAdapter } from './platforms/index.js';
import {
  resolveVerifiedPlatformUserId,
  mergeAccountExtraConfig,
  type AccountCredentialMode,
} from './accountExtraConfig.js';
import { API_KEY_REJECTED_MESSAGE, isApiKeyRejected } from './apiKeyRejection.js';
import { runWithSiteApiEndpointPool } from './siteApiEndpointService.js';
import { type AccountCreatePayload } from '../contracts/accountsRoutePayloads.js';
import { convergeAccountMutation } from './accountMutationWorkflow.js';
import { projectCoverageRefresh } from './managementResourceProjection.js';
import { parseSiteProxyUrlInput, withAccountProxyOverride } from './siteProxy.js';

export const ACCOUNT_VERIFY_TIMEOUT_MS = 10_000;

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
  usernameOverride?: string;
};

export type CreateManualAccountResult = {
  account: typeof schema.accounts.$inferSelect;
  tokenType: 'session' | 'apikey' | 'unknown';
  modelCount: number;
  apiTokenFound: boolean;
  usernameDetected: boolean;
  queued: boolean;
  jobId?: string;
  message?: string;
};

export function accountVerificationPolicy(platform: string, url: string, token: string) {
  const personal = isAnyRouterPanelCredential(platform, url, token);
  return { skipPreflight: personal, timeoutMs: personal ? 25_000 : ACCOUNT_VERIFY_TIMEOUT_MS };
}

export function buildAccountVerifyTimeoutMessage(timeoutMs = ACCOUNT_VERIFY_TIMEOUT_MS): string {
  return `Token verification timed out (${Math.max(1, Math.round(timeoutMs / 1000))}s)`;
}

export async function getModelsWithSiteApiEndpointPool(
  site: typeof schema.sites.$inferSelect,
  adapter: NonNullable<ReturnType<typeof getAdapter>>,
  accessToken: string,
  platformUserId?: number,
): Promise<string[]> {
  if (isAnyRouterPanelCredential(adapter.platformName, site.url, accessToken)) {
    throw new Error('请使用会话模式添加 AnyRouter 个人访问令牌');
  }
  const timeoutMessage = buildAccountVerifyTimeoutMessage();
  const deadline = Date.now() + ACCOUNT_VERIFY_TIMEOUT_MS;
  return runWithSiteApiEndpointPool(site, (target) => {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(timeoutMessage);
    }
    return withTimeout(
      () => adapter.getModels(target.baseUrl, accessToken, platformUserId),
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
  if (tokenType === 'session' && accessToken) {
    try {
      fetchedUpstreamTokens = await adapter.getApiTokens(site.url, accessToken, platformUserId);
      summary.syncedTokenCount = fetchedUpstreamTokens.length;
    } catch (error) {
      console.warn(`[AccountInit] 账号 #${accountId} 的令牌列表读取失败`, error instanceof Error ? error.name : typeof error);
    }
  }

  const convergence = await convergeAccountMutation({
    accountId,
    expectedIdentityRevision,
    preferredApiToken: tokenType === 'session' ? apiToken : null,
    defaultTokenSource: 'manual',
    ensurePreferredTokenBeforeSync: tokenType === 'session',
    upstreamTokens: fetchedUpstreamTokens,
    refreshBalance: tokenType === 'session',
    refreshModels: skipModelFetch !== true,
    rebuildRoutes: skipModelFetch !== true,
    continueOnError: true,
  });
  summary.refreshedBalance = convergence.refreshedBalance;
  summary.refreshedModels = convergence.refreshedModels;
  summary.rebuiltRoutes = convergence.rebuiltRoutes;

  return { ...summary, ...projectCoverageRefresh(convergence.modelRefreshResult) };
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
  if (!parsedProxy.valid) throw new Error('Invalid proxyUrl');
  return withAccountProxyOverride(parsedProxy.proxyUrl, () => createManualAccountWithProxy(input, parsedProxy.proxyUrl));
}

async function createManualAccountWithProxy({
  body,
  site,
  adapter,
  credentialMode,
  rawAccessToken,
  usernameOverride,
}: CreateManualAccountParams, proxyUrl: string | null): Promise<CreateManualAccountResult> {
  let username = typeof usernameOverride === 'string'
    ? usernameOverride.trim()
    : (body.username || '').trim();
  let accessToken = rawAccessToken;
  let apiToken = (body.apiToken || '').trim();
  let tokenType: 'session' | 'apikey' | 'unknown' = 'unknown';
  let verifiedModels: string[] = [];
  let verifiedPlatformUserId: number | undefined;

  const personal = isAnyRouterPanelCredential(adapter.platformName, site.url, rawAccessToken);
  if ((personal && credentialMode === 'apikey') || isAnyRouterPanelCredential(adapter.platformName, site.url, apiToken)) {
    throw new Error('AnyRouter 个人访问令牌不能作为模型 API Key');
  }

  if (credentialMode === 'apikey') {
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
    const { timeoutMs } = accountVerificationPolicy(adapter.platformName, site.url, rawAccessToken);
    const verifyResult = await withTimeout(
      () => adapter.verifyToken(site.url, rawAccessToken, body.platformUserId),
      timeoutMs,
      buildAccountVerifyTimeoutMessage(timeoutMs),
    );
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

  const resolvedPlatformUserId = resolveVerifiedPlatformUserId(verifiedPlatformUserId, body.platformUserId, username);
  const resolvedCredentialMode: AccountCredentialMode = tokenType === 'apikey' ? 'apikey' : 'session';
  const extraConfigPatch: Record<string, unknown> = { credentialMode: resolvedCredentialMode, proxyUrl: proxyUrl ?? undefined };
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

  const result = await insertAndGetById<typeof schema.accounts.$inferSelect>({
    table: schema.accounts,
    idColumn: schema.accounts.id,
    values: {
      siteId: body.siteId,
      status: body.status ?? 'active',
      username: username || undefined,
      accessToken,
      apiToken: apiToken || undefined,
      checkinEnabled: tokenType === 'session' ? (body.checkinEnabled ?? true) : false,
      extraConfig,
      isPinned: body.isPinned ?? false,
      sortOrder: body.sortOrder ?? await getNextAccountSortOrder(),
      unitCost: body.unitCost,
    },
    insertErrorMessage: '创建账号失败',
    loadErrorMessage: '创建账号失败',
  });

  const skipModelFetch = body.skipModelFetch === true || (personal && !apiToken);
  const shouldQueueInitialization = tokenType === 'session' || body.skipModelFetch !== true;
  let queuedTaskId: string | undefined;
  let queuedMessage: string | undefined;
  if (shouldQueueInitialization) {
    const taskTitle = `初始化连接 #${result.id}`;
    const { task } = startBackgroundTask(
      {
        type: 'account-init',
        title: taskTitle,
        dedupeKey: `account-init-${result.id}`,
        notifyOnFailure: true,
        successMessage: () => `${taskTitle}已完成`,
        failureMessage: (currentTask) => `${taskTitle}失败：${currentTask.error || 'unknown error'}`,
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
        skipModelFetch,
      })),
    );
    queuedTaskId = task.id;
    queuedMessage = buildQueuedAccountInitializationMessage(tokenType, skipModelFetch);
  }

  const account: typeof schema.accounts.$inferSelect | undefined = await db.select().from(schema.accounts).where(and(eq(schema.accounts.id, result.id), eq(schema.accounts.identityRevision, result.identityRevision))).get();
  if (!account) {
    throw new Error('创建账号失败');
  }

  return {
    account,
    tokenType,
    modelCount: verifiedModels.length,
    apiTokenFound: !!apiToken,
    usernameDetected: !!(!body.username && username),
    queued: !!queuedTaskId,
    jobId: queuedTaskId,
    message: queuedMessage,
  };
}
