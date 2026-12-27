import { usesManagementKey } from '../../../shared/siteConnectionModes.js';
import { parseBatchIds } from "../../shared/numbers.js";
import { withTimeout } from "../../shared/async.js";
import { isNonEmptyString, parseQueryFlag } from "../../shared/values.js";
import { parseAccountIdentityChange, parseIdentityCoverageRefresh } from '../../contracts/resourceIdentityPayloads.js';
import { changeAccountIdentity, refreshAccountIdentityCoverage, ResourceIdentityError } from '../../services/accountIdentityService.js';
import { projectCoverageRefresh, projectManagementAccount } from '../../services/managementResourceProjection.js';
import { FastifyInstance } from "fastify";
import { db, schema, runtimeDbDialect } from "../../db/index.js";
import { and, eq } from "drizzle-orm";
import { refreshBalance } from "../../services/balanceService.js";
import { balanceFailureMessage, balanceSkipMessages, type BalanceSkipReason } from "../../services/failureReasonService.js";
import { getAdapter } from "../../services/platforms/index.js";
import {
  rebuildRoutesBestEffort,
} from "../../services/accountMutationWorkflow.js";
import {
  getCredentialModeFromExtraConfig,
  getSub2ApiAuthFromExtraConfig,
  hasOauthProvider,
  mergeAccountExtraConfig,
  normalizeCredentialMode as normalizeCredentialModeInput,
  type AccountCredentialMode,
  resolveProxyUrlFromExtraConfig,
} from "../../services/accountExtraConfig.js";
import { AccountLoginError, loginAndPersistAccount } from "../../services/accountLoginWorkflow.js";
import { AccountUpdateConflictError, applyAccountUpdateWorkflow } from "../../services/accountUpdateWorkflow.js";
import { updateAccountSessionCredentials } from "../../services/accountCredentialUpdateService.js";
import { startBackgroundTask } from "../../services/backgroundTaskService.js";
import {
  buildRuntimeHealthForAccount,
  recordHealthRefreshFailure,
  setAccountRuntimeHealth,
  type RuntimeHealthState,
} from "../../services/accountHealthService.js";
import { appendSessionTokenRebindHint } from "../../services/alertRules.js";
import {
  parseSiteProxyUrlInput,
  withAccountProxyOverride,
  withSiteRecordProxyRequestInit,
} from "../../services/siteProxy.js";
import { createRateLimitGuard } from "../../middleware/requestRateLimit.js";
import {
  getAccountsSnapshot,
  buildCapabilitiesForAccount,
  resolveStoredCredentialMode,
} from "../../services/accountsOverviewService.js";
import {
  type AccountCreatePayload,
  parseAccountBatchPayload,
  parseAccountCreatePayload,
  parseAccountHealthRefreshPayload,
  parseAccountListQuery,
  parseAccountLoginPayload,
  parseAccountManualModelsPayload,
  parseAccountRebindSessionPayload,
  parseAccountUpdatePayload,
  parseAccountVerifyTokenPayload,
} from "../../contracts/accountsRoutePayloads.js";
import {
  requireSiteApiBaseUrl,
} from "../../services/siteApiEndpointService.js";
import {
  diagnoseAccountVerificationFailure,
  type AccountVerificationFailureReason,
} from "../../services/accountVerificationDiagnostics.js";
import {
  buildBatchApiKeyConnectionName,
  parseBatchApiKeys,
} from "../../services/shared/apiKeyBatchCore.js";
import { prepareAccountTokenVerification, verifyModelKey, verifyTypedKey } from "../../services/accountTokenVerification.js";
import {
  createManualAccount,
  getModelsWithSiteApiEndpointPool,
} from "../../services/manualAccountCreationService.js";
import { API_KEY_REJECTED_MESSAGE, isApiKeyRejected } from "../../services/apiKeyRejection.js";
import {
  AccountManualModelServiceError,
  removeManualModelsFromAccount,
} from "../../services/accountManualModelService.js";

type AccountWithSiteRow = {
  accounts: typeof schema.accounts.$inferSelect;
  sites: typeof schema.sites.$inferSelect;
};

function managementAccountMutationResult(account: typeof schema.accounts.$inferSelect | undefined): { success: true; id: number; identityRevision: number } {
  if (!account) throw new AccountUpdateConflictError('连接已变更或删除，请重新读取');
  return { success: true, id: account.id, identityRevision: account.identityRevision };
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

const limitAccountLogin = createRateLimitGuard({
  bucket: "accounts-login",
  max: 5,
  windowMs: 60_000,
});

const limitAccountVerifyToken = createRateLimitGuard({
  bucket: "accounts-verify-token",
  max: 5,
  windowMs: 60_000,
});

function resolveRequestedCredentialMode(input: unknown): AccountCredentialMode {
  return normalizeCredentialModeInput(input) || "auto";
}

function normalizePinnedFlag(input: unknown): boolean | null {
  if (input === undefined || input === null) return null;
  if (typeof input === "boolean") return input;
  if (typeof input === "number") return input !== 0;
  if (typeof input === "string") {
    const normalized = input.trim().toLowerCase();
    if (normalized === "true" || normalized === "1") return true;
    if (normalized === "false" || normalized === "0") return false;
  }
  return null;
}

function resolveRequestedCreateTokens(
  body: AccountCreatePayload,
  credentialMode: AccountCredentialMode,
): string[] {
  if (credentialMode !== "apikey") {
    const single = String(body.accessToken || "").trim();
    return single ? [single] : [];
  }

  const batchTokens = parseBatchApiKeys(body.accessTokens);
  if (batchTokens.length > 0) return batchTokens;
  return parseBatchApiKeys(body.accessToken);
}

function normalizeSortOrder(input: unknown): number | null {
  if (input === undefined || input === null || input === "") return null;
  const parsed = Number.parseInt(String(input), 10);
  if (!Number.isFinite(parsed)) return null;
  return Math.max(0, parsed);
}

function normalizeManagedRefreshToken(input: unknown): string | undefined {
  if (typeof input !== "string") return undefined;
  const trimmed = input.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function normalizeManagedTokenExpiresAt(input: unknown): number | undefined {
  if (typeof input === "number" && Number.isFinite(input) && input > 0)
    return Math.trunc(input);
  if (typeof input === "string") {
    const parsed = Number.parseInt(input.trim(), 10);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return undefined;
}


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

function isVerificationTimeoutError(error: unknown): boolean {
  const name =
    typeof error === "object" && error && "name" in error
      ? String((error as { name?: unknown }).name || "")
      : "";
  const message =
    typeof error === "object" && error && "message" in error
      ? String((error as { message?: unknown }).message || "")
      : String(error || "");
  const lowered = `${name} ${message}`.toLowerCase();
  return (
    lowered.includes("timeout") ||
    lowered.includes("timed out") ||
    lowered.includes("abort") ||
    lowered.includes("超时")
  );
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
  const rows = await db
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

export async function accountsRoutes(app: FastifyInstance) {
  app.post<{ Params: { id: string }; Body: unknown }>('/api/accounts/:id/coverage', async (request, reply) => {
    const accountId = Number(request.params.id);
    const parsed = parseIdentityCoverageRefresh(request.body);
    if (!Number.isSafeInteger(accountId) || accountId <= 0 || !parsed.success) return reply.code(400).send({ message: '模型刷新参数无效' });
    try {
      return await refreshAccountIdentityCoverage(accountId, parsed.data.expectedRevision);
    } catch (error) {
      if (error instanceof ResourceIdentityError) return reply.code(error.statusCode).send({ message: error.message });
      throw error;
    }
  });
  app.post<{ Params: { id: string }; Body: unknown }>("/api/accounts/:id/identity-change", async (request, reply) => {
    const accountId = Number(request.params.id);
    const parsed = parseAccountIdentityChange(request.body);
    if (!Number.isSafeInteger(accountId) || accountId <= 0 || !parsed.success) return reply.code(400).send({ message: '身份变更参数无效' });
    try {
      return await changeAccountIdentity(accountId, parsed.data);
    } catch (error) {
      if (error instanceof ResourceIdentityError || error instanceof AccountUpdateConflictError) {
        return reply.code(error.statusCode).send({ message: error.message });
      }
      throw error;
    }
  });
  app.get(
    "/api/accounts",
    async (request, reply) => {
      const query = parseAccountListQuery(request.query);
      if (!query.success) return reply.code(400).send({ message: query.error });

      const { includeOauth, refresh, view } = query.data;
      const snapshot = await getAccountsSnapshot({
        forceRefresh: view === "management" || parseQueryFlag(refresh),
      });
      const accounts = includeOauth === false
        ? snapshot.payload.accounts.filter((account) => !hasOauthProvider(account))
        : snapshot.payload.accounts;
      reply.header("x-accounts-snapshot-cache", snapshot.cacheStatus);
      if (view === "management") {
        reply.header("Cache-Control", "no-store");
        return { generatedAt: snapshot.generatedAt, accounts: accounts.map(projectManagementAccount) };
      }
      return {
        generatedAt: snapshot.generatedAt,
        accounts,
        sites: snapshot.payload.sites,
      };
    },
  );

  // Login to a site and auto-create account
  app.post<{ Body: unknown; Querystring: { view?: string } }>(
    "/api/accounts/login",
    { preHandler: [limitAccountLogin] },
    async (request, reply) => {
      const parsedBody = parseAccountLoginPayload(request.body);
      if (!parsedBody.success) {
        return reply
          .code(400)
          .send({ success: false, message: parsedBody.error });
      }

      try {
        const { modelRefreshResult, ...result } = await loginAndPersistAccount(parsedBody.data);
        if (request.query.view === 'management' && result.success) {
          const saved = managementAccountMutationResult(result.account);
          return { success: true, account: { id: saved.id, identityRevision: saved.identityRevision }, tokenCount: result.tokenCount, reusedAccount: result.reusedAccount, ...projectCoverageRefresh(modelRefreshResult) };
        }
        return result;
      } catch (error) {
        if (error instanceof AccountLoginError || error instanceof AccountUpdateConflictError) {
          return reply.code(error.statusCode).send({ success: false, message: error.message });
        }
        throw error;
      }
    },
  );

  // Verify credentials against a site.
  app.post<{ Body: unknown }>(
    "/api/accounts/verify-token",
    { preHandler: [limitAccountVerifyToken] },
    async (request, reply) => {
      const parsedBody = parseAccountVerifyTokenPayload(request.body);
      if (!parsedBody.success) {
        return reply
          .code(400)
          .send({ success: false, message: parsedBody.error });
      }

      const { siteId, platformUserId } = parsedBody.data;
      const parsedProxy = parseSiteProxyUrlInput(parsedBody.data.proxyUrl);
      if (!parsedProxy.valid) return reply.code(400).send({ success: false, message: "代理地址无效" });
      const accessToken = (parsedBody.data.accessToken || "").trim();
      const credentialMode = resolveRequestedCredentialMode(
        parsedBody.data.credentialMode,
      );
      const site = await db
        .select()
        .from(schema.sites)
        .where(eq(schema.sites.id, siteId))
        .get();
      if (!site) return { success: false, message: "没有找到这个站点，请刷新页面" };

      let proxyUrl = parsedProxy.proxyUrl;
      const { accountId } = parsedBody.data;
      if (accountId !== undefined && parsedBody.data.proxyUrl === undefined) {
        const account = await db
          .select({ extraConfig: schema.accounts.extraConfig })
          .from(schema.accounts)
          .where(and(eq(schema.accounts.id, accountId), eq(schema.accounts.siteId, siteId)))
          .get();
        if (!account) return { success: false, message: "连接不存在" };
        proxyUrl = resolveProxyUrlFromExtraConfig(account.extraConfig);
      }

      if (!accessToken) {
        return { success: false, message: "Token 不能为空" };
      }

      const adapter = getAdapter(site.platform);
      if (!adapter)
        return { success: false, message: `不支持的平台: ${site.platform}` };

      const normalizedPlatform = String(
        adapter.platformName || site.platform || "",
      )
        .trim()
        .toLowerCase();
      const parsedPlatformUserId =
        typeof platformUserId === "number" &&
        Number.isFinite(platformUserId) &&
        platformUserId > 0
          ? Math.trunc(platformUserId)
          : undefined;
      const hasProvidedUserId = parsedPlatformUserId !== undefined;
      if (usesManagementKey(site.platform)) {
        try {
          const { tokenType } = await withAccountProxyOverride(proxyUrl, () => verifyTypedKey(site, adapter, accessToken, credentialMode));
          return { success: true, tokenType };
        } catch (error) {
          return { success: false, message: error instanceof Error ? error.message : 'OpenRouter Key 验证失败' };
        }
      }
      const misuse = credentialMode === "apikey" ? adapter.describeApiKeyMisuse?.(accessToken) : null;
      if (misuse) return { success: false, message: misuse };
      const verification = prepareAccountTokenVerification(site, adapter, accessToken, parsedPlatformUserId);
      const skipRawShieldDetection = normalizedPlatform === "new-api";
      const diagnoseVerificationFailure = async (
        options: { useApiEndpointPool?: boolean } = {},
      ): Promise<AccountVerificationFailureReason> => {
        if (verification.skipDiagnostics) return null;
        let diagnosticBaseUrl: string;
        try {
          diagnosticBaseUrl = options.useApiEndpointPool
            ? await requireSiteApiBaseUrl(site)
            : site.url;
        } catch {
          // Endpoint selection failures were historically best-effort
          // diagnostics; retain the generic verification response.
          return null;
        }

        const diagnostic = await diagnoseAccountVerificationFailure({
          baseUrl: diagnosticBaseUrl,
          accessToken,
          platformUserId: parsedPlatformUserId,
          skipRawShieldDetection,
          requestInit: (headers, signal) => withSiteRecordProxyRequestInit(site, {
            headers,
            signal,
          }, proxyUrl),
        });
        return diagnostic.reason;
      };
      const buildVerificationFailureResponse = (
        failureReason: AccountVerificationFailureReason,
      ) => {
        if (failureReason === "needs-user-id") {
          return {
            success: false,
            needsUserId: true,
            message:
              "该站点需要填写用户 ID，请补充站点用户 ID 后重试",
          };
        }

        if (failureReason === "invalid-user-id") {
          return {
            success: false,
            invalidUserId: true,
            message:
              "填写的用户 ID 与当前令牌不匹配，请核对站点用户 ID",
          };
        }

        if (failureReason === "shield-blocked") {
          return {
            success: false,
            shieldBlocked: true,
            message:
              "该站点开启了反爬验证，请在目标站点创建 API Key 后导入",
          };
        }

        return null;
      };

      if (!hasProvidedUserId && normalizedPlatform === "new-api") {
        const preflightReason = await diagnoseVerificationFailure({
          useApiEndpointPool: credentialMode === "apikey",
        });
        if (preflightReason === "needs-user-id") {
          return buildVerificationFailureResponse(preflightReason);
        }
      }

      if (credentialMode === "apikey") {
        try {
          const models = await withAccountProxyOverride(proxyUrl, () => getModelsWithSiteApiEndpointPool(
            site,
            adapter,
            accessToken,
            parsedPlatformUserId,
          ));
          const availableModels = Array.isArray(models)
            ? models.filter(
                (item) => typeof item === "string" && item.trim().length > 0,
              )
            : [];
          if (availableModels.length === 0) {
            return {
              success: false,
              message: await withAccountProxyOverride(proxyUrl, () => isApiKeyRejected(site, accessToken))
                ? API_KEY_REJECTED_MESSAGE
                : "API Key 验证失败：未获取到可用模型",
            };
          }
          return {
            success: true,
            tokenType: "apikey",
            modelCount: availableModels.length,
            models: availableModels.slice(0, 10),
          };
        } catch (err: any) {
          if (isVerificationTimeoutError(err)) {
            const failure = buildVerificationFailureResponse(
              await diagnoseVerificationFailure({
                useApiEndpointPool: true,
              }),
            );
            if (failure) return failure;
          }
          return {
            success: false,
            message: err?.message || "API Key 验证失败",
          };
        }
      }

      let result;
      try {
        result = await withAccountProxyOverride(proxyUrl, verification.verify);
      } catch (err: any) {
        if (isVerificationTimeoutError(err)) {
          const failure = buildVerificationFailureResponse(
            await diagnoseVerificationFailure(),
          );
          if (failure) return failure;
        }
        return {
          success: false,
          message: appendSessionTokenRebindHint(
            err?.message || "Token 验证失败",
          ),
        };
      }

      if (result.tokenType === "session") {
        return {
          success: true,
          tokenType: "session",
          platformUserId: result.platformUserId,
          userInfo: result.userInfo,
          balance: result.balance,
          apiToken: result.apiToken,
        };
      }

      if (result.tokenType === "apikey") {
        if (credentialMode === "session") {
          return {
            success: false,
            message:
              "当前凭证是 API Key，请切换到 API Key 模式，或改用 Session Token",
          };
        }
        return {
          success: true,
          tokenType: "apikey",
          modelCount: result.models?.length || 0,
          models: result.models?.slice(0, 10),
        };
      }

      // Try to explain unknown failures: missing user id vs anti-bot challenge page.
      const failureReason = await diagnoseVerificationFailure();
      const failureResponse = buildVerificationFailureResponse(failureReason);
      if (failureResponse) return failureResponse;

      return {
        success: false,
        message:
          credentialMode === "session"
            ? "Session Token 验证失败"
            : "令牌无效，既无法作为会话 Cookie 也不支持作为 API Key 使用",
      };
    },
  );

  app.post<{ Params: { id: string }; Body: unknown; Querystring: { view?: string } }>(
    "/api/accounts/:id/rebind-session",
    async (request, reply) => {
      const parsedBody = parseAccountRebindSessionPayload(request.body);
      if (!parsedBody.success) {
        return reply
          .code(400)
          .send({ success: false, message: parsedBody.error });
      }

      const accountId = Number.parseInt(request.params.id, 10);
      if (!Number.isFinite(accountId) || accountId <= 0) {
        return reply
          .code(400)
          .send({ success: false, message: "账号 ID 无效" });
      }

      const nextAccessToken = (parsedBody.data.accessToken || "").trim();
      if (!nextAccessToken) {
        return reply
          .code(400)
          .send({ success: false, message: "请提供新的 Session Token" });
      }

      const row = await db
        .select()
        .from(schema.accounts)
        .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
        .where(eq(schema.accounts.id, accountId))
        .get();
      if (!row) {
        return reply.code(404).send({ success: false, message: "账号不存在" });
      }

      const account = row.accounts;
      const site = row.sites;
      try {
        if (parsedBody.data.expectedIdentityRevision !== undefined && parsedBody.data.expectedIdentityRevision !== account.identityRevision) {
          throw new ResourceIdentityError(409, '连接身份已变更，请重新读取并验证');
        }
        const result = await updateAccountSessionCredentials(account, site, {
          accessToken: nextAccessToken,
          platformUserId: parsedBody.data.platformUserId,
          refreshToken: normalizeManagedRefreshToken(parsedBody.data.refreshToken),
          tokenExpiresAt: normalizeManagedTokenExpiresAt(parsedBody.data.tokenExpiresAt),
          reactivate: true,
        });
        const saved = managementAccountMutationResult(result.account);
        return {
          success: true,
          account: request.query.view === 'management' || usesManagementKey(site.platform) ? { id: saved.id, identityRevision: saved.identityRevision } : result.account,
          tokenType: "session", credentialMode: "session",
          capabilities: buildCapabilitiesForAccount(result.account, site),
          apiTokenFound: result.apiTokenFound, identityChanged: result.identityChanged,
          identityRevision: saved.identityRevision,
        };
      } catch (error) {
        const statusCode = error instanceof Error && 'statusCode' in error ? Number(error.statusCode) : 400;
        return reply.code(statusCode).send({ success: false, message: error instanceof Error ? appendSessionTokenRebindHint(error.message) : 'Token 验证失败' });
      }
    },
  );

  // Add an account (manual credential input)
  app.post<{ Body: unknown; Querystring: { view?: string } }>("/api/accounts", async (request, reply) => {
    const parsedBody = parseAccountCreatePayload(request.body);
    if (!parsedBody.success) {
      return reply
        .code(400)
        .send({ success: false, message: parsedBody.error });
    }

    const body = parsedBody.data;
    const site = await db
      .select()
      .from(schema.sites)
      .where(eq(schema.sites.id, body.siteId))
      .get();
    if (!site) {
      return reply
        .code(400)
        .send({ success: false, message: "没有找到这个站点，请刷新页面" });
    }

    const adapter = getAdapter(site.platform);
    if (!adapter) {
      return reply
        .code(400)
        .send({
          success: false,
          message: `不支持的平台：${site.platform}`,
        });
    }

    const explicitBatchTokens = parseBatchApiKeys(body.accessTokens);
    const credentialMode =
      explicitBatchTokens.length > 0
        ? "apikey"
        : resolveRequestedCredentialMode(body.credentialMode);
    const requestedTokens =
      explicitBatchTokens.length > 0
        ? explicitBatchTokens
        : resolveRequestedCreateTokens(body, credentialMode);
    if (requestedTokens.length === 0) {
      return reply.code(400).send({ success: false, message: "请填写 Token" });
    }

    if (credentialMode === "apikey" && requestedTokens.length > 1) {
      const items: Array<Record<string, unknown>> = [];
      let createdCount = 0;

      for (const [index, token] of requestedTokens.entries()) {
        try {
          const created = await createManualAccount({
            body,
            site,
            adapter,
            credentialMode,
            rawAccessToken: token,
            usernameOverride:
              buildBatchApiKeyConnectionName(
                body.username,
                index,
                requestedTokens.length,
              ) || undefined,
          });
          createdCount += 1;
          items.push({
            index,
            status: "created",
            id: created.account.id,
            identityRevision: created.account.identityRevision,
            username: created.account.username || null,
            queued: created.queued === true,
            jobId: created.jobId,
            message: created.message || null,
            modelCount: created.modelCount || 0,
          });
        } catch (error) {
          items.push({
            index,
            status: "failed",
            message: error instanceof Error ? error.message : "创建失败",
            requiresVerification: error instanceof Error && 'requiresVerification' in error && error.requiresVerification === true,
          });
        }
      }

      if (createdCount === 0) {
        return reply.code(400).send({
          success: false,
          batch: true,
          totalCount: requestedTokens.length,
          createdCount: 0,
          failedCount: requestedTokens.length,
          message: `批量添加失败（0/${requestedTokens.length}）`,
          items,
        });
      }

      return {
        success: true,
        batch: true,
        totalCount: requestedTokens.length,
        createdCount,
        failedCount: requestedTokens.length - createdCount,
        message: `批量添加完成：成功 ${createdCount}，失败 ${requestedTokens.length - createdCount}`,
        items,
      };
    }

    try {
      const created = await createManualAccount({
        body,
        site,
        adapter,
        credentialMode,
        rawAccessToken: requestedTokens[0]!,
      });
      if (request.query.view === 'management') return { ...managementAccountMutationResult(created.account), queued: created.queued, jobId: created.jobId, message: created.message, modelCount: created.modelCount };
      return {
        ...(usesManagementKey(site.platform) ? managementAccountMutationResult(created.account) : created.account),
        tokenType: created.tokenType,
        credentialMode: resolveStoredCredentialMode(created.account),
        capabilities: buildCapabilitiesForAccount(created.account, site),
        modelCount: created.modelCount,
        apiTokenFound: created.apiTokenFound,
        usernameDetected: created.usernameDetected,
        queued: created.queued,
        jobId: created.jobId,
        message: created.message,
      };
    } catch (err) {
      if (err instanceof AccountUpdateConflictError) return reply.code(err.statusCode).send({ success: false, message: err.message });
      return reply.code(400).send({
        success: false,
        requiresVerification: err instanceof Error && 'requiresVerification' in err && err.requiresVerification === true,
        message:
          credentialMode !== "apikey" && !usesManagementKey(site.platform)
            ? appendSessionTokenRebindHint(err instanceof Error ? err.message : "Token 验证失败")
            : err instanceof Error ? err.message : "API Key 验证失败",
      });
    }
  });

  // Update an account
  app.put<{ Params: { id: string }; Body: unknown; Querystring: { view?: string } }>(
    "/api/accounts/:id",
    async (request, reply) => {
      const id = parseInt(request.params.id);
      const parsedBody = parseAccountUpdatePayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }
      const body = parsedBody.data;
      const row: AccountWithSiteRow | undefined = await db
        .select()
        .from(schema.accounts)
        .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
        .where(eq(schema.accounts.id, id))
        .get();
      if (!row) {
        return reply.code(404).send({ message: "没有找到这个连接，请刷新页面" });
      }
      const account = row.accounts;
      const site = row.sites;
      if (body.expectedIdentityRevision !== undefined && body.expectedIdentityRevision !== account.identityRevision) {
        return reply.code(409).send({ success: false, message: '连接身份已变更，请重新读取并验证' });
      }
      const updates: Partial<typeof schema.accounts.$inferInsert> = {
        ...(body.username !== undefined ? { username: body.username } : {}),
        ...(body.accessToken !== undefined ? { accessToken: body.accessToken } : {}),
        ...(body.apiToken !== undefined ? { apiToken: body.apiToken } : {}),
        ...(body.status?.trim() ? { status: body.status } : {}),
        ...(body.checkinEnabled !== undefined ? { checkinEnabled: body.checkinEnabled } : {}),
        ...(body.unitCost !== undefined ? { unitCost: body.unitCost } : {}),
        ...(body.extraConfig !== undefined ? { extraConfig: body.extraConfig !== null && typeof body.extraConfig !== 'string' ? JSON.stringify(body.extraConfig) : body.extraConfig } : {}),
      };

      const wantsManagedSub2ApiAuthPatch =
        Object.prototype.hasOwnProperty.call(body, "refreshToken") ||
        Object.prototype.hasOwnProperty.call(body, "tokenExpiresAt");
      if (
        wantsManagedSub2ApiAuthPatch &&
        (site.platform || "").toLowerCase() === "sub2api"
      ) {
        const baseExtraConfig =
          typeof updates.extraConfig === "string"
            ? updates.extraConfig
            : account.extraConfig;
        const existingManagedAuth =
          getSub2ApiAuthFromExtraConfig(baseExtraConfig);

        const nextRefreshToken = Object.prototype.hasOwnProperty.call(
          body,
          "refreshToken",
        )
          ? normalizeManagedRefreshToken(body.refreshToken)
          : existingManagedAuth?.refreshToken;
        const nextTokenExpiresAt = Object.prototype.hasOwnProperty.call(
          body,
          "tokenExpiresAt",
        )
          ? normalizeManagedTokenExpiresAt(body.tokenExpiresAt)
          : existingManagedAuth?.tokenExpiresAt;

        updates.extraConfig = mergeAccountExtraConfig(baseExtraConfig, {
          sub2apiAuth: nextRefreshToken
            ? nextTokenExpiresAt
              ? {
                  refreshToken: nextRefreshToken,
                  tokenExpiresAt: nextTokenExpiresAt,
                }
              : { refreshToken: nextRefreshToken }
            : undefined,
        });
      }

      if (body.isPinned !== undefined) {
        const normalizedPinned = normalizePinnedFlag(body.isPinned);
        if (normalizedPinned === null) {
          return reply
            .code(400)
            .send({ message: "置顶设置无效，应为布尔值" });
        }
        updates.isPinned = normalizedPinned;
      }

      if (body.sortOrder !== undefined) {
        const normalizedSortOrder = normalizeSortOrder(body.sortOrder);
        if (normalizedSortOrder === null) {
          return reply
            .code(400)
            .send({
              message:
                "显示顺序无效，应为非负整数",
            });
        }
        updates.sortOrder = normalizedSortOrder;
      }

      if (Object.prototype.hasOwnProperty.call(body, "proxyUrl")) {
        const baseExtraConfig =
          typeof updates.extraConfig === "string"
            ? updates.extraConfig
            : account.extraConfig;
        const {
          present,
          valid,
          proxyUrl: normalizedProxy,
        } = parseSiteProxyUrlInput(body.proxyUrl);
        if (present && !valid) {
          return reply.code(400).send({ message: "代理地址格式无效" });
        }
        updates.extraConfig = mergeAccountExtraConfig(baseExtraConfig, {
          proxyUrl: normalizedProxy ?? undefined,
        });
      }

      if (body.displayName !== undefined || body.note !== undefined) {
        updates.extraConfig = mergeAccountExtraConfig(updates.extraConfig ?? account.extraConfig, {
          ...(body.displayName !== undefined ? { displayName: body.displayName } : {}),
          ...(body.note !== undefined ? { note: body.note } : {}),
        });
      }

      const nextAccessToken =
        typeof updates.accessToken === "string"
          ? updates.accessToken
          : account.accessToken;
      const nextExtraConfig =
        typeof updates.extraConfig === "string"
          ? updates.extraConfig
          : account.extraConfig;
      const explicitNextMode =
        getCredentialModeFromExtraConfig(nextExtraConfig);
      const nextCredentialMode =
        explicitNextMode && explicitNextMode !== "auto"
          ? explicitNextMode
          : isNonEmptyString(nextAccessToken)
            ? "session"
            : "apikey";
      const canRecoverExpired =
        account.status === "expired" && updates.status?.trim() !== "disabled";
      const managed = usesManagementKey(site.platform);
      if (managed) {
        updates.checkinEnabled = false;
        if (nextCredentialMode === 'apikey' && nextAccessToken) {
          return reply.code(400).send({ message: '请使用 API Key 字段更新模型 Key' });
        }
        const modelKey = body.apiToken?.trim();
        if (modelKey) {
          try {
            await verifyModelKey(site, modelKey, resolveProxyUrlFromExtraConfig(nextExtraConfig));
            updates.apiToken = modelKey;
          } catch (error) {
            return reply.code(400).send({ message: error instanceof Error ? error.message : 'OpenRouter Key 验证失败' });
          }
        }
      }
      if (nextAccessToken !== account.accessToken && nextCredentialMode === 'session' && !account.oauthProvider) {
        const result = await updateAccountSessionCredentials(account, site, {
          accessToken: nextAccessToken, updates,
          reactivate: canRecoverExpired,
          refreshToken: normalizeManagedRefreshToken(body.refreshToken),
          tokenExpiresAt: normalizeManagedTokenExpiresAt(body.tokenExpiresAt),
        });
        if (managed || request.query.view === 'management') return { ...managementAccountMutationResult(result.account), identityChanged: result.identityChanged, ...projectCoverageRefresh(result.convergence.modelRefreshResult) };
        return result.account;
      }
      if (nextCredentialMode === "apikey" && body.apiToken) {
        const misuse = getAdapter(site.platform)?.describeApiKeyMisuse?.(body.apiToken);
        if (misuse) return reply.code(400).send({ success: false, message: misuse });
      }
      const needsModelRefresh =
        Object.prototype.hasOwnProperty.call(body, "accessToken") ||
        Object.prototype.hasOwnProperty.call(body, "apiToken") ||
        Object.prototype.hasOwnProperty.call(body, "extraConfig") ||
        Object.prototype.hasOwnProperty.call(body, "proxyUrl") ||
        wantsManagedSub2ApiAuthPatch;
      const isExpiredApiKeyAccount = canRecoverExpired && nextCredentialMode === "apikey";
      const shouldAttemptExpiredApiKeyRecovery =
        isExpiredApiKeyAccount && needsModelRefresh;

      const { account: updatedAccount, convergence } = await applyAccountUpdateWorkflow({
        accountId: id,
        expectedIdentityRevision: account.identityRevision,
        expectedAccount: account,
        expectedSite: managed && body.apiToken?.trim() ? site : undefined,
        updates,
        preferredApiToken:
          nextCredentialMode !== "apikey" && body.apiToken !== undefined ? updates.apiToken : null,
        preferredApiTokenChosenByUser: body.apiToken !== undefined,
        refreshModels: needsModelRefresh,
        preserveExpiredStatus: isExpiredApiKeyAccount,
        allowInactiveModelRefresh: shouldAttemptExpiredApiKeyRecovery,
        reactivateAfterSuccessfulModelRefresh:
          shouldAttemptExpiredApiKeyRecovery,
        continueOnError: true,
      });

      if (managed || request.query.view === 'management') return { ...managementAccountMutationResult(updatedAccount), ...projectCoverageRefresh(convergence.modelRefreshResult) };
      return updatedAccount;
    },
  );

  // Delete an account
  app.delete<{ Params: { id: string } }>(
    "/api/accounts/:id",
    async (request) => {
      const id = parseInt(request.params.id);
      await db.delete(schema.accounts).where(eq(schema.accounts.id, id)).run();
      await rebuildRoutesBestEffort();
      return { success: true };
    },
  );

  app.post<{ Body: unknown }>("/api/accounts/batch", async (request, reply) => {
    const parsedBody = parseAccountBatchPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ message: parsedBody.error });
    }

    const ids = parseBatchIds(parsedBody.data.ids);
    const action = String(parsedBody.data.action || "").trim();
    if (ids.length === 0) {
      return reply.code(400).send({ message: "请先选择要操作的连接" });
    }
    if (!["enable", "disable", "delete", "refreshBalance"].includes(action)) {
      return reply.code(400).send({ message: "不支持的批量操作类型" });
    }

    const successIds: number[] = [];
    const failedItems: Array<{ id: number; message: string }> = [];
    let shouldRebuildRoutes = false;

    for (const id of ids) {
      try {
        if (action === "refreshBalance") {
          const result = await refreshBalance(id);
          if (!result || result.skipped) {
            failedItems.push({
              id,
              message: result ? balanceSkipMessages[result.reason] : "连接不存在或当前平台不支持刷新余额",
            });
            continue;
          }
          successIds.push(id);
          continue;
        }

        const existing = await db
          .select()
          .from(schema.accounts)
          .where(eq(schema.accounts.id, id))
          .get();
        if (!existing) {
          failedItems.push({ id, message: "连接不存在" });
          continue;
        }

        if (action === "delete") {
          await db
            .delete(schema.accounts)
            .where(eq(schema.accounts.id, id))
            .run();
          shouldRebuildRoutes = true;
        } else {
          const nextStatus = action === "enable" ? "active" : "disabled";
          await db
            .update(schema.accounts)
            .set({ status: nextStatus, updatedAt: new Date().toISOString() })
            .where(eq(schema.accounts.id, id))
            .run();
        }

        successIds.push(id);
      } catch (error: any) {
        failedItems.push({
          id,
          message: error?.message || "批量操作失败",
        });
      }
    }

    if (shouldRebuildRoutes) {
      await rebuildRoutesBestEffort();
    }

    return {
      success: true,
      successIds,
      failedItems,
    };
  });

  app.post<{ Body: unknown }>(
    "/api/accounts/health/refresh",
    async (request, reply) => {
      const parsedBody = parseAccountHealthRefreshPayload(request.body);
      if (!parsedBody.success) {
        return reply
          .code(400)
          .send({ success: false, message: parsedBody.error });
      }

      const accountId = parsedBody.data.accountId;
      const wait = parsedBody.data.wait === true;

      if (wait) {
        const result = await executeRefreshAccountRuntimeHealth(accountId);
        if (accountId && result.summary.total === 0) {
          return reply
            .code(404)
            .send({ success: false, message: "账号不存在" });
        }
        return {
          success: true,
          ...result,
        };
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

      return reply.code(202).send({
        success: true,
        queued: true,
        reused,
        jobId: task.id,
        status: task.status,
        message: reused
          ? "账号运行健康状态刷新进行中，请稍后查看账号列表"
          : "已开始刷新账号运行健康状态，请稍后查看账号列表",
      });
    },
  );

  // Refresh balance for an account
  app.post<{ Params: { id: string } }>(
    "/api/accounts/:id/balance",
    async (request, reply) => {
      const id = parseInt(request.params.id);
      try {
        const result = await refreshBalance(id);
        if (!result) {
          reply.code(404);
          return { message: "连接不存在或当前平台不支持刷新余额" };
        }
        if (result.skipped && result.reason === "identity_changed") {
          return reply.code(409).send({ message: balanceSkipMessages[result.reason] });
        }
        return result;
      } catch (err: any) {
        reply.code(400);
        return { message: err?.message || "获取余额失败" };
      }
    },
  );

  // Get model list for an account (available models + disabled status at site level)
  app.get<{ Params: { id: string } }>(
    "/api/accounts/:id/models",
    async (request, reply) => {
      const accountId = parseInt(request.params.id, 10);
      if (!Number.isFinite(accountId) || accountId <= 0) {
        return reply.code(400).send({ message: "账号 ID 无效" });
      }

      const account = await db
        .select()
        .from(schema.accounts)
        .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
        .where(eq(schema.accounts.id, accountId))
        .get();

      if (!account) {
        return reply.code(404).send({ message: "账号不存在" });
      }

      const siteId = account.accounts.siteId;

      // Get available models for this account
      const modelRows = await db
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
      const disabledRows = await db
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
    },
  );

  // Add models manually to an account
  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/accounts/:id/models/manual",
    async (request, reply) => {
      const parsedBody = parseAccountManualModelsPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }

      const accountId = parseInt(request.params.id, 10);
      if (!Number.isFinite(accountId) || accountId <= 0) {
        return reply.code(400).send({ message: "账号 ID 无效" });
      }

      const { models } = parsedBody.data;
      if (!Array.isArray(models) || models.length === 0) {
        return reply.code(400).send({ message: "模型列表不能为空" });
      }

      const normalizedModels = Array.from(
        new Set(
          models.map((m) => String(m).trim()).filter((m) => m.length > 0),
        ),
      );
      if (normalizedModels.length === 0) {
        return reply.code(400).send({ message: "模型列表不能为空" });
      }

      const account = await db
        .select()
        .from(schema.accounts)
        .where(eq(schema.accounts.id, accountId))
        .get();

      if (!account) {
        return reply.code(404).send({ message: "账号不存在" });
      }

      try {
        await db.transaction(async (tx) => {
          const checkedAt = new Date().toISOString();
          for (const modelName of normalizedModels) {
            if (runtimeDbDialect === "mysql") {
              const existing = await tx
                .select()
                .from(schema.modelAvailability)
                .where(
                  and(
                    eq(schema.modelAvailability.accountId, accountId),
                    eq(schema.modelAvailability.modelName, modelName),
                  ),
                )
                .get();

              if (existing) {
                await tx
                  .update(schema.modelAvailability)
                  .set({
                    available: true,
                    latencyMs: null,
                    isManual: true,
                    checkedAt,
                  })
                  .where(eq(schema.modelAvailability.id, existing.id))
                  .run();
              } else {
                await tx
                  .insert(schema.modelAvailability)
                  .values({
                    accountId,
                    modelName,
                    available: true,
                    isManual: true,
                    latencyMs: null,
                    checkedAt,
                  })
                  .run();
              }
            } else {
              // SQLite / PostgreSQL path
              await (
                tx.insert(schema.modelAvailability).values({
                  accountId,
                  modelName,
                  available: true,
                  isManual: true,
                  latencyMs: null,
                  checkedAt,
                }) as any
              )
                .onConflictDoUpdate({
                  target: [
                    schema.modelAvailability.accountId,
                    schema.modelAvailability.modelName,
                  ],
                  set: {
                    available: true,
                    isManual: true,
                    latencyMs: null,
                    checkedAt,
                  },
                })
                .run();
            }
          }
        });
        await rebuildRoutesBestEffort();

        return { success: true };
      } catch (err: any) {
        return reply
          .code(500)
          .send({ success: false, message: err?.message || "保存失败" });
      }
    },
  );

  // Remove manually added models from an account
  app.delete<{ Params: { id: string }; Body: unknown }>(
    "/api/accounts/:id/models/manual",
    async (request, reply) => {
      const parsedBody = parseAccountManualModelsPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }

      const accountId = parseInt(request.params.id, 10);
      if (!Number.isFinite(accountId) || accountId <= 0) {
        return reply.code(400).send({ message: "账号 ID 无效" });
      }

      const { models } = parsedBody.data;
      if (!Array.isArray(models) || models.length === 0) {
        return reply.code(400).send({ message: "模型列表不能为空" });
      }

      const normalizedModels = Array.from(
        new Set(
          models.map((m) => String(m).trim()).filter((m) => m.length > 0),
        ),
      );
      if (normalizedModels.length === 0) {
        return reply.code(400).send({ message: "模型列表不能为空" });
      }

      try {
        await removeManualModelsFromAccount(accountId, normalizedModels);

        return { success: true };
      } catch (err: any) {
        if (err instanceof AccountManualModelServiceError) {
          return reply.code(err.statusCode).send({ message: err.message });
        }
        return reply
          .code(500)
          .send({ success: false, message: err?.message || "删除失败" });
      }
    },
  );
}
