import { withUnchangedSite } from './siteWriteScope.js';
import { getNextAccountSortOrder } from './accountSortOrder.js';
import { and, eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { insertAndGetById } from '../db/insertHelpers.js';
import type { AccountLoginPayload } from '../contracts/accountsRoutePayloads.js';
import { selectApiTokenKey } from './platforms/base.js';
import { getAdapter } from './platforms/index.js';
import { convergeAccountMutation } from './accountMutationWorkflow.js';
import { accountInitializationResult } from './accountInitializationService.js';
import {
  getSub2ApiAuthFromExtraConfig, getPlatformUserIdFromExtraConfig, hasOauthProvider, readBoundPlatformUserId,
  resolveProxyUrlFromExtraConfig, mergeAccountExtraConfig, resolvePlatformUserIdFromLogin,
} from './accountExtraConfig.js';
import { encryptAccountPassword } from './accountCredentialService.js';
import { parseSiteProxyUrlInput, withAccountProxyOverride } from './siteProxy.js';
import { AccountUpdateConflictError, persistAccountUpdates } from './accountUpdateWorkflow.js';

export class AccountLoginError extends Error {
  constructor(public statusCode: number, message: string) { super(message); }
}

function normalizeLoginFailure(
  message: string | null | undefined,
): { message: string; shieldBlocked: boolean } {
  const raw = (message || "").trim();
  const lowered = raw.toLowerCase();
  const looksLikeHtmlJsonParseError =
    lowered.includes("unexpected token") &&
    lowered.includes("not valid json") &&
    (lowered.includes("<html") || lowered.includes("<script"));
  const looksLikeShieldChallenge =
    lowered.includes("acw_sc__v2") ||
    lowered.includes("var arg1") ||
    lowered.includes("captcha") ||
    lowered.includes("challenge") ||
    lowered.includes("cloudflare tunnel error");

  if (looksLikeHtmlJsonParseError || looksLikeShieldChallenge) {
    return {
      shieldBlocked: true,
      message:
        "该站点开启了反爬验证，无法使用账号密码登录，请在目标站点创建 API Key 后导入",
    };
  }

  return {
    shieldBlocked: false,
    message: raw || "登录失败",
  };
}


export async function loginAndPersistAccount(input: AccountLoginPayload & { expectedIdentityRevision?: number }) {
  const { siteId, username, password, accountId: targetAccountId } = input;
  const parsedProxy = parseSiteProxyUrlInput(input.proxyUrl);
  if (!parsedProxy.valid) throw new AccountLoginError(400, '代理地址无效');

  // Get site info
  const site = await db
    .select()
    .from(schema.sites)
    .where(eq(schema.sites.id, siteId))
    .get();
  if (!site) return { success: false, message: "没有找到这个站点，请刷新页面" };

  const target = targetAccountId === undefined ? undefined : await db.select().from(schema.accounts)
    .where(and(eq(schema.accounts.id, targetAccountId), eq(schema.accounts.siteId, siteId))).get();
  if (targetAccountId !== undefined && !target) throw new AccountLoginError(404, '重绑目标账号不存在或不属于所选站点');

  if (input.expectedIdentityRevision !== undefined && target?.identityRevision !== input.expectedIdentityRevision) {
    throw new AccountLoginError(409, '连接身份已变更，请重新读取并验证');
  }
  const proxyUrl = parsedProxy.present ? parsedProxy.proxyUrl : resolveProxyUrlFromExtraConfig(target?.extraConfig);

  // Get platform adapter
  const adapter = getAdapter(site.platform);
  if (!adapter)
    return { success: false, message: `不支持的平台: ${site.platform}` };

  // Login to the target site
  const loginResult = await withAccountProxyOverride(proxyUrl, () => adapter.login(site.url, username, password));
  const { accessToken } = loginResult;
  if (!loginResult.success || !accessToken) {
    const normalizedFailure = normalizeLoginFailure(loginResult.message);
    return {
      success: false,
      shieldBlocked: normalizedFailure.shieldBlocked,
      message: normalizedFailure.message,
    };
  }

  // The id reported by the site itself is authoritative; guessing from the
  // username only works when it ends with the id (e.g. `linuxdo_80305`)
  // and silently fails for addresses like `alice@example.com`.
  const guessedPlatformUserId = resolvePlatformUserIdFromLogin(
    loginResult.platformUserId,
    username,
  );

  // Accounts created before password login existed may store the numeric
  // site user id as their username, so fall back to a platformUserId match
  // before creating a duplicate row for the same site user.
  let existing = target || await db
    .select()
    .from(schema.accounts)
    .where(
      and(
        eq(schema.accounts.siteId, siteId),
        eq(schema.accounts.username, username),
      ),
    )
    .get();
  if (!existing && loginResult.platformUserId) {
    const siteAccounts = await db
      .select()
      .from(schema.accounts)
      .where(eq(schema.accounts.siteId, siteId))
      .all();
    existing = siteAccounts.find(
      (account) =>
        getPlatformUserIdFromExtraConfig(account.extraConfig) ===
        loginResult.platformUserId,
    );
  }

  const boundUserId = readBoundPlatformUserId(existing?.extraConfig);
  if (hasOauthProvider(existing) || boundUserId === null || (boundUserId !== undefined && loginResult.platformUserId !== undefined
    && boundUserId !== loginResult.platformUserId)) {
    throw new AccountLoginError(409, '登录身份与重绑目标不一致');
  }
  const platformUserId = boundUserId ?? guessedPlatformUserId;
  // Auto-fetch API token(s)
  let tokenSyncFailed = false;
  let apiToken: string | null = null;
  let apiTokens: Array<{
    name?: string | null;
    key?: string | null;
    enabled?: boolean | null;
  }> = [];
  try {
    apiToken = await withAccountProxyOverride(proxyUrl, () => adapter.getApiToken(
      site.url,
      accessToken,
      platformUserId,
    ));
  } catch (error) {
    console.warn(`[AccountLogin] 读取站点 #${siteId} 的默认令牌失败`, error instanceof Error ? error.name : typeof error);
  }
  try {
    apiTokens = await withAccountProxyOverride(proxyUrl, () => adapter.getApiTokens(
      site.url,
      accessToken,
      platformUserId,
    ));
  } catch (error) {
    tokenSyncFailed = true;
    console.warn(`[AccountLogin] 读取站点 #${siteId} 的令牌列表失败`, error instanceof Error ? error.name : typeof error);
  }

  const preferredApiToken = apiTokens.length
    ? selectApiTokenKey(apiTokens)
    : selectApiTokenKey([{ key: apiToken }]);
  const extraConfigPatch: Record<string, unknown> = {
    credentialMode: "session",
    ...(input.displayName !== undefined ? { displayName: input.displayName } : {}),
    ...(input.note !== undefined ? { note: input.note } : {}),
    autoRelogin: {
      username,
      passwordCipher: encryptAccountPassword(password),
      updatedAt: new Date().toISOString(),
    },
  };
  if (parsedProxy.present) extraConfigPatch.proxyUrl = parsedProxy.proxyUrl ?? undefined;
  if (platformUserId) {
    extraConfigPatch.platformUserId = platformUserId;
  }
  // Session logins that hand out a refresh token let the managed refresh
  // scheduler renew the access token instead of expiring the account.
  if (loginResult.refreshToken) {
    const previousManagedAuth = getSub2ApiAuthFromExtraConfig(
      existing?.extraConfig,
    );
    extraConfigPatch.sub2apiAuth = {
      ...(previousManagedAuth ?? {}),
      refreshToken: loginResult.refreshToken,
      tokenExpiresAt: loginResult.tokenExpiresAt,
    };
  } else {
    // 新会话不能继承上一会话的刷新凭据。
    extraConfigPatch.sub2apiAuth = undefined;
  }
  const extraConfig = mergeAccountExtraConfig(
    existing?.extraConfig,
    extraConfigPatch,
  );

  // Create or update account
  let accountId: number;
  let identityRevision: number;
  if (existing) {
    accountId = existing.id;
    try {
      identityRevision = await persistAccountUpdates({
        accountId,
        expectedAccount: existing,
        expectedSite: site,
        expectedIdentityRevision: existing.identityRevision,
        verifiedPlatformUserId: platformUserId,
        refreshModels: false,
        updates: {
          accessToken,
          ...(preferredApiToken ? { apiToken: preferredApiToken } : {}),
          status: existing.status === 'disabled' ? 'disabled' : 'active',
          ...(input.isPinned !== undefined ? { isPinned: input.isPinned } : {}),
          ...(input.sortOrder !== undefined ? { sortOrder: input.sortOrder } : {}),
          ...(input.unitCost !== undefined ? { unitCost: input.unitCost } : {}),
          extraConfig,
        },
      });
    } catch (error) {
      if (error instanceof AccountUpdateConflictError) throw new AccountLoginError(error.statusCode, error.message);
      throw error;
    }
  } else {
    const sortOrder = input.sortOrder ?? await getNextAccountSortOrder();
    const created = await withUnchangedSite(site, (txDb) => insertAndGetById<typeof schema.accounts.$inferSelect>({
      txDb,
      table: schema.accounts,
      idColumn: schema.accounts.id,
      values: {
        siteId,
        status: input.status ?? "active",
        username,
        accessToken,
        apiToken: preferredApiToken || undefined,
        checkinEnabled: input.checkinEnabled ?? true,
        extraConfig,
        isPinned: input.isPinned ?? false,
        sortOrder,
        unitCost: input.unitCost,
      },
      insertErrorMessage: "创建连接失败",
      loadErrorMessage: "创建连接失败",
    }));
    accountId = created.id;
    identityRevision = created.identityRevision;
  }

  const convergence = await convergeAccountMutation({
    accountId,
    expectedIdentityRevision: identityRevision,
    preferredApiToken,
    defaultTokenSource: "sync",
    upstreamTokens: apiTokens,
    refreshBalance: true,
    initializing: true,
    refreshModels: true,
    rebuildRoutes: true,
    continueOnError: true,
  });

  const account: typeof schema.accounts.$inferSelect | undefined = await db
    .select()
    .from(schema.accounts)
    .where(and(eq(schema.accounts.id, accountId), eq(schema.accounts.identityRevision, identityRevision)))
    .get();
  if (!account) throw new AccountLoginError(409, '登录已提交，但连接身份随后再次变更，请重新读取');
  return {
    success: true,
    account,
    apiTokenFound: !!preferredApiToken,
    tokenCount: apiTokens.length,
    reusedAccount: !!existing,
    modelRefreshResult: convergence.modelRefreshResult,
    initialization: accountInitializationResult(convergence, {
      balance: true, models: true,
      tokenSyncFailed: tokenSyncFailed || convergence.defaultTokenSaveFailed || (apiTokens.length > 0 && !convergence.tokenSync),
    }),
  };
}
