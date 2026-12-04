import { exactTextMatch } from '../db/textComparison.js';
import { and, eq } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { insertAndGetById } from '../db/insertHelpers.js';
import type { AccountLoginPayload } from '../contracts/accountsRoutePayloads.js';
import { getAdapter } from './platforms/index.js';
import { convergeAccountMutation } from './accountMutationWorkflow.js';
import { getSub2ApiAuthFromExtraConfig, getPlatformUserIdFromExtraConfig, getProxyUrlFromExtraConfig, mergeAccountExtraConfig, resolvePlatformUserIdFromLogin } from './accountExtraConfig.js';
import { encryptAccountPassword } from './accountCredentialService.js';
import { parseSiteProxyUrlInput, withAccountProxyOverride } from './siteProxy.js';

export class AccountLoginError extends Error {
  constructor(public statusCode: number, message: string) { super(message); }
}

async function getNextAccountSortOrder(): Promise<number> {
  const rows = await db
    .select({ sortOrder: schema.accounts.sortOrder })
    .from(schema.accounts)
    .all();
  const max = rows.reduce(
    (currentMax, row) => Math.max(currentMax, row.sortOrder || 0),
    -1,
  );
  return max + 1;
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
        "This site is shielded by anti-bot challenge. Account/password login is blocked. Create an API key on the target site and import that key.",
    };
  }

  return {
    shieldBlocked: false,
    message: raw || "login failed",
  };
}


export async function loginAndPersistAccount(input: AccountLoginPayload) {
  const { siteId, username, password, accountId: targetAccountId } = input;
  const parsedProxy = parseSiteProxyUrlInput(input.proxyUrl);
  if (!parsedProxy.valid) throw new AccountLoginError(400, 'Invalid proxyUrl');

  // Get site info
  const site = await db
    .select()
    .from(schema.sites)
    .where(eq(schema.sites.id, siteId))
    .get();
  if (!site) return { success: false, message: "site not found" };

  const target = targetAccountId === undefined ? undefined : await db.select().from(schema.accounts)
    .where(and(eq(schema.accounts.id, targetAccountId), eq(schema.accounts.siteId, siteId))).get();
  if (targetAccountId !== undefined && !target) throw new AccountLoginError(404, '重绑目标账号不存在或不属于所选站点');

  const proxyUrl = parsedProxy.present ? parsedProxy.proxyUrl : getProxyUrlFromExtraConfig(target?.extraConfig);

  // Get platform adapter
  const adapter = getAdapter(site.platform);
  if (!adapter)
    return { success: false, message: `不支持的平台: ${site.platform}` };

  // Login to the target site
  const loginResult = await withAccountProxyOverride(proxyUrl, () => adapter.login(site.url, username, password));
  if (!loginResult.success || !loginResult.accessToken) {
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

  // Auto-fetch API token(s)
  let apiToken: string | null = null;
  let apiTokens: Array<{
    name?: string | null;
    key?: string | null;
    enabled?: boolean | null;
  }> = [];
  try {
    apiToken = await withAccountProxyOverride(proxyUrl, () => adapter.getApiToken(
      site.url,
      loginResult.accessToken!,
      guessedPlatformUserId,
    ));
  } catch {}
  try {
    apiTokens = await withAccountProxyOverride(proxyUrl, () => adapter.getApiTokens(
      site.url,
      loginResult.accessToken!,
      guessedPlatformUserId,
    ));
  } catch {}

  const preferredApiToken =
    apiTokens.find((token) => token.enabled !== false && token.key)?.key ||
    apiToken ||
    null;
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

  if (target && loginResult.platformUserId) {
    const knownId = getPlatformUserIdFromExtraConfig(target.extraConfig);
    if (knownId && knownId !== loginResult.platformUserId) throw new AccountLoginError(409, '登录身份与重绑目标不一致');
  }
  const extraConfigPatch: Record<string, unknown> = {
    credentialMode: "session",
    autoRelogin: {
      username,
      passwordCipher: encryptAccountPassword(password),
      updatedAt: new Date().toISOString(),
    },
  };
  if (parsedProxy.present) extraConfigPatch.proxyUrl = parsedProxy.proxyUrl ?? undefined;
  if (guessedPlatformUserId) {
    extraConfigPatch.platformUserId = guessedPlatformUserId;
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
  let accountId = existing?.id;
  if (existing) {
    const updated = await db
      .update(schema.accounts)
      .set({
        accessToken: loginResult.accessToken,
        apiToken: preferredApiToken || undefined,
        status: existing.status === "disabled" ? "disabled" : "active",
        extraConfig,
        updatedAt: new Date().toISOString(),
      })
      .where(and(eq(schema.accounts.id, existing.id), exactTextMatch(schema.accounts.accessToken, existing.accessToken, runtimeDbDialect),
        eq(schema.accounts.status, existing.status), exactTextMatch(schema.accounts.extraConfig, existing.extraConfig, runtimeDbDialect)))
      .run();
    if (updated.changes !== 1) throw new AccountLoginError(409, '登录期间账号已变更，请重试');
  } else {
    const created = await insertAndGetById<
      typeof schema.accounts.$inferSelect
    >({
      table: schema.accounts,
      idColumn: schema.accounts.id,
      values: {
        siteId,
        username,
        accessToken: loginResult.accessToken,
        apiToken: preferredApiToken || undefined,
        checkinEnabled: true,
        extraConfig,
        isPinned: false,
        sortOrder: await getNextAccountSortOrder(),
      },
      insertErrorMessage: "account create failed",
      loadErrorMessage: "account create failed",
    });
    accountId = created.id;
  }

  const result = await db
    .select()
    .from(schema.accounts)
    .where(eq(schema.accounts.id, accountId!))
    .get();
  if (!result) {
    return { success: false, message: "account create failed" };
  }

  await convergeAccountMutation({
    accountId: result.id,
    preferredApiToken,
    defaultTokenSource: "sync",
    upstreamTokens: apiTokens,
    refreshBalance: true,
    refreshModels: true,
    rebuildRoutes: true,
    continueOnError: true,
  });

  const account = await db
    .select()
    .from(schema.accounts)
    .where(eq(schema.accounts.id, result.id))
    .get();
  return {
    success: true,
    account,
    apiTokenFound: !!preferredApiToken,
    tokenCount: apiTokens.length,
    reusedAccount: !!existing,
  };
}
