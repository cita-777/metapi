import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { parseRecordOrEmpty } from '../shared/values.js';
import { randomUUID } from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import {
  getAccountDisplayMetadata, hasOauthProvider, isApiKeyConnection, getPlatformUserIdFromExtraConfig,
  readBoundPlatformUserId, getProxyUrlFromExtraConfig, resolveProxyUrlFromExtraConfig,
  getSub2ApiAuthFromExtraConfig, mergeAccountExtraConfig, resolvePlatformUserId, resolveVerifiedPlatformUserId,
} from './accountExtraConfig.js';
import { commitVerifiedAccountIdentity, ResourceIdentityError } from './accountIdentityService.js';
import { applyAccountUpdateWorkflow } from './accountUpdateWorkflow.js';
import { convergeAccountMutation } from './accountMutationWorkflow.js';
import { getAdapter } from './platforms/index.js';
import type { ApiTokenListObserver } from './platforms/base.js';
import { prepareAccountTokenVerification } from './accountTokenVerification.js';
import { AccountVerificationError } from './accountVerificationDiagnostics.js';
import { withAccountProxyOverride } from './siteProxy.js';
import { extractBearerToken } from '../shared/headers.js';
import { isMaskedTokenValue } from '../shared/maskedToken.js';
import { normalizeTokenForDisplay } from './accountTokenService.js';

type Account = typeof schema.accounts.$inferSelect;
type Site = typeof schema.sites.$inferSelect;

/** 用户主动替换 Session 必须在服务端验证；验证后的 principal 决定轮换还是身份迁移。 */
export async function updateAccountSessionCredentials(account: Account, site: Site, input: {
  expectedIdentityRevision?: number;
  accessToken: string;
  platformUserId?: number;
  refreshToken?: string;
  tokenExpiresAt?: number;
  updates?: Partial<typeof schema.accounts.$inferInsert>;
  reactivate?: boolean;
}) {
  const replaceSession = input.expectedIdentityRevision !== undefined;
  if (account.siteId !== site.id || (replaceSession && account.identityRevision !== input.expectedIdentityRevision)) {
    throw new ResourceIdentityError(409, '连接身份已变更，请重新读取并验证');
  }
  const boundUserId = readBoundPlatformUserId(account.extraConfig);
  if (replaceSession && (hasOauthProvider(account) || isApiKeyConnection(account))) {
    throw new ResourceIdentityError(409, '连接身份变更需要重新验证，请使用身份变更操作');
  }
  if (replaceSession && (boundUserId === null || (boundUserId !== undefined
    && input.platformUserId !== undefined && input.platformUserId !== boundUserId))) {
    throw new AccountVerificationError('invalid-user-id');
  }
  const adapter = getAdapter(site.platform);
  if (!adapter) throw new ResourceIdentityError(400, `不支持的平台：${site.platform}`);
  const baseExtraConfig = input.updates?.extraConfig === undefined ? account.extraConfig : input.updates.extraConfig;
  const proxyUrl = resolveProxyUrlFromExtraConfig(baseExtraConfig);
  const previousUserId = getPlatformUserIdFromExtraConfig(account.extraConfig);
  // New API 用户名末尾的数字不能当成已填写的 ID，否则首次补填会被提示为不匹配。
  const verification = prepareAccountTokenVerification(
    site, adapter, input.accessToken, input.platformUserId ?? (adapter.platformName === 'new-api'
      ? previousUserId : resolvePlatformUserId(account.extraConfig, account.username)),
    replaceSession ? input.platformUserId ?? previousUserId : undefined,
  );
  // 只有验证时未读取清单才需要回退。读过但无法确认缺失时，保留原 Key。
  let keyRemovedUpstream: boolean | undefined;
  const onApiTokens: ApiTokenListObserver = (tokens, canConfirmAbsence) => {
    const selected = normalizeTokenForDisplay(extractBearerToken(account.apiToken ?? undefined));
    keyRemovedUpstream = canConfirmAbsence === true
      && !tokens.some(({ key }) => normalizeTokenForDisplay(extractBearerToken(key)) === selected);
  };
  const verified = await withAccountProxyOverride(proxyUrl, () => verification.verifyReplacement(onApiTokens)).catch((error: unknown) => {
    if (error instanceof AccountVerificationError) throw error;
    throw new ResourceIdentityError(400, !replaceSession && error instanceof Error ? error.message : '新的 Token 验证失败：请提供可用的 Session Token');
  });
  const managed = usesManagementKey(site.platform);
  if (managed && verified.tokenType !== 'session') throw new ResourceIdentityError(400, '这是普通 API Key，请切换到 API Key 模式');
  if (verified?.tokenType !== 'session') throw new ResourceIdentityError(400, '新的 Token 验证失败：请提供可用的 Session Token');
  const username = verified.userInfo?.username?.trim() || account.username;
  const platformUserId = resolveVerifiedPlatformUserId(verified.platformUserId, input.platformUserId ?? previousUserId, username);
  const samePrincipal = managed
    ? !!verified.managementPrincipal && parseRecordOrEmpty(account.extraConfig).managementPrincipal === verified.managementPrincipal
    : previousUserId !== undefined && verified.platformUserId !== undefined
    ? previousUserId === verified.platformUserId
    : Boolean(account.username && verified.userInfo?.username && account.username === verified.userInfo.username.trim());
  const sameIdentity = !hasOauthProvider(account) && !isApiKeyConnection(account)
    && samePrincipal && (previousUserId === undefined || platformUserId === previousUserId);
  if (replaceSession && !sameIdentity) {
    throw new ResourceIdentityError(409, '连接身份变更需要重新验证，请使用身份变更操作');
  }
  const oldManagedAuth = sameIdentity ? getSub2ApiAuthFromExtraConfig(baseExtraConfig) : undefined;
  const refreshToken = input.refreshToken || oldManagedAuth?.refreshToken;
  const tokenExpiresAt = input.tokenExpiresAt ?? oldManagedAuth?.tokenExpiresAt;
  const sub2apiAuth = site.platform === 'sub2api' && refreshToken
    ? { refreshToken, ...(tokenExpiresAt ? { tokenExpiresAt } : {}) } : undefined;
  // 同一个账号只换凭据时保留正在使用的 Key，站点返回的 Key 只用来补空缺，或替换站点上已经删除的 Key。
  let currentApiToken = sameIdentity && !isMaskedTokenValue(account.apiToken) ? account.apiToken?.trim() || null : null;
  if (currentApiToken && input.updates?.apiToken === undefined && verified.apiToken?.trim()) {
    if (keyRemovedUpstream === undefined) {
      await withAccountProxyOverride(proxyUrl, () => adapter.getApiTokens(site.url, input.accessToken, platformUserId, onApiTokens))
        .catch(() => { keyRemovedUpstream = false; });
    }
    if (keyRemovedUpstream) currentApiToken = null;
  }
  const candidateApiToken = input.updates?.apiToken === null ? null
    : (sameIdentity || managed) && input.updates?.apiToken !== undefined ? input.updates.apiToken.trim() || null
      : currentApiToken || verified.apiToken?.trim() || null;
  // 打码值留给初始化报告，不能覆盖原来选中的完整 Key。
  const apiToken = !managed && isMaskedTokenValue(candidateApiToken) ? currentApiToken : candidateApiToken;
  const status = input.reactivate ? 'active' : input.updates?.status ?? account.status ?? 'active';
  const refresh = status !== 'disabled';
  if (!sameIdentity) {
    const result = await commitVerifiedAccountIdentity(account, site, {
      operationKey: randomUUID(), expectedRevision: account.identityRevision, credentialMode: 'session',
      accessToken: input.accessToken, apiToken, username, platformUserId, proxyUrl: getProxyUrlFromExtraConfig(baseExtraConfig), status,
      sub2apiAuth, managementPrincipal: verified.managementPrincipal,
      displayMetadata: getAccountDisplayMetadata(baseExtraConfig),
      metadataUpdates: { checkinEnabled: input.updates?.checkinEnabled, unitCost: input.updates?.unitCost, isPinned: input.updates?.isPinned, sortOrder: input.updates?.sortOrder },
    });
    const convergence = await convergeAccountMutation({ accountId: account.id, expectedIdentityRevision: result.revision, preferredApiToken: managed ? null : candidateApiToken, defaultTokenSource: 'sync', refreshBalance: refresh, refreshModels: refresh, rebuildRoutes: true, continueOnError: true });
    const saved: Account | undefined = await db.select().from(schema.accounts).where(and(eq(schema.accounts.id, account.id), eq(schema.accounts.identityRevision, result.revision))).get();
    if (!saved) throw new ResourceIdentityError(409, '本次身份更新已提交，但连接身份随后再次变更，请重新读取');
    return { account: saved, convergence, identityChanged: true, apiTokenFound: Boolean(apiToken) };
  }
  const updates = {
    ...input.updates, accessToken: input.accessToken, apiToken, username, status,
    extraConfig: mergeAccountExtraConfig(baseExtraConfig, { credentialMode: 'session', ...(platformUserId !== undefined ? { platformUserId } : {}), ...(sub2apiAuth ? { sub2apiAuth } : {}) }),
  };
  const preferredApiToken = input.updates?.apiToken === undefined && currentApiToken ? undefined : candidateApiToken;
  const result = await applyAccountUpdateWorkflow({
    accountId: account.id, expectedIdentityRevision: account.identityRevision, expectedAccount: account, expectedSite: site,
    verifiedPlatformUserId: platformUserId, updates, preferredApiToken,
    preferredApiTokenChosenByUser: input.updates?.apiToken !== undefined,
    refreshBalance: replaceSession && refresh, refreshModels: refresh, continueOnError: true,
  });
  return { ...result, identityChanged: false, apiTokenFound: Boolean(apiToken) };
}
