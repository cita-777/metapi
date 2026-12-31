import { prepareAccountTokenVerification, verifyTypedKey } from './accountTokenVerification.js';
import { AccountVerificationError } from './accountVerificationDiagnostics.js';
import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { and, eq, inArray, sql } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { exactTextMatch } from '../db/textComparison.js';
import type { AccountIdentityChangeInput, TokenReassignInput } from '../contracts/resourceIdentityPayloads.js';
import { getAdapter } from './platforms/index.js';
import { getAccountDisplayMetadata, getCredentialModeFromExtraConfig, getPlatformUserIdFromExtraConfig, getProxyUrlFromExtraConfig, hasOauthProvider, isApiKeyConnection, mergeAccountExtraConfig, resolveVerifiedPlatformUserId } from './accountExtraConfig.js';
import { parseSiteProxyUrlInput, withAccountProxyOverride } from './siteProxy.js';
import { runWithSiteApiEndpointPool } from './siteApiEndpointService.js';
import { isMaskedTokenValue, normalizeTokenForDisplay, repairDefaultTokenForDatabase, savePastedModelKey } from './accountTokenService.js';
import { invalidateSiteCaches } from './siteConfigurationService.js';
import { requireUnchangedSite } from './siteWriteScope.js';
import { buildAccountModelContextLengthScope, clearModelContextLengthCache } from './modelContextLengthCache.js';

export class ResourceIdentityError extends Error {
  constructor(readonly statusCode: number, message: string) { super(message); }
}

function rejectIdentityRead(error: unknown, message: string): never {
  if (error instanceof ResourceIdentityError) throw error;
  throw new ResourceIdentityError(422, message);
}

type IdentityResult = {
  committed: true;
  resourceId: number;
  revision: number;
  quarantinedTokens: number;
  disabledChannels: number;
  detachedOAuthUnits: number;
  coverage: 'pending';
};

async function readOperation(operationKey: string, resourceType: string, resourceId: number, expectedRevision: number): Promise<IdentityResult | null> {
  const operation = await db.select().from(schema.resourceIdentityOperations).where(eq(schema.resourceIdentityOperations.operationKey, operationKey)).get();
  if (!operation) return null;
  if (operation.resourceType !== resourceType || operation.resourceId !== resourceId || operation.expectedRevision !== expectedRevision) throw new ResourceIdentityError(409, '操作标识已用于另一资源或身份代次');
  return JSON.parse(operation.result) as IdentityResult;
}

function accountIdentity(account: typeof schema.accounts.$inferSelect) {
  return { siteId: account.siteId, credentialMode: getCredentialModeFromExtraConfig(account.extraConfig), provider: account.oauthProvider, identityRevision: account.identityRevision };
}

export async function changeAccountIdentity(accountId: number, input: AccountIdentityChangeInput): Promise<IdentityResult> {
  const previous = await readOperation(input.operationKey, 'account', accountId, input.expectedRevision);
  if (previous) return previous;
  const source: typeof schema.accounts.$inferSelect | undefined = await db.select().from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!source) throw new ResourceIdentityError(404, '连接不存在');
  if (source.identityRevision !== input.expectedRevision) throw new ResourceIdentityError(409, '连接身份已变更，请重新读取并验证');
  const target: typeof schema.sites.$inferSelect | undefined = await db.select().from(schema.sites).where(eq(schema.sites.id, input.siteId)).get();
  if (!target || target.status !== 'active') throw new ResourceIdentityError(409, '目标站点不存在或已停用');
  const adapter = getAdapter(target.platform);
  if (!adapter) throw new ResourceIdentityError(400, '目标平台不支持此连接方式');
  const proxy = parseSiteProxyUrlInput(input.proxyUrl);
  if (!proxy.valid) throw new ResourceIdentityError(400, '代理地址无效');
  const verified = await withAccountProxyOverride(proxy.proxyUrl, async () => {
    if (usesManagementKey(target.platform)) {
      const result = await verifyTypedKey(target, adapter, input.accessToken, input.credentialMode)
        .catch((error: unknown) => { throw new ResourceIdentityError(422, error instanceof Error ? error.message : 'OpenRouter Key 验证失败'); });
      const apiKey = result.tokenType === 'apikey';
      return { username: null, apiToken: apiKey ? input.accessToken : null, accessToken: apiKey ? '' : input.accessToken,
        managementPrincipal: result.managementPrincipal, platformUserId: undefined };
    }
    if (input.credentialMode === 'apikey') {
      const misuse = adapter.describeApiKeyMisuse?.(input.accessToken);
      if (misuse) throw new ResourceIdentityError(422, misuse);
      const models = await runWithSiteApiEndpointPool(target, (endpoint) =>
        adapter.getModels(endpoint.baseUrl, input.accessToken, input.platformUserId, undefined, target))
        .catch((error: unknown) => rejectIdentityRead(error, '目标 API Key 模型获取失败，身份未变更'));
      if (models.length === 0) throw new ResourceIdentityError(422, '目标 API Key 未返回可用模型，身份未变更');
      return { username: null, apiToken: input.accessToken, accessToken: '', platformUserId: input.platformUserId };
    }
    const result = await runWithSiteApiEndpointPool(target, (endpoint) =>
      prepareAccountTokenVerification({ ...target, url: endpoint.baseUrl }, adapter, input.accessToken, input.platformUserId, input.platformUserId)
        .verifyReplacement())
      .catch((error: unknown) => {
        if (error instanceof AccountVerificationError) throw error;
        throw new ResourceIdentityError(422, error instanceof Error ? error.message : '目标凭据未通过 Session 验证，身份未变更');
      });
    if (result.tokenType !== 'session') throw new ResourceIdentityError(422, '目标凭据未通过 Session 验证，身份未变更');
    return {
      username: result.userInfo?.username ?? null,
      apiToken: result.apiToken ?? null,
      accessToken: input.accessToken,
      platformUserId: resolveVerifiedPlatformUserId(result.platformUserId, input.platformUserId, result.userInfo?.username),
    };
  });
  return commitVerifiedAccountIdentity(source, target, { ...input, ...verified, credentialMode: input.credentialMode, proxyUrl: proxy.proxyUrl });
}

export async function commitVerifiedAccountIdentity(
  source: typeof schema.accounts.$inferSelect,
  target: typeof schema.sites.$inferSelect,
  input: {
    /** 锁等待可能跨过授权期限，此时整笔身份变更必须回滚。 */
    assertAuthorizationCurrent?: () => void;
    managementPrincipal?: string;
    expectedRevision: number; operationKey: string; credentialMode: 'session' | 'apikey';
    accessToken: string; apiToken: string | null; username: string | null; platformUserId?: number;
    proxyUrl?: string | null; oauthProvider?: string; oauthAccountKey?: string; oauthProjectId?: string; oauthState?: Record<string, unknown>;
    status?: string; sub2apiAuth?: { refreshToken: string; tokenExpiresAt?: number };
    metadataUpdates?: Pick<Partial<typeof schema.accounts.$inferInsert>, 'checkinEnabled' | 'unitCost' | 'isPinned' | 'sortOrder'>;
    displayMetadata?: { displayName?: string; note?: string };
  },
): Promise<IdentityResult> {
  const accountId = source.id;
  const previous = await readOperation(input.operationKey, 'account', accountId, input.expectedRevision);
  if (previous) return previous;
  if (source.identityRevision !== input.expectedRevision) throw new ResourceIdentityError(409, '连接身份已变更，请重新读取并验证');
  const nextRevision = source.identityRevision + 1;
  const metadata = { ...getAccountDisplayMetadata(source.extraConfig), ...input.displayMetadata };
  const extraConfig = mergeAccountExtraConfig(undefined, { ...metadata, managementPrincipal: input.managementPrincipal, credentialMode: input.credentialMode, platformUserId: input.platformUserId, proxyUrl: input.proxyUrl ?? undefined, ...(input.oauthState ? { oauth: input.oauthState } : {}), ...(input.sub2apiAuth ? { sub2apiAuth: input.sub2apiAuth } : {}) });
  const managed = usesManagementKey(target.platform);
  const result = await db.transaction(async (tx) => {
    await requireUnchangedSite(tx, target, 'active');
    input.assertAuthorizationCurrent?.();
    const update = await tx.update(schema.accounts).set({
      siteId: target.id, username: input.username, accessToken: input.accessToken, apiToken: input.apiToken,
      status: input.status || (source.status === 'expired' ? 'active' : source.status),
      identityRevision: nextRevision, extraConfig, oauthProvider: input.oauthProvider ?? null, oauthAccountKey: input.oauthAccountKey ?? null, oauthProjectId: input.oauthProjectId ?? null,
      balance: 0, balanceUsed: 0, quota: 0, lastBalanceRefresh: null, lastCheckinAt: null,
      ...input.metadataUpdates,
      checkinEnabled: !managed && input.credentialMode === 'session' && (input.metadataUpdates?.checkinEnabled ?? source.checkinEnabled) === true, updatedAt: new Date().toISOString(),
    }).where(and(
      eq(schema.accounts.id, accountId),
      eq(schema.accounts.identityRevision, input.expectedRevision),
      exactTextMatch(schema.accounts.status, source.status, runtimeDbDialect),
      exactTextMatch(schema.accounts.extraConfig, source.extraConfig, runtimeDbDialect),
      exactTextMatch(schema.accounts.accessToken, source.accessToken, runtimeDbDialect),
      exactTextMatch(schema.accounts.apiToken, source.apiToken, runtimeDbDialect),
      exactTextMatch(schema.accounts.updatedAt, source.updatedAt, runtimeDbDialect),
    )).run();
    if (update.changes !== 1) throw new ResourceIdentityError(409, '验证期间连接身份已变更');
    const tokens = await tx.update(schema.accountTokens).set({ identityStatus: 'quarantined', enabled: false, isDefault: false, revision: sql`${schema.accountTokens.revision} + 1` }).where(eq(schema.accountTokens.accountId, accountId)).run();
    const channels = await tx.update(schema.routeChannels).set({ enabled: false }).where(eq(schema.routeChannels.accountId, accountId)).run();
    const units = await tx.delete(schema.oauthRouteUnitMembers).where(eq(schema.oauthRouteUnitMembers.accountId, accountId)).run();
    await tx.update(schema.modelAvailability).set({ available: false, latencyMs: null }).where(eq(schema.modelAvailability.accountId, accountId)).run();
    const tokenIds = await tx.select({ id: schema.accountTokens.id }).from(schema.accountTokens).where(eq(schema.accountTokens.accountId, accountId)).all();
    if (tokenIds.length > 0) await tx.update(schema.tokenModelAvailability).set({ available: false }).where(inArray(schema.tokenModelAvailability.tokenId, tokenIds.map((token) => token.id))).run();
    if (managed && input.credentialMode === 'session' && input.apiToken) {
      await savePastedModelKey(tx, { id: accountId, identityRevision: nextRevision }, input.apiToken);
    }
    const committed: IdentityResult = { committed: true, resourceId: accountId, revision: nextRevision, quarantinedTokens: tokens.changes, disabledChannels: channels.changes, detachedOAuthUnits: units.changes, coverage: 'pending' };
    await tx.insert(schema.resourceIdentityOperations).values({ operationKey: input.operationKey, resourceType: 'account', resourceId: accountId, expectedRevision: input.expectedRevision, beforeIdentity: JSON.stringify(accountIdentity(source)), afterIdentity: JSON.stringify({ siteId: target.id, credentialMode: input.credentialMode, provider: input.oauthProvider ?? null, identityRevision: nextRevision }), result: JSON.stringify(committed) }).run();
    input.assertAuthorizationCurrent?.();
    return committed;
  });
  clearModelContextLengthCache(buildAccountModelContextLengthScope(accountId));
  invalidateSiteCaches();
  return result;
}

export async function reassignAccountToken(tokenId: number, input: TokenReassignInput): Promise<IdentityResult> {
  const previous = await readOperation(input.operationKey, 'token', tokenId, input.expectedRevision);
  if (previous) return previous;
  const token: typeof schema.accountTokens.$inferSelect | undefined = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, tokenId)).get();
  if (!token) throw new ResourceIdentityError(404, '令牌不存在');
  if (token.revision !== input.expectedRevision) throw new ResourceIdentityError(409, '令牌已变更，请重新读取');
  const source = await db.select().from(schema.accounts).where(eq(schema.accounts.id, token.accountId)).get();
  if (!source) throw new ResourceIdentityError(409, '原连接不存在');
  if (isMaskedTokenValue(input.token)) throw new ResourceIdentityError(400, '迁移需要完整令牌');
  const target = await db.select().from(schema.accounts).innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id)).where(eq(schema.accounts.id, input.accountId)).get();
  if (!target || target.accounts.identityRevision !== input.targetIdentityRevision) throw new ResourceIdentityError(409, '目标连接身份已变更或不存在');
  if (target.accounts.status !== 'active' || target.sites.status !== 'active') throw new ResourceIdentityError(409, '目标连接或站点已停用');
  if (hasOauthProvider(target.accounts) || isApiKeyConnection(target.accounts)) throw new ResourceIdentityError(422, '目标连接不支持上游令牌归属验证');
  const adapter = getAdapter(target.sites.platform);
  if (!adapter) throw new ResourceIdentityError(422, '目标平台不支持令牌管理');
  const upstream = await withAccountProxyOverride(getProxyUrlFromExtraConfig(target.accounts.extraConfig),
    () => adapter.getApiTokens(target.sites.url, target.accounts.accessToken, getPlatformUserIdFromExtraConfig(target.accounts.extraConfig)))
    .catch((error: unknown) => rejectIdentityRead(error, '目标账户令牌列表获取失败，原令牌保持不变'));
  const owned = upstream.find((item) => !isMaskedTokenValue(item.key) && normalizeTokenForDisplay(item.key) === normalizeTokenForDisplay(input.token));
  if (!owned) throw new ResourceIdentityError(422, '目标账户未返回匹配的完整令牌，无法证明归属；原令牌保持不变');
  const result = await db.transaction(async (tx) => {
    const targetSite = await tx.select().from(schema.sites).where(and(
      eq(schema.sites.id, target.sites.id),
      exactTextMatch(schema.sites.url, target.sites.url, runtimeDbDialect),
      eq(schema.sites.platform, target.sites.platform),
      eq(schema.sites.status, 'active'),
    )).get();
    if (!targetSite) throw new ResourceIdentityError(409, '验证期间目标站点已变更');
    const owners = source.id === target.accounts.id ? [source] : [source, target.accounts].sort((left, right) => left.id - right.id);
    for (const owner of owners) {
      const locked = await tx.update(schema.accounts).set({ updatedAt: new Date().toISOString() })
        .where(and(
          eq(schema.accounts.id, owner.id),
          eq(schema.accounts.identityRevision, owner.identityRevision),
          sql`${schema.accounts.status} = ${owner.status}`,
          exactTextMatch(schema.accounts.accessToken, owner.accessToken, runtimeDbDialect),
          exactTextMatch(schema.accounts.extraConfig, owner.extraConfig, runtimeDbDialect),
        )).run();
      if (locked.changes !== 1) throw new ResourceIdentityError(409, '验证期间连接身份或凭据已变更');
    }
    const changed = await tx.update(schema.accountTokens).set({ accountId: input.accountId, token: input.token, source: 'sync', tokenGroup: owned.tokenGroup ?? null, accountIdentityRevision: input.targetIdentityRevision, revision: token.revision + 1, identityStatus: 'active', valueStatus: 'ready', isDefault: false, enabled: token.enabled === true && owned.enabled !== false, updatedAt: new Date().toISOString() }).where(and(eq(schema.accountTokens.id, tokenId), eq(schema.accountTokens.revision, input.expectedRevision), eq(schema.accountTokens.accountId, token.accountId))).run();
    if (changed.changes !== 1) throw new ResourceIdentityError(409, '验证期间令牌已变更');
    const channels = await tx.update(schema.routeChannels).set({ enabled: false }).where(eq(schema.routeChannels.tokenId, tokenId)).run();
    await tx.update(schema.tokenModelAvailability).set({ available: false }).where(eq(schema.tokenModelAvailability.tokenId, tokenId)).run();
    await repairDefaultTokenForDatabase(token.accountId, tx);
    await repairDefaultTokenForDatabase(input.accountId, tx);
    const committed: IdentityResult = { committed: true, resourceId: tokenId, revision: token.revision + 1, quarantinedTokens: 0, disabledChannels: channels.changes, detachedOAuthUnits: 0, coverage: 'pending' };
    await tx.insert(schema.resourceIdentityOperations).values({ operationKey: input.operationKey, resourceType: 'token', resourceId: tokenId, expectedRevision: input.expectedRevision, beforeIdentity: JSON.stringify({ accountId: token.accountId, accountIdentityRevision: token.accountIdentityRevision }), afterIdentity: JSON.stringify({ accountId: input.accountId, accountIdentityRevision: input.targetIdentityRevision }), result: JSON.stringify(committed) }).run();
    return committed;
  });
  invalidateSiteCaches();
  return result;
}

export async function refreshAccountIdentityCoverage(accountId: number, expectedRevision: number) {
  const account = await db.select().from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!account) throw new ResourceIdentityError(404, '连接不存在');
  if (account.identityRevision !== expectedRevision) throw new ResourceIdentityError(409, '连接身份已变更，请重新读取');
  const { refreshModelsForAccount } = await import('./modelService.js');
  const { rebuildRoutesOnly } = await import('./routeRefreshWorkflow.js');
  const result = await refreshModelsForAccount(accountId, { allowInactive: true, expectedIdentityRevision: expectedRevision });
  if (result.status !== 'success') return { success: false, message: result.errorMessage || '模型发现未完成', result };
  await rebuildRoutesOnly();
  invalidateSiteCaches();
  return { success: true, result };
}
