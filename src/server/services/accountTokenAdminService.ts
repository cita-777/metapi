import { and, eq } from 'drizzle-orm';
import type { z } from 'zod';
import {
  accountTokenBatchSchema, accountTokenListSchema, accountTokenReassignSchema, accountTokenSaveSchema,
  accountTokenTargetSchema, maskedAccountTokenSchema, tokenOwnerSchema, upstreamTokenCreateSchema, type AccountTokenTarget, type TokenOwner,
} from '../../shared/keyAdminContracts.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { exactTextMatch } from '../db/textComparison.js';
import { mapWithConcurrency, withTimeout } from '../shared/async.js';
import { isSiteDisabled } from '../shared/siteStatus.js';
import { getProxyUrlFromExtraConfig, isApiKeyConnection, resolvePlatformUserId } from './accountExtraConfig.js';
import { reassignAccountToken, ResourceIdentityError } from './accountIdentityService.js';
import { AccountUpdateConflictError, lockAccountIdentity, withAccountIdentityTransaction } from './accountIdentityTransaction.js';
import { isAccountTokenCurrentIdentity, readAccountTokenModelAllowlist, serializeAccountTokenModelAllowlist } from './accountTokenModelPolicy.js';
import {
  ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED, AccountTokenSyncBusyError, ensureDefaultTokenForAccount,
  externalAccountTokenSource, insertManualAccountToken, isReadyAccountToken, type NewAccountTokenOptions,
  isMaskedPendingAccountToken, isMaskedTokenValue, isUsableAccountToken, maskToken, normalizeTokenForDisplay,
  repairDefaultTokenForDatabase, resolveAccountTokenValueStatus, setDefaultInTransaction,
  syncTokensFromUpstreamInTransaction, tokenVersionWhere, updateManualAccountToken, withAccountTokenSyncLock,
} from './accountTokenService.js';
import { hideCredentialEchoes } from './credentialDisplayText.js';
import { verifyModelKey } from './accountTokenVerification.js';
import { KeyAdminError, parseKeyInput, readKeyData, readKeySecret, runKeyBatch, type SecretReadAccess } from './keyAdminAccess.js';
import { createManagedModelKey, ManagedModelKeySaveError, requireModelKeyCreationOptions } from './managedModelKeyService.js';
import { ApiTokenCreationError, DEFAULT_API_TOKEN_NAME, type PlatformAdapter } from './platforms/base.js';
import { refreshModelsForAccount } from './modelService.js';
import { restoreOpenRouterToken } from './openRouterKeyManagement.js';
import { getAdapter } from './platforms/index.js';
import { rebuildRoutesOnly } from './routeRefreshWorkflow.js';
import { withAccountProxyOverride } from './siteProxy.js';
import { requireUnchangedSite } from './siteWriteScope.js';
import { invalidateTokenRouterCache } from './tokenRouter.js';

type Account = typeof schema.accounts.$inferSelect;
type Site = typeof schema.sites.$inferSelect;
type Token = typeof schema.accountTokens.$inferSelect;
type Connection = { accounts: Account; sites: Site };
type TokenRow = Connection & { account_tokens: Token };

function tokenQuery() {
  return db.select().from(schema.accountTokens)
    .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id));
}

export function listAdminAccountTokens(input: unknown = {}) {
  return readKeyData(async () => {
    const { accountId } = parseKeyInput(accountTokenListSchema, input);
    const rows: TokenRow[] = await tokenQuery()
      .where(accountId ? eq(schema.accountTokens.accountId, accountId) : undefined)
      .orderBy(schema.accountTokens.id).all();
    return rows.filter(({ accounts }) => !isApiKeyConnection(accounts)).map(({ accounts, sites, account_tokens }) => {
      const { token, ...metadata } = account_tokens;
      const hide = hideCredentialEchoes(token, accounts.accessToken, accounts.apiToken);
      return maskedAccountTokenSchema.parse({
        ...metadata, tokenMasked: maskToken(token, sites.platform) || '***',
        name: hide(metadata.name), tokenGroup: metadata.tokenGroup && hide(metadata.tokenGroup),
        source: metadata.source && hide(metadata.source),
        modelAllowlist: readAccountTokenModelAllowlist(metadata.modelAllowlist)?.map(hide) ?? null,
        enabled: !!metadata.enabled, isDefault: !!metadata.isDefault,
        valueStatus: resolveAccountTokenValueStatus(account_tokens),
        account: { id: accounts.id, username: accounts.username && hide(accounts.username), status: accounts.status, identityRevision: accounts.identityRevision },
        site: { id: sites.id, name: hide(sites.name), platform: normalizePlatformAlias(sites.platform) },
      });
    });
  });
}

async function readConnection({ accountId, expectedIdentityRevision }: TokenOwner) {
  const row: Connection | undefined = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id)).where(eq(schema.accounts.id, accountId)).get();
  if (!row) throw new KeyAdminError('not_found');
  if (row.accounts.identityRevision !== expectedIdentityRevision) throw new KeyAdminError('conflict');
  return row;
}

async function readToken(id: number) {
  const row: TokenRow | undefined = await tokenQuery().where(eq(schema.accountTokens.id, id)).get();
  if (!row) throw new KeyAdminError('not_found');
  if (isApiKeyConnection(row.accounts)) throw new KeyAdminError('unsupported');
  return row;
}

function checkTarget(token: Token, owner: Account, target: AccountTokenTarget) {
  if (owner.id !== target.accountId || owner.identityRevision !== target.expectedIdentityRevision
    || token.revision !== target.expectedRevision || !isAccountTokenCurrentIdentity(token, owner)) {
    throw new KeyAdminError('conflict');
  }
  if (isMaskedPendingAccountToken(token) || !token.token.trim()) throw new KeyAdminError('masked_pending');
}

export async function readAccountTokenSecret(input: unknown, access: SecretReadAccess) {
  const target = parseKeyInput(accountTokenTargetSchema, input);
  return readKeySecret({ kind: 'accountToken', id: target.id }, access, async () => {
    const { accounts, account_tokens: token, sites } = await readToken(target.id);
    checkTarget(token, accounts, target);
    if (usesManagementKey(sites.platform)) throw new KeyAdminError('unsupported');
    return normalizeTokenForDisplay(token.token, sites.platform);
  });
}

function tokenFailure(error: unknown) {
  if (error instanceof KeyAdminError) return error;
  if (error instanceof AccountTokenSyncBusyError) return new KeyAdminError('busy');
  if (error instanceof AccountUpdateConflictError) return new KeyAdminError('conflict');
  if (error instanceof ResourceIdentityError) {
    if (error.statusCode === 409) return new KeyAdminError('conflict');
    if (error.statusCode === 404) return new KeyAdminError('not_found');
    return new KeyAdminError('verification_failed');
  }
  return new KeyAdminError('unconfirmed');
}

export async function setAdminDefaultToken(input: unknown) {
  const target = parseKeyInput(accountTokenTargetSchema, input);
  try {
    await withAccountIdentityTransaction(target.accountId, target.expectedIdentityRevision, async (tx, owner) => {
      if (isApiKeyConnection(owner)) throw new KeyAdminError('unsupported');
      const token: Token | undefined = await tx.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, target.id)).get();
      if (!token) throw new KeyAdminError('not_found');
      checkTarget(token, owner, target);
      if (!isUsableAccountToken(token)) throw new KeyAdminError('disabled');
      await setDefaultInTransaction(tx, token);
    });
  } catch (error) {
    throw tokenFailure(error);
  }
  invalidateTokenRouterCache();
  return { committed: true, id: target.id, accountId: target.accountId } as const;
}

export async function reassignAdminAccountToken(input: unknown) {
  const { id, ...command } = parseKeyInput(accountTokenReassignSchema, input);
  try {
    // 复用归属校验、双连接锁、操作登记与旧通道失效。重放登记不再执行上游验证。
    const result = await reassignAccountToken(id, command);
    return {
      committed: result.committed, id: result.resourceId, revision: result.revision,
      disabledChannels: result.disabledChannels, coverage: result.coverage,
    };
  } catch (error) {
    throw tokenFailure(error);
  }
}

async function refreshCoverage(owners: TokenOwner[]) {
  const refresh = await mapWithConcurrency(owners, 3, async ({ accountId, expectedIdentityRevision }) => {
    try {
      const { status } = await refreshModelsForAccount(accountId, { expectedIdentityRevision });
      return { accountId, status };
    } catch {
      return { accountId, status: 'failed' as const };
    }
  });
  let rebuild: 'success' | 'failed' | null = null;
  if (owners.length) {
    try {
      await rebuildRoutesOnly();
      rebuild = 'success';
    } catch {
      rebuild = 'failed';
    }
  }
  return { refresh, rebuild };
}

/** 刷新失败后只运行这一项，不再创建、迁移或同步令牌。 */
export async function refreshAdminTokenCoverage(input: unknown) {
  const owner = parseKeyInput(tokenOwnerSchema, input);
  await readKeyData(() => readConnection(owner));
  return refreshCoverage([owner]);
}

export async function saveAdminAccountToken(input: unknown) {
  const command = parseKeyInput(accountTokenSaveSchema, input);
  const { accounts: account, sites: site } = await readKeyData(() => readConnection(command));
  if (isApiKeyConnection(account)) throw new KeyAdminError('unsupported');
  if (usesManagementKey(site.platform)) {
    try {
      await verifyModelKey(site, command.token, getProxyUrlFromExtraConfig(account.extraConfig));
    } catch {
      throw new KeyAdminError('verification_failed');
    }
  }
  let id: number;
  try {
    id = await insertManualAccountToken(account, {
      verifiedSite: site, token: command.token, name: command.name, group: command.group,
      enabled: command.enabled, isDefault: command.isDefault,
      modelAllowlist: serializeAccountTokenModelAllowlist(command.modelAllowlist ?? null),
    });
  } catch (error) {
    throw tokenFailure(error);
  }
  invalidateTokenRouterCache();
  return { committed: true, id, accountId: account.id, coverage: await refreshCoverage([command]) } as const;
}

async function importAccountTokens(owner: TokenOwner, activeOnly: boolean) {
  const { accounts: account, sites: site } = await readConnection(owner);
  const skip = (reason: 'account_inactive' | 'site_disabled' | 'apikey_connection' | 'metadata_only' | 'missing_access_token') => ({ accountId: account.id, status: 'skipped' as const, reason });
  if (activeOnly && account.status !== 'active') return skip('account_inactive');
  if (isSiteDisabled(site.status)) return skip('site_disabled');
  if (isApiKeyConnection(account)) return skip('apikey_connection');
  if (usesManagementKey(site.platform)) return skip('metadata_only');
  if (!account.accessToken) {
    if (!account.apiToken) return skip('missing_access_token');
    const defaultTokenId = await ensureDefaultTokenForAccount(account.id, account.apiToken, {
      name: 'default', source: 'legacy', expectedIdentityRevision: owner.expectedIdentityRevision,
    });
    if (!defaultTokenId) return skip('missing_access_token');
    return { accountId: account.id, status: 'synced' as const, created: 0, updated: 0, defaultTokenId };
  }

  const adapter = getAdapter(site.platform);
  if (!adapter) throw new KeyAdminError('unsupported');
  return syncFromPanel(account, site, adapter);
}

type Creation = z.output<typeof upstreamTokenCreateSchema>;

async function syncFromPanel(
  account: Account, site: Site, adapter: PlatformAdapter, requested?: NewAccountTokenOptions & { isDefault?: boolean },
) {
  const userId = resolvePlatformUserId(account.extraConfig, account.username);
  const proxy = getProxyUrlFromExtraConfig(account.extraConfig);
  const read = <T>(operation: () => Promise<T>) => withTimeout(
    () => withAccountProxyOverride(proxy, operation), 15_000, '令牌同步失败',
  ).catch(() => { throw new KeyAdminError('upstream_failed'); });
  let tokens = await read(() => adapter.getApiTokens(site.url, account.accessToken, userId));
  if (!tokens.length) {
    const fallback = await read(() => adapter.getApiToken(site.url, account.accessToken, userId));
    if (!fallback?.trim() || isMaskedTokenValue(fallback)) return {
      accountId: account.id, status: 'skipped' as const, reason: 'no_upstream_tokens' as const,
    };
    tokens = [{ name: '', key: fallback, availabilityInferred: true }];
  }

  const imported: Awaited<ReturnType<typeof syncTokensFromUpstreamInTransaction>> = await db.transaction(async (tx: typeof db) => {
    await requireUnchangedSite(tx, site, site.status);
    const current = await lockAccountIdentity(tx, account.id, account.identityRevision);
    if (current.siteId !== site.id || current.status !== account.status || current.accessToken !== account.accessToken
      || getProxyUrlFromExtraConfig(current.extraConfig) !== proxy
      || resolvePlatformUserId(current.extraConfig, current.username) !== userId) throw new KeyAdminError('conflict');
    const synced = await syncTokensFromUpstreamInTransaction(account.id, tokens, tx, current, requested);
    // 导入时先停用可能匹配的新记录。只在唯一匹配、完整且上游可用时应用创建者的启用选择。
    if (requested && !requested.keepDisabled && synced.createdTokenIds?.length === 1) {
      const token: Token = await tx.select().from(schema.accountTokens)
        .where(eq(schema.accountTokens.id, synced.createdTokenIds[0])).get();
      if (isReadyAccountToken(token) && token.source !== ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED) {
        await tx.update(schema.accountTokens).set({ enabled: true }).where(tokenVersionWhere(token)).run();
        if (requested.isDefault) await setDefaultInTransaction(tx, token);
        else await repairDefaultTokenForDatabase(current.id, tx);
      }
    }
    return synced;
  });
  return { accountId: account.id, status: 'synced' as const, ...imported };
}

async function createUpstream(command: Creation) {
  const { accounts: account, sites: site } = await readConnection(command);
  const adapter = getAdapter(site.platform);
  if (!adapter || isApiKeyConnection(account) || !account.accessToken.trim() || isSiteDisabled(site.status)) {
    throw new KeyAdminError('unsupported');
  }
  const proxy = getProxyUrlFromExtraConfig(account.extraConfig);
  const { name, enabled, isDefault, group, unlimitedQuota, remainQuota, expiredTime, allowIps, modelLimitsEnabled, modelLimits } = command;
  const modelAllowlist = serializeAccountTokenModelAllowlist(command.modelAllowlist ?? null);
  if (usesManagementKey(site.platform)) {
    let creation;
    try {
      creation = requireModelKeyCreationOptions(command, 'token');
    } catch {
      throw new KeyAdminError('invalid_input');
    }
    const saved = await withAccountProxyOverride(proxy, () => createManagedModelKey({
      account, site, adapter, managementKey: account.accessToken, name, enabled, isDefault, modelAllowlist, ...creation,
    }));
    return saved.token.id;
  }

  if (command.limitUsd !== undefined || command.creationId !== undefined) throw new KeyAdminError('invalid_input');
  const userId = resolvePlatformUserId(account.extraConfig, account.username);
  const created = await withAccountProxyOverride(proxy, () => adapter.createApiToken(site.url, account.accessToken, userId, {
    name, group, unlimitedQuota, remainQuota, expiredTime, allowIps, modelLimitsEnabled, modelLimits,
  }));
  if (!created) throw new KeyAdminError('upstream_failed');
  // 上游已创建。即使读取、提交或唯一匹配失败，也只能提示单独同步核对。
  const synced = await syncFromPanel(account, site, adapter, {
    name: name ?? DEFAULT_API_TOKEN_NAME, group, modelAllowlist, keepDisabled: enabled === false, isDefault,
  }).catch(() => null);
  return synced?.status === 'synced' && synced.createdTokenIds?.length === 1 ? synced.createdTokenIds[0] : null;
}

export async function createAdminUpstreamToken(input: unknown) {
  const command = parseKeyInput(upstreamTokenCreateSchema, input);
  const { accountId } = command;
  let id: number | null;
  try {
    id = await withAccountTokenSyncLock(accountId, () => createUpstream(command));
  } catch (error) {
    if (error instanceof ManagedModelKeySaveError) {
      return {
        committed: true, accountId, id: null, local: 'unconfirmed', coverage: null,
        keyName: error.keyName, message: error.message,
      } as const;
    }
    if (error instanceof ApiTokenCreationError && error.outcome === 'not_created') throw new KeyAdminError('upstream_failed');
    throw tokenFailure(error);
  }
  invalidateTokenRouterCache();
  if (id === null) return { committed: true, accountId, id, local: 'unconfirmed', coverage: null } as const;
  return { committed: true, accountId, id, local: 'saved', coverage: await refreshCoverage([command]) } as const;
}

async function syncOwner(owner: TokenOwner, activeOnly: boolean) {
  const { accountId } = owner;
  const result = await withAccountTokenSyncLock(accountId, () => importAccountTokens(owner, activeOnly))
    .catch((error: unknown) => ({ accountId, status: 'failed' as const, reason: tokenFailure(error).code }));
  if (result.status === 'synced') invalidateTokenRouterCache();
  try {
    const synced = result.status === 'synced';
    await db.insert(schema.events).values({
      type: 'token', relatedId: accountId, relatedType: 'account', createdAt: new Date().toISOString(),
      level: synced ? 'info' : result.status === 'failed' ? 'error' : 'warning',
      title: synced ? '令牌同步成功' : result.status === 'failed' ? '令牌同步失败' : '令牌同步跳过',
      message: synced ? `新增 ${result.created}，更新 ${result.updated}` : result.reason,
    }).run();
  } catch { /* 事件记录不影响同步结果。 */ }
  return result;
}

export async function syncAdminAccountTokens(input: unknown) {
  const owner = parseKeyInput(tokenOwnerSchema, input);
  const result = await syncOwner(owner, false);
  return { ...result, coverage: result.status === 'synced' ? await refreshCoverage([owner]) : null };
}

export async function syncAllAdminAccountTokens(signal?: AbortSignal) {
  const owners: TokenOwner[] = await readKeyData(() => db.select({
    accountId: schema.accounts.id, expectedIdentityRevision: schema.accounts.identityRevision,
  }).from(schema.accounts).where(eq(schema.accounts.status, 'active')).orderBy(schema.accounts.id).all());
  const results = await mapWithConcurrency(owners, 3, async (owner) => signal?.aborted
    ? { accountId: owner.accountId, status: 'cancelled' as const }
    : syncOwner(owner, true));
  const committed = owners.filter((_, index) => results[index].status === 'synced');
  return { results, coverage: await refreshCoverage(committed) };
}

async function deleteToken({ accounts: account, sites: site, account_tokens: token }: TokenRow) {
  const adapter = getAdapter(site.platform);
  const remote = !usesManagementKey(site.platform) && isAccountTokenCurrentIdentity(token, account)
    && !isMaskedPendingAccountToken(token) && !isSiteDisabled(site.status) && !!account.accessToken?.trim() && !!adapter;
  if (remote) {
    const deleted = await withAccountProxyOverride(getProxyUrlFromExtraConfig(account.extraConfig), () =>
      adapter.deleteApiToken(site.url, account.accessToken, token.token, resolvePlatformUserId(account.extraConfig, account.username)));
    if (!deleted) throw new KeyAdminError('upstream_failed');
  }
  try {
    await db.transaction(async (tx: typeof db) => {
      await requireUnchangedSite(tx, site, site.status);
      await lockAccountIdentity(tx, account.id, account.identityRevision);
      const deleted = await tx.delete(schema.accountTokens).where(and(
        tokenVersionWhere(token), exactTextMatch(schema.accountTokens.token, token.token, runtimeDbDialect),
      )).run();
      if (deleted.changes !== 1) throw new KeyAdminError('conflict');
      await repairDefaultTokenForDatabase(account.id, tx);
    });
  } catch (error) {
    // 远端已经删除，不能让重试入口再提交删除。
    if (remote) throw new KeyAdminError('unconfirmed');
    throw error;
  }
}

export async function maintainAccountTokens(input: unknown, signal?: AbortSignal) {
  const command = parseKeyInput(accountTokenBatchSchema, input);
  return runKeyBatch(command.ids, async (id) => {
    try {
      const row = await readToken(id);
      const { accounts: owner, sites: site, account_tokens: token } = row;
      if (command.action === 'delete') {
        await deleteToken(row);
      } else {
        if (isMaskedPendingAccountToken(token)) throw new KeyAdminError('masked_pending');
        const enabled = command.action === 'enable';
        if (enabled && !isAccountTokenCurrentIdentity(token, owner)) throw new KeyAdminError('conflict');
        const source = externalAccountTokenSource(token.source);
        if (enabled === token.enabled && source === token.source) return 'unchanged';
        const changes = { enabled, source, revision: token.revision + 1, updatedAt: new Date().toISOString() };
        if (enabled && !token.enabled && usesManagementKey(site.platform)) {
          await restoreOpenRouterToken(owner, token, site, changes);
        } else {
          await updateManualAccountToken(owner, token, changes, undefined, site);
        }
      }
      invalidateTokenRouterCache();
      return 'updated';
    } catch (error) {
      throw tokenFailure(error);
    }
  }, signal);
}
