import { and, eq } from 'drizzle-orm';
import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { exactTextMatch } from '../db/textComparison.js';
import { parseRecordOrEmpty } from '../shared/values.js';
import { getPlatformUserIdFromExtraConfig, isApiKeyConnection } from './accountExtraConfig.js';
import { AccountUpdateConflictError, carryActiveTokensToIdentityRevision } from './accountIdentityTransaction.js';
import { savePastedModelKey } from './accountTokenService.js';
import { requireUnchangedSite } from './siteWriteScope.js';
import { invalidateSiteCaches } from './siteConfigurationService.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';
import {
  convergeAccountMutation,
  rebuildRoutesBestEffort,
} from './accountMutationWorkflow.js';

type AccountUpdateWorkflowInput = {
  accountId: number;
  expectedIdentityRevision?: number;
  expectedAccount?: typeof schema.accounts.$inferSelect;
  expectedSite?: typeof schema.sites.$inferSelect;
  verifiedPlatformUserId?: number;
  updates: Partial<typeof schema.accounts.$inferInsert>;
  onStatusWrite?: (accountId: number, status: string) => void;
  preferredApiToken?: string | null;
  preferredApiTokenChosenByUser?: boolean;
  refreshModels: boolean;
  refreshBalance?: boolean;
  preserveExpiredStatus?: boolean;
  allowInactiveModelRefresh?: boolean;
  reactivateAfterSuccessfulModelRefresh?: boolean;
  continueOnError?: boolean;
};

export { AccountUpdateConflictError };

function credentialMetadata(extraConfig: string | null) {
  const value = parseRecordOrEmpty(extraConfig);
  return JSON.stringify([value.sub2apiAuth, value.autoRelogin, value.oauth]);
}

export async function persistAccountUpdates(input: AccountUpdateWorkflowInput) {
  const source: typeof schema.accounts.$inferSelect | undefined = input.expectedAccount ?? await db.select().from(schema.accounts).where(eq(schema.accounts.id, input.accountId)).get();
  if (!source || (input.expectedIdentityRevision !== undefined && source.identityRevision !== input.expectedIdentityRevision)) {
    throw new AccountUpdateConflictError('连接身份已变更，请重新读取');
  }
  const next = { ...source, ...input.updates };
  const sourceOauth = getOauthInfoFromAccount(source);
  const nextOauth = getOauthInfoFromAccount(next);
  if (next.siteId !== source.siteId || isApiKeyConnection(next) !== isApiKeyConnection(source)
    || next.oauthProvider !== source.oauthProvider || next.oauthAccountKey !== source.oauthAccountKey || next.oauthProjectId !== source.oauthProjectId
    || sourceOauth?.provider !== nextOauth?.provider || sourceOauth?.accountKey !== nextOauth?.accountKey || sourceOauth?.projectId !== nextOauth?.projectId
    || (getPlatformUserIdFromExtraConfig(next.extraConfig) !== getPlatformUserIdFromExtraConfig(source.extraConfig)
      && !(getPlatformUserIdFromExtraConfig(source.extraConfig) === undefined && getPlatformUserIdFromExtraConfig(next.extraConfig) === input.verifiedPlatformUserId))) {
    throw new AccountUpdateConflictError('连接身份变更需要重新验证，请使用身份变更操作');
  }
  const credentialsChanged = next.accessToken !== source.accessToken || next.apiToken !== source.apiToken
    || credentialMetadata(next.extraConfig) !== credentialMetadata(source.extraConfig);
  const identityRevision = source.identityRevision + Number(credentialsChanged);
  const persistedUpdates: Partial<typeof schema.accounts.$inferInsert> = {
    ...input.updates,
    identityRevision,
    ...(input.preserveExpiredStatus ? { status: 'expired' } : {}),
    updatedAt: new Date().toISOString(),
  };

  const managed = usesManagementKey(input.expectedSite?.platform);
  await db.transaction(async (tx) => {
    if (input.expectedSite && managed) {
      await requireUnchangedSite(tx, input.expectedSite, input.expectedSite.status);
    } else if (input.expectedSite) {
      const site = input.expectedSite;
      const locked = await tx.update(schema.sites).set({ updatedAt: new Date().toISOString() })
        .where(and(eq(schema.sites.id, site.id), exactTextMatch(schema.sites.url, site.url, runtimeDbDialect), eq(schema.sites.platform, site.platform), eq(schema.sites.status, site.status))).run();
      if (locked.changes !== 1) throw new AccountUpdateConflictError('验证期间目标站点已变更，请重新读取并验证');
    }
    const persisted = await tx.update(schema.accounts)
      .set(persistedUpdates)
      .where(and(
        eq(schema.accounts.id, input.accountId), eq(schema.accounts.identityRevision, source.identityRevision),
        exactTextMatch(schema.accounts.status, source.status, runtimeDbDialect),
        exactTextMatch(schema.accounts.accessToken, source.accessToken, runtimeDbDialect),
        exactTextMatch(schema.accounts.apiToken, source.apiToken, runtimeDbDialect),
        exactTextMatch(schema.accounts.extraConfig, source.extraConfig, runtimeDbDialect),
        exactTextMatch(schema.accounts.updatedAt, source.updatedAt, runtimeDbDialect),
      ))
      .run();
    if (persisted.changes !== 1) throw new AccountUpdateConflictError('连接身份或配置已变更，请重新读取');
    if (credentialsChanged) {
      // 同一身份的凭据轮换保留令牌策略、默认关系及通道，但旧代次后台操作不能再提交。
      await carryActiveTokensToIdentityRevision(tx, source.id, source.identityRevision, identityRevision);
      if (isApiKeyConnection(source) && next.apiToken && source.apiToken && next.apiToken !== source.apiToken) {
        await tx.update(schema.accountTokens).set({ token: next.apiToken, updatedAt: new Date().toISOString() })
          .where(and(eq(schema.accountTokens.accountId, source.id), eq(schema.accountTokens.accountIdentityRevision, identityRevision), eq(schema.accountTokens.identityStatus, 'active'), exactTextMatch(schema.accountTokens.token, source.apiToken, runtimeDbDialect))).run();
      }
    }
    if (managed && input.preferredApiToken?.trim()) {
      await savePastedModelKey(tx, { id: source.id, identityRevision }, input.preferredApiToken);
    }
    // 持有账号锁时协调人工启停，避免导入在状态写入和通知之间完成激活或回滚。
    if (persistedUpdates.status) input.onStatusWrite?.(source.id, persistedUpdates.status);
  });
  if (credentialsChanged) invalidateSiteCaches();
  return identityRevision;
}

export async function applyAccountUpdateWorkflow(input: AccountUpdateWorkflowInput) {
  const identityRevision = await persistAccountUpdates(input);
  const isExpiredApiKeyRecoveryFlow = Boolean(
    input.preserveExpiredStatus
    && input.allowInactiveModelRefresh
    && input.reactivateAfterSuccessfulModelRefresh,
  );

  const convergence = await convergeAccountMutation({
    accountId: input.accountId,
    expectedIdentityRevision: identityRevision,
    // 手填模型 Key 已在站点锁内写入，刷新阶段不能再写一次。
    preferredApiToken: usesManagementKey(input.expectedSite?.platform) ? null : input.preferredApiToken,
    ...(input.preferredApiTokenChosenByUser ? { preferredApiTokenChosenByUser: true } : {}),
    defaultTokenSource: 'manual',
    refreshModels: input.refreshModels,
    ...(input.refreshBalance ? { refreshBalance: true, initializing: true } : {}),
    allowInactiveModelRefresh: input.allowInactiveModelRefresh,
    rebuildRoutes: false,
    continueOnError: input.continueOnError,
  });

  if (
    input.reactivateAfterSuccessfulModelRefresh
    && convergence.modelRefreshResult?.status === 'success'
  ) {
    await db.update(schema.accounts)
      .set({
        status: 'active',
        updatedAt: new Date().toISOString(),
      })
      .where(and(eq(schema.accounts.id, input.accountId), eq(schema.accounts.identityRevision, identityRevision), eq(schema.accounts.status, 'expired')))
      .run();
  }

  const shouldRebuildRoutes = !isExpiredApiKeyRecoveryFlow
    || convergence.modelRefreshResult?.status === 'success';
  const rebuiltRoutes = shouldRebuildRoutes && await rebuildRoutesBestEffort();

  const account: typeof schema.accounts.$inferSelect | undefined = await db.select()
    .from(schema.accounts)
    .where(and(eq(schema.accounts.id, input.accountId), eq(schema.accounts.identityRevision, identityRevision)))
    .get();

  if (!account) throw new AccountUpdateConflictError('本次更新已提交，但连接身份随后再次变更，请重新读取');

  return {
    account,
    convergence: { ...convergence, routeRebuildRequested: shouldRebuildRoutes, rebuiltRoutes },
  };
}
