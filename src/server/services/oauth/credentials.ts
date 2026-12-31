import { createHash } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';
import { mergeAccountExtraConfig } from '../accountExtraConfig.js';
import {
  AccountUpdateConflictError,
  ResourceIdentityError,
  withAccountIdentityTransaction,
} from '../accountIdentityTransaction.js';
import {
  buildOauthInfoFromAccount,
  buildStoredOauthStateFromAccount,
  checkCodexAccountKey,
  getExpectedCodexAccountId,
  getOauthInfoFromAccount,
  type OauthInfo,
} from './oauthAccount.js';
import { getOAuthProviderDefinition } from './providers.js';
import { resolveOauthAccountProxyUrl } from './requestProxy.js';

type OauthAccount = typeof schema.accounts.$inferSelect;

export function codexAccountsConflict(previous: OauthInfo, incoming: OauthInfo) {
  const previousId = getExpectedCodexAccountId(previous);
  const incomingId = getExpectedCodexAccountId(incoming);
  if (previousId && incomingId) return previousId !== incomingId;
  const previousEmail = previous.email || (previous.accountKey?.includes('@') ? previous.accountKey : undefined);
  const incomingEmail = incoming.email || (incoming.accountKey?.includes('@') ? incoming.accountKey : undefined);
  return !!previousEmail && !!incomingEmail && previousEmail.toLowerCase() !== incomingEmail.toLowerCase();
}

export type RestoredOauthRevision = {
  fromRevision: number;
  toRevision: number;
  siteId: number;
  credentialFingerprint: string;
};
const restoredOauthRevisionByAccountId = new Map<number, RestoredOauthRevision>();

// 回滚后可能还有旧代次的换新在途。只保留凭据指纹，写入时再持锁比对两枚令牌。
export function oauthCredentialFingerprint(accessToken: string, refreshToken: string) {
  return createHash('sha256').update(JSON.stringify([accessToken, refreshToken])).digest('hex');
}

// 同一主体可以继续换新凭据。恢复提示和跨代次换新只需核对站点、工作区和连接键。
export function oauthIdentityFingerprint(account: OauthAccount) {
  const oauth = getOauthInfoFromAccount(account);
  return createHash('sha256').update(JSON.stringify([
    account.siteId, oauth?.provider, oauth?.projectId, oauth?.accountKey, oauth?.accountId,
    getExpectedCodexAccountId(oauth) ? undefined : oauth?.email?.toLowerCase(),
  ])).digest('hex');
}

export function withRenewedCredentials(previous: OauthAccount, accessToken: string, renewed: OauthInfo | null): OauthAccount {
  const original = getOauthInfoFromAccount(previous);
  if (!renewed || !original || original.provider !== renewed.provider || original.projectId !== renewed.projectId
    || codexAccountsConflict(original, renewed)) {
    throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
  }
  return {
    ...previous,
    accessToken,
    oauthAccountKey: renewed.accountKey || previous.oauthAccountKey,
    extraConfig: mergeAccountExtraConfig(previous.extraConfig, {
      oauth: buildStoredOauthStateFromAccount(previous, {
        accountId: renewed.accountId, accountKey: renewed.accountKey,
        refreshToken: renewed.refreshToken, idToken: renewed.idToken, tokenExpiresAt: renewed.tokenExpiresAt,
      }),
    }),
    updatedAt: new Date().toISOString(),
  };
}

// 同凭据的导入共用换新结果，但只有最后一次保存的导入可以提交目录、启用或回滚。
export type OauthUpsertAttempt = {
  staged: boolean;
  stagedConfig: OauthAccount['extraConfig'];
  savedSettings: Record<string, unknown>;
  rollback: {
    account: OauthAccount | null;
    models?: Array<typeof schema.modelAvailability.$inferSelect>;
    modelsReplaced: boolean;
    keepDisabled: boolean;
  };
  credentials: { account: OauthAccount; renewed: boolean };
};
const latestOauthUpsertByAccountId = new Map<number, OauthUpsertAttempt>();

export function isOauthAccountImportStaged(accountId: number) {
  return latestOauthUpsertByAccountId.get(accountId)?.staged === true;
}

export function keepStagedOauthAccountDisabled(accountId: number) {
  const attempt = latestOauthUpsertByAccountId.get(accountId);
  if (attempt?.staged) attempt.rollback.keepDisabled = true;
}

export function forgetRestoredOauthRevision(accountId: number) {
  restoredOauthRevisionByAccountId.delete(accountId);
}

export function pendingOauthUpsert(accountId: number) {
  return latestOauthUpsertByAccountId.get(accountId);
}

export function trackOauthUpsert(accountId: number, attempt: OauthUpsertAttempt) {
  latestOauthUpsertByAccountId.set(accountId, attempt);
  const isCurrent = () => latestOauthUpsertByAccountId.get(accountId) === attempt;
  return {
    isCurrent,
    markRolledBack(restored?: RestoredOauthRevision) {
      attempt.staged = false;
      if (restored && isCurrent()) restoredOauthRevisionByAccountId.set(accountId, restored);
    },
    finish() {
      if (isCurrent()) latestOauthUpsertByAccountId.delete(accountId);
    },
  };
}

export type OauthRefreshOptions = {
  preserveStatus?: boolean;
  skipDisabled?: boolean;
  expectedCodexAccountKey?: string;
};

export async function refreshOauthAccessToken(
  accountId: number, expectedIdentityRevision?: number, options?: OauthRefreshOptions,
) {
  const account = await db.select().from(schema.accounts)
    .where(eq(schema.accounts.id, accountId))
    .get();
  if (!account) {
    throw new Error('没有找到这个 OAuth 连接，请刷新页面');
  }
  if (expectedIdentityRevision !== undefined && account.identityRevision !== expectedIdentityRevision) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更，取消旧请求刷新');
  // 额度请求等待 401 的过程中，用户或导入流程可能已经停用了连接。
  if (options?.skipDisabled && account.status === 'disabled') throw new Error('连接已停用');
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth?.refreshToken) {
    throw new Error('OAuth 缺少刷新令牌，请重新授权');
  }
  const { refreshToken } = oauth;
  const definition = getOAuthProviderDefinition(oauth.provider);
  if (!definition) {
    throw new Error(`不支持的 OAuth 提供方：${oauth.provider}`);
  }

  const refreshed = await definition.refreshAccessToken({
    refreshToken,
    oauth: {
      projectId: oauth.projectId,
      providerData: oauth.providerData,
    },
    proxyUrl: await resolveOauthAccountProxyUrl({
      siteId: account.siteId,
      extraConfig: account.extraConfig,
    }),
  });
  const buildRefreshedOauth = (latest: OauthAccount, current: OauthInfo) => {
    let nextAccountId = refreshed.accountId || current.accountId;
    let nextAccountKey = refreshed.accountKey || current.accountKey || refreshed.accountId || current.accountId;
    if (oauth.provider === 'codex') {
      // 等到写入前再读取共享换新的约束，涵盖等待上游期间加入的导入。
      const expectedId = options?.expectedCodexAccountKey || getExpectedCodexAccountId(oauth);
      const currentId = getExpectedCodexAccountId(current);
      const renewedId = refreshed.accountId || refreshed.accountKey;
      checkCodexAccountKey(expectedId, renewedId);
      checkCodexAccountKey(currentId, renewedId);
      if (!expectedId && !currentId) {
        checkCodexAccountKey(oauth.email?.toLowerCase(), refreshed.email?.toLowerCase());
      }
      nextAccountId = renewedId || current.accountId;
      nextAccountKey = currentId ? current.accountKey : renewedId || current.accountKey;
    }
    return buildOauthInfoFromAccount(latest, {
      provider: current.provider,
      accountId: nextAccountId,
      accountKey: nextAccountKey,
      email: refreshed.email || current.email,
      planType: refreshed.planType || current.planType,
      projectId: refreshed.projectId || current.projectId,
      refreshToken: refreshed.refreshToken || current.refreshToken,
      tokenExpiresAt: refreshed.tokenExpiresAt || current.tokenExpiresAt,
      idToken: refreshed.idToken || current.idToken,
      providerData: {
        ...current.providerData,
        ...refreshed.providerData,
      },
    });
  };
  const writeRefresh = async (database: typeof db, latest: OauthAccount, restored?: RestoredOauthRevision) => {
    const current = getOauthInfoFromAccount(latest);
    if (restored && (restoredOauthRevisionByAccountId.get(accountId) !== restored
      || oauthIdentityFingerprint(latest) !== oauthIdentityFingerprint(account))) {
      throw new AccountUpdateConflictError('OAuth 连接身份已变更');
    }
    if (!current || latest.accessToken !== account.accessToken || current.refreshToken !== refreshToken) {
      throw new ResourceIdentityError(409, '刷新期间 OAuth 凭据已变更');
    }
    const nextOauth = buildRefreshedOauth(latest, current);
    const extraConfig = mergeAccountExtraConfig(latest.extraConfig, {
      credentialMode: 'session',
      oauth: buildStoredOauthStateFromAccount(latest, nextOauth),
    });
    await database.update(schema.accounts).set({
      accessToken: refreshed.accessToken,
      oauthProvider: current.provider,
      oauthAccountKey: nextOauth.accountKey || nextOauth.accountId || null,
      oauthProjectId: nextOauth.projectId || null,
      extraConfig,
      ...(!restored && !options?.preserveStatus && { status: latest.status === 'disabled' ? 'disabled' : 'active' }),
      updatedAt: new Date().toISOString(),
    }).where(eq(schema.accounts.id, accountId)).run();
    return {
      accountId,
      identityRevision: latest.identityRevision,
      accessToken: refreshed.accessToken,
      accountKey: nextOauth.accountKey || nextOauth.accountId,
      extraConfig,
    };
  };
  const result = await withAccountIdentityTransaction(accountId, account.identityRevision, writeRefresh).catch((error: unknown) => {
    if (!(error instanceof AccountUpdateConflictError) || oauth.provider !== 'codex') throw error;
    const attempt = latestOauthUpsertByAccountId.get(accountId);
    if (!attempt?.staged) {
      const restored = restoredOauthRevisionByAccountId.get(accountId);
      if (!restored || restored.fromRevision !== account.identityRevision || restored.siteId !== account.siteId
        || restored.credentialFingerprint !== oauthCredentialFingerprint(account.accessToken, refreshToken)) throw error;
      return withAccountIdentityTransaction(accountId, restored.toRevision,
        (database, latest) => writeRefresh(database, latest, restored));
    }
    // 旧令牌已在上游消耗。只更新匹配的回滚快照，暂存行和旧请求仍按代次隔离。
    const original = attempt.rollback.account;
    if (attempt.credentials.account.identityRevision <= account.identityRevision
      || !original || original.identityRevision !== account.identityRevision || original.siteId !== account.siteId) throw error;
    const previous = getOauthInfoFromAccount(original);
    if (previous?.provider === 'codex' && previous.refreshToken === refreshToken && !codexAccountsConflict(oauth, previous)) {
      try {
        attempt.rollback.account = withRenewedCredentials(original, refreshed.accessToken, buildRefreshedOauth(original, previous));
      } catch {
        // 换新主体不匹配时保留原快照，仍向旧请求报告代次冲突。
      }
    }
    throw error;
  });
  const restored = restoredOauthRevisionByAccountId.get(accountId);
  if (restored && restored.toRevision <= result.identityRevision) restoredOauthRevisionByAccountId.delete(accountId);
  return result;
}
