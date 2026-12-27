import { asNonEmptyString, isRecord } from '../../shared/values.js';
import { parsePositiveInteger } from '../../shared/numbers.js';
import { mapWithConcurrency } from '../../shared/async.js';
import { decodeOauthJwtClaims } from './providerPayload.js';
import { AccountUpdateConflictError, carryActiveTokensToIdentityRevision, withAccountIdentityTransaction } from '../accountIdentityTransaction.js';
import { createHash } from 'node:crypto';
import { commitVerifiedAccountIdentity, ResourceIdentityError } from '../accountIdentityService.js';
import { and, desc, eq, inArray, isNull, lt, or, sql } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../../db/index.js';
import { exactTextMatch } from '../../db/textComparison.js';
import { insertAndGetById } from '../../db/insertHelpers.js';
import {
  getAccountDisplayMetadata,
  getProxyUrlFromExtraConfig,
  getUseSystemProxyFromExtraConfig,
  mergeAccountExtraConfig,
  resolveProxyUrlFromExtraConfig,
} from '../accountExtraConfig.js';
import { MODEL_DISCOVERY_TIMEOUT_MS, refreshModelsForAccount, runCodexPostRefreshProbe } from '../modelService.js';
import * as routeRefreshWorkflow from '../routeRefreshWorkflow.js';
import {
  createOauthSession,
  getOauthSession,
  markOauthSessionError,
  markOauthSessionSuccess,
} from './sessionStore.js';
import { getOAuthLoopbackCallbackServerState } from './localCallbackServer.js';
import {
  getOAuthProviderDefinition,
  listOAuthProviderDefinitions,
  type OAuthProviderId,
  type OAuthProviderDefinition,
} from './providers.js';
import { withUnchangedSite } from '../siteWriteScope.js';
import { ensureOauthProviderSite, matchesOauthProviderSite } from './oauthSiteRegistry.js';
import {
  buildOauthInfo,
  buildOauthInfoFromAccount,
  buildStoredOauthState,
  buildStoredOauthStateFromAccount,
  checkCodexAccountKey,
  getExpectedCodexAccountId,
  getOauthInfoFromAccount,
  type OauthInfo,
  OauthImportValidationError,
} from './oauthAccount.js';
import { resolveOauthAccountProxyUrl, resolveOauthProviderProxyUrl } from './requestProxy.js';
import { ensureOauthIdentityBackfill } from './oauthIdentityBackfill.js';
import { buildQuotaSnapshotFromOauthInfo, refreshOauthQuotaSnapshot } from './quota.js';
import {
  listOauthRouteUnitsByAccountIds,
} from './routeUnitService.js';

type OAuthProviderMetadata = ReturnType<typeof listOauthProviders>[number];
const MANUAL_CALLBACK_DELAY_MS = 15_000;
const OAUTH_QUOTA_BATCH_REFRESH_CONCURRENCY = 4;
const MAX_OAUTH_IMPORT_BATCH_SIZE = 100;
type OauthExtraConfigInput = Parameters<typeof buildOauthInfo>[0];
type OauthProviderHeaderAccountInput = Pick<
  typeof schema.accounts.$inferSelect,
  'extraConfig' | 'oauthProvider' | 'oauthAccountKey' | 'oauthProjectId'
> & {
  extraConfig?: OauthExtraConfigInput;
};

type OAuthStartInstructions = {
  redirectUri: string;
  callbackPort: number;
  callbackPath: string;
  manualCallbackDelayMs: number;
  sshTunnelCommand?: string;
  sshTunnelKeyCommand?: string;
};

type ImportedNativeOauthJson = {
  type?: unknown;
  access_token?: unknown;
  refresh_token?: unknown;
  id_token?: unknown;
  email?: unknown;
  account_id?: unknown;
  account_key?: unknown;
  expired?: unknown;
  disabled?: unknown;
  last_refresh?: unknown;
};

export { OauthImportValidationError };

function throwOauthImportValidationError(message: string): never {
  throw new OauthImportValidationError(message);
}

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  return normalized === 'localhost'
    || normalized === '127.0.0.1'
    || normalized === '::1'
    || normalized === '[::1]';
}

function resolveSshTunnelHost(requestOrigin?: string): string | undefined {
  if (!requestOrigin) return undefined;
  try {
    const parsed = new URL(requestOrigin);
    if (!parsed.hostname || isLoopbackHost(parsed.hostname)) {
      return undefined;
    }
    return parsed.hostname;
  } catch {
    return undefined;
  }
}

function buildLoopbackInstructions(
  definition: OAuthProviderDefinition,
  requestOrigin?: string,
): OAuthStartInstructions {
  const sshHost = resolveSshTunnelHost(requestOrigin);
  return {
    redirectUri: definition.loopback.redirectUri,
    callbackPort: definition.loopback.port,
    callbackPath: definition.loopback.path,
    manualCallbackDelayMs: MANUAL_CALLBACK_DELAY_MS,
    sshTunnelCommand: sshHost
      ? `ssh -L ${definition.loopback.port}:127.0.0.1:${definition.loopback.port} root@${sshHost} -p 22`
      : undefined,
    sshTunnelKeyCommand: sshHost
      ? `ssh -i <path_to_your_key> -L ${definition.loopback.port}:127.0.0.1:${definition.loopback.port} root@${sshHost} -p 22`
      : undefined,
  };
}

function parseManualCallbackUrl(input: {
  callbackUrl: string;
  provider: string;
}) {
  const raw = asNonEmptyString(input.callbackUrl);
  if (!raw) {
    throw new Error('OAuth 回调地址无效');
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error('OAuth 回调地址无效');
  }

  const state = asNonEmptyString(parsed.searchParams.get('state'));
  const code = asNonEmptyString(parsed.searchParams.get('code'));
  const error = asNonEmptyString(parsed.searchParams.get('error'));
  const errorDescription = asNonEmptyString(parsed.searchParams.get('error_description'));
  if (!state || (!code && !error)) {
    throw new Error('OAuth 回调地址无效');
  }

  return {
    state,
    code,
    error: error
      ? (errorDescription ? `${error}: ${errorDescription}` : error)
      : undefined,
  };
}

function mapImportedOauthProvider(platform: string): OAuthProviderId | null {
  const normalized = platform.trim().toLowerCase();
  if (normalized === 'codex' || normalized === 'openai') return 'codex';
  if (normalized === 'claude' || normalized === 'anthropic') return 'claude';
  if (normalized === 'antigravity') return 'antigravity';
  return null;
}

function resolveImportedOauthIdentity(
  provider: OAuthProviderId,
  credentials: Record<string, unknown>,
): {
  accessToken: string;
  refreshToken?: string;
  tokenExpiresAt?: number;
  idToken?: string;
  email?: string;
  accountKey?: string;
  accountId?: string;
  planType?: string;
  projectId?: string;
  providerData?: Record<string, unknown>;
} {
  const idToken = asNonEmptyString(credentials.id_token);
  const claims = decodeOauthJwtClaims(idToken);
  const authClaim = claims?.['https://api.openai.com/auth'];
  const openAiAuth = isRecord(authClaim) ? authClaim : null;
  const accessToken = asNonEmptyString(credentials.access_token)
    || asNonEmptyString(credentials.session_token);
  if (!accessToken) {
    throwOauthImportValidationError('OAuth 凭据缺少 access_token 或 session_token');
  }

  const email = asNonEmptyString(credentials.email)
    || asNonEmptyString(claims?.email);
  const accountKey = asNonEmptyString(credentials.chatgpt_account_id)
    || asNonEmptyString(credentials.account_id)
    || asNonEmptyString(openAiAuth?.chatgpt_account_id)
    || asNonEmptyString(credentials.account_key)
    || email;
  const planType = asNonEmptyString(credentials.plan_type)
    || asNonEmptyString(openAiAuth?.chatgpt_plan_type);
  const tokenExpiresAt = parsePositiveInteger(credentials.expires_at)
    || parsePositiveInteger(credentials.token_expires_at);
  const providerData = isRecord(credentials.provider_data)
    ? credentials.provider_data
    : undefined;
  const projectId = asNonEmptyString(credentials.project_id)
    || asNonEmptyString(credentials.cloudaicompanionProject);

  return {
    accessToken,
    ...(asNonEmptyString(credentials.refresh_token) ? { refreshToken: asNonEmptyString(credentials.refresh_token) } : {}),
    ...(tokenExpiresAt ? { tokenExpiresAt } : {}),
    ...(idToken ? { idToken } : {}),
    ...(email ? { email } : {}),
    ...(accountKey ? { accountKey, accountId: accountKey } : {}),
    ...(planType ? { planType } : {}),
    ...(projectId ? { projectId } : {}),
    ...(providerData ? { providerData } : {}),
  };
}

function parseImportedOauthExpiry(value: unknown): number | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    return Math.trunc(value);
  }
  if (typeof value !== 'string') {
    throwOauthImportValidationError('OAuth 过期时间格式无效');
  }
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  if (/^\d+$/.test(trimmed)) {
    const parsedNumeric = Number.parseInt(trimmed, 10);
    if (Number.isFinite(parsedNumeric) && parsedNumeric > 0) {
      return parsedNumeric;
    }
  }
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) {
    throwOauthImportValidationError('OAuth 过期时间格式无效');
  }
  return parsed;
}

function resolveImportedNativeOauthIdentity(
  payload: ImportedNativeOauthJson,
): {
  provider: OAuthProviderId;
  disabled: boolean;
  exchange: {
    accessToken: string;
    refreshToken?: string;
    tokenExpiresAt?: number;
    email?: string;
    accountKey?: string;
    accountId?: string;
    planType?: string;
    idToken?: string;
    providerData?: Record<string, unknown>;
  };
  name: string;
} {
  const rawType = asNonEmptyString(payload.type);
  const payloadRecord = payload as Record<string, unknown>;
  if (rawType === 'sub2api-data' || rawType === 'sub2api-bundle' || Array.isArray(payloadRecord.accounts)) {
    throwOauthImportValidationError('请提供原生 OAuth JSON，不再支持 Sub2API 导出格式');
  }
  if ('accounts' in payloadRecord || 'proxies' in payloadRecord || 'version' in payloadRecord || 'exported_at' in payloadRecord) {
    throwOauthImportValidationError('请提供原生 OAuth JSON，不再支持 Sub2API 导出格式');
  }
  const provider = rawType ? mapImportedOauthProvider(rawType) : null;
  if (!provider) {
    throwOauthImportValidationError(`不支持的 OAuth 导入类型：${rawType || '未知'}`);
  }

  const accessToken = asNonEmptyString(payload.access_token);
  if (!accessToken) {
    throwOauthImportValidationError('OAuth 凭据缺少 access_token');
  }

  const derived = resolveImportedOauthIdentity(provider, payload as Record<string, unknown>);
  const explicitEmail = asNonEmptyString(payload.email);
  const explicitAccountId = asNonEmptyString(payload.account_id);
  const explicitAccountKey = asNonEmptyString(payload.account_key);
  const tokenExpiresAt = parseImportedOauthExpiry(payload.expired);

  const exchange = {
    ...derived,
    accessToken,
    ...(asNonEmptyString(payload.refresh_token) ? { refreshToken: asNonEmptyString(payload.refresh_token) } : {}),
    ...(tokenExpiresAt ? { tokenExpiresAt } : {}),
    ...(explicitEmail ? { email: explicitEmail } : {}),
    ...(explicitAccountId ? { accountId: explicitAccountId } : {}),
    ...(explicitAccountKey ? { accountKey: explicitAccountKey } : {}),
  };

  if (!exchange.accountKey && exchange.accountId) {
    exchange.accountKey = exchange.accountId;
  }
  if (!exchange.accountId && exchange.accountKey) {
    exchange.accountId = exchange.accountKey;
  }

  return {
    provider,
    disabled: payload.disabled === true,
    exchange,
    name: explicitEmail || explicitAccountKey || explicitAccountId || derived.email || derived.accountKey || derived.accountId || provider,
  };
}

function buildUsername(input: {
  email?: string;
  accountKey?: string;
  provider: string;
}) {
  return input.email || input.accountKey || `${input.provider}-user`;
}

function codexAccountsConflict(previous: OauthInfo, incoming: OauthInfo) {
  const previousId = getExpectedCodexAccountId(previous);
  const incomingId = getExpectedCodexAccountId(incoming);
  if (previousId && incomingId) return previousId !== incomingId;
  const previousEmail = previous.email || (previous.accountKey?.includes('@') ? previous.accountKey : undefined);
  const incomingEmail = incoming.email || (incoming.accountKey?.includes('@') ? incoming.accountKey : undefined);
  return !!previousEmail && !!incomingEmail && previousEmail.toLowerCase() !== incomingEmail.toLowerCase();
}

async function getNextAccountSortOrder(): Promise<number> {
  const row = await db.select({
    maxSortOrder: sql<number>`COALESCE(MAX(${schema.accounts.sortOrder}), -1)`,
  }).from(schema.accounts).get();
  return (row?.maxSortOrder ?? -1) + 1;
}

type OauthAccount = typeof schema.accounts.$inferSelect;

type RestoredOauthRevision = {
  fromRevision: number;
  toRevision: number;
  siteId: number;
  credentialFingerprint: string;
};
const restoredOauthRevisionByAccountId = new Map<number, RestoredOauthRevision>();

// 回滚后可能还有旧代次的换新在途。只保留凭据指纹，写入时再持锁比对两枚令牌。
function oauthCredentialFingerprint(accessToken: string, refreshToken: string) {
  return createHash('sha256').update(JSON.stringify([accessToken, refreshToken])).digest('hex');
}

function matchOauthCredentials(account: OauthAccount) {
  return and(
    eq(schema.accounts.id, account.id),
    eq(schema.accounts.identityRevision, account.identityRevision),
    exactTextMatch(schema.accounts.accessToken, account.accessToken, runtimeDbDialect),
  );
}

function withRenewedCredentials(previous: OauthAccount, accessToken: string, renewed: OauthInfo | null): OauthAccount {
  const original = getOauthInfoFromAccount(previous);
  if (!renewed || !original || codexAccountsConflict(original, renewed)) {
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

async function revertPersistedOauthAccount(tx: typeof db, input: {
  account: OauthAccount;
  keepRenewedCredentials: boolean;
  previousAccount: OauthAccount | null;
  previousTokensRevision: number | null;
  previousModelAvailability?: Array<typeof schema.modelAvailability.$inferSelect>;
}): Promise<RestoredOauthRevision | undefined> {
  const { id, identityRevision } = input.account;
  const match = matchOauthCredentials(input.account);
  if (!input.previousAccount) {
    // 刷新令牌可能只能用一次。导入换新后保留新凭据，但不让未完成的连接参与派发。
    const result = input.keepRenewedCredentials
      ? await tx.update(schema.accounts).set({ status: 'disabled' }).where(match).run()
      : await tx.delete(schema.accounts).where(match).run();
    if (result.changes !== 1) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
    return;
  }

  const previousAccount = input.keepRenewedCredentials
    ? withRenewedCredentials(input.previousAccount, input.account.accessToken, getOauthInfoFromAccount(input.account))
    : input.previousAccount;
  const restoredRevision = previousAccount.identityRevision === identityRevision ? identityRevision : identityRevision + 1;
  const restored = await tx.update(schema.accounts).set({
    identityRevision: restoredRevision,
    siteId: previousAccount.siteId,
    username: previousAccount.username,
    accessToken: previousAccount.accessToken,
    apiToken: previousAccount.apiToken,
    checkinEnabled: previousAccount.checkinEnabled,
    status: previousAccount.status,
    oauthProvider: previousAccount.oauthProvider,
    oauthAccountKey: previousAccount.oauthAccountKey,
    oauthProjectId: previousAccount.oauthProjectId,
    extraConfig: previousAccount.extraConfig,
    updatedAt: previousAccount.updatedAt,
  }).where(match).run();
  if (restored.changes !== 1) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
  if (input.previousTokensRevision != null && input.previousTokensRevision !== restoredRevision) {
    await carryActiveTokensToIdentityRevision(tx, id, input.previousTokensRevision, restoredRevision);
  }

  if (input.previousModelAvailability) {
    await tx.delete(schema.modelAvailability)
      .where(and(eq(schema.modelAvailability.accountId, id), eq(schema.modelAvailability.isManual, false)))
      .run();
    const previousAutomatic = input.previousModelAvailability.filter((row) => !row.isManual);
    if (previousAutomatic.length > 0) {
      await tx.insert(schema.modelAvailability).values(previousAutomatic.map((row) => ({
        accountId: previousAccount.id,
        modelName: row.modelName,
        available: row.available,
        isManual: row.isManual,
        latencyMs: row.latencyMs,
        checkedAt: row.checkedAt,
      }))).onConflictDoNothing().run();
    }
  }
  if (!input.keepRenewedCredentials && restoredRevision !== previousAccount.identityRevision) {
    const previous = getOauthInfoFromAccount(previousAccount);
    if (previous?.provider === 'codex' && previous.refreshToken) {
      return {
        fromRevision: previousAccount.identityRevision, toRevision: restoredRevision, siteId: previousAccount.siteId,
        credentialFingerprint: oauthCredentialFingerprint(previousAccount.accessToken, previous.refreshToken),
      };
    }
  }
}

function normalizeImportedOauthJsonItems(input: {
  data?: unknown;
  items?: unknown[];
}): unknown[] {
  const batchItems = Array.isArray(input.items)
    ? input.items
    : [];
  if (batchItems.length > 0) {
    return batchItems;
  }
  if (input.data === undefined) {
    return [];
  }
  return [input.data];
}

function codexActivationTimeout(imported: boolean, created: boolean) {
  const seconds = MODEL_DISCOVERY_TIMEOUT_MS / 1000;
  if (imported) {
    return created
      ? `已读取 Codex 令牌，但读取模型超时（${seconds} 秒）。本次连接未保存，请检查此连接使用的代理后重新导入`
      : `已读取 Codex 令牌，但读取模型超时（${seconds} 秒）。原连接保持不变，请检查此连接使用的代理后重新导入`;
  }
  return created
    ? `已获取 Codex 令牌，但读取模型超时（${seconds} 秒）。本次连接未保存，请检查此连接使用的代理后重新授权`
    : `已获取 Codex 令牌，但读取模型超时（${seconds} 秒）。原连接保持不变，请检查此连接使用的代理后重新授权`;
}

// 同凭据的导入共用换新结果，但只有最后一次保存的导入可以提交目录、启用或回滚。
type OauthUpsertAttempt = {
  staged: boolean;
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

// 额度查询也可能在目录请求期间完成换新，导入不会收到它的 onOauthRefreshed 回调。
function reconcileCodexCredentials(credentials: OauthUpsertAttempt['credentials'], latest: OauthAccount) {
  const previous = credentials.account;
  const before = getOauthInfoFromAccount(previous);
  const current = getOauthInfoFromAccount(latest);
  if (previous.identityRevision !== latest.identityRevision || previous.status !== latest.status
    || previous.siteId !== latest.siteId || before?.provider !== 'codex' || current?.provider !== 'codex'
    || codexAccountsConflict(before, current)) {
    throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
  }
  if (previous.accessToken !== latest.accessToken || before.refreshToken !== current.refreshToken) {
    credentials.account = latest;
    credentials.renewed = true;
  }
}

async function activatePersistedOauthAccount(input: {
  definition: OAuthProviderDefinition;
  exchange: {
    accessToken: string;
    refreshToken?: string;
    tokenExpiresAt?: number;
    email?: string;
    accountKey?: string;
    accountId?: string;
    planType?: string;
    projectId?: string;
    idToken?: string;
    providerData?: Record<string, unknown>;
  };
  rebindAccountId?: number;
  expectedIdentityRevision?: number;
  proxyUrl?: string | null;
  useSystemProxy?: boolean;
  persistedStatus?: 'active' | 'disabled';
  activateExistingAfterRefresh?: boolean;
  imported?: boolean;
}) {
  const rollbackSnapshotByRebindAccountId = typeof input.rebindAccountId === 'number' && input.rebindAccountId > 0
    ? await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, input.rebindAccountId))
      .all()
    : undefined;
  const codex = input.definition.metadata.provider === 'codex';
  const codexImport = codex && input.imported === true;
  const activateImport = codexImport && input.persistedStatus === 'active';
  const persisted = await upsertOauthAccount({
    definition: input.definition,
    exchange: input.exchange,
    imported: input.imported,
    rebindAccountId: input.rebindAccountId,
    expectedIdentityRevision: input.expectedIdentityRevision,
    proxyUrl: input.proxyUrl,
    useSystemProxy: input.useSystemProxy,
    persistedStatus: codexImport ? 'disabled' : input.persistedStatus,
  });

  if (!persisted.account) {
    throw new Error('保存 OAuth 连接失败');
  }

  const { id, identityRevision } = persisted.account;
  restoredOauthRevisionByAccountId.delete(id);
  const pending = latestOauthUpsertByAccountId.get(id);
  // 下一次导入看到的 disabled 可能只是第一次导入的暂存状态。
  const staged = pending?.staged && persisted.previousAccount?.status === 'disabled'
    && pending.credentials.account.identityRevision === persisted.previousAccount.identityRevision ? pending : undefined;
  const rollback = staged?.rollback ?? {
    account: persisted.previousAccount, models: rollbackSnapshotByRebindAccountId, modelsReplaced: false, keepDisabled: false,
  };
  if (staged && persisted.previousAccount) {
    // 上一次写入已用快照匹配凭据和配置。换代前先保留已提交的换新，不能恢复已消耗的刷新令牌。
    reconcileCodexCredentials(staged.credentials, persisted.previousAccount);
    if (staged.credentials.renewed && persisted.previousAccount.identityRevision !== identityRevision) {
      rollback.account = rollback.account
        ? withRenewedCredentials(rollback.account, persisted.previousAccount.accessToken, getOauthInfoFromAccount(persisted.previousAccount))
        : persisted.previousAccount;
    }
  }
  const previousAccount = rollback.account;
  const credentials = staged && staged.credentials.account.identityRevision === identityRevision
    ? staged.credentials : { account: persisted.account, renewed: false };
  const attempt = { staged: activateImport, rollback, credentials };
  latestOauthUpsertByAccountId.set(id, attempt);
  const isCurrent = () => latestOauthUpsertByAccountId.get(id) === attempt;
  const assertCurrent = () => {
    if (!isCurrent()) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
  };
  const writeCurrent = <T>(write: (tx: typeof db) => Promise<T>) => {
    assertCurrent();
    return withAccountIdentityTransaction(id, identityRevision, (tx, latest) => {
      assertCurrent();
      if (codexImport) reconcileCodexCredentials(credentials, latest);
      return write(tx);
    });
  };
  const previousOauth = codexImport ? getOauthInfoFromAccount(previousAccount) : null;
  const expectedCodexAccountKey = getExpectedCodexAccountId(previousOauth);
  let discoveryError: string | undefined;
  let catalogGeneration: number | undefined;
  const shouldRefreshModels = activateImport || input.activateExistingAfterRefresh || (persisted.account.status || 'active') === 'active';
  try {
    if (shouldRefreshModels) {
      if (previousAccount && !rollback.models) {
        rollback.models = await db.select().from(schema.modelAvailability)
          .where(eq(schema.modelAvailability.accountId, id)).all();
      }
      assertCurrent();
      const result = await refreshModelsForAccount(id, {
        allowInactive: activateImport || !!previousAccount,
        expectedIdentityRevision: identityRevision,
        isCurrent,
        skipOauthRefresh: codex && !codexImport,
        skipPostRefreshProbe: activateImport,
        // 导入自行在目录发现成功后激活连接。
        oauthRefreshOptions: codexImport ? { preserveStatus: true, expectedCodexAccountKey } : undefined,
        onOauthRefreshed: (latest) => {
          credentials.account = latest;
          // 加入其他调用发起的换新时也要核对主体。回滚按实际落库的令牌匹配。
          checkCodexAccountKey(expectedCodexAccountKey, getExpectedCodexAccountId(getOauthInfoFromAccount(latest)));
          credentials.renewed = true;
        },
      });
      if (result.status !== 'success') {
        discoveryError = result.errorMessage || `OAuth 模型发现失败（${input.definition.metadata.provider}）`;
        throw new Error(codex && result.errorCode === 'timeout' && !credentials.renewed
          ? codexActivationTimeout(codexImport, !previousAccount)
          : discoveryError);
      }
      rollback.modelsReplaced = true;
      catalogGeneration = result.catalogGeneration;
    }

    if (activateImport || (input.activateExistingAfterRefresh && previousAccount)) {
      persisted.account = await writeCurrent(async (tx) => {
        const activated = await tx.update(schema.accounts).set({
          status: rollback.keepDisabled ? 'disabled' : 'active', updatedAt: new Date().toISOString(),
        }).where(matchOauthCredentials(credentials.account)).run();
        if (activated.changes !== 1) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
        return tx.select().from(schema.accounts).where(eq(schema.accounts.id, id)).get();
      });
      attempt.staged = false;
      if (persisted.account) credentials.account = persisted.account;
    }

    await routeRefreshWorkflow.rebuildRoutesOnly();
  } catch (error) {
    const restored = await writeCurrent((tx) => revertPersistedOauthAccount(tx, {
      account: credentials.account,
      keepRenewedCredentials: credentials.renewed,
      previousAccount: rollback.keepDisabled && rollback.account
        ? { ...rollback.account, status: 'disabled' } : rollback.account,
      previousTokensRevision: persisted.previousTokensRevision,
      // Codex 目录与发现状态一起提交。只有提交之后的失败才需要恢复旧目录。
      previousModelAvailability: codex && !rollback.modelsReplaced ? undefined : rollback.models,
    }));
    // 事务提交后即使路由还在重建，迟到的换新也应写回已恢复的连接。
    attempt.staged = false;
    if (restored && isCurrent()) restoredOauthRevisionByAccountId.set(id, restored);
    await routeRefreshWorkflow.rebuildRoutesOnly();
    if (credentials.renewed) {
      const reason = discoveryError || 'OAuth 导入失败';
      throw new Error(!previousAccount
        ? `${reason}。已保存换新后的凭据，连接已停用，请检查后启用连接并刷新模型`
        : `${reason}。已保存换新后的凭据，原连接的设置和模型保持不变`);
    }
    throw error;
  } finally {
    if (isCurrent()) latestOauthUpsertByAccountId.delete(id);
  }

  // 逐个探测可能持续很久。先恢复连接和路由，探测失败也不再回滚导入。
  if (activateImport && persisted.account?.status === 'active' && catalogGeneration !== undefined) {
    await runCodexPostRefreshProbe(persisted.account, persisted.site, catalogGeneration);
  }
  return persisted;
}

async function ensureOauthSite(definition: OAuthProviderDefinition) {
  return ensureOauthProviderSite(definition);
}

async function findExistingOauthAccount(input: {
  provider: string;
  accountKey?: string;
  email?: string;
  projectId?: string;
  matchCodexPlaceholder?: boolean;
}) {
  const accountKey = asNonEmptyString(input.accountKey);
  const email = asNonEmptyString(input.email);
  const projectId = asNonEmptyString(input.projectId);
  const sameProject = projectId
    ? eq(schema.accounts.oauthProjectId, projectId)
    : or(isNull(schema.accounts.oauthProjectId), eq(schema.accounts.oauthProjectId, ''));

  if (accountKey) {
    const byKey = await db.select().from(schema.accounts).where(and(
      eq(schema.accounts.oauthProvider, input.provider),
      eq(schema.accounts.oauthAccountKey, accountKey),
      sameProject,
    )).get();
    if (byKey) return byKey;
  }

  // 只补齐唯一的邮箱占位连接，不能按邮箱合并已有真实 ID 的不同 Codex 工作区。
  if (input.matchCodexPlaceholder && email) {
    const matches = await db.select().from(schema.accounts).where(and(
      eq(schema.accounts.oauthProvider, 'codex'),
      sql`lower(${schema.accounts.oauthAccountKey}) = ${email.toLowerCase()}`,
      sameProject,
    )).limit(2).all();
    if (matches.length === 1 && !getExpectedCodexAccountId(getOauthInfoFromAccount(matches[0]))) return matches[0];
  }

  if (!accountKey && email && input.provider !== 'codex') {
    const byEmail = await db.select().from(schema.accounts).where(and(
      eq(schema.accounts.oauthProvider, input.provider),
      eq(schema.accounts.username, email),
    )).get();
    if (byEmail) return byEmail;
  }

  return null;
}

async function upsertOauthAccount(input: {
  definition: OAuthProviderDefinition;
  imported?: boolean;
  exchange: {
    accessToken: string;
    refreshToken?: string;
    tokenExpiresAt?: number;
    email?: string;
    accountKey?: string;
    accountId?: string;
    planType?: string;
    projectId?: string;
    idToken?: string;
    providerData?: Record<string, unknown>;
  };
  rebindAccountId?: number;
  expectedIdentityRevision?: number;
  proxyUrl?: string | null;
  useSystemProxy?: boolean;
  persistedStatus?: 'active' | 'disabled';
}) {
  const rebind = input.rebindAccountId === undefined
    ? undefined : await loadOauthRebindTarget(input.rebindAccountId, input.definition);
  const site = rebind?.sites ?? await ensureOauthSite(input.definition);
  const identity = {
    provider: input.definition.metadata.provider,
    accountId: input.exchange.accountId || input.exchange.accountKey,
    accountKey: input.exchange.accountKey || input.exchange.accountId,
    email: input.exchange.email,
    projectId: input.exchange.projectId,
  };
  const codexImport = identity.provider === 'codex' && input.imported === true && input.rebindAccountId === undefined;
  const existing = rebind?.accounts ?? await findExistingOauthAccount({
    ...identity,
    matchCodexPlaceholder: codexImport && !!getExpectedCodexAccountId(identity),
  });
  if (input.expectedIdentityRevision !== undefined && existing?.identityRevision !== input.expectedIdentityRevision) {
    throw new ResourceIdentityError(409, 'OAuth 授权期间连接身份已变更');
  }
  const username = buildUsername(identity);
  const previousOauth = existing && getOauthInfoFromAccount(existing);
  const codexMismatch = identity.provider === 'codex' && previousOauth?.provider === 'codex'
    && codexAccountsConflict(previousOauth, identity);
  if (codexImport && codexMismatch) {
    throwOauthImportValidationError('导入凭据所属的 Codex 账号与当前连接不一致，原连接保持不变');
  }
  const samePrincipal = !!previousOauth && existing.siteId === site.id
    && previousOauth.provider === identity.provider && previousOauth.projectId === identity.projectId
    && !codexMismatch
    && ((previousOauth.accountKey || previousOauth.accountId || previousOauth.email) === (identity.accountKey || identity.email)
      || (codexImport && !getExpectedCodexAccountId(previousOauth)));
  const oauth = buildOauthInfoFromAccount(samePrincipal ? existing : null, {
    ...identity,
    planType: input.exchange.planType,
    refreshToken: input.exchange.refreshToken,
    tokenExpiresAt: input.exchange.tokenExpiresAt,
    idToken: input.exchange.idToken,
    providerData: input.exchange.providerData,
  });
  const baseConfig = existing && !samePrincipal ? {
    ...getAccountDisplayMetadata(existing.extraConfig),
    proxyUrl: getProxyUrlFromExtraConfig(existing.extraConfig) ?? undefined,
    useSystemProxy: getUseSystemProxyFromExtraConfig(existing.extraConfig) || undefined,
  } : existing?.extraConfig;
  const extraConfig = mergeAccountExtraConfig(baseConfig, {
    credentialMode: 'session',
    ...(input.proxyUrl !== undefined ? { proxyUrl: input.proxyUrl } : {}),
    ...(input.useSystemProxy !== undefined ? { useSystemProxy: input.useSystemProxy } : {}),
    oauth: buildStoredOauthState(oauth),
  });

  if (existing) {
    const changedCredentials = !samePrincipal || existing.accessToken !== input.exchange.accessToken
      || previousOauth?.refreshToken !== oauth.refreshToken;
    const identityRevision = existing.identityRevision + Number(changedCredentials);
    const account = await withUnchangedSite(site, async (tx) => {
      const persisted = await tx.update(schema.accounts).set({
        identityRevision,
        siteId: site.id,
        username,
        accessToken: input.exchange.accessToken,
        apiToken: null,
        checkinEnabled: false,
        status: input.persistedStatus ?? 'disabled',
        oauthProvider: input.definition.metadata.provider,
        oauthAccountKey: oauth.accountKey || oauth.accountId || null,
        oauthProjectId: oauth.projectId || null,
        extraConfig,
        updatedAt: new Date().toISOString(),
      }).where(and(
        eq(schema.accounts.id, existing.id),
        eq(schema.accounts.identityRevision, existing.identityRevision),
        exactTextMatch(schema.accounts.status, existing.status, runtimeDbDialect),
        exactTextMatch(schema.accounts.accessToken, existing.accessToken, runtimeDbDialect),
        exactTextMatch(schema.accounts.extraConfig, existing.extraConfig, runtimeDbDialect),
      )).run();
      if (persisted.changes !== 1) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
      if (samePrincipal && changedCredentials) {
        await carryActiveTokensToIdentityRevision(tx, existing.id, existing.identityRevision, identityRevision);
      }
      return tx.select().from(schema.accounts).where(eq(schema.accounts.id, existing.id)).get();
    });
    return {
      account,
      identityRevision,
      previousTokensRevision: samePrincipal ? identityRevision : existing.identityRevision,
      site,
      created: false,
      previousAccount: existing,
    };
  }

  const sortOrder = await getNextAccountSortOrder();
  const created = await withUnchangedSite(site, (txDb) => insertAndGetById<typeof schema.accounts.$inferSelect>({
    txDb,
    table: schema.accounts,
    idColumn: schema.accounts.id,
    values: {
      siteId: site.id,
      username,
      accessToken: input.exchange.accessToken,
      apiToken: null,
      checkinEnabled: false,
      status: input.persistedStatus ?? 'active',
      oauthProvider: input.definition.metadata.provider,
      oauthAccountKey: oauth.accountKey || oauth.accountId || null,
      oauthProjectId: oauth.projectId || null,
      extraConfig,
      isPinned: false,
      sortOrder,
    },
    insertErrorMessage: `创建 OAuth 连接失败：${input.definition.metadata.provider}`,
    loadErrorMessage: `读取已创建的 OAuth 连接失败：${input.definition.metadata.provider}`,
  }));
  return { account: created, identityRevision: created.identityRevision, previousTokensRevision: null, site, created: true, previousAccount: null };
}

export function listOauthProviders() {
  return listOAuthProviderDefinitions().map((definition) => {
    const state = getOAuthLoopbackCallbackServerState(definition.metadata.provider);
    return {
      ...definition.metadata,
      enabled: state.ready || !state.attempted,
    };
  });
}

export function getOauthProviderDefaults() {
  return {
    systemProxyConfigured: !!resolveProxyUrlFromExtraConfig({ useSystemProxy: true }),
  };
}

function assertOauthProviderSite(target: typeof schema.sites.$inferSelect | undefined, definition: OAuthProviderDefinition) {
  if (!target || !matchesOauthProviderSite(target, definition)) {
    throw new ResourceIdentityError(422, 'OAuth provider 与目标站点不匹配，请选择对应的官方站点');
  }
}

/** 直接重绑只更新同一提供方的订阅连接，改变连接类型或提供方必须先准备并显式提交。 */
async function loadOauthRebindTarget(accountId: number, definition: OAuthProviderDefinition) {
  const row = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId)).get();
  if (!row) throw new ResourceIdentityError(404, '没有找到这个 OAuth 连接，请刷新页面');
  const oauth = getOauthInfoFromAccount(row.accounts);
  if (!oauth) throw new ResourceIdentityError(422, '该连接不是 OAuth 管理账号');
  if (oauth.provider !== definition.metadata.provider) {
    throw new ResourceIdentityError(422, 'OAuth provider 与目标站点不匹配，请选择对应的官方站点');
  }
  assertOauthProviderSite(row.sites, definition);
  return row;
}

export async function startOauthProviderFlow(input: {
  provider: string;
  rebindAccountId?: number;
  projectId?: string;
  proxyUrl?: string | null;
  useSystemProxy?: boolean;
  requestOrigin?: string;
  identityChange?: { accountId: number; siteId: number; expectedRevision: number; adminToken: string };
  initialStatus?: 'active' | 'disabled';
}) {
  const definition = getOAuthProviderDefinition(input.provider);
  if (!definition) {
    throw new Error(`不支持的 OAuth 提供方：${input.provider}`);
  }
  if (input.identityChange && input.rebindAccountId !== undefined) {
    throw new ResourceIdentityError(400, '连接请求参数无效');
  }
  const rebind = input.rebindAccountId === undefined
    ? undefined : await loadOauthRebindTarget(input.rebindAccountId, definition);
  if (input.identityChange) {
    const source = await db.select().from(schema.accounts).where(eq(schema.accounts.id, input.identityChange.accountId)).get();
    const target = await db.select().from(schema.sites).where(eq(schema.sites.id, input.identityChange.siteId)).get();
    if (!source || source.identityRevision !== input.identityChange.expectedRevision) throw new ResourceIdentityError(409, '连接身份已变更');
    assertOauthProviderSite(target, definition);
  }
  const redirectUri = definition.loopback.redirectUri;
  const callbackServerState = getOAuthLoopbackCallbackServerState(input.provider);
  if (callbackServerState.attempted && !callbackServerState.ready) {
    throw new Error(`OAuth 回调监听服务不可用（${input.provider}）：${callbackServerState.error || '未知错误'}`);
  }
  const session = createOauthSession({
    provider: input.provider,
    redirectUri,
    rebindAccountId: input.rebindAccountId,
    projectId: input.projectId,
    proxyUrl: input.proxyUrl,
    useSystemProxy: input.useSystemProxy,
  });
  session.initialStatus = input.initialStatus;
  if (rebind) session.rebindIdentityRevision = rebind.accounts.identityRevision;
  if (input.identityChange) {
    session.identityChange = { accountId: input.identityChange.accountId, siteId: input.identityChange.siteId, expectedRevision: input.identityChange.expectedRevision, adminFingerprint: createHash('sha256').update(input.identityChange.adminToken).digest('hex') };
  }
  return {
    provider: input.provider,
    state: session.state,
    authorizationUrl: await definition.buildAuthorizationUrl({
      state: session.state,
      redirectUri: session.redirectUri,
      codeVerifier: session.codeVerifier,
      projectId: session.projectId,
    }),
    instructions: buildLoopbackInstructions(definition, input.requestOrigin),
  };
}

export function getOauthSessionStatus(state: string) {
  const session = getOauthSession(state);
  if (!session) return null;
  return {
    provider: session.provider,
    state: session.state,
    status: session.status,
    accountId: session.accountId,
    siteId: session.siteId,
    ...(session.status === 'success' ? { identityRevision: session.identityRevision } : {}),
    error: session.error,
    createdAt: session.createdAt,
    updatedAt: session.updatedAt,
  };
}

export function isOauthIdentityError(error: unknown): error is ResourceIdentityError | AccountUpdateConflictError {
  return error instanceof ResourceIdentityError || error instanceof AccountUpdateConflictError;
}

export async function handleOauthCallback(input: {
  provider: string;
  state: string;
  code?: string;
  error?: string;
}) {
  const session = getOauthSession(input.state);
  if (!session || session.provider !== input.provider) {
    throw new Error('OAuth 会话不存在或提供方不匹配');
  }
  const definition = getOAuthProviderDefinition(input.provider);
  if (!definition) {
    markOauthSessionError(input.state, `不支持的 OAuth 提供方：${input.provider}`);
    throw new Error(`不支持的 OAuth 提供方：${input.provider}`);
  }
  if (session.status !== 'pending' || session.exchangeInFlight) throw new ResourceIdentityError(409, 'OAuth 会话已处理或正在交换凭据');
  if (input.error) {
    markOauthSessionError(input.state, input.error);
    throw new Error(input.error);
  }
  const code = asNonEmptyString(input.code);
  if (!code) {
    markOauthSessionError(input.state, '缺少 OAuth 授权码 code');
    throw new Error('缺少 OAuth 授权码 code');
  }

  session.exchangeInFlight = true;
  try {
    const resolvedProxyUrl = session.proxyUrl
      ? session.proxyUrl
      : session.useSystemProxy
        ? resolveProxyUrlFromExtraConfig({ useSystemProxy: true })
        : await resolveOauthProviderProxyUrl(input.provider);
    const exchange = await definition.exchangeAuthorizationCode({
      code,
      state: input.state,
      redirectUri: session.redirectUri,
      codeVerifier: session.codeVerifier,
      projectId: session.projectId,
      proxyUrl: resolvedProxyUrl,
    });
    if (session.identityChange) {
      const current = getOauthSession(input.state);
      if (!current || current.status !== 'pending') throw new ResourceIdentityError(409, 'OAuth 会话已失效或已处理');
      current.preparedExchange = exchange;
      current.status = 'prepared';
      current.updatedAt = new Date().toISOString();
      return { accountId: session.identityChange.accountId, siteId: session.identityChange.siteId };
    }
    const { account, site, identityRevision } = await activatePersistedOauthAccount({
      definition,
      exchange,
      rebindAccountId: session.rebindAccountId,
      expectedIdentityRevision: session.rebindIdentityRevision,
      proxyUrl: session.proxyUrl,
      useSystemProxy: session.useSystemProxy,
      persistedStatus: session.initialStatus,
      activateExistingAfterRefresh: session.initialStatus !== 'disabled',
    });
    if (!account) {
      markOauthSessionError(input.state, '保存 OAuth 连接失败');
      throw new Error('保存 OAuth 连接失败');
    }
    markOauthSessionSuccess(input.state, {
      accountId: account.id,
      siteId: site.id,
      identityRevision,
    });
    return { accountId: account.id, siteId: site.id, identityRevision };
  } catch (error) {
    const message = (
      error instanceof Error
        ? (error.message || error.name)
        : String(error || 'OAuth 授权失败')
    ).trim() || 'OAuth 授权失败';
    markOauthSessionError(input.state, message);
    throw error;
  } finally {
    session.exchangeInFlight = false;
  }
}

export async function submitOauthManualCallback(input: {
  state: string;
  callbackUrl: string;
}) {
  const session = getOauthSession(input.state);
  if (!session) {
    throw new Error('OAuth 会话不存在或已过期');
  }
  const parsed = parseManualCallbackUrl({
    callbackUrl: input.callbackUrl,
    provider: session.provider,
  });
  if (parsed.state !== input.state) {
    throw new Error('OAuth 回调 state 不匹配');
  }

  await handleOauthCallback({
    provider: session.provider,
    state: parsed.state,
    code: parsed.code,
    error: parsed.error,
  });

  return { success: true };
}

export async function listOauthConnections(options: {
  limit?: number;
  offset?: number;
  beforeId?: number;
  accountId?: number;
  siteId?: number;
} = {}) {
  await ensureOauthIdentityBackfill();
  const limit = Math.max(1, Math.min(200, Math.trunc(options.limit ?? 50)));
  const offset = options.beforeId !== undefined ? 0 : Math.max(0, Math.trunc(options.offset ?? 0));

  // 站点先过滤再分页，旧站点链接不能只在当前批次内查找。
  const conditions = [sql`${schema.accounts.oauthProvider} IS NOT NULL`];
  if (options.siteId !== undefined) conditions.push(eq(schema.accounts.siteId, options.siteId));
  const totalRow = await db.select({
    count: sql<number>`COUNT(*)`,
  }).from(schema.accounts)
    .where(and(...conditions))
    .get();
  const total = totalRow?.count ?? 0;

  if (options.beforeId !== undefined) {
    conditions.push(lt(schema.accounts.id, Math.trunc(options.beforeId)));
  }
  if (options.accountId !== undefined) {
    conditions.push(eq(schema.accounts.id, Math.trunc(options.accountId)));
  }

  const rows = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(...conditions))
    .orderBy(desc(schema.accounts.id))
    .limit(limit)
    .offset(offset)
    .all();

  const accountIds = rows.map((row) => row.accounts.id);
  if (accountIds.length <= 0) {
    return { items: [], total, limit, offset };
  }

  const modelRows = await db.select({
    accountId: schema.modelAvailability.accountId,
    modelName: schema.modelAvailability.modelName,
  }).from(schema.modelAvailability)
    .where(and(
      inArray(schema.modelAvailability.accountId, accountIds),
      eq(schema.modelAvailability.available, true),
    ))
    .all();
  const modelMap = new Map<number, string[]>();
  for (const row of modelRows) {
    if (typeof row.accountId !== 'number') continue;
    const list = modelMap.get(row.accountId) || [];
    list.push(row.modelName);
    modelMap.set(row.accountId, list);
  }

  const routeParticipationByAccount = await listOauthRouteUnitsByAccountIds(accountIds);
  const routeUnitIds = Array.from(new Set(
    Array.from(routeParticipationByAccount.values())
      .map((item) => item.id)
      .filter((id): id is number => Number.isFinite(id) && id > 0),
  ));

  const routeChannelRows = await db.select({
    accountId: schema.routeChannels.accountId,
    oauthRouteUnitId: schema.routeChannels.oauthRouteUnitId,
    count: sql<number>`COUNT(*)`,
  }).from(schema.routeChannels)
    .where(routeUnitIds.length > 0
      ? or(
        inArray(schema.routeChannels.accountId, accountIds),
        inArray(schema.routeChannels.oauthRouteUnitId, routeUnitIds),
      )
      : inArray(schema.routeChannels.accountId, accountIds))
    .groupBy(schema.routeChannels.accountId, schema.routeChannels.oauthRouteUnitId)
    .all();
  const routeChannelCountByAccount = new Map<number, number>();
  const routeChannelCountByRouteUnit = new Map<number, number>();
  for (const row of routeChannelRows) {
    if (typeof row.accountId === 'number' && row.accountId > 0) {
      routeChannelCountByAccount.set(row.accountId, row.count ?? 0);
    }
    if (typeof row.oauthRouteUnitId === 'number' && row.oauthRouteUnitId > 0) {
      routeChannelCountByRouteUnit.set(row.oauthRouteUnitId, row.count ?? 0);
    }
  }

  const items = rows.flatMap((row) => {
    const oauth = getOauthInfoFromAccount(row.accounts);
    if (!oauth) return [];
    const models = modelMap.get(row.accounts.id) || [];
    const status = (
      oauth.modelDiscoveryStatus === 'abnormal'
      || row.accounts.status !== 'active'
      || row.sites.status !== 'active'
    ) ? 'abnormal' : 'healthy';
    const routeUnit = routeParticipationByAccount.get(row.accounts.id) || null;
    const routeParticipation = routeUnit
      ? {
        kind: routeUnit.kind,
        id: routeUnit.id,
        routeUnitId: routeUnit.id,
        name: routeUnit.name,
        strategy: routeUnit.strategy,
        memberCount: routeUnit.memberCount,
      }
      : null;
    return [{
      accountId: row.accounts.id,
      accountStatus: row.accounts.status,
      siteId: row.sites.id,
      provider: oauth.provider,
      username: row.accounts.username,
      email: oauth.email,
      accountKey: oauth.accountKey || oauth.accountId,
      planType: oauth.planType,
      projectId: oauth.projectId,
      modelCount: models.length,
      modelsPreview: models.slice(0, 10),
      quota: buildQuotaSnapshotFromOauthInfo(oauth),
      status,
      routeChannelCount: routeUnit?.kind === 'route_unit'
        ? (routeChannelCountByRouteUnit.get(routeUnit.id) || 0)
        : (routeChannelCountByAccount.get(row.accounts.id) || 0),
      lastModelSyncAt: oauth.lastModelSyncAt,
      lastModelSyncError: oauth.lastModelSyncError,
      proxyUrl: getProxyUrlFromExtraConfig(row.accounts.extraConfig),
      useSystemProxy: getUseSystemProxyFromExtraConfig(row.accounts.extraConfig),
      routeParticipation,
      routeUnit,
      site: {
        id: row.sites.id,
        name: row.sites.name,
        url: row.sites.url,
        platform: row.sites.platform,
        status: row.sites.status,
      },
    }];
  });

  return { items, total, limit, offset };
}

export async function deleteOauthConnection(accountId: number) {
  const account = await db.select().from(schema.accounts)
    .where(eq(schema.accounts.id, accountId))
    .get();
  if (!account) {
    throw new Error('没有找到这个 OAuth 连接，请刷新页面');
  }
  const normalizedOauth = getOauthInfoFromAccount(account);
  if (!normalizedOauth) {
    throw new Error('该连接不是 OAuth 管理账号');
  }
  const sourceIds = await routeRefreshWorkflow.listOwnerSourceRouteIds({ accountId });
  await db.delete(schema.accounts).where(eq(schema.accounts.id, accountId)).run();
  restoredOauthRevisionByAccountId.delete(accountId);
  await routeRefreshWorkflow.rebuildRoutesOnly({ deletedOwnerSourceIds: new Set(sourceIds) });
  return { success: true };
}

export async function refreshOauthConnectionQuota(accountId: number) {
  const quota = await refreshOauthQuotaSnapshot(accountId);
  return { success: true, quota };
}

export async function refreshOauthConnectionQuotaBatch(accountIds: number[]) {
  const uniqueIds = Array.from(new Set(accountIds.filter((id) => Number.isFinite(id) && id > 0)));
  const items = await mapWithConcurrency(uniqueIds, OAUTH_QUOTA_BATCH_REFRESH_CONCURRENCY, async (accountId) => {
    try {
      const { quota } = await refreshOauthConnectionQuota(accountId);
      if (quota.lastError) return { accountId, success: false, error: quota.lastError, quota };
      return { accountId, success: true, quota };
    } catch (error: any) {
      return {
        accountId,
        success: false,
        error: error?.message || '刷新 OAuth 额度失败',
      };
    }
  }) satisfies Array<{
    accountId: number;
    success: boolean;
    quota?: ReturnType<typeof buildQuotaSnapshotFromOauthInfo>;
    error?: string;
  }>;

  const refreshed = items.filter((item) => item.success).length;
  const failed = items.length - refreshed;
  return {
    success: failed === 0,
    refreshed,
    failed,
    items,
  };
}

export async function importOauthConnectionsFromNativeJson(input: {
  data?: unknown;
  items?: unknown[];
  proxyUrl?: string | null;
  useSystemProxy?: boolean;
}) {
  const payloadItems = normalizeImportedOauthJsonItems(input);
  const continueOnItemFailure = Array.isArray(input.items);
  if (payloadItems.length <= 0) {
    throwOauthImportValidationError('导入内容必须是原生 OAuth JSON 对象');
  }
  if (payloadItems.length > MAX_OAUTH_IMPORT_BATCH_SIZE) {
    throwOauthImportValidationError(`OAuth 批量导入单次最多支持 ${MAX_OAUTH_IMPORT_BATCH_SIZE} 条`);
  }
  const items: Array<{
    name: string;
    status: 'imported' | 'skipped' | 'failed';
    accountId?: number;
    provider?: string;
    message?: string;
  }> = [];
  let imported = 0;

  // 先验证整批的格式和提供方，避免读到不支持的旧类型时已有部分账号落库。
  const identities = payloadItems.map((rawPayload) => {
    if (!isRecord(rawPayload)) {
      throwOauthImportValidationError('导入内容必须是原生 OAuth JSON 对象');
    }
    return resolveImportedNativeOauthIdentity(rawPayload);
  });

  for (const resolvedIdentity of identities) {
    try {
      const definition = getOAuthProviderDefinition(resolvedIdentity.provider);
      if (!definition) {
        throw new Error(`不支持的 OAuth 提供方：${resolvedIdentity.provider}`);
      }
      const persisted = await activatePersistedOauthAccount({
        definition,
        exchange: resolvedIdentity.exchange,
        imported: true,
        proxyUrl: input.proxyUrl,
        useSystemProxy: input.useSystemProxy,
        persistedStatus: resolvedIdentity.disabled ? 'disabled' : 'active',
      });
      imported += 1;
      items.push({
        name: resolvedIdentity.name,
        status: 'imported',
        provider: resolvedIdentity.provider,
        accountId: persisted.account?.id,
      });
    } catch (error: any) {
      items.push({
        name: resolvedIdentity.name,
        status: 'failed',
        provider: resolvedIdentity.provider,
        message: error?.message || 'OAuth 导入失败',
      });
      if (!continueOnItemFailure) {
        throw error;
      }
    }
  }

  const failed = items.filter((item) => item.status === 'failed').length;

  return {
    success: failed === 0,
    imported,
    skipped: 0,
    failed,
    items,
  };
}

export async function updateOauthConnectionProxySettings(input: {
  accountId: number;
  proxyUrl?: string | null;
  useSystemProxy?: boolean;
}) {
  const account = await db.select().from(schema.accounts)
    .where(eq(schema.accounts.id, input.accountId))
    .get();
  if (!account) {
    throw new Error('没有找到这个 OAuth 连接，请刷新页面');
  }
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth) {
    throw new Error('该连接不是 OAuth 管理账号');
  }

  const extraConfig = await withAccountIdentityTransaction(account.id, account.identityRevision, async (database, latest) => {
    const merged = mergeAccountExtraConfig(latest.extraConfig, {
      ...(input.proxyUrl !== undefined ? { proxyUrl: input.proxyUrl } : {}),
      ...(input.useSystemProxy !== undefined ? { useSystemProxy: input.useSystemProxy } : {}),
    });
    await database.update(schema.accounts).set({ extraConfig: merged })
      .where(eq(schema.accounts.id, account.id)).run();
    return merged;
  });

  const refreshResult = await refreshModelsForAccount(input.accountId, { allowInactive: true, expectedIdentityRevision: account.identityRevision });
  await routeRefreshWorkflow.rebuildRoutesOnly();

  return {
    success: true as const,
    accountId: input.accountId,
    proxyUrl: getProxyUrlFromExtraConfig(extraConfig),
    useSystemProxy: getUseSystemProxyFromExtraConfig(extraConfig),
    refreshedRoutes: true,
    modelRefresh: {
      success: refreshResult.status === 'success',
      status: refreshResult.status,
      errorMessage: refreshResult.status === 'success'
        ? null
        : (refreshResult.errorMessage || '模型刷新失败'),
    },
  };
}

export async function startOauthRebindFlow(
  accountId: number,
  options?: { requestOrigin?: string; proxyUrl?: string | null; useSystemProxy?: boolean },
) {
  const { requestOrigin, proxyUrl, useSystemProxy } = options ?? {};
  const account = await db.select().from(schema.accounts)
    .where(eq(schema.accounts.id, accountId))
    .get();
  if (!account) {
    throw new Error('没有找到这个 OAuth 连接，请刷新页面');
  }
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth) {
    throw new Error('该连接不是 OAuth 管理账号');
  }
  return startOauthProviderFlow({
    provider: oauth.provider,
    rebindAccountId: accountId,
    projectId: oauth.projectId,
    proxyUrl: proxyUrl !== undefined
      ? proxyUrl
      : (getProxyUrlFromExtraConfig(account.extraConfig) ?? undefined),
    useSystemProxy: useSystemProxy !== undefined
      ? useSystemProxy
      : (getUseSystemProxyFromExtraConfig(account.extraConfig) || undefined),
    requestOrigin,
  });
}

export function buildOauthProviderHeaders(input: {
  account?: OauthProviderHeaderAccountInput | null;
  extraConfig?: OauthExtraConfigInput;
  downstreamHeaders?: Record<string, unknown>;
}) {
  const oauth = getOauthInfoFromAccount(input.account || {
    extraConfig: input.extraConfig,
  });
  if (!oauth) return {};
  const definition = getOAuthProviderDefinition(oauth.provider);
  if (!definition?.buildProxyHeaders) return {};
  return definition.buildProxyHeaders({
    oauth,
    downstreamHeaders: input.downstreamHeaders,
  });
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
    if (restored && (restoredOauthRevisionByAccountId.get(accountId) !== restored || latest.siteId !== account.siteId
      || current?.provider !== 'codex' || codexAccountsConflict(oauth, current))) {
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

export type { OAuthProviderMetadata };

export async function commitOauthIdentityChange(state: string, adminToken: string) {
  const session = getOauthSession(state);
  if (!session?.identityChange) throw new ResourceIdentityError(404, '身份变更授权会话不存在或已过期');
  if (session.identityChange.adminFingerprint !== createHash('sha256').update(adminToken).digest('hex')) throw new ResourceIdentityError(403, '授权会话不属于当前管理身份');
  if (session.status === 'success') return { committed: true, resourceId: session.accountId, revision: session.identityRevision, coverage: 'pending' };
  if (session.status !== 'prepared' || !session.preparedExchange) throw new ResourceIdentityError(409, 'OAuth 授权尚未完成');
  const source = await db.select().from(schema.accounts).where(eq(schema.accounts.id, session.identityChange.accountId)).get();
  const target = await db.select().from(schema.sites).where(eq(schema.sites.id, session.identityChange.siteId)).get();
  const definition = getOAuthProviderDefinition(session.provider);
  if (!source || !target || !definition) throw new ResourceIdentityError(404, '身份变更目标不存在');
  assertOauthProviderSite(target, definition);
  if (source.identityRevision !== session.identityChange.expectedRevision) throw new ResourceIdentityError(409, '授权期间连接身份已变更');
  const exchange = session.preparedExchange;
  const duplicate = await findExistingOauthAccount({ provider: session.provider, accountKey: exchange.accountKey || exchange.accountId, email: exchange.email, projectId: exchange.projectId });
  if (duplicate && duplicate.id !== source.id) throw new ResourceIdentityError(409, '此 OAuth 身份已绑定另一连接');
  const oauth = buildOauthInfo(undefined, { ...exchange, provider: session.provider, accountKey: exchange.accountKey || exchange.accountId, accountId: exchange.accountId || exchange.accountKey });
  const result = await commitVerifiedAccountIdentity(source, target, {
    expectedRevision: session.identityChange.expectedRevision, operationKey: state, credentialMode: 'session',
    accessToken: exchange.accessToken, apiToken: null,
    username: buildUsername({ email: exchange.email, accountKey: exchange.accountKey || exchange.accountId, provider: session.provider }),
    oauthProvider: session.provider, oauthAccountKey: exchange.accountKey || exchange.accountId, oauthProjectId: exchange.projectId,
    oauthState: buildStoredOauthState(oauth), proxyUrl: session.proxyUrl,
  });
  restoredOauthRevisionByAccountId.delete(source.id);
  session.preparedExchange = undefined;
  markOauthSessionSuccess(state, { accountId: source.id, siteId: target.id, identityRevision: result.revision });
  return result;
}
