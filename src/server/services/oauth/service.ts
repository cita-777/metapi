import { disabledConnectionHint, oauthRecoveryMessage, oauthSessionNotFoundMessage } from '../../../shared/oauthRecovery.js';
import { publicSiteUrl } from '../managementResourceProjection.js';
import type { OAuthSessionSnapshot } from '../../../shared/oauthSession.js';
import { adminAccountSchemas, type AccountInitialization } from '../../../shared/adminAccountSchemas.js';
import { errorMessage } from '../../shared/errors.js';
import { asNonEmptyString, isRecord, parseRecordOrEmpty } from '../../shared/values.js';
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
  mergeSavedOauthProxySettings,
  resolveProxyUrlFromExtraConfig,
} from '../accountExtraConfig.js';
import { MODEL_DISCOVERY_TIMEOUT_MS, refreshModelsForAccount, runCodexPostRefreshProbe } from '../modelService.js';
import { restoreAutomaticModelAvailability } from '../modelAvailabilityWrites.js';
import * as routeRefreshWorkflow from '../routeRefreshWorkflow.js';
import {
  createOauthSession,
  getOauthCallbackProgress,
  getOauthSession,
  getOauthSessionById,
  getOauthSessionSnapshot,
  markOauthSessionPrepared,
  type OauthRecovery,
  type OAuthSessionRecord,
  markOauthSessionError,
  markOauthSessionSuccess,
  trackOauthCallback,
} from './sessionStore.js';
import { getOAuthLoopbackCallbackServerState } from './localCallbackServer.js';
import {
  getOAuthProviderDefinition,
  listOAuthProviderDefinitions,
  type OAuthProviderExchangeResult,
  type OAuthProviderId,
  type OAuthProviderDefinition,
} from './providers.js';
import { parseSiteProxyUrlInput } from '../siteProxy.js';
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

function parseManualCallbackUrl(callbackUrl: string, session: OAuthSessionRecord) {
  const parsed = URL.parse(callbackUrl);
  const expected = new URL(session.redirectUri);
  if (!parsed || parsed.origin !== expected.origin || parsed.pathname !== expected.pathname
    || parsed.username || parsed.password || parsed.hash
    || parsed.searchParams.getAll('state').length !== 1
    || parsed.searchParams.getAll('code').length + parsed.searchParams.getAll('error').length !== 1) {
    throw new ResourceIdentityError(400, 'OAuth 回调地址无效');
  }
  if (parsed.searchParams.get('state') !== session.state) throw new ResourceIdentityError(400, 'OAuth 回调 state 不匹配');
  const code = asNonEmptyString(parsed.searchParams.get('code'));
  const error = asNonEmptyString(parsed.searchParams.get('error'));
  if (!code && !error) throw new ResourceIdentityError(400, 'OAuth 回调地址无效');
  return { provider: session.provider, state: session.state, code, error };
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

// 同一主体可以继续换新凭据。恢复提示和跨代次换新只需核对站点、工作区和连接键。
function oauthIdentityFingerprint(account: OauthAccount) {
  const oauth = getOauthInfoFromAccount(account);
  return createHash('sha256').update(JSON.stringify([
    account.siteId, oauth?.provider, oauth?.projectId, oauth?.accountKey, oauth?.accountId,
    getExpectedCodexAccountId(oauth) ? undefined : oauth?.email?.toLowerCase(),
  ])).digest('hex');
}

// 自动换新、修改代理或停用不一定增加代次。回调只能写入开始授权时看到的绑定。
function bindingFingerprint(account: OauthAccount) {
  const oauth = getOauthInfoFromAccount(account);
  return createHash('sha256').update(JSON.stringify([
    account.siteId, account.identityRevision, account.status, account.accessToken, account.apiToken, oauth?.refreshToken,
    oauth?.provider, oauth?.accountId, oauth?.accountKey, oauth?.projectId,
    getProxyUrlFromExtraConfig(account.extraConfig), getUseSystemProxyFromExtraConfig(account.extraConfig),
  ])).digest('hex');
}

class InvalidOauthSessionError extends AccountUpdateConflictError {}

class RetainedOauthConnectionError extends Error {
  constructor(readonly recovery: OauthRecovery) {
    super('OAuth 授权失败');
  }
}

async function recoveryConflict(recovery: OauthRecovery) {
  const account = await db.select().from(schema.accounts).where(and(
    eq(schema.accounts.id, recovery.accountId),
    eq(schema.accounts.identityRevision, recovery.identityRevision),
  )).get();
  if (!account || oauthIdentityFingerprint(account) !== recovery.identityFingerprint) {
    return new ResourceIdentityError(409, 'OAuth 连接身份已变更');
  }
  if (recovery.created && account.status !== 'disabled') {
    return new ResourceIdentityError(409, '连接或站点设置已变更，请重新刷新');
  }
}

function assertSessionCurrent(session: OAuthSessionRecord | undefined, status: 'pending' | 'prepared' = 'pending') {
  if (session && (getOauthSession(session.state) !== session || session.status !== status)) {
    throw new InvalidOauthSessionError('OAuth 会话已失效或已处理');
  }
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

// 激活或换新时读回的行可能已包含手动修改。每轮都与自己刚写入的暂存值比较，
// 接替时记下前一轮的选择，回滚时再逐项合入最后一轮的修改。
function collectSavedOauthSettings(attempt: OauthUpsertAttempt, latest: OauthAccount) {
  const staged = parseRecordOrEmpty(attempt.stagedConfig);
  const { displayName, note, proxyUrl, useSystemProxy, proxyUrlWriteId, useSystemProxyWriteId } = parseRecordOrEmpty(latest.extraConfig);
  return {
    ...attempt.savedSettings,
    ...(displayName !== staged.displayName && { displayName }),
    ...(note !== staged.note && { note }),
    ...((proxyUrl !== staged.proxyUrl || proxyUrlWriteId !== staged.proxyUrlWriteId) && { proxyUrl, proxyUrlWriteId }),
    ...((useSystemProxy !== staged.useSystemProxy || useSystemProxyWriteId !== staged.useSystemProxyWriteId)
      && { useSystemProxy, useSystemProxyWriteId }),
  };
}

async function revertPersistedOauthAccount(tx: typeof db, input: {
  account: OauthAccount;
  latest: OauthAccount;
  settingsPatch: Record<string, unknown>;
  keepDisabled: boolean;
  keepRenewedCredentials: boolean;
  previousAccount: OauthAccount | null;
  previousTokensRevision: number | null;
  previousModelAvailability?: Array<typeof schema.modelAvailability.$inferSelect>;
}): Promise<{ revision: number; restored?: RestoredOauthRevision }> {
  const { id, identityRevision } = input.account;
  const match = matchOauthCredentials(input.account);
  const { settingsPatch } = input;
  const settingsChanged = Object.keys(settingsPatch).length > 0;
  if (!input.previousAccount) {
    // 刷新令牌可能只能用一次。换新后保留新凭据，但不让未完成的连接参与派发。
    const result = input.keepRenewedCredentials
      ? await tx.update(schema.accounts).set({
        status: 'disabled',
        ...(settingsChanged && { extraConfig: mergeAccountExtraConfig(input.latest.extraConfig, settingsPatch) }),
      }).where(match).run()
      : await tx.delete(schema.accounts).where(match).run();
    if (result.changes !== 1) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
    return { revision: identityRevision };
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
    status: input.keepDisabled ? 'disabled' : previousAccount.status,
    oauthProvider: previousAccount.oauthProvider,
    oauthAccountKey: previousAccount.oauthAccountKey,
    oauthProjectId: previousAccount.oauthProjectId,
    extraConfig: settingsChanged ? mergeAccountExtraConfig(previousAccount.extraConfig, settingsPatch) : previousAccount.extraConfig,
    updatedAt: input.keepDisabled || settingsChanged ? input.latest.updatedAt : previousAccount.updatedAt,
  }).where(match).run();
  if (restored.changes !== 1) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
  if (input.previousTokensRevision != null && input.previousTokensRevision !== restoredRevision) {
    await carryActiveTokensToIdentityRevision(tx, id, input.previousTokensRevision, restoredRevision);
  }

  if (input.previousModelAvailability) {
    await restoreAutomaticModelAvailability(tx, id, input.previousModelAvailability);
  }
  // 以实际保留的凭据为准。换新后再次查询额度时，第二次换新从暂存代次发出。
  const fromRevision = input.keepRenewedCredentials ? identityRevision : previousAccount.identityRevision;
  if (restoredRevision !== fromRevision) {
    const previous = getOauthInfoFromAccount(previousAccount);
    if (previous?.provider === 'codex' && previous.refreshToken) {
      return {
        revision: restoredRevision,
        restored: {
          fromRevision, toRevision: restoredRevision, siteId: previousAccount.siteId,
          credentialFingerprint: oauthCredentialFingerprint(previousAccount.accessToken, previous.refreshToken),
        },
      };
    }
  }
  return { revision: restoredRevision };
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

// 额度查询也可能在目录请求或路由重建期间完成换新，授权和导入都收不到它的 onOauthRefreshed 回调。
function reconcileCodexCredentials(credentials: OauthUpsertAttempt['credentials'], latest: OauthAccount) {
  const previous = credentials.account;
  const before = getOauthInfoFromAccount(previous);
  const current = getOauthInfoFromAccount(latest);
  const expectedId = getExpectedCodexAccountId(before);
  const disabledAfterActivation = previous.status === 'active' && latest.status === 'disabled';
  if (previous.identityRevision !== latest.identityRevision || (previous.status !== latest.status && !disabledAfterActivation)
    || previous.siteId !== latest.siteId || before?.provider !== 'codex' || current?.provider !== 'codex'
    || before.projectId !== current.projectId
    // 授权已确认的工作区和连接键必须仍然一致。只有旧导入的邮箱占位允许换新时补齐 ID。
    || (expectedId ? expectedId !== getExpectedCodexAccountId(current) || before.accountKey !== current.accountKey
      : codexAccountsConflict(before, current))) {
    throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
  }
  if (previous.accessToken !== latest.accessToken || before.refreshToken !== current.refreshToken) {
    credentials.account = latest;
    credentials.renewed = true;
  }
}

type OauthActivation = {
  definition: OAuthProviderDefinition;
  exchange: OAuthProviderExchangeResult;
  session?: OAuthSessionRecord;
  proxyUrl?: string | null;
  useSystemProxy?: boolean;
  persistedStatus?: 'active' | 'disabled';
  activateExistingAfterRefresh?: boolean;
  imported?: boolean;
};

async function activatePersistedOauthAccount(input: OauthActivation) {
  const rebindAccountId = input.session?.rebindAccountId;
  const rollbackSnapshotByRebindAccountId = rebindAccountId === undefined
    ? undefined
    : await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, rebindAccountId))
      .all();
  const codex = input.definition.metadata.provider === 'codex';
  const codexImport = codex && input.imported === true;
  const activateImport = codexImport && input.persistedStatus === 'active';
  const persisted = await upsertOauthAccount({
    ...input,
    persistedStatus: codexImport ? 'disabled' : input.persistedStatus,
  });

  if (!persisted.account) {
    throw new Error('保存 OAuth 连接失败');
  }

  const { id, identityRevision, extraConfig: stagedConfig } = persisted.account;
  restoredOauthRevisionByAccountId.delete(id);
  const pending = latestOauthUpsertByAccountId.get(id);
  // 下一次导入看到的 disabled 可能只是第一次导入的暂存状态。
  const staged = codexImport && pending?.staged && persisted.previousAccount?.status === 'disabled'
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
  const activating = activateImport || Boolean(input.activateExistingAfterRefresh && previousAccount);
  // 按停用状态保存的 Codex 连接不需要自动激活，但重建路由和校验会话期间仍可能回滚。
  const attempt = {
    staged: activating || (codex && persisted.account.status === 'disabled'),
    stagedConfig, rollback, credentials,
    savedSettings: staged && persisted.previousAccount ? collectSavedOauthSettings(staged, persisted.previousAccount) : {},
  };
  latestOauthUpsertByAccountId.set(id, attempt);
  const isCurrent = () => latestOauthUpsertByAccountId.get(id) === attempt;
  const assertCurrent = () => {
    if (!isCurrent()) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
  };
  const writeCurrent = <T>(write: (tx: typeof db, latest: OauthAccount) => Promise<T>) => {
    assertCurrent();
    return withAccountIdentityTransaction(id, identityRevision, (tx, latest) => {
      assertCurrent();
      if (codex) reconcileCodexCredentials(credentials, latest);
      return write(tx, latest);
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

    assertSessionCurrent(input.session);
    if (activating) {
      persisted.account = await writeCurrent(async (tx) => {
        assertSessionCurrent(input.session);
        const activated = await tx.update(schema.accounts).set({
          status: rollback.keepDisabled ? 'disabled' : 'active', updatedAt: new Date().toISOString(),
        }).where(matchOauthCredentials(credentials.account)).run();
        if (activated.changes !== 1) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
        return tx.select().from(schema.accounts).where(eq(schema.accounts.id, id)).get();
      });
      if (persisted.account) credentials.account = persisted.account;
    }

    // 路由重建和最终会话校验都可能触发回滚，这期间仍需记录手动停用。
    await routeRefreshWorkflow.rebuildRoutesOnly();
    assertSessionCurrent(input.session);
  } catch (error) {
    const { revision, restored } = await writeCurrent((tx, latest) => revertPersistedOauthAccount(tx, {
      account: credentials.account,
      latest,
      settingsPatch: collectSavedOauthSettings(attempt, latest),
      // 暂存行本身也可能是 disabled。另一个进程在激活后停用时，只能从锁内最新状态辨别。
      keepDisabled: rollback.keepDisabled || (latest.status === 'disabled' && persisted.account?.status !== 'disabled'),
      keepRenewedCredentials: credentials.renewed,
      previousAccount: rollback.account,
      previousTokensRevision: persisted.previousTokensRevision,
      // Codex 目录与发现状态一起提交。只有提交之后的失败才需要恢复旧目录。
      previousModelAvailability: codex && !rollback.modelsReplaced ? undefined : rollback.models,
    }));
    // 事务提交后即使路由还在重建，迟到的换新也应写回已恢复的连接。
    attempt.staged = false;
    if (restored && isCurrent()) restoredOauthRevisionByAccountId.set(id, restored);
    // 只有持锁回滚成功后才能告知用户保留了哪一个连接。回调不能把模型发现错误拼进恢复提示。
    const sessionInvalid = error instanceof InvalidOauthSessionError;
    const retained = input.session && credentials.renewed && (sessionInvalid || !isOauthIdentityError(error));
    try {
      await routeRefreshWorkflow.rebuildRoutesOnly();
    } catch (rebuildError) {
      if (!retained) throw rebuildError;
      console.warn(`[OAuth] 连接 #${id} 回滚后重建路由失败`);
    }
    if (retained || (input.imported && credentials.renewed && !isOauthIdentityError(error))) {
      // 显式身份变更不经过导入队列，回滚之后等待重建时也可能提交。
      const recovery = {
        accountId: id, identityRevision: revision, identityFingerprint: oauthIdentityFingerprint(credentials.account),
        created: !previousAccount, sessionInvalid,
      };
      const conflict = await recoveryConflict(recovery);
      assertCurrent();
      if (conflict) throw conflict;
      if (retained) throw new RetainedOauthConnectionError(recovery);
      const reason = discoveryError || 'OAuth 导入失败';
      throw new Error(!previousAccount
        ? `${reason}。已保存换新后的凭据，连接已停用。${disabledConnectionHint}`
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
}, database = db) {
  const accountKey = asNonEmptyString(input.accountKey);
  const email = asNonEmptyString(input.email);
  const projectId = asNonEmptyString(input.projectId);
  const sameProject = projectId
    ? eq(schema.accounts.oauthProjectId, projectId)
    : or(isNull(schema.accounts.oauthProjectId), eq(schema.accounts.oauthProjectId, ''));

  if (accountKey) {
    const byKey = await database.select().from(schema.accounts).where(and(
      eq(schema.accounts.oauthProvider, input.provider),
      eq(schema.accounts.oauthAccountKey, accountKey),
      sameProject,
    )).get();
    if (byKey) return byKey;
  }

  // 只补齐唯一的邮箱占位连接，不能按邮箱合并已有真实 ID 的不同 Codex 工作区。
  if (input.matchCodexPlaceholder && email) {
    const matches = await database.select().from(schema.accounts).where(and(
      eq(schema.accounts.oauthProvider, 'codex'),
      sql`lower(${schema.accounts.oauthAccountKey}) = ${email.toLowerCase()}`,
      sameProject,
    )).limit(2).all();
    if (matches.length === 1 && !getExpectedCodexAccountId(getOauthInfoFromAccount(matches[0]))) return matches[0];
  }

  if (!accountKey && email && input.provider !== 'codex') {
    const byEmail = await database.select().from(schema.accounts).where(and(
      eq(schema.accounts.oauthProvider, input.provider),
      eq(schema.accounts.username, email),
    )).get();
    if (byEmail) return byEmail;
  }

  return null;
}

async function upsertOauthAccount(input: OauthActivation) {
  const { session } = input;
  assertSessionCurrent(session);
  const rebind = session?.rebindAccountId === undefined
    ? undefined : await loadOauthRebindTarget(session.rebindAccountId, input.definition);
  const site = rebind?.sites ?? await ensureOauthSite(input.definition);
  const identity = {
    provider: input.definition.metadata.provider,
    accountId: input.exchange.accountId || input.exchange.accountKey,
    accountKey: input.exchange.accountKey || input.exchange.accountId,
    email: input.exchange.email,
    projectId: input.exchange.projectId,
  };
  const codexImport = identity.provider === 'codex' && input.imported === true && !rebind;
  const existing = rebind?.accounts ?? await findExistingOauthAccount({
    ...identity,
    matchCodexPlaceholder: codexImport && !!getExpectedCodexAccountId(identity),
  });
  if (session?.intent === 'create' && existing) throw new ResourceIdentityError(409, '此 OAuth 身份已有连接，请使用重新授权');
  if (rebind && (!session || rebind.accounts.identityRevision !== session.rebindIdentityRevision
    || bindingFingerprint(rebind.accounts) !== session.bindingFingerprint)) {
    throw new ResourceIdentityError(409, 'OAuth 授权期间连接身份已变更');
  }
  const username = buildUsername(identity);
  const previousOauth = existing && getOauthInfoFromAccount(existing);
  const codexMismatch = identity.provider === 'codex' && previousOauth?.provider === 'codex'
    && codexAccountsConflict(previousOauth, identity);
  if (codexImport && codexMismatch) {
    throwOauthImportValidationError('导入凭据所属的 Codex 账号与当前连接不一致，原连接保持不变');
  }
  if (session?.intent === 'rebind') {
    const expected = previousOauth?.provider === 'codex'
      ? getExpectedCodexAccountId(previousOauth) : previousOauth?.accountId || previousOauth?.accountKey;
    const matches = expected ? identity.accountId === expected
      : !!previousOauth?.email && previousOauth.email.toLowerCase() === identity.email?.toLowerCase();
    if (!matches || previousOauth?.projectId !== identity.projectId || codexMismatch) {
      throw new ResourceIdentityError(409, '授权账号与目标连接不一致，请使用身份变更操作');
    }
    // 自定义的连接键与上游工作区 ID 可以不同。
    if (previousOauth?.accountKey && expected) identity.accountKey = previousOauth.accountKey;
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
      assertSessionCurrent(session);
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
        eq(schema.accounts.siteId, existing.siteId),
        exactTextMatch(schema.accounts.oauthProvider, existing.oauthProvider, runtimeDbDialect),
        exactTextMatch(schema.accounts.oauthAccountKey, existing.oauthAccountKey, runtimeDbDialect),
        exactTextMatch(schema.accounts.oauthProjectId, existing.oauthProjectId, runtimeDbDialect),
        exactTextMatch(schema.accounts.apiToken, existing.apiToken, runtimeDbDialect),
        exactTextMatch(schema.accounts.status, existing.status, runtimeDbDialect),
        exactTextMatch(schema.accounts.accessToken, existing.accessToken, runtimeDbDialect),
        exactTextMatch(schema.accounts.extraConfig, existing.extraConfig, runtimeDbDialect),
      )).run();
      if (persisted.changes !== 1) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
      if (samePrincipal && changedCredentials) {
        await carryActiveTokensToIdentityRevision(tx, existing.id, existing.identityRevision, identityRevision);
      }
      const saved = await tx.select().from(schema.accounts).where(eq(schema.accounts.id, existing.id)).get();
      assertSessionCurrent(session);
      return saved;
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
  const created = await withUnchangedSite(site, async (txDb) => {
    // 两次新授权可能都在加锁前读到空值。
    if (session?.intent === 'create' && await findExistingOauthAccount(identity, txDb)) {
      throw new ResourceIdentityError(409, '此 OAuth 身份已有连接，请使用重新授权');
    }
    assertSessionCurrent(session);
    const saved = await insertAndGetById<typeof schema.accounts.$inferSelect>({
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
    });
    assertSessionCurrent(session);
    return saved;
  });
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

type OauthStartInput = {
  provider: string;
  rebindAccountId?: number;
  projectId?: string;
  proxyUrl?: string | null;
  useSystemProxy?: boolean;
  requestOrigin?: string;
  identityChange?: { accountId: number; siteId: number; expectedRevision: number; adminToken: string };
  initialStatus?: 'active' | 'disabled';
  expectedIdentityRevision?: number;
};

async function beginAuthorization(input: OauthStartInput, intent?: OAuthSessionRecord['intent']) {
  const definition = getOAuthProviderDefinition(input.provider);
  if (!definition) {
    throw new Error(`不支持的 OAuth 提供方：${input.provider}`);
  }
  if (input.identityChange && input.rebindAccountId !== undefined) {
    throw new ResourceIdentityError(400, '连接请求参数无效');
  }
  const rebind = input.rebindAccountId === undefined
    ? undefined : await loadOauthRebindTarget(input.rebindAccountId, definition);
  if (intent === 'rebind' && (!rebind || rebind.accounts.identityRevision !== input.expectedIdentityRevision)) {
    throw new ResourceIdentityError(409, '连接身份已变更，请重新读取');
  }
  const proxy = parseSiteProxyUrlInput(input.proxyUrl);
  if (!proxy.valid) throw new ResourceIdentityError(400, '代理地址无效');
  let binding: string | undefined;
  if (input.identityChange) {
    const source = await db.select().from(schema.accounts).where(eq(schema.accounts.id, input.identityChange.accountId)).get();
    const target = await db.select().from(schema.sites).where(eq(schema.sites.id, input.identityChange.siteId)).get();
    if (!source || source.identityRevision !== input.identityChange.expectedRevision) throw new ResourceIdentityError(409, '连接身份已变更');
    assertOauthProviderSite(target, definition);
    binding = bindingFingerprint(source);
  }
  const redirectUri = definition.loopback.redirectUri;
  const callbackServerState = getOAuthLoopbackCallbackServerState(input.provider);
  if (callbackServerState.attempted && !callbackServerState.ready) {
    throw new Error(`OAuth 回调监听服务不可用（${input.provider}）：${callbackServerState.error || '未知错误'}`);
  }
  const { identityChange } = input;
  const session = createOauthSession({
    provider: input.provider, redirectUri, intent,
    rebindAccountId: input.rebindAccountId,
    rebindIdentityRevision: rebind?.accounts.identityRevision,
    bindingFingerprint: rebind ? bindingFingerprint(rebind.accounts) : binding,
    projectId: input.projectId ?? getOauthInfoFromAccount(rebind?.accounts)?.projectId,
    proxyUrl: proxy.present ? proxy.proxyUrl : getProxyUrlFromExtraConfig(rebind?.accounts.extraConfig) ?? undefined,
    useSystemProxy: input.useSystemProxy ?? (getUseSystemProxyFromExtraConfig(rebind?.accounts.extraConfig) || undefined),
    initialStatus: intent === 'rebind' && rebind?.accounts.status === 'disabled' ? 'disabled' : input.initialStatus,
    identityChange: identityChange && {
      accountId: identityChange.accountId, siteId: identityChange.siteId, expectedRevision: identityChange.expectedRevision,
      adminFingerprint: createHash('sha256').update(identityChange.adminToken).digest('hex'),
    },
  });
  return {
    provider: input.provider,
    sessionId: session.sessionId,
    authorizationUrl: await definition.buildAuthorizationUrl({
      state: session.state,
      redirectUri: session.redirectUri,
      codeVerifier: session.codeVerifier,
      projectId: session.projectId,
    }),
    instructions: buildLoopbackInstructions(definition, input.requestOrigin),
  };
}

export async function startOauthSession(input: Omit<OauthStartInput, 'rebindAccountId' | 'expectedIdentityRevision'>) {
  return beginAuthorization(input, 'create');
}

/** 每一次读取（包括晚订阅和手工回填重放）都要重新核实保留连接的实际主体。 */
export async function readOauthSession(sessionId: string): Promise<OAuthSessionSnapshot | null> {
  const current = getOauthSessionSnapshot(sessionId);
  const progress = getOauthCallbackProgress(sessionId);
  if (current?.status === 'success' || current?.status === 'prepared') {
    const target = current.status === 'success'
      ? { accountId: current.accountId, expectedRevision: current.identityRevision }
      : getOauthSessionById(sessionId)?.identityChange;
    if (!target) return null;
    const account = await db.select({ revision: schema.accounts.identityRevision }).from(schema.accounts)
      .where(eq(schema.accounts.id, target.accountId)).get();
    const latest = getOauthSessionSnapshot(sessionId);
    if (!latest) return null;
    if (latest.revision !== current.revision) return readOauthSession(sessionId);
    if (account?.revision !== target.expectedRevision) {
      const { provider, createdAt, updatedAt, expiresAt, revision } = current;
      return { sessionId, provider, createdAt, updatedAt, expiresAt, revision, status: 'error', code: 'identity_conflict' };
    }
  }
  if (!progress?.recovery) return current ?? progress?.snapshot ?? null;
  const { recovery, snapshot } = progress;
  if (await recoveryConflict(recovery)) return { ...snapshot, status: 'error', code: 'identity_conflict' };
  if (getOauthCallbackProgress(sessionId) !== progress) return null;
  const { accountId, identityRevision, created, sessionInvalid } = recovery;
  return { ...snapshot, status: 'error', code: 'authorization_failed', recovery: { accountId, identityRevision, created, sessionInvalid } };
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
    markOauthSessionError(input.state, 'OAuth 授权被拒绝');
    throw new Error('OAuth 授权被拒绝');
  }
  const code = asNonEmptyString(input.code);
  if (!code) {
    markOauthSessionError(input.state, '缺少 OAuth 授权码 code');
    throw new Error('缺少 OAuth 授权码 code');
  }

  session.exchangeInFlight = true;
  let finishCallback: ReturnType<typeof trackOauthCallback>;
  let recovery: OauthRecovery | undefined;
  try {
    const resolvedProxyUrl = session.proxyUrl
      ? session.proxyUrl
      : session.useSystemProxy
        ? resolveProxyUrlFromExtraConfig({ useSystemProxy: true })
        : await resolveOauthProviderProxyUrl(input.provider);
    assertSessionCurrent(session);
    const exchange = await definition.exchangeAuthorizationCode({
      code,
      state: input.state,
      redirectUri: session.redirectUri,
      codeVerifier: session.codeVerifier,
      projectId: session.projectId,
      proxyUrl: resolvedProxyUrl,
    });
    assertSessionCurrent(session);
    if (session.identityChange) {
      markOauthSessionPrepared(input.state, exchange);
      return { accountId: session.identityChange.accountId, siteId: session.identityChange.siteId };
    }
    finishCallback = trackOauthCallback(session);
    const { account, site, identityRevision } = await activatePersistedOauthAccount({
      definition, exchange, session,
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
    const conflict = isOauthIdentityError(error) && error.statusCode === 409;
    if (error instanceof RetainedOauthConnectionError) recovery = error.recovery;
    const failure = recovery ? recoveryFailure(recovery) : publicCallbackFailure(error);
    markOauthSessionError(input.state, recovery ? 'OAuth 授权失败' : failure.message, conflict ? 'identity_conflict' : 'authorization_failed');
    throw failure;
  } finally {
    finishCallback?.(recovery);
    session.exchangeInFlight = false;
  }
}

function recoveryFailure(recovery: OauthRecovery) {
  const message = oauthRecoveryMessage(recovery);
  return recovery.sessionInvalid ? new ResourceIdentityError(409, message) : new Error(message);
}

// 只允许本地归类的错误，不能透传上游正文或请求参数。
function publicCallbackFailure(error: unknown) {
  if (isOauthIdentityError(error)) return error;
  if (error instanceof Error && (
    /^(?:Codex|Claude|Antigravity) 令牌交换失败（HTTP \d{3}）$/.test(error.message)
    || /^Codex 令牌交换超时（\d+ 秒），请检查此连接使用的代理$/.test(error.message)
    || error.message === 'Codex 令牌交换响应缺少 chatgpt_account_id'
    || /^Codex 模型目录(?:鉴权失败（HTTP 401），请重新授权|鉴权失败（HTTP 403），请检查账号权限|返回异常(?:（HTTP \d{3}）)?，请稍后重试)$/.test(error.message)
    || error.message === codexActivationTimeout(false, true) || error.message === codexActivationTimeout(false, false)
  )) return new Error(error.message);
  return new Error('OAuth 授权失败');
}

// 只保留由服务生成的本地原因。原生 JSON 中的名称、类型和值都可能是凭据。
export function publicOauthImportFailure(message?: string): string {
  if (!message) return 'OAuth 导入失败';
  if (message.startsWith('不支持的 OAuth 导入类型：')) return '不支持的 OAuth 导入类型';
  const suffix = [
    `。已保存换新后的凭据，连接已停用。${disabledConnectionHint}`,
    '。已保存换新后的凭据，原连接的设置和模型保持不变',
  ].find(value => message.endsWith(value)) ?? '';
  const reason = message.slice(0, message.length - suffix.length);
  if ([
    'OAuth 凭据缺少 access_token', 'OAuth 过期时间格式无效', '请提供原生 OAuth JSON，不再支持 Sub2API 导出格式',
    '导入内容必须是原生 OAuth JSON 对象', '导入凭据所属的 Codex 账号与当前连接不一致，原连接保持不变',
    '刷新令牌对应的 Codex 账号与目标连接不一致，原连接保持不变', '验证期间站点已变更，请重新打开表单',
    codexActivationTimeout(true, true), codexActivationTimeout(true, false),
    `读取 Codex 模型超时（${MODEL_DISCOVERY_TIMEOUT_MS / 1000} 秒），请检查此连接使用的代理`,
  ].includes(reason) || publicCallbackFailure(new Error(reason)).message === reason) return message;
  return 'OAuth 导入失败' + suffix;
}

export async function submitOauthCallback(input: { sessionId: string; callbackUrl: string }) {
  const session = getOauthSessionById(input.sessionId);
  if (!session) throw new ResourceIdentityError(404, oauthSessionNotFoundMessage);
  const callback = parseManualCallbackUrl(input.callbackUrl, session);
  if (session.status === 'pending') await handleOauthCallback(callback);
  const result = await readOauthSession(input.sessionId);
  if (!result) throw new ResourceIdentityError(404, oauthSessionNotFoundMessage);
  return result;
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
  if (options.accountId !== undefined) conditions.push(eq(schema.accounts.id, options.accountId));
  const totalRow = await db.select({
    count: sql<number>`COUNT(*)`,
  }).from(schema.accounts)
    .where(and(...conditions))
    .get();
  const total = Number(totalRow?.count ?? 0);

  if (options.beforeId !== undefined) {
    conditions.push(lt(schema.accounts.id, Math.trunc(options.beforeId)));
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
      routeChannelCountByAccount.set(row.accountId, Number(row.count ?? 0));
    }
    if (typeof row.oauthRouteUnitId === 'number' && row.oauthRouteUnitId > 0) {
      routeChannelCountByRouteUnit.set(row.oauthRouteUnitId, Number(row.count ?? 0));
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
      identityRevision: row.accounts.identityRevision,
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

export function projectOauthQuota(quota: ReturnType<typeof buildQuotaSnapshotFromOauthInfo>) {
  const { lastError: _error, providerMessage: _message, windows, ...summary } = quota;
  const { message: _short, ...fiveHour } = windows.fiveHour;
  const { message: _long, ...sevenDay } = windows.sevenDay;
  return { ...summary, windows: { fiveHour, sevenDay } };
}

export async function listAdminOauthConnections(options: Parameters<typeof listOauthConnections>[0] = {}) {
  const query = adminAccountSchemas.listOAuthConnections.query.parse(options);
  const result = await listOauthConnections(query);
  const items: unknown[] = [];
  // 历史同步错误和额度提示可能包含未经清理的上游正文。公开读取只提供结构化状态。
  for (const { proxyUrl, routeParticipation: _legacy, lastModelSyncError, quota, ...item } of result.items) {
    items.push({
      ...item, site: { ...item.site, url: publicSiteUrl(item.site.url) },
      modelSyncFailed: Boolean(lastModelSyncError), hasProxy: Boolean(proxyUrl), quota: projectOauthQuota(quota),
    });
  }
  return adminAccountSchemas.listOAuthConnections.response.parse({ ...result, items });
}

export async function deleteAdminOauthConnection(accountId: number, body: { expectedIdentityRevision: number }) {
  const { expectedIdentityRevision } = adminAccountSchemas.deleteOAuthConnection.body.parse(body);
  await deleteOauthConnection(accountId, expectedIdentityRevision);
}

/** 只在删除事务已提交后抛出，不能再让调用方重试删除。 */
export class OauthDeletionSyncError extends Error {}

export async function deleteOauthConnection(accountId: number, expectedIdentityRevision: number) {
  const account = await db.select().from(schema.accounts)
    .where(eq(schema.accounts.id, accountId))
    .get();
  if (!account) throw new ResourceIdentityError(404, '没有找到这个 OAuth 连接，请刷新页面');
  if (account.identityRevision !== expectedIdentityRevision) {
    throw new ResourceIdentityError(409, '连接身份已变更，请重新读取');
  }
  if (!getOauthInfoFromAccount(account)) throw new ResourceIdentityError(422, '该连接不是 OAuth 管理账号');
  const sourceIds = await withAccountIdentityTransaction(accountId, account.identityRevision, async (tx, latest) => {
    if (!getOauthInfoFromAccount(latest)) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
    const ids = await routeRefreshWorkflow.listOwnerSourceRouteIds({ accountId }, tx);
    await tx.delete(schema.accounts).where(eq(schema.accounts.id, accountId)).run();
    return ids;
  });
  restoredOauthRevisionByAccountId.delete(accountId);
  try {
    await routeRefreshWorkflow.rebuildRoutesOnly({ deletedOwnerSourceIds: new Set(sourceIds) });
  } catch {
    throw new OauthDeletionSyncError('连接已删除，路由重建失败。请在「路由调度」核对合并路由，仅移除或替换确认不再需要的来源，再点「刷新模型并重新生成」');
  }
  return { success: true };
}

export async function refreshOauthConnectionQuota(accountId: number) {
  const quota = await refreshOauthQuotaSnapshot(accountId);
  return { success: true, quota };
}

// 与主授权分开调用。同步失败不回写授权会话，旧代次也不向新身份发起查询。
export async function syncOauthConnectionQuota(accountId: number, expectedIdentityRevision: number): Promise<AccountInitialization> {
  try {
    const quota = await refreshOauthQuotaSnapshot(accountId, expectedIdentityRevision);
    if (quota.status === 'unsupported') return { status: 'skipped' };
    if (quota.status === 'supported' && !quota.lastError) return { status: 'completed' };
  } catch (error) {
    if (isOauthIdentityError(error)) throw error;
  }
  return { status: 'failed', failedSteps: ['quota'] };
}

export async function refreshOauthConnectionQuotaBatch(accountIds: number[]) {
  const uniqueIds = Array.from(new Set(accountIds.filter((id) => Number.isFinite(id) && id > 0)));
  const items = await mapWithConcurrency(uniqueIds, OAUTH_QUOTA_BATCH_REFRESH_CONCURRENCY, async (accountId) => {
    try {
      const { quota } = await refreshOauthConnectionQuota(accountId);
      if (quota.lastError) return { accountId, success: false, error: quota.lastError, quota };
      return { accountId, success: true, quota };
    } catch (error) {
      return {
        accountId,
        success: false,
        error: errorMessage(error, '刷新 OAuth 额度失败'),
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
    } catch (error) {
      items.push({
        name: resolvedIdentity.name,
        status: 'failed',
        provider: resolvedIdentity.provider,
        message: errorMessage(error, 'OAuth 导入失败'),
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
  expectedIdentityRevision: number;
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

  if (account.identityRevision !== input.expectedIdentityRevision) {
    throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
  }
  const extraConfig = await withAccountIdentityTransaction(account.id, account.identityRevision, async (database, latest) => {
    const merged = mergeSavedOauthProxySettings(latest.extraConfig, {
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

type RebindOptions = Pick<OauthStartInput, 'requestOrigin' | 'proxyUrl' | 'useSystemProxy' | 'expectedIdentityRevision'>;

export async function startOauthRebind(accountId: number, options: RebindOptions & { expectedIdentityRevision: number }) {
  const { requestOrigin, ...body } = options;
  const parsed = adminAccountSchemas.startOAuthRebind.body.parse(body);
  const account = await db.select().from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!account) throw new ResourceIdentityError(404, '没有找到这个 OAuth 连接，请刷新页面');
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth) throw new ResourceIdentityError(422, '该连接不是 OAuth 管理账号');
  return beginAuthorization({ ...parsed, requestOrigin, provider: oauth.provider, rebindAccountId: accountId }, 'rebind');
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

export type { OAuthProviderMetadata };

async function commitOauthIdentityChange(state: string, adminToken: string) {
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
  if (source.identityRevision !== session.identityChange.expectedRevision || bindingFingerprint(source) !== session.bindingFingerprint) throw new ResourceIdentityError(409, '授权期间连接身份已变更');
  assertSessionCurrent(session, 'prepared');
  const exchange = session.preparedExchange;
  const duplicate = await findExistingOauthAccount({ provider: session.provider, accountKey: exchange.accountKey || exchange.accountId, email: exchange.email, projectId: exchange.projectId });
  if (duplicate && duplicate.id !== source.id) throw new ResourceIdentityError(409, '此 OAuth 身份已绑定另一连接');
  const oauth = buildOauthInfo(undefined, { ...exchange, provider: session.provider, accountKey: exchange.accountKey || exchange.accountId, accountId: exchange.accountId || exchange.accountKey });
  const result = await commitVerifiedAccountIdentity(source, target, {
    expectedRevision: session.identityChange.expectedRevision, operationKey: session.sessionId, credentialMode: 'session',
    assertAuthorizationCurrent: () => assertSessionCurrent(session, 'prepared'),
    accessToken: exchange.accessToken, apiToken: null,
    username: buildUsername({ email: exchange.email, accountKey: exchange.accountKey || exchange.accountId, provider: session.provider }),
    oauthProvider: session.provider, oauthAccountKey: exchange.accountKey || exchange.accountId, oauthProjectId: exchange.projectId,
    oauthState: buildStoredOauthState(oauth), proxyUrl: session.proxyUrl,
  });
  restoredOauthRevisionByAccountId.delete(source.id);
  markOauthSessionSuccess(state, { accountId: source.id, siteId: target.id, identityRevision: result.revision });
  return result;
}

export async function confirmOauthIdentityChange(sessionId: string, adminToken: string) {
  const session = getOauthSessionById(sessionId);
  if (!session) throw new ResourceIdentityError(404, '身份变更授权会话不存在或已过期');
  if (session.status !== 'prepared') return commitOauthIdentityChange(session.state, adminToken);
  if (session.exchangeInFlight) throw new ResourceIdentityError(409, 'OAuth 会话已处理或正在交换凭据');
  session.exchangeInFlight = true;
  try {
    return await commitOauthIdentityChange(session.state, adminToken);
  } catch (error) {
    // 别的管理员不能消费本次授权。已失效的目标则结束观察并丢弃待提交的凭据。
    if (isOauthIdentityError(error) && error.statusCode !== 403) {
      markOauthSessionError(session.state, '授权期间连接身份已变更', 'identity_conflict');
    }
    throw error;
  } finally {
    session.exchangeInFlight = false;
  }
}
