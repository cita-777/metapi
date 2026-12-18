import { asNonEmptyString, isRecord } from '../../shared/values.js';
import { parsePositiveInteger } from '../../shared/numbers.js';
import { mapWithConcurrency } from '../../shared/async.js';
import { decodeOauthJwtClaims } from './providerPayload.js';
import { carryActiveTokensToIdentityRevision, withAccountIdentityTransaction } from '../accountIdentityTransaction.js';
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
import { refreshModelsForAccount } from '../modelService.js';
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
import { ensureOauthProviderSite } from './oauthSiteRegistry.js';
import {
  buildOauthInfo,
  buildOauthInfoFromAccount,
  buildStoredOauthState,
  buildStoredOauthStateFromAccount,
  getOauthInfoFromAccount,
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

export class OauthImportValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OauthImportValidationError';
  }
}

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
    throw new Error('invalid oauth callback url');
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error('invalid oauth callback url');
  }

  const state = asNonEmptyString(parsed.searchParams.get('state'));
  const code = asNonEmptyString(parsed.searchParams.get('code'));
  const error = asNonEmptyString(parsed.searchParams.get('error'));
  const errorDescription = asNonEmptyString(parsed.searchParams.get('error_description'));
  if (!state || (!code && !error)) {
    throw new Error('invalid oauth callback url');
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
  if (normalized === 'gemini-cli' || normalized === 'gemini') return 'gemini-cli';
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
    throwOauthImportValidationError('oauth credentials missing access_token/session_token');
  }

  const email = asNonEmptyString(credentials.email)
    || asNonEmptyString(claims?.email);
  const accountKey = asNonEmptyString(credentials.chatgpt_account_id)
    || asNonEmptyString(credentials.account_key)
    || asNonEmptyString(credentials.account_id)
    || asNonEmptyString(openAiAuth?.chatgpt_account_id)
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
    throwOauthImportValidationError('invalid oauth expired timestamp');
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
    throwOauthImportValidationError('invalid oauth expired timestamp');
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
    throwOauthImportValidationError('native oauth json expected; sub2api envelopes are no longer supported');
  }
  if ('accounts' in payloadRecord || 'proxies' in payloadRecord || 'version' in payloadRecord || 'exported_at' in payloadRecord) {
    throwOauthImportValidationError('native oauth json expected; sub2api envelopes are no longer supported');
  }
  const provider = rawType ? mapImportedOauthProvider(rawType) : null;
  if (!provider) {
    throwOauthImportValidationError(`unsupported oauth import type: ${rawType || 'unknown'}`);
  }

  const accessToken = asNonEmptyString(payload.access_token);
  if (!accessToken) {
    throwOauthImportValidationError('oauth credentials missing access_token');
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

async function getNextAccountSortOrder(): Promise<number> {
  const row = await db.select({
    maxSortOrder: sql<number>`COALESCE(MAX(${schema.accounts.sortOrder}), -1)`,
  }).from(schema.accounts).get();
  return (row?.maxSortOrder ?? -1) + 1;
}

async function revertPersistedOauthAccount(input: {
  accountId: number;
  identityRevision: number;
  accessToken: string;
  created: boolean;
  previousAccount: typeof schema.accounts.$inferSelect | null;
  previousTokensRevision: number | null;
  previousModelAvailability?: Array<typeof schema.modelAvailability.$inferSelect>;
}) {
  if (input.created) {
    await db.delete(schema.accounts).where(and(
      eq(schema.accounts.id, input.accountId),
      eq(schema.accounts.identityRevision, input.identityRevision),
      exactTextMatch(schema.accounts.accessToken, input.accessToken, runtimeDbDialect),
    )).run();
    return;
  }

  const previousAccount = input.previousAccount;
  if (!previousAccount) return;
  const restoredRevision = previousAccount.identityRevision === input.identityRevision
    ? input.identityRevision : input.identityRevision + 1;
  await db.transaction(async (tx) => {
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
    }).where(and(
      eq(schema.accounts.id, input.accountId),
      eq(schema.accounts.identityRevision, input.identityRevision),
      exactTextMatch(schema.accounts.accessToken, input.accessToken, runtimeDbDialect),
    )).run();
    if (restored.changes !== 1) return;
    if (input.previousTokensRevision != null && input.previousTokensRevision !== restoredRevision) {
      await carryActiveTokensToIdentityRevision(tx, input.accountId, input.previousTokensRevision, restoredRevision);
    }

    if (input.previousModelAvailability) {
      await tx.delete(schema.modelAvailability)
        .where(and(eq(schema.modelAvailability.accountId, input.accountId), eq(schema.modelAvailability.isManual, false)))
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
  });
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
}) {
  const rollbackSnapshotByRebindAccountId = typeof input.rebindAccountId === 'number' && input.rebindAccountId > 0
    ? await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, input.rebindAccountId))
      .all()
    : [];
  const persisted = await upsertOauthAccount({
    definition: input.definition,
    exchange: input.exchange,
    rebindAccountId: input.rebindAccountId,
    expectedIdentityRevision: input.expectedIdentityRevision,
    proxyUrl: input.proxyUrl,
    useSystemProxy: input.useSystemProxy,
    persistedStatus: input.persistedStatus,
  });

  if (!persisted.account) {
    throw new Error('failed to persist oauth account');
  }

  const previousModelAvailability = rollbackSnapshotByRebindAccountId.length > 0
    ? rollbackSnapshotByRebindAccountId
    : persisted.created
      ? []
      : await db.select().from(schema.modelAvailability)
        .where(eq(schema.modelAvailability.accountId, persisted.previousAccount?.id ?? persisted.account.id))
        .all();

  const shouldRefreshModels = input.activateExistingAfterRefresh === true
    || (persisted.account.status || 'active') === 'active';
  if (shouldRefreshModels) {
    const refreshResult = await refreshModelsForAccount(
      persisted.account.id,
      { allowInactive: !!persisted.previousAccount, expectedIdentityRevision: persisted.identityRevision },
    );
    if (refreshResult.status !== 'success') {
      await revertPersistedOauthAccount({
        accountId: persisted.account.id,
        identityRevision: persisted.identityRevision,
        accessToken: input.exchange.accessToken,
        created: persisted.created,
        previousAccount: persisted.previousAccount,
        previousTokensRevision: persisted.previousTokensRevision,
        previousModelAvailability,
      });
      await routeRefreshWorkflow.rebuildRoutesOnly();
      throw new Error(refreshResult.errorMessage || `${input.definition.metadata.provider} model discovery failed`);
    }
  }

  try {
    if (input.activateExistingAfterRefresh && persisted.previousAccount) {
      const activated = await db.update(schema.accounts).set({
        status: 'active',
        updatedAt: new Date().toISOString(),
      }).where(and(
        eq(schema.accounts.id, persisted.account.id),
        eq(schema.accounts.identityRevision, persisted.identityRevision),
        exactTextMatch(schema.accounts.accessToken, input.exchange.accessToken, runtimeDbDialect),
      )).run();
      if (activated.changes !== 1) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更');
      persisted.account = await db.select().from(schema.accounts)
        .where(eq(schema.accounts.id, persisted.account.id))
        .get();
    }

    await routeRefreshWorkflow.rebuildRoutesOnly();
    return persisted;
  } catch (error) {
    await revertPersistedOauthAccount({
      accountId: persisted.account.id,
      identityRevision: persisted.identityRevision,
      accessToken: input.exchange.accessToken,
      created: persisted.created,
      previousAccount: persisted.previousAccount,
      previousTokensRevision: persisted.previousTokensRevision,
      previousModelAvailability,
    });
    await routeRefreshWorkflow.rebuildRoutesOnly();
    throw error;
  }
}

async function ensureOauthSite(definition: OAuthProviderDefinition) {
  return ensureOauthProviderSite(definition);
}

async function findExistingOauthAccount(input: {
  provider: string;
  accountKey?: string;
  email?: string;
  projectId?: string;
  rebindAccountId?: number;
}) {
  if (typeof input.rebindAccountId === 'number' && input.rebindAccountId > 0) {
    return db.select().from(schema.accounts)
      .where(eq(schema.accounts.id, input.rebindAccountId))
      .get();
  }

  const accountKey = asNonEmptyString(input.accountKey);
  const email = asNonEmptyString(input.email);
  const projectId = asNonEmptyString(input.projectId);

  if (accountKey) {
    const byKey = await db.select().from(schema.accounts).where(and(
      eq(schema.accounts.oauthProvider, input.provider),
      eq(schema.accounts.oauthAccountKey, accountKey),
      projectId
        ? eq(schema.accounts.oauthProjectId, projectId)
        : or(isNull(schema.accounts.oauthProjectId), eq(schema.accounts.oauthProjectId, '')),
    )).get();
    if (byKey) return byKey;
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
  const site = await ensureOauthSite(input.definition);
  const existing = await findExistingOauthAccount({
    provider: input.definition.metadata.provider,
    accountKey: input.exchange.accountKey || input.exchange.accountId,
    email: input.exchange.email,
    projectId: input.exchange.projectId,
    rebindAccountId: input.rebindAccountId,
  });
  if (input.expectedIdentityRevision !== undefined && existing?.identityRevision !== input.expectedIdentityRevision) {
    throw new ResourceIdentityError(409, 'OAuth 授权期间连接身份已变更');
  }
  const username = buildUsername({
    email: input.exchange.email,
    accountKey: input.exchange.accountKey || input.exchange.accountId,
    provider: input.definition.metadata.provider,
  });
  const previousOauth = existing && getOauthInfoFromAccount(existing);
  const samePrincipal = !!previousOauth && existing.siteId === site.id
    && previousOauth.provider === input.definition.metadata.provider
    && (previousOauth.accountKey || previousOauth.accountId || previousOauth.email) === (input.exchange.accountKey || input.exchange.accountId || input.exchange.email)
    && previousOauth.projectId === input.exchange.projectId;
  const oauth = buildOauthInfoFromAccount(samePrincipal ? existing : null, {
    provider: input.definition.metadata.provider,
    accountId: input.exchange.accountId || input.exchange.accountKey,
    accountKey: input.exchange.accountKey || input.exchange.accountId,
    email: input.exchange.email,
    planType: input.exchange.planType,
    projectId: input.exchange.projectId,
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
    const account = await db.transaction(async (tx) => {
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

  const created = await insertAndGetById<typeof schema.accounts.$inferSelect>({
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
      sortOrder: await getNextAccountSortOrder(),
    },
    insertErrorMessage: `failed to create oauth account: ${input.definition.metadata.provider}`,
    loadErrorMessage: `failed to load created oauth account: ${input.definition.metadata.provider}`,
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
  if (!target || target.platform !== definition.site.platform || target.url.replace(/\/$/, '') !== definition.site.url.replace(/\/$/, '')) {
    throw new ResourceIdentityError(422, 'OAuth provider 与目标站点不匹配，请选择对应的官方站点');
  }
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
    throw new Error(`unsupported oauth provider: ${input.provider}`);
  }
  if (input.identityChange) {
    const source = await db.select().from(schema.accounts).where(eq(schema.accounts.id, input.identityChange.accountId)).get();
    const target = await db.select().from(schema.sites).where(eq(schema.sites.id, input.identityChange.siteId)).get();
    if (!source || source.identityRevision !== input.identityChange.expectedRevision) throw new ResourceIdentityError(409, '连接身份已变更');
    assertOauthProviderSite(target, definition);
  }
  const redirectUri = definition.loopback.redirectUri;
  const callbackServerState = getOAuthLoopbackCallbackServerState(input.provider);
  if (callbackServerState.attempted && !callbackServerState.ready) {
    throw new Error(`${input.provider} oauth callback listener is unavailable: ${callbackServerState.error || 'unknown error'}`);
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
  if (input.rebindAccountId !== undefined) {
    const source = await db.select().from(schema.accounts).where(eq(schema.accounts.id, input.rebindAccountId)).get();
    if (!source) throw new ResourceIdentityError(404, 'OAuth 连接不存在');
    session.rebindIdentityRevision = source.identityRevision;
  }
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

export async function handleOauthCallback(input: {
  provider: string;
  state: string;
  code?: string;
  error?: string;
}) {
  const session = getOauthSession(input.state);
  if (!session || session.provider !== input.provider) {
    throw new Error('oauth session not found or provider mismatch');
  }
  const definition = getOAuthProviderDefinition(input.provider);
  if (!definition) {
    markOauthSessionError(input.state, `unsupported oauth provider: ${input.provider}`);
    throw new Error(`unsupported oauth provider: ${input.provider}`);
  }
  if (session.status !== 'pending' || session.exchangeInFlight) throw new ResourceIdentityError(409, 'OAuth 会话已处理或正在交换凭据');
  if (input.error) {
    markOauthSessionError(input.state, input.error);
    throw new Error(input.error);
  }
  const code = asNonEmptyString(input.code);
  if (!code) {
    markOauthSessionError(input.state, 'missing oauth code');
    throw new Error('missing oauth code');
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
      markOauthSessionError(input.state, 'failed to persist oauth account');
      throw new Error('failed to persist oauth account');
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
        : String(error || 'OAuth failed')
    ).trim() || 'OAuth failed';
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
    throw new Error('oauth session not found');
  }
  const parsed = parseManualCallbackUrl({
    callbackUrl: input.callbackUrl,
    provider: session.provider,
  });
  if (parsed.state !== input.state) {
    throw new Error('oauth callback state mismatch');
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
} = {}) {
  await ensureOauthIdentityBackfill();
  const limit = Math.max(1, Math.min(200, Math.trunc(options.limit ?? 50)));
  const offset = options.beforeId !== undefined ? 0 : Math.max(0, Math.trunc(options.offset ?? 0));

  const totalRow = await db.select({
    count: sql<number>`COUNT(*)`,
  }).from(schema.accounts)
    .where(sql`${schema.accounts.oauthProvider} IS NOT NULL`)
    .get();
  const total = totalRow?.count ?? 0;

  const conditions = [sql`${schema.accounts.oauthProvider} IS NOT NULL`];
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
    throw new Error('oauth account not found');
  }
  const normalizedOauth = getOauthInfoFromAccount(account);
  if (!normalizedOauth) {
    throw new Error('account is not managed by oauth');
  }
  await db.delete(schema.accounts).where(eq(schema.accounts.id, accountId)).run();
  await routeRefreshWorkflow.rebuildRoutesOnly();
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
      return {
        accountId,
        success: true,
        quota,
      };
    } catch (error: any) {
      return {
        accountId,
        success: false,
        error: error?.message || 'oauth quota refresh failed',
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
    throwOauthImportValidationError('data must be a native oauth json object');
  }
  if (payloadItems.length > MAX_OAUTH_IMPORT_BATCH_SIZE) {
    throwOauthImportValidationError(`oauth import supports at most ${MAX_OAUTH_IMPORT_BATCH_SIZE} items`);
  }
  const items: Array<{
    name: string;
    status: 'imported' | 'skipped' | 'failed';
    accountId?: number;
    provider?: string;
    message?: string;
  }> = [];
  let imported = 0;

  for (const rawPayload of payloadItems) {
    if (!isRecord(rawPayload)) {
      throwOauthImportValidationError('data must be a native oauth json object');
    }
    const payload = rawPayload as ImportedNativeOauthJson;
    let resolvedIdentity: ReturnType<typeof resolveImportedNativeOauthIdentity> | null = null;
    try {
      resolvedIdentity = resolveImportedNativeOauthIdentity(payload);
      const definition = getOAuthProviderDefinition(resolvedIdentity.provider);
      if (!definition) {
        throw new Error(`unsupported oauth provider: ${resolvedIdentity.provider}`);
      }
      const persisted = await activatePersistedOauthAccount({
        definition,
        exchange: resolvedIdentity.exchange,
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
        name: resolvedIdentity?.name
          || asNonEmptyString(payload.email)
          || asNonEmptyString(payload.account_key)
          || asNonEmptyString(payload.account_id)
          || asNonEmptyString(payload.type)
          || 'unknown',
        status: 'failed',
        provider: resolvedIdentity?.provider || asNonEmptyString(payload.type) || undefined,
        message: error?.message || 'oauth import failed',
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
    throw new Error('oauth account not found');
  }
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth) {
    throw new Error('account is not managed by oauth');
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
    throw new Error('oauth account not found');
  }
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth) {
    throw new Error('account is not managed by oauth');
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

export async function refreshOauthAccessToken(accountId: number, expectedIdentityRevision?: number) {
  const account = await db.select().from(schema.accounts)
    .where(eq(schema.accounts.id, accountId))
    .get();
  if (!account) {
    throw new Error('oauth account not found');
  }
  if (expectedIdentityRevision !== undefined && account.identityRevision !== expectedIdentityRevision) throw new ResourceIdentityError(409, 'OAuth 连接身份已变更，取消旧请求刷新');
  const oauth = getOauthInfoFromAccount(account);
  if (!oauth?.refreshToken) {
    throw new Error('oauth refresh token missing');
  }
  const definition = getOAuthProviderDefinition(oauth.provider);
  if (!definition) {
    throw new Error(`unsupported oauth provider: ${oauth.provider}`);
  }

  const refreshed = await definition.refreshAccessToken({
    refreshToken: oauth.refreshToken,
    oauth: {
      projectId: oauth.projectId,
      providerData: oauth.providerData,
    },
    proxyUrl: await resolveOauthAccountProxyUrl({
      siteId: account.siteId,
      extraConfig: account.extraConfig,
    }),
  });
  return withAccountIdentityTransaction(accountId, account.identityRevision, async (database, latest) => {
    const current = getOauthInfoFromAccount(latest);
    if (!current || latest.accessToken !== account.accessToken || current.refreshToken !== oauth.refreshToken) {
      throw new ResourceIdentityError(409, '刷新期间 OAuth 凭据已变更');
    }
    const nextOauth = buildOauthInfoFromAccount(latest, {
      provider: current.provider,
      accountId: refreshed.accountId || current.accountId,
      accountKey: refreshed.accountKey || current.accountKey || refreshed.accountId || current.accountId,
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
      status: latest.status === 'disabled' ? 'disabled' : 'active',
      updatedAt: new Date().toISOString(),
    }).where(eq(schema.accounts.id, accountId)).run();
    return {
      accountId,
      identityRevision: latest.identityRevision,
      accessToken: refreshed.accessToken,
      accountKey: nextOauth.accountKey || nextOauth.accountId,
      extraConfig,
    };
  });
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
  session.preparedExchange = undefined;
  markOauthSessionSuccess(state, { accountId: source.id, siteId: target.id, identityRevision: result.revision });
  return result;
}
