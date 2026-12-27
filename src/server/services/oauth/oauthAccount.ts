import { asNonEmptyString, asRecord, asStringArray, isRecord, parseRecordOrEmpty } from '../../shared/values.js';
import { parsePositiveInteger } from '../../shared/numbers.js';
import { asIsoDateTime } from '../../shared/dateTime.js';
import { decodeOauthJwtClaims } from './providerPayload.js';
import type { OauthQuotaSnapshot } from './quotaTypes.js';

export class OauthImportValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OauthImportValidationError';
  }
}

export function checkCodexAccountKey(expectedKey?: string, renewedKey?: string | null) {
  if (expectedKey && renewedKey && expectedKey !== renewedKey) {
    throw new OauthImportValidationError('刷新令牌对应的 Codex 账号与目标连接不一致，原连接保持不变');
  }
}

type ParsedOauthInfo = {
  provider?: unknown;
  accountId?: unknown;
  accountKey?: unknown;
  email?: unknown;
  planType?: unknown;
  projectId?: unknown;
  tokenExpiresAt?: unknown;
  refreshToken?: unknown;
  idToken?: unknown;
  providerData?: unknown;
  quota?: unknown;
  modelDiscoveryStatus?: unknown;
  lastModelSyncAt?: unknown;
  lastModelSyncError?: unknown;
  lastDiscoveredModels?: unknown;
};

type ExtraConfigInput = string | Record<string, unknown> | null | undefined;

export type OauthModelDiscoveryStatus = 'healthy' | 'abnormal';

export type OauthInfo = {
  provider: string;
  accountId?: string;
  accountKey?: string;
  email?: string;
  planType?: string;
  projectId?: string;
  tokenExpiresAt?: number;
  refreshToken?: string;
  idToken?: string;
  providerData?: Record<string, unknown>;
  quota?: OauthQuotaSnapshot;
  modelDiscoveryStatus?: OauthModelDiscoveryStatus;
  lastModelSyncAt?: string;
  lastModelSyncError?: string;
  lastDiscoveredModels?: string[];
};

export function getExpectedCodexAccountId(oauth: OauthInfo | null): string | undefined {
  const id = oauth?.accountId || oauth?.accountKey;
  // 原生 JSON 可能只有邮箱。它能定位连接，不能用于核对上游返回的账号 ID。
  if (!id || id.includes('@') || id.toLowerCase() === oauth?.email?.toLowerCase()) return undefined;
  return id;
}

export type StoredOauthState = Omit<OauthInfo, 'provider' | 'accountKey' | 'projectId'>;

type OauthIdentityCarrier = {
  extraConfig?: ExtraConfigInput;
  oauthProvider?: string | null;
  oauthAccountKey?: string | null;
  oauthProjectId?: string | null;
};

type StoredOauthIdentity = Pick<OauthInfo, 'provider' | 'accountId' | 'accountKey' | 'projectId'>;

function asQuotaSnapshot(value: unknown): OauthQuotaSnapshot | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  return value as OauthQuotaSnapshot;
}

function asModelDiscoveryStatus(value: unknown): OauthModelDiscoveryStatus | undefined {
  if (typeof value !== 'string') return undefined;
  const normalized = value.trim().toLowerCase();
  if (normalized === 'healthy') return 'healthy';
  if (normalized === 'abnormal') return 'abnormal';
  return undefined;
}

function readStoredOauthPayload(extraConfig?: ExtraConfigInput): ParsedOauthInfo | null {
  const oauth = parseRecordOrEmpty(extraConfig).oauth;
  return isRecord(oauth) ? oauth : null;
}

function parseStoredOauthIdentity(parsed: ParsedOauthInfo): StoredOauthIdentity | null {
  const accountKey = asNonEmptyString(parsed.accountKey) || asNonEmptyString(parsed.accountId);
  const provider = asNonEmptyString(parsed.provider);
  if (!provider) return null;
  return {
    provider,
    accountId: asNonEmptyString(parsed.accountId) || accountKey,
    accountKey,
    projectId: asNonEmptyString(parsed.projectId),
  };
}

function parseStoredOauthRuntimeState(parsed: ParsedOauthInfo): StoredOauthState {
  return {
    email: asNonEmptyString(parsed.email),
    planType: asNonEmptyString(parsed.planType),
    tokenExpiresAt: parsePositiveInteger(parsed.tokenExpiresAt),
    refreshToken: asNonEmptyString(parsed.refreshToken),
    idToken: asNonEmptyString(parsed.idToken),
    providerData: asRecord(parsed.providerData) ?? undefined,
    quota: asQuotaSnapshot(parsed.quota),
    modelDiscoveryStatus: asModelDiscoveryStatus(parsed.modelDiscoveryStatus),
    lastModelSyncAt: asIsoDateTime(parsed.lastModelSyncAt),
    lastModelSyncError: asNonEmptyString(parsed.lastModelSyncError),
    lastDiscoveredModels: asStringArray(parsed.lastDiscoveredModels),
  };
}

export function getOauthInfoFromExtraConfig(extraConfig?: ExtraConfigInput): OauthInfo | null {
  const parsed = readStoredOauthPayload(extraConfig);
  if (!parsed) return null;
  const identity = parseStoredOauthIdentity(parsed);
  if (!identity) return null;
  return { ...identity, ...parseStoredOauthRuntimeState(parsed) };
}

export function getOauthInfoFromAccount(account?: OauthIdentityCarrier | null): OauthInfo | null {
  if (!account) return null;
  const parsed = readStoredOauthPayload(account.extraConfig);
  const storedIdentity = parsed && parseStoredOauthIdentity(parsed);
  const provider = asNonEmptyString(account.oauthProvider) || storedIdentity?.provider;
  if (!provider) return null;
  const structuredAccountKey = asNonEmptyString(account.oauthAccountKey);
  const accountKey = structuredAccountKey || storedIdentity?.accountKey || storedIdentity?.accountId;
  const state = parsed && parseStoredOauthRuntimeState(parsed);
  // 旧版原生导入只保存了自定义连接键，真实账号 ID 可能仅保留在 idToken 中。
  const accountId = provider === 'codex'
    ? asNonEmptyString(parsed?.accountId)
      || asNonEmptyString(decodeOauthJwtClaims(state?.idToken)?.['https://api.openai.com/auth']?.chatgpt_account_id)
      || accountKey
    : storedIdentity?.accountId || accountKey;
  const projectId = asNonEmptyString(account.oauthProjectId) || storedIdentity?.projectId;
  return {
    ...state,
    provider,
    accountId,
    accountKey,
    projectId,
  };
}

export function buildOauthIdentityBackfillPatch(
  account?: OauthIdentityCarrier | null,
): Partial<Pick<OauthIdentityCarrier, 'oauthProvider' | 'oauthAccountKey' | 'oauthProjectId'>> | null {
  if (!account) return null;
  const parsed = readStoredOauthPayload(account.extraConfig);
  const legacyIdentity = parsed && parseStoredOauthIdentity(parsed);
  if (!legacyIdentity) return null;

  const patch: Partial<Pick<OauthIdentityCarrier, 'oauthProvider' | 'oauthAccountKey' | 'oauthProjectId'>> = {};
  if (!asNonEmptyString(account.oauthProvider)) {
    patch.oauthProvider = legacyIdentity.provider;
  }
  if (!asNonEmptyString(account.oauthAccountKey) && (legacyIdentity.accountKey || legacyIdentity.accountId)) {
    patch.oauthAccountKey = legacyIdentity.accountKey || legacyIdentity.accountId;
  }
  if (!asNonEmptyString(account.oauthProjectId) && legacyIdentity.projectId) {
    patch.oauthProjectId = legacyIdentity.projectId;
  }

  return Object.keys(patch).length > 0 ? patch : null;
}

function applyOauthInfoPatch(current: OauthInfo | null, patch: Partial<OauthInfo>): OauthInfo {
  const provider = patch.provider || current?.provider;
  if (!provider) {
    throw new Error('缺少 OAuth 提供方标识');
  }
  const next: OauthInfo = {
    provider,
    ...current,
    ...patch,
  };
  if (!next.accountKey && next.accountId) {
    next.accountKey = next.accountId;
  }
  if (!next.accountId && next.accountKey) {
    next.accountId = next.accountKey;
  }
  return next;
}

export function buildOauthInfo(
  extraConfig?: ExtraConfigInput,
  patch: Partial<OauthInfo> = {},
): OauthInfo {
  return applyOauthInfoPatch(getOauthInfoFromExtraConfig(extraConfig), patch);
}

export function buildOauthInfoFromAccount(
  account?: OauthIdentityCarrier | null,
  patch: Partial<OauthInfo> = {},
): OauthInfo {
  return applyOauthInfoPatch(getOauthInfoFromAccount(account), patch);
}

export function buildStoredOauthState(oauth: OauthInfo): StoredOauthState {
  const {
    provider,
    accountId,
    accountKey,
    projectId: _projectId,
    ...stored
  } = oauth;
  // 结构化列只保存连接键。Codex 的请求头可能需要另一个账号 ID。
  if (provider === 'codex' && accountId && accountId !== accountKey) return { ...stored, accountId };
  return stored;
}

export function buildStoredOauthStateFromAccount(
  account?: OauthIdentityCarrier | null,
  patch: Partial<OauthInfo> = {},
): StoredOauthState {
  return buildStoredOauthState(buildOauthInfoFromAccount(account, patch));
}
