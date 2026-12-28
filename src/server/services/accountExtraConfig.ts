import { BALANCE_CNY_PER_USD, type BalanceConversion } from '../../shared/officialBalance.js';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { asNonEmptyString, isNonEmptyString, isRecord, parseRecordOrEmpty } from '../shared/values.js';
import { parsePositiveInteger } from '../shared/numbers.js';
import { parseTimestampOrIsoDateTime } from '../shared/dateTime.js';
import { config } from '../config.js';
import type { SubscriptionPlanSummary, SubscriptionSummary } from './platforms/base.js';

type AutoReloginConfig = {
  username?: unknown;
  passwordCipher?: unknown;
  updatedAt?: unknown;
};

type Sub2ApiAuthConfig = {
  refreshToken?: unknown;
  tokenExpiresAt?: unknown;
};

type Sub2ApiSubscriptionConfig = {
  updatedAt?: unknown;
  activeCount?: unknown;
  totalUsedUsd?: unknown;
  subscriptions?: unknown;
};

export type AccountCredentialMode = 'auto' | 'session' | 'apikey';

const VALID_CREDENTIAL_MODES = new Set<AccountCredentialMode>([
  'auto',
  'session',
  'apikey',
]);

type AccountExtraConfig = {
  platformUserId?: unknown;
  credentialMode?: unknown;
  useSystemProxy?: unknown;
  oauth?: {
    provider?: unknown;
    [key: string]: unknown;
  };
  autoRelogin?: AutoReloginConfig;
  sub2apiAuth?: Sub2ApiAuthConfig;
  sub2apiSubscription?: Sub2ApiSubscriptionConfig;
  [key: string]: unknown;
};

type ExtraConfigInput = string | Record<string, unknown> | null | undefined;
type OauthProviderCarrier = {
  extraConfig?: ExtraConfigInput;
  oauthProvider?: unknown;
};
type OauthProviderInput = ExtraConfigInput | OauthProviderCarrier;

function isOauthProviderCarrier(value: unknown): value is OauthProviderCarrier {
  return isRecord(value) && ('extraConfig' in value || 'oauthProvider' in value);
}

function normalizeNonNegativeNumber(raw: unknown): number | undefined {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) {
    return Math.round(raw * 1_000_000) / 1_000_000;
  }
  if (typeof raw === 'string') {
    const parsed = Number(raw.trim());
    if (Number.isFinite(parsed) && parsed >= 0) {
      return Math.round(parsed * 1_000_000) / 1_000_000;
    }
  }
  return undefined;
}

export function normalizeCredentialMode(raw: unknown): AccountCredentialMode | undefined {
  if (typeof raw !== 'string') return undefined;
  const normalized = raw.trim().toLowerCase();
  if (!VALID_CREDENTIAL_MODES.has(normalized as AccountCredentialMode)) return undefined;
  return normalized as AccountCredentialMode;
}

export function getProxyUrlFromExtraConfig(extraConfig?: ExtraConfigInput): string | null {
  const parsed: AccountExtraConfig = parseRecordOrEmpty(extraConfig);
  return asNonEmptyString(parsed.proxyUrl) ?? null;
}

export function getUseSystemProxyFromExtraConfig(extraConfig?: ExtraConfigInput): boolean {
  const parsed: AccountExtraConfig = parseRecordOrEmpty(extraConfig);
  return parsed.useSystemProxy === true;
}

export function resolveProxyUrlFromExtraConfig(
  extraConfig?: ExtraConfigInput,
  systemProxyUrl = config.systemProxyUrl,
): string | null {
  const explicitProxyUrl = getProxyUrlFromExtraConfig(extraConfig);
  if (explicitProxyUrl) return explicitProxyUrl;
  if (!getUseSystemProxyFromExtraConfig(extraConfig)) return null;
  return systemProxyUrl.trim() || null;
}

export function getPlatformUserIdFromExtraConfig(extraConfig?: ExtraConfigInput): number | undefined {
  const parsed: AccountExtraConfig = parseRecordOrEmpty(extraConfig);
  return parsePositiveInteger(parsed.platformUserId);
}

/** 核对已绑定身份时区分未保存（undefined）和已保存但无效（null），不能截取数字前缀。 */
export function readBoundPlatformUserId(extraConfig?: ExtraConfigInput): number | null | undefined {
  const parsed = parseRecordOrEmpty(extraConfig);
  if (!Object.hasOwn(parsed, 'platformUserId')) return undefined;
  const raw = parsed.platformUserId;
  const id = typeof raw === 'string' && /^\d+$/.test(raw.trim()) ? Number(raw) : raw;
  return typeof id === 'number' && Number.isSafeInteger(id) && id > 0 ? id : null;
}

export function getCredentialModeFromExtraConfig(extraConfig?: ExtraConfigInput): AccountCredentialMode | undefined {
  const parsed: AccountExtraConfig = parseRecordOrEmpty(extraConfig);
  return normalizeCredentialMode(parsed.credentialMode);
}

export function getOauthProviderFromExtraConfig(extraConfig?: ExtraConfigInput): string | undefined {
  const parsed: AccountExtraConfig = parseRecordOrEmpty(extraConfig);
  return asNonEmptyString(parsed.oauth?.provider);
}

export function getOauthProvider(input?: OauthProviderInput): string | undefined {
  if (!isOauthProviderCarrier(input)) {
    return getOauthProviderFromExtraConfig(input);
  }
  return asNonEmptyString(input.oauthProvider)
    ?? getOauthProviderFromExtraConfig(input.extraConfig);
}

export function hasOauthProvider(input?: OauthProviderInput): boolean {
  return !!getOauthProvider(input);
}

type DirectAccountRoutingInput = {
  accessToken?: string | null;
  apiToken?: string | null;
  extraConfig?: ExtraConfigInput;
  oauthProvider?: string | null;
};

export function supportsDirectAccountRoutingConnection(account: DirectAccountRoutingInput): boolean {
  const credentialMode = getCredentialModeFromExtraConfig(account.extraConfig);
  if (hasOauthProvider(account)) {
    return isNonEmptyString(account.accessToken) || isNonEmptyString(account.apiToken);
  }
  if (credentialMode === 'apikey') {
    return isNonEmptyString(account.apiToken);
  }
  if (credentialMode === 'session') {
    return false;
  }
  if (isNonEmptyString(account.accessToken)) return false;
  return isNonEmptyString(account.apiToken);
}

export function requiresManagedAccountTokens(account: DirectAccountRoutingInput): boolean {
  const credentialMode = getCredentialModeFromExtraConfig(account.extraConfig);
  if (hasOauthProvider(account)) return false;
  if (credentialMode === 'apikey') return false;
  if (credentialMode === 'session') return true;
  if (isNonEmptyString(account.apiToken) && !isNonEmptyString(account.accessToken)) return false;
  return true;
}

export type ManagedSub2ApiAuth = {
  refreshToken: string;
  tokenExpiresAt?: number;
};

export type StoredSub2ApiSubscriptionSummary = SubscriptionSummary & {
  updatedAt: number;
};

export function getSub2ApiAuthFromExtraConfig(extraConfig?: ExtraConfigInput): ManagedSub2ApiAuth | null {
  const parsed: AccountExtraConfig = parseRecordOrEmpty(extraConfig);
  const raw = parsed.sub2apiAuth;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const refreshToken = asNonEmptyString(raw.refreshToken);
  if (!refreshToken) return null;
  const tokenExpiresAt = parsePositiveInteger(raw.tokenExpiresAt);
  return tokenExpiresAt
    ? { refreshToken, tokenExpiresAt }
    : { refreshToken };
}

function normalizeSubscriptionItem(raw: unknown): SubscriptionPlanSummary | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;

  const item = raw as Record<string, unknown>;
  const normalized: SubscriptionPlanSummary = {};

  const id = parsePositiveInteger(item.id);
  if (id) normalized.id = id;

  const groupId = parsePositiveInteger(item.groupId ?? item.group_id);
  if (groupId) normalized.groupId = groupId;

  const groupName = asNonEmptyString(item.groupName ?? item.group_name);
  if (groupName) normalized.groupName = groupName;

  const status = asNonEmptyString(item.status);
  if (status) normalized.status = status;

  const expiresAt = parseTimestampOrIsoDateTime(
    item.expiresAt
    ?? item.expires_at
    ?? item.expiredAt
    ?? item.expired_at
    ?? item.endAt
    ?? item.end_at,
  );
  if (expiresAt) normalized.expiresAt = expiresAt;

  const dailyUsedUsd = normalizeNonNegativeNumber(item.dailyUsedUsd ?? item.daily_used_usd);
  if (dailyUsedUsd !== undefined) normalized.dailyUsedUsd = dailyUsedUsd;

  const dailyLimitUsd = normalizeNonNegativeNumber(item.dailyLimitUsd ?? item.daily_limit_usd);
  if (dailyLimitUsd !== undefined) normalized.dailyLimitUsd = dailyLimitUsd;

  const weeklyUsedUsd = normalizeNonNegativeNumber(item.weeklyUsedUsd ?? item.weekly_used_usd);
  if (weeklyUsedUsd !== undefined) normalized.weeklyUsedUsd = weeklyUsedUsd;

  const weeklyLimitUsd = normalizeNonNegativeNumber(item.weeklyLimitUsd ?? item.weekly_limit_usd);
  if (weeklyLimitUsd !== undefined) normalized.weeklyLimitUsd = weeklyLimitUsd;

  const monthlyUsedUsd = normalizeNonNegativeNumber(item.monthlyUsedUsd ?? item.monthly_used_usd);
  if (monthlyUsedUsd !== undefined) normalized.monthlyUsedUsd = monthlyUsedUsd;

  const monthlyLimitUsd = normalizeNonNegativeNumber(item.monthlyLimitUsd ?? item.monthly_limit_usd);
  if (monthlyLimitUsd !== undefined) normalized.monthlyLimitUsd = monthlyLimitUsd;

  return Object.keys(normalized).length > 0 ? normalized : null;
}

function normalizeSubscriptionItems(raw: unknown): SubscriptionPlanSummary[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .map((item) => normalizeSubscriptionItem(item))
    .filter((item): item is SubscriptionPlanSummary => !!item);
}

export function normalizeSub2ApiSubscriptionSummary(
  raw: unknown,
): StoredSub2ApiSubscriptionSummary | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;

  const body = raw as Record<string, unknown>;
  const subscriptions = normalizeSubscriptionItems(body.subscriptions);
  const activeCount = normalizeNonNegativeNumber(body.activeCount ?? body.active_count);
  const totalUsedUsd = normalizeNonNegativeNumber(body.totalUsedUsd ?? body.total_used_usd);
  const updatedAt = parsePositiveInteger(body.updatedAt ?? body.updated_at);

  return {
    activeCount: Math.trunc(activeCount ?? subscriptions.length),
    totalUsedUsd: totalUsedUsd ?? 0,
    subscriptions,
    updatedAt: updatedAt ?? Date.now(),
  };
}

export function buildStoredSub2ApiSubscriptionSummary(
  summary: SubscriptionSummary,
  updatedAt = Date.now(),
): StoredSub2ApiSubscriptionSummary {
  const normalized = normalizeSub2ApiSubscriptionSummary({ ...summary, updatedAt });
  assert(normalized);
  return normalized;
}

export function getSub2ApiSubscriptionFromExtraConfig(
  extraConfig?: ExtraConfigInput,
): StoredSub2ApiSubscriptionSummary | null {
  const parsed: AccountExtraConfig = parseRecordOrEmpty(extraConfig);
  return normalizeSub2ApiSubscriptionSummary(parsed.sub2apiSubscription);
}

export function guessPlatformUserIdFromUsername(username?: string | null): number | undefined {
  const text = (username || '').trim();
  if (!text) return undefined;
  const match = text.match(/(\d{3,8})$/);
  if (!match?.[1]) return undefined;
  return parsePositiveInteger(match[1]);
}

export function resolvePlatformUserId(extraConfig?: ExtraConfigInput, username?: string | null): number | undefined {
  return getPlatformUserIdFromExtraConfig(extraConfig) || guessPlatformUserIdFromUsername(username);
}

/**
 * Resolve the platform identity returned by a login, with the legacy username
 * suffix guess retained only as a compatibility fallback.
 *
 * Keeping this policy in the account service layer prevents HTTP route adapters
 * from encoding platform-specific identity rules themselves.
 */
export function resolvePlatformUserIdFromLogin(
  reportedPlatformUserId: number | undefined,
  username?: string | null,
): number | undefined {
  return parsePositiveInteger(reportedPlatformUserId) || guessPlatformUserIdFromUsername(username);
}

export function resolveVerifiedPlatformUserId(
  reportedPlatformUserId: number | undefined,
  requestedPlatformUserId: number | undefined,
  username?: string | null,
): number | undefined {
  return parsePositiveInteger(reportedPlatformUserId)
    || parsePositiveInteger(requestedPlatformUserId)
    || guessPlatformUserIdFromUsername(username);
}

export function mergeAccountExtraConfig(
  extraConfig: ExtraConfigInput,
  patch: Record<string, unknown>,
): string {
  const merged: Record<string, unknown> = {
    ...parseRecordOrEmpty(extraConfig),
    ...patch,
  };
  return JSON.stringify(merged);
}

// 用户可能确认与授权暂存值相同的地址或开关。只给明确保存的字段换标记，
// 与设置一起提交，其他进程回滚授权时也能区分用户确认与沿用暂存值。
export function mergeSavedOauthProxySettings(
  extraConfig: ExtraConfigInput,
  patch: { proxyUrl?: string | null; useSystemProxy?: boolean },
) {
  const writeId = randomUUID();
  return mergeAccountExtraConfig(extraConfig, {
    ...patch,
    ...('proxyUrl' in patch && { proxyUrlWriteId: writeId }),
    ...('useSystemProxy' in patch && { useSystemProxyWriteId: writeId }),
  });
}

export function getAutoReloginConfig(extraConfig?: ExtraConfigInput): {
  username: string;
  passwordCipher: string;
} | null {
  const parsed: AccountExtraConfig = parseRecordOrEmpty(extraConfig);
  const relogin = parsed.autoRelogin;
  if (!relogin || typeof relogin !== 'object' || Array.isArray(relogin)) return null;

  const username = typeof relogin.username === 'string' ? relogin.username.trim() : '';
  const passwordCipher = typeof relogin.passwordCipher === 'string' ? relogin.passwordCipher.trim() : '';
  if (!username || !passwordCipher) return null;

  return { username, passwordCipher };
}

export function isApiKeyConnection(account: { extraConfig: ExtraConfigInput; accessToken: string | null }): boolean {
  const explicit = getCredentialModeFromExtraConfig(account.extraConfig);
  if (explicit && explicit !== 'auto') return explicit === 'apikey';
  return !(account.accessToken || '').trim();
}

export function getBalanceConversion(extraConfig: ExtraConfigInput): BalanceConversion | undefined {
  const { balanceConversion } = parseRecordOrEmpty(extraConfig);
  if (!isRecord(balanceConversion)) return undefined;
  const { cny, usd, cnyPerUsd } = balanceConversion;
  if (typeof cny !== 'number' || !Number.isFinite(cny)
    || (usd !== undefined && (typeof usd !== 'number' || !Number.isFinite(usd)))
    || typeof cnyPerUsd !== 'number' || !(cnyPerUsd >= BALANCE_CNY_PER_USD.min && cnyPerUsd <= BALANCE_CNY_PER_USD.max)) return undefined;
  return { cny, usd, cnyPerUsd };
}

export function getAccountDisplayMetadata(extraConfig?: ExtraConfigInput): { displayName: string; note: string } {
  const parsed = parseRecordOrEmpty(extraConfig);
  return {
    displayName: typeof parsed.displayName === 'string' ? parsed.displayName : '',
    note: typeof parsed.note === 'string' ? parsed.note : '',
  };
}
