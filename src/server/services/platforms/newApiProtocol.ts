import { isNewApiAccessToken } from '../../../shared/newApiAccessToken.js';
import { normalizePlatformAlias } from '../../../shared/platformIdentity.js';
import { NOTICE_TITLE } from '../../../shared/generatedAnnouncementTitle.js';
import { createHash } from 'node:crypto';
import type { RequestInit } from 'undici';
import { DEFAULT_API_TOKEN_NAME, requireBalanceNumber } from './base.js';
import type { ApiTokenInfo, BalanceInfo, CreateApiTokenOptions, SiteAnnouncement } from './base.js';
import { asRecordOrEmpty, asTrimmedString, isRecord } from '../../shared/values.js';
import { parseFiniteNumber } from '../../shared/numbers.js';

type FetchJson = <T>(url: string, options?: RequestInit) => Promise<T>;

export const DEFAULT_QUOTA_PER_UNIT = 500_000;

export const NEW_API_ACCESS_TOKEN_TIMEOUT_MS = 25_000;
export const NEW_API_INVALID_PROFILE = '请核对账号状态和用户 ID';

export function usesNewApiAccessToken(platform: string, token: string): boolean {
  return normalizePlatformAlias(platform) === 'new-api' && isNewApiAccessToken(token);
}

export function isLegacyNewApiToken(token: string): boolean {
  return token.length <= 64 && !token.includes('=');
}

/** 旧连接可能只保存会话值。用 Bearer 读取时，部分面板会静默返回公开数据。 */
export function prefersNewApiSessionCookie(token?: string): boolean {
  const raw = normalizeNewApiTokenKey(token);
  return !isLegacyNewApiToken(raw) && !isNewApiAccessToken(raw)
    && !/^sk-/i.test(raw) && !/^[\w-]+\.[\w-]+\.[\w-]*$/.test(raw);
}

export type NewApiResponse = { status: number; data: unknown; invalidUrl?: string };

export function newApiResponseMessage(payload: unknown): string {
  const body = asRecordOrEmpty(payload);
  return asTrimmedString(body.message)
    || asTrimmedString(asRecordOrEmpty(body.error).message)
    || asTrimmedString(body.msg);
}

/** 只允许明确缺少当前接口的回执触发协议回退。限流、鉴权或服务错误优先于正文。 */
export function isMissingNewApiEndpoint({ status, data, invalidUrl }: NewApiResponse, path: string): boolean {
  if (requiresNewApiVerification(data) || requiresNewApiVerification(asRecordOrEmpty(data).data)) return false;
  if (status === 404 || status === 405) return true;
  if (status !== 400 && (status < 200 || status >= 300)) return false;
  if (isRecord(data) && data.success === true) return false;
  const message = invalidUrl || newApiResponseMessage(data) || asTrimmedString(asRecordOrEmpty(data).error) || asTrimmedString(data);
  const match = /^invalid url(?:\s*\((?:GET|POST)\s+([^?)\s]+)(?:\?[^)]*)?\))?$/i.exec(message);
  return !!match && (!match[1] || match[1] === path);
}

export function requiresNewApiVerification(data: unknown): boolean {
  return isRecord(data) && (data.require_verification === true || data.verification_required === true
    || data.require_2fa === true || data.requires_2fa === true);
}

export function newApiQuotaPerUnit(raw: unknown): number | undefined {
  const value = parseFiniteNumber(raw);
  return value !== undefined && value > 0 && Number.isFinite(Number.MAX_SAFE_INTEGER / value) ? value : undefined;
}

export function readNewApiStatus(payload: unknown) {
  if (!isRecord(payload) || payload.success !== true || !isRecord(payload.data)) return null;
  const data = payload.data;
  return {
    systemName: asTrimmedString(data.system_name),
    version: asTrimmedString(data.version),
    quotaPerUnit: newApiQuotaPerUnit(data.quota_per_unit),
    powEnabled: data.pow_enabled === true,
    passwordDisabled: data.password_login_enabled === false,
    passwordEncrypted: data.password_login_encryption_enabled === true,
  };
}

/** 两种签到状态只接受布尔值。字段冲突与完全没有状态字段的旧回执需要区别处理。 */
export function readNewApiCheckinStatus(raw: unknown) {
  const data = asRecordOrEmpty(raw);
  const stats = asRecordOrEmpty(data.stats);
  const standard = stats.checked_in_today;
  const flat = data.checked_in;
  const enabled = typeof data.enabled === 'boolean' ? data.enabled : undefined;
  if (('enabled' in data && enabled === undefined)
    || ('checked_in_today' in stats && typeof standard !== 'boolean')
    || ('checked_in' in data && typeof flat !== 'boolean')
    || (standard !== undefined && flat !== undefined && standard !== flat)) {
    return { enabled, checked: undefined, format: 'unknown' } as const;
  }
  if (typeof standard === 'boolean') return { enabled, checked: standard, format: 'standard' } as const;
  if (typeof flat === 'boolean') return { enabled, checked: flat, format: 'checked_in' } as const;
  return { enabled, checked: undefined, format: 'missing' } as const;
}

export function parseNewApiBalance(raw: unknown, quotaPerUnit?: number): BalanceInfo {
  const data = isRecord(raw) ? raw : {};
  const unitsPerCredit = newApiQuotaPerUnit(quotaPerUnit) ?? DEFAULT_QUOTA_PER_UNIT;
  const balance = requireBalanceNumber(data.quota) / unitsPerCredit;
  const used = (parseFiniteNumber(data.used_quota) ?? 0) / unitsPerCredit;
  const income = parseFiniteNumber(data.today_income);
  const consumption = parseFiniteNumber(data.today_quota_consumption);
  return {
    currency: 'USD',
    ...(quotaPerUnit === undefined ? {} : { quotaPerUnit: unitsPerCredit }),
    balance,
    used,
    quota: balance + used,
    todayIncome: income === undefined ? undefined : income / unitsPerCredit,
    todayQuotaConsumption: consumption === undefined ? undefined : consumption / unitsPerCredit,
  };
}

export async function fetchNewApiNotice(fetchJson: FetchJson, baseUrl: string): Promise<SiteAnnouncement[]> {
  let payload: string | { data?: unknown } | null;
  try {
    payload = await fetchJson(`${baseUrl}/api/notice`);
  } catch {
    return [];
  }
  const rawContent = typeof payload === 'string' ? payload : payload?.data;
  const content = typeof rawContent === 'string' ? rawContent.trim() : '';
  if (!content) return [];
  return [{
    sourceKey: `notice:${createHash('sha1').update(content).digest('hex')}`,
    title: NOTICE_TITLE.zh,
    titleGenerated: true,
    content,
    level: 'info',
    sourceUrl: '/api/notice',
    rawPayload: payload,
  }];
}

export function buildNewApiTokenPayload(options?: CreateApiTokenOptions) {
  const remainQuota = options?.remainQuota ?? 0;
  const expiredTime = options?.expiredTime ?? -1;
  return {
    name: (options?.name || '').trim() || DEFAULT_API_TOKEN_NAME,
    unlimited_quota: options?.unlimitedQuota ?? true,
    expired_time: Number.isFinite(expiredTime) ? Math.trunc(expiredTime) : -1,
    remain_quota: Number.isFinite(remainQuota) ? Math.max(0, Math.trunc(remainQuota)) : 0,
    allow_ips: (options?.allowIps || '').trim(),
    model_limits_enabled: options?.modelLimitsEnabled ?? false,
    model_limits: (options?.modelLimits || '').trim(),
    group: (options?.group || '').trim(),
  };
}

export function normalizeNewApiTokenKey(value: unknown): string {
  const trimmed = asTrimmedString(value);
  return trimmed.startsWith('Bearer ') ? trimmed.slice(7).trim() : trimmed;
}

export type PanelKey = Record<string, unknown>;

// 明确空列表和未取得列表必须区分。少数旧面板把分页字段放在外层。
export function readNewApiTokenPage(payload: unknown) {
  if (!isRecord(payload) || (payload.success !== undefined && payload.success !== true)) return null;
  const data = asRecordOrEmpty(payload.data);
  const rows = [payload.data, data.items, data.data, payload.items, payload.list, data.list].find(Array.isArray);
  if (!rows) return null;
  const metadata = { ...payload, ...data };
  return {
    items: rows.map((row): PanelKey => ({ ...asRecordOrEmpty(row) })),
    page: metadata.page,
    pageSize: 'page_size' in metadata ? metadata.page_size : 'pageSize' in metadata ? metadata.pageSize : metadata.size,
    total: 'total' in metadata ? metadata.total : metadata.total_count,
    pages: 'pages' in metadata ? metadata.pages : metadata.total_pages,
    success: payload.success === true,
  };
}

export function newApiTokenState(item: PanelKey): Pick<ApiTokenInfo, 'enabled' | 'unavailableReason' | 'availabilityInferred'> {
  const status = typeof item.status === 'string' ? item.status.trim().toLowerCase() : item.status;
  const expiry = parseFiniteNumber(item.expired_time);
  if (status === 3 || status === '3' || status === 'expired'
    || (expiry !== undefined && expiry !== -1 && expiry <= Math.floor(Date.now() / 1000))) {
    return { enabled: false, unavailableReason: 'expired' };
  }
  const remaining = parseFiniteNumber(item.remain_quota);
  if (status === 4 || status === '4' || status === 'quota_exhausted'
    || (item.unlimited_quota === false && remaining !== undefined && remaining <= 0)) {
    return { enabled: false, unavailableReason: 'quota_exhausted' };
  }
  if (status == null) return { enabled: true, availabilityInferred: true };
  return { enabled: status === true || status === 1 || status === '1' || status === 'active' || status === 'enabled' };
}

export function normalizeNewApiTokens(items: PanelKey[], groupFields: readonly string[]): ApiTokenInfo[] {
  const tokens: ApiTokenInfo[] = [];
  for (const [index, item] of items.entries()) {
    const key = typeof item?.key === 'string' ? item.key.trim() : '';
    if (!key) continue;
    const name = typeof item.name === 'string' ? item.name.trim() : '';
    const token: ApiTokenInfo = {
      name: name || (index === 0 ? 'default' : `token-${index + 1}`),
      key,
      ...newApiTokenState(item),
    };
    const groupField = groupFields.find((field) => typeof item[field] === 'string');
    if (groupField && typeof item[groupField] === 'string') {
      const group = item[groupField].trim();
      if (group) token.tokenGroup = group;
    }
    tokens.push(token);
  }
  return tokens;
}

export function readNewApiGroupMapKeys(source: object): string[] {
  return Object.keys(source)
    .map((key) => key.trim())
    .filter((key) => key && !['success', 'message', 'code', 'data', 'error'].includes(key.toLowerCase()));
}

export function resolveGroupFetchErrorMessage(payload: unknown): string {
  const message = isRecord(payload) && typeof payload.message === 'string' ? payload.message.trim() : '';
  const normalized = message.toLowerCase();
  const indicatesExpired = ['expired', 'invalid token', 'access token', 'unauthorized', 'forbidden', '未登录', '登录', '过期']
    .some((phrase) => normalized.includes(phrase));
  return indicatesExpired ? '账号会话可能已过期，请重新登录后再拉取分组' : message || '拉取分组失败';
}
