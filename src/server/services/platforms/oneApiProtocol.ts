import { NOTICE_TITLE } from '../../../shared/generatedAnnouncementTitle.js';
import { createHash } from 'node:crypto';
import type { RequestInit } from 'undici';
import { DEFAULT_API_TOKEN_NAME, requireBalanceNumber } from './base.js';
import type { ApiTokenInfo, BalanceInfo, CheckinResult, CreateApiTokenOptions, SiteAnnouncement } from './base.js';
import {
  buildEndpointModelContextLengthScope,
  extractContextLengthsFromPayload,
  setModelContextLengths,
} from '../modelContextLengthCache.js';

type FetchJson = <T>(url: string, options?: RequestInit) => Promise<T>;

export async function fetchOneApiModels(
  fetchJson: FetchJson,
  baseUrl: string,
  apiToken: string,
  contextSourceScope?: string,
): Promise<string[]> {
  const res = await fetchJson<{ data?: { id: string }[] }>(`${baseUrl}/v1/models`, {
    headers: { Authorization: `Bearer ${apiToken}` },
  });
  setModelContextLengths(
    extractContextLengthsFromPayload(res),
    contextSourceScope || buildEndpointModelContextLengthScope(baseUrl),
  );
  return (res?.data || []).map((model) => model.id).filter(Boolean);
}

export async function checkinOneApi(
  fetchJson: FetchJson, baseUrl: string, headers: Record<string, string>,
): Promise<CheckinResult> {
  try {
    const res = await fetchJson<any>(`${baseUrl}/api/user/checkin`, { method: 'POST', headers });
    if (res?.success) {
      return { success: true, message: res.message || '签到成功', reward: res.data?.reward?.toString() };
    }
    return { success: false, message: res?.message || '签到失败' };
  } catch (err: any) {
    return { success: false, message: err.message };
  }
}

export function parseOneApiBalance(
  data: any, unitsPerCredit: number, quotaField: 'total' | 'remaining',
): BalanceInfo {
  const quota = requireBalanceNumber(data?.quota) / unitsPerCredit;
  const used = (data?.used_quota || 0) / unitsPerCredit;
  return {
    currency: 'USD',
    balance: quotaField === 'remaining' ? quota : quota - used,
    used,
    quota: quotaField === 'remaining' ? quota + used : quota,
    todayIncome: Number.isFinite(data?.today_income) ? data.today_income / unitsPerCredit : undefined,
    todayQuotaConsumption: Number.isFinite(data?.today_quota_consumption) ? data.today_quota_consumption / unitsPerCredit : undefined,
  };
}

export async function fetchOneApiNotice(fetchJson: FetchJson, baseUrl: string): Promise<SiteAnnouncement[]> {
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

export function buildOneApiTokenPayload(options?: CreateApiTokenOptions) {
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

export function normalizeOneApiTokenKey(value?: string | null): string {
  const trimmed = (value || '').trim();
  return trimmed.startsWith('Bearer ') ? trimmed.slice(7).trim() : trimmed;
}

// 空数组是有效的令牌列表，缺少列表时 New API 才尝试其他认证方式。
export function readOneApiTokenItems(payload: any): any[] | undefined {
  if (Array.isArray(payload?.data)) return payload.data;
  if (Array.isArray(payload?.data?.items)) return payload.data.items;
  if (Array.isArray(payload?.data?.data)) return payload.data.data;
  if (Array.isArray(payload?.items)) return payload.items;
  if (Array.isArray(payload?.list)) return payload.list;
  if (Array.isArray(payload?.data?.list)) return payload.data.list;
  return undefined;
}

export function normalizeOneApiTokens(items: any[], groupFields: readonly string[]): ApiTokenInfo[] {
  const tokens: ApiTokenInfo[] = [];
  for (const [index, item] of items.entries()) {
    const key = typeof item?.key === 'string' ? item.key.trim() : '';
    if (!key) continue;
    const name = typeof item.name === 'string' ? item.name.trim() : '';
    const token: ApiTokenInfo = {
      name: name || (index === 0 ? 'default' : `token-${index + 1}`),
      key,
      enabled: typeof item.status !== 'number' || item.status === 1,
    };
    const groupField = groupFields.find((field) => typeof item[field] === 'string');
    if (groupField) {
      const group = item[groupField].trim();
      if (group) token.tokenGroup = group;
    }
    tokens.push(token);
  }
  return tokens;
}

export function readOneApiGroupMapKeys(source: object): string[] {
  return Object.keys(source)
    .map((key) => key.trim())
    .filter((key) => key && !['success', 'message', 'code', 'data', 'error'].includes(key.toLowerCase()));
}

export function resolveGroupFetchErrorMessage(payload: any): string {
  const message = typeof payload?.message === 'string' ? payload.message.trim() : '';
  const normalized = message.toLowerCase();
  const indicatesExpired = ['expired', 'invalid token', 'access token', 'unauthorized', 'forbidden', '未登录', '登录', '过期']
    .some((phrase) => normalized.includes(phrase));
  return indicatesExpired ? '账号会话可能已过期，请重新登录后再拉取分组' : message || '拉取分组失败';
}
