import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { fetch, Headers } from 'undici';
import { errorMessage } from '../shared/errors.js';
import { isRecord } from '../shared/values.js';
import { exactTextMatch } from '../db/textComparison.js';
import { and, eq, sql } from 'drizzle-orm';
import { runtimeDbDialect, schema } from '../db/index.js';
import {
  getSub2ApiAuthFromExtraConfig,
  mergeAccountExtraConfig,
  resolveProxyUrlFromExtraConfig,
} from './accountExtraConfig.js';
import { AccountUpdateConflictError } from './accountIdentityTransaction.js';
import { type SiteSnapshot, withUnchangedSite } from './siteWriteScope.js';
import { type SiteProxyConfigLike, withSiteRecordProxyRequestInit } from './siteProxy.js';
import { normalizeSessionToken, parseSiteUrl, protectSessionHeaders } from './checkinPresets/transport.js';

export const SUB2API_MANAGED_REFRESH_LEAD_MS = 120 * 1000;

type Sub2ApiRefreshedCredentials = {
  accessToken: string;
  refreshToken: string;
  tokenExpiresAt: number;
};

function normalizeNonEmptyString(value: unknown): string {
  if (typeof value !== 'string') return '';
  return value.trim();
}

function normalizeErrorSnippet(value: string): string {
  const normalized = value.replace(/\s+/g, ' ').trim();
  if (!normalized) return '';
  return normalized.length > 200
    ? `${normalized.slice(0, 197)}...`
    : normalized;
}

function parseSub2ApiRefreshPayload(payload: unknown): Sub2ApiRefreshedCredentials | null {
  if (!isRecord(payload)) return null;
  const code = typeof payload.code === 'number'
    ? payload.code
    : (typeof payload.code === 'string' ? Number.parseInt(payload.code.trim(), 10) : Number.NaN);
  if (!Number.isFinite(code) || code !== 0) return null;
  if (!isRecord(payload.data)) return null;
  const data = payload.data;

  const accessToken = normalizeNonEmptyString(data.access_token);
  const refreshToken = normalizeNonEmptyString(data.refresh_token);
  const expiresInSeconds = typeof data.expires_in === 'number' && Number.isFinite(data.expires_in)
    ? data.expires_in
    : (typeof data.expires_in === 'string' ? Number.parseInt(data.expires_in.trim(), 10) : Number.NaN);

  if (!accessToken || !refreshToken || !Number.isFinite(expiresInSeconds) || expiresInSeconds <= 0) {
    return null;
  }

  return {
    accessToken,
    refreshToken,
    tokenExpiresAt: Date.now() + Math.trunc(expiresInSeconds) * 1000,
  };
}

function parseJsonPayload(rawText: string): unknown {
  if (!rawText.trim()) return null;
  try {
    return JSON.parse(rawText) as unknown;
  } catch {
    return null;
  }
}

function buildSub2ApiRefreshFailureMessage(input: {
  status?: number;
  rawText?: string;
  payload?: unknown;
}): string {
  const prefix = typeof input.status === 'number' && Number.isFinite(input.status) && input.status > 0
    ? `Sub2API 令牌刷新失败（HTTP ${Math.trunc(input.status)}）`
    : 'Sub2API 令牌刷新失败';

  if (isRecord(input.payload)) {
    const message = normalizeNonEmptyString(
      input.payload.message
      ?? input.payload.error
      ?? input.payload.error_description,
    );
    const reason = normalizeNonEmptyString(input.payload.reason);
    if (message && reason && reason.toLowerCase() !== message.toLowerCase()) {
      return `${prefix}：${message}（${reason}）`;
    }
    if (message) {
      return `${prefix}：${message}`;
    }
    if (reason) {
      return `${prefix}：${reason}`;
    }
  }

  const fallbackSnippet = normalizeErrorSnippet(input.rawText || '');
  if (fallbackSnippet) {
    return `${prefix}：${fallbackSnippet}`;
  }

  return prefix;
}

export function isSub2ApiPlatform(platform?: string | null): boolean {
  return (platform || '').trim().toLowerCase() === 'sub2api';
}

export function isManagedSub2ApiTokenDue(
  tokenExpiresAt?: number,
  nowMs = Date.now(),
): boolean {
  if (!(typeof tokenExpiresAt === 'number' && Number.isFinite(tokenExpiresAt) && tokenExpiresAt > 0)) {
    return false;
  }
  return tokenExpiresAt - nowMs <= SUB2API_MANAGED_REFRESH_LEAD_MS;
}

export async function refreshSub2ApiManagedSession(params: {
  account: Pick<typeof schema.accounts.$inferSelect, 'id' | 'identityRevision'>;
  site: SiteSnapshot & SiteProxyConfigLike;
  currentAccessToken: string;
  currentExtraConfig: string | null;
}): Promise<{ accessToken: string; extraConfig: string }> {
  const managedAuth = getSub2ApiAuthFromExtraConfig(params.currentExtraConfig);
  const refreshToken = managedAuth?.refreshToken || '';
  if (!refreshToken) throw new Error('Sub2API 缺少托管刷新令牌，请重新登录');

  const siteUrl = parseSiteUrl(params.site.url);
  if (!siteUrl) throw new Error('Sub2API 站点地址无效');
  siteUrl.pathname = `${stripTrailingSlashes(siteUrl.pathname)}/api/v1/auth/refresh`;
  let status = 0;
  let rawText = '';
  let payload: unknown = null;
  let requestError: Error | undefined;
  try {
    const init = withSiteRecordProxyRequestInit(params.site, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(5_000),
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken }),
    }, resolveProxyUrlFromExtraConfig(params.currentExtraConfig));
    const headers = protectSessionHeaders(new Headers(init.headers), normalizeSessionToken(params.currentAccessToken));
    headers.set('content-type', 'application/json');
    const response = await fetch(siteUrl.toString(), { ...init, headers: Object.fromEntries(headers) });
    status = response.status;
    rawText = await response.text().catch(() => '');
    payload = parseJsonPayload(rawText);
  } catch (err) {
    requestError = new Error(errorMessage(err, 'Sub2API 令牌刷新请求失败'));
  }

  const refreshed = status >= 200 && status < 300 ? parseSub2ApiRefreshPayload(payload) : null;
  // 每次条件更新都在新事务中先核对站点，再读取连接的最新配置。
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const saved = await withUnchangedSite(params.site, async (tx) => {
      const current = await tx.select().from(schema.accounts).where(eq(schema.accounts.id, params.account.id)).get();
      if (!current || current.siteId !== params.site.id || current.identityRevision !== params.account.identityRevision
        || current.accessToken !== params.currentAccessToken
        || getSub2ApiAuthFromExtraConfig(current.extraConfig)?.refreshToken !== refreshToken) {
        throw new AccountUpdateConflictError('刷新期间 Sub2API 凭据已变更');
      }
      if (!refreshed) throw requestError ?? new Error(buildSub2ApiRefreshFailureMessage({ status, rawText, payload }));
      const nextExtraConfig = mergeAccountExtraConfig(current.extraConfig, {
        sub2apiAuth: { refreshToken: refreshed.refreshToken, tokenExpiresAt: refreshed.tokenExpiresAt },
      });
      const result = await tx.update(schema.accounts).set({
        accessToken: refreshed.accessToken,
        extraConfig: nextExtraConfig,
        status: current.status === 'expired' ? 'active' : current.status,
        updatedAt: new Date().toISOString(),
      }).where(and(
        eq(schema.accounts.id, current.id),
        eq(schema.accounts.siteId, params.site.id),
        eq(schema.accounts.identityRevision, params.account.identityRevision),
        exactTextMatch(schema.accounts.accessToken, current.accessToken, runtimeDbDialect),
        sql`${schema.accounts.status} = ${current.status}`,
        exactTextMatch(schema.accounts.extraConfig, current.extraConfig, runtimeDbDialect),
      )).run();
      return result.changes === 1 ? { accessToken: refreshed.accessToken, extraConfig: nextExtraConfig } : null;
    });
    if (saved) return saved;
  }
  throw new AccountUpdateConflictError('刷新期间 Sub2API 连接已变更');
}
