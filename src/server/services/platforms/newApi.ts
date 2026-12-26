import { asRecordOrEmpty, isRecord, parseJsonSafe } from '../../shared/values.js';
import { isNonNegativeNumber, parseFiniteNumber } from '../../shared/numbers.js';
import { isMaskedTokenValue } from '../../shared/maskedToken.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import { assertModelResponseSuccess, collectModelPages } from './modelPages.js';
import { hasRetiredPlatformBrand } from '../../../shared/platformIdentity.js';
import { isNewApiAccessToken } from '../../../shared/newApiAccessToken.js';
import {
  checkinVerificationKind,
  isAlreadyCheckedInMessage,
  isCheckinUserMismatch,
  isCloudflareChallenge,
  isCloudflareTunnelError,
  isTokenExpiredError,
  isUnsupportedCheckinMessage,
  MANUAL_CHECKIN_MESSAGES,
} from '../alertRules.js';
import { readCheckinRewardAmount } from '../checkinRewardParser.js';
import { formatLocalDate } from '../localTimeService.js';
import type { RequestInit as UndiciRequestInit } from 'undici';
import {
  BasePlatformAdapter,
  selectApiTokenKey,
  type ApiTokenInfo,
  type ApiTokenListObserver,
  type BalanceInfo,
  type CheckinResult,
  type CreateApiTokenOptions,
  type LoginResult,
  type SiteAnnouncement,
  type TokenVerificationOptions,
  type TokenVerifyResult,
  type UserInfo,
} from './base.js';
import {
  fetchJsonWithShieldCookieRetry,
  isAliyunEsaBrowserChallenge,
  isShieldChallenge,
  NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE,
  NEW_API_TUNNEL_ERROR,
  hasUsableSessionCookie,
  isNewApiCookieCredential,
  NewApiShieldBlockedError,
} from './newApiShield.js';
import {
  buildEndpointModelContextLengthScope,
  extractContextLengthsFromPayload,
  setModelContextLengths,
} from '../modelContextLengthCache.js';

import {
  buildNewApiTokenPayload,
  fetchNewApiNotice,
  isMissingNewApiEndpoint,
  readNewApiCheckinStatus,
  type NewApiResponse,
  normalizeNewApiTokenKey,
  normalizeNewApiTokens,
  parseNewApiBalance,
  prefersNewApiSessionCookie,
  isLegacyNewApiToken,
  NEW_API_ACCESS_TOKEN_TIMEOUT_MS,
  NEW_API_INVALID_PROFILE,
  readNewApiGroupMapKeys,
  DEFAULT_QUOTA_PER_UNIT,
  newApiQuotaPerUnit,
  newApiResponseMessage,
  readNewApiStatus,
  requiresNewApiVerification,
  resolveGroupFetchErrorMessage,
} from './newApiProtocol.js';
import { readNewApiTokenList, type NewApiPanelRequest, type NewApiTokenQuery } from './newApiTokenList.js';

const TOKEN_GROUP_FIELDS = ['group', 'group_name', 'token_group'] as const;

type PublicStatus = ReturnType<typeof readNewApiStatus>;
const STATUS_CACHE_TTL_MS = 60_000;
const STATUS_CACHE_LIMIT = 128;
const CHECKIN_PATH = '/api/user/checkin';
const SIGN_IN_PATH = '/api/user/sign_in';
const CHECKIN_TIMEOUT_MS = 12_000;
const INVALID_ACCESS_TOKEN = '访问令牌无效或已过期';
const CHECKIN_DISABLED = '站点未开启签到';
const CHECKIN_ID_MISMATCH = '用户 ID 与登录用户不匹配，请核对连接';
const UNKNOWN_CHECKIN = '无法确认签到状态，未提交签到';
const CHECKIN_READ_TIMEOUT = '查询签到状态超时，未提交签到';

type CheckinHeaders = Record<string, string>;
type ReadCheckin = () => Promise<NewApiResponse & { cookieHeader: string }>;

type CheckinFailure = { kind: 'auth' | 'known' | 'unknown'; message: string };
type CheckinAuthRejection = { authFailure: string; status: number };

/** 调度层通过 HTTP 401 识别凭据过期，是否可重登另由 claimState 决定。 */
function checkinAuthMessage({ status, authFailure }: CheckinAuthRejection, message = authFailure): string {
  return status === 401 && !message.startsWith('HTTP 401') ? `HTTP 401: ${message}` : message;
}

function readMessageReward(message: string) {
  // 只读奖励词后紧邻的数值，排除日期和连续签到天数。
  const match = message.match(/(?:获得|奖励|\breward(?:ed)?\b|\breceived\b)\s*(?:[:：=为]\s*)?(?:[$¥￥]\s*)?(\+?\d+(?:,\d{3})*(?:\.\d+)?(?:e[+-]?\d+)?)(?![\d/-]|[.,]\d|\s*(?:[年月日天]|days?\b))/i);
  return readCheckinRewardAmount(match?.[1])?.toString();
}

function checkinReadError(error: unknown): CheckinResult {
  const message = error instanceof Error ? error.message : '';
  if (message === NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE || message === NEW_API_TUNNEL_ERROR) {
    return { success: false, message };
  }
  const timedOut = (error instanceof Error && /TimeoutError|AbortError/.test(error.name))
    || /timeout|timed out|超时/i.test(message);
  return { success: false, message: timedOut ? CHECKIN_READ_TIMEOUT : '查询签到状态时网络异常，未提交签到' };
}

type AccessTokenProfile = {
  success?: boolean;
  code?: string;
  message?: string;
  data?: { id?: number; status?: number; quota?: number };
};

const ACCESS_TOKEN_FAILURES: Record<string, string> = {
  ACCESS_TOKEN_EXPIRED: '访问令牌已过期，请在站点重新创建',
  ACCESS_TOKEN_LEGACY_RETIRED: '旧版访问令牌已失效，请在站点的安全设置里创建新的访问令牌',
  ACCESS_TOKEN_SCOPE_DENIED: '访问令牌缺少读取个人资料的权限（profile:read），请在站点修改令牌权限',
};

function newApiAccessTokenFailure(code: unknown): string | undefined {
  return typeof code === 'string' && Object.hasOwn(ACCESS_TOKEN_FAILURES, code) ? ACCESS_TOKEN_FAILURES[code] : undefined;
}

type ModelReadFailure = (error: unknown) => null;

// null 表示没有读到有效目录。有效空列表仍允许后续路径补充模型。
async function readModelCandidates<T>(
  candidates: readonly T[],
  read: (candidate: T) => Promise<string[] | null>,
  onFailure: ModelReadFailure = () => null,
): Promise<string[] | null> {
  let empty: string[] | null = null;
  for (const candidate of candidates) {
    const models = await read(candidate).catch(onFailure);
    if (models?.length) return models;
    if (models) empty = models;
  }
  return empty;
}

function readPanelModelNames(payload: unknown): string[] | null {
  assertModelResponseSuccess(payload);
  if (!isRecord(payload)) return null;
  const { data } = payload;
  if (Array.isArray(data)) {
    const names = data.filter((name): name is string => typeof name === 'string' && !!name.trim());
    return names.length || !data.length ? names : null;
  }
  return isRecord(data) ? Object.keys(data).filter(Boolean) : null;
}

export class NewApiAdapter extends BasePlatformAdapter {
  override readonly supportsCheckin: boolean = true;
  readonly platformName: string = 'new-api';

  // 只缓存公开状态中的必要字段。按站点完整路径隔离，同一站点的并发余额请求共享一次查询。
  private readonly statusCache = new Map<string, { expiresAt: number; status: Promise<PublicStatus> }>();

  private readPublicStatus(baseUrl: string, refresh = false): Promise<PublicStatus> {
    const url = `${stripTrailingSlashes(baseUrl)}/api/status`;
    const cached = this.statusCache.get(url);
    if (!refresh && cached && cached.expiresAt > Date.now()) return cached.status;
    if (!cached && this.statusCache.size >= STATUS_CACHE_LIMIT) {
      const oldest = this.statusCache.keys().next().value;
      if (oldest) this.statusCache.delete(oldest);
    }
    const status: Promise<PublicStatus> = this.fetchJsonRaw<unknown>(url, {
      redirect: 'error',
      signal: AbortSignal.timeout(3_000),
    }).catch(() => null).then((response) => {
      const result = readNewApiStatus(response);
      // 旧站可以不声明额度单位。失败或明确返回无效单位时允许重读，迟到的请求不能清掉新结果。
      const legacy = result?.systemName && isRecord(response) && isRecord(response.data) && !('quota_per_unit' in response.data);
      if (result?.quotaPerUnit === undefined && !legacy && this.statusCache.get(url)?.status === status) {
        this.statusCache.delete(url);
      }
      return result;
    });
    this.statusCache.set(url, { status, expiresAt: Date.now() + STATUS_CACHE_TTL_MS });
    return status;
  }

  async detect(url: string): Promise<boolean> {
    const status = await this.readPublicStatus(url, true);
    return !!status?.systemName && !hasRetiredPlatformBrand(status.systemName) && !hasRetiredPlatformBrand(status.version);
  }

  private async quotaPerUnit(baseUrl: string, data: unknown): Promise<number | undefined> {
    return newApiQuotaPerUnit(asRecordOrEmpty(data).quota_per_unit) ?? (await this.readPublicStatus(baseUrl))?.quotaPerUnit;
  }

  private async readBalance(baseUrl: string, data: unknown): Promise<BalanceInfo> {
    return parseNewApiBalance(data, await this.quotaPerUnit(baseUrl, data));
  }

  private async successfulCheckin(baseUrl: string, payload: unknown, flat: boolean, siteToken: boolean): Promise<CheckinResult> {
    const reply = asRecordOrEmpty(payload);
    const data = asRecordOrEmpty(reply.data);
    // 旧 reward 已是展示值。只有状态明确采用 checked_in 时，quota 才是本次领取额。
    const display = readCheckinRewardAmount(data.reward);
    let reward: string | undefined;
    if (display !== undefined) {
      reward = String(data.reward);
    } else {
      const amount = parseFiniteNumber(data.quota_awarded ?? (flat ? data.quota : undefined));
      if (isNonNegativeNumber(amount)) {
        const value = amount === 0 ? 0 : amount / (await this.quotaPerUnit(baseUrl, data) ?? DEFAULT_QUOTA_PER_UNIT);
        if (Number.isFinite(value)) reward = String(value);
      }
    }
    const message = this.extractResponseMessage(reply);
    if (siteToken) {
      return { success: true, message: '签到成功', reward: reward ?? readMessageReward(message) };
    }
    return { success: true, message: message || '签到成功', reward };
  }

  override async getSiteAnnouncements(baseUrl: string, _accessToken: string): Promise<SiteAnnouncement[]> {
    return fetchNewApiNotice(this.fetchJson.bind(this), baseUrl);
  }

  private tryDecodeUserId(token: string): number | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return null;
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
      if (typeof payload?.id === 'number') return payload.id;
      if (typeof payload?.sub === 'string' || typeof payload?.sub === 'number') {
        const n = Number.parseInt(String(payload.sub), 10);
        if (!Number.isNaN(n)) return n;
      }
    } catch {}
    return null;
  }

  private authHeaders(accessToken: string, userId?: number): Record<string, string> {
    const headers: Record<string, string> = { Authorization: `Bearer ${accessToken}` };
    this.appendUserIdCompatibilityHeaders(headers, userId);
    return headers;
  }

  private appendUserIdCompatibilityHeaders(headers: Record<string, string>, userId?: number | null): void {
    if (!userId) return;
    const value = String(userId);
    headers['New-API-User'] = value;
    headers['Veloera-User'] = value;
    headers['voapi-user'] = value;
    headers['User-id'] = value;
    headers['X-User-Id'] = value;
    headers['Rix-Api-User'] = value;
    headers['neo-api-user'] = value;
  }

  private buildCookieCandidates(token: string): string[] {
    const trimmed = token.trim();
    // 访问令牌只接受 Bearer，当成 Cookie 逐个试用户 ID 会发出几十次无效请求。
    if (!trimmed || isNewApiAccessToken(trimmed)) return [];

    const raw = trimmed.startsWith('Bearer ') ? trimmed.slice(7).trim() : trimmed;
    if (isNewApiCookieCredential(raw)) {
      return [raw];
    }

    return [`session=${raw}`, `token=${raw}`];
  }

  private decodeBase64BufferLoose(value: string): Buffer | null {
    if (!value) return null;
    try {
      return Buffer.from(value, 'base64');
    } catch {}
    try {
      const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
      return Buffer.from(normalized, 'base64');
    } catch {}
    return null;
  }

  private decodeGobSignedInt(encoded: Buffer): number | null {
    if (!encoded.length) return null;

    let unsigned = 0n;
    if (encoded[0] < 0x80) {
      unsigned = BigInt(encoded[0]);
    } else {
      const width = 0x100 - encoded[0];
      if (width <= 0 || encoded.length !== width + 1) return null;
      for (let i = 1; i < encoded.length; i += 1) {
        unsigned = (unsigned << 8n) | BigInt(encoded[i]);
      }
    }

    const signed = (unsigned & 1n) === 0n
      ? unsigned >> 1n
      : -((unsigned >> 1n) + 1n);
    if (signed <= 0n || signed > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    return Number(signed);
  }

  private extractGobFieldInts(payload: Buffer, fieldName: string): number[] {
    const ids: number[] = [];
    const push = (value: number | null) => {
      if (typeof value !== 'number' || Number.isNaN(value)) return;
      if (value <= 0 || value > 10_000_000) return;
      if (!ids.includes(value)) ids.push(value);
    };

    const marker = Buffer.concat([
      Buffer.from(fieldName, 'utf8'),
      Buffer.from([0x03]),
      Buffer.from('int', 'utf8'),
      Buffer.from([0x04]),
    ]);

    let start = 0;
    while (start < payload.length) {
      const position = payload.indexOf(marker, start);
      if (position < 0) break;

      const encodedLength = payload[position + marker.length];
      const delimiter = payload[position + marker.length + 1];
      if (typeof encodedLength === 'number' && delimiter === 0x00) {
        const byteLength = encodedLength - 1;
        const valueStart = position + marker.length + 2;
        const valueEnd = valueStart + byteLength;
        if (byteLength > 0 && valueEnd <= payload.length) {
          push(this.decodeGobSignedInt(payload.subarray(valueStart, valueEnd)));
        }
      }

      start = position + marker.length;
    }

    return ids;
  }

  private extractLikelyUserIds(token: string): number[] {
    const ids: number[] = [];
    const push = (value: unknown) => {
      const n = Number.parseInt(String(value), 10);
      if (Number.isNaN(n)) return;
      if (n <= 0 || n > 10_000_000) return;
      if (!ids.includes(n)) ids.push(n);
    };

    const raw = token.trim();
    if (!raw) return ids;

    const cookieCandidates = this.buildCookieCandidates(raw);
    const sessionValues = new Set<string>();
    for (const candidate of cookieCandidates) {
      const match = candidate.match(/(?:^|;\s*)session=([^;]+)/i);
      if (match?.[1]) sessionValues.add(match[1].trim());
    }

    if (!raw.includes('=')) {
      sessionValues.add(raw.startsWith('Bearer ') ? raw.slice(7).trim() : raw);
    }

    for (const sessionValue of sessionValues) {
      const decodedBuffer = this.decodeBase64BufferLoose(sessionValue);
      if (!decodedBuffer) continue;

      const decoded = decodedBuffer.toString('utf8');

      const payloadCandidates: string[] = [decoded];
      const payloadBuffers: Buffer[] = [decodedBuffer];
      const parts = decoded.split('|');
      if (parts.length >= 2) {
        const middlePayloadBuffer = this.decodeBase64BufferLoose(parts[1]);
        if (middlePayloadBuffer) {
          payloadCandidates.push(middlePayloadBuffer.toString('utf8'));
          payloadBuffers.push(middlePayloadBuffer);
        }
      }

      for (const payload of payloadCandidates) {
        for (const m of payload.matchAll(/_(\d{4,8})(?!\d)/g)) {
          push(m[1]);
        }
        for (const m of payload.matchAll(/(?:user(?:name)?|uid|id)[^\d]{0,16}(\d{4,8})(?!\d)/gi)) {
          push(m[1]);
        }
      }

      for (const payload of payloadBuffers) {
        for (const value of this.extractGobFieldInts(payload, 'id')) {
          push(value);
        }
      }
    }

    return ids;
  }

  private buildUserIdProbeCandidates(token: string): number[] {
    const candidates: number[] = [];
    const push = (value: number | null) => {
      if (typeof value !== 'number' || Number.isNaN(value) || value <= 0) return;
      if (!candidates.includes(value)) candidates.push(value);
    };

    push(this.tryDecodeUserId(token));
    for (const guessed of this.extractLikelyUserIds(token)) {
      push(guessed);
    }
    for (const id of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 15, 20, 50, 100, 8899, 11494]) {
      push(id);
    }

    return candidates;
  }

  private parseGroupKeys(payload: any): string[] {
    if (payload && typeof payload === 'object' && payload?.success === false) {
      return [];
    }

    const source = payload?.data ?? payload;
    if (Array.isArray(source)) {
      return source
        .map((item) => String(item || '').trim())
        .filter(Boolean);
    }

    if (source && typeof source === 'object') {
      return readNewApiGroupMapKeys(source);
    }

    return [];
  }

  private parseUserInfo(data: any): UserInfo {
    return {
      username: data?.username || data?.display_name || '',
      displayName: data?.display_name,
      email: data?.email,
      role: data?.role,
    };
  }

  private extractLoginAccessToken(payload: any): string | null {
    const candidates: unknown[] = [
      payload?.data,
      payload?.token,
      payload?.accessToken,
      payload?.access_token,
      payload?.data?.token,
      payload?.data?.accessToken,
      payload?.data?.access_token,
    ];
    for (const candidate of candidates) {
      if (typeof candidate !== 'string') continue;
      const token = candidate.trim();
      if (token) return token;
    }
    return null;
  }

  private extractHtmlErrorSummary(payloadRaw: string): string | null {
    const text = payloadRaw.trim();
    if (!text || !/<html|<!doctype/i.test(text)) return null;

    const titleMatch = text.match(/<title>\s*([^<]+?)\s*<\/title>/i);
    let title = titleMatch?.[1]?.trim() || '';
    if (title.includes('|')) {
      title = title.split('|')[0]?.trim() || title;
    }
    if (!title && /cloudflare tunnel error/i.test(text)) {
      title = 'Cloudflare Tunnel error';
    }
    if (!title) return null;

    const codeMatch = text.match(/<span[^>]*>\s*Error\s*<\/span>\s*<span[^>]*>\s*(\d{3,4})\s*<\/span>/i)
      || text.match(/\bError\s*(\d{3,4})\b/i);
    const code = codeMatch?.[1];
    return code ? `${title} (Error ${code})` : title;
  }

  protected formatRequestErrorMessage(err: unknown): string | null {
    if (err instanceof Error && isAliyunEsaBrowserChallenge(err.message)) {
      return NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE;
    }
    const raw = typeof (err as { message?: unknown })?.message === 'string'
      ? (err as { message: string }).message.trim()
      : '';
    if (!raw) return null;

    const httpMatch = raw.match(/^(HTTP\s+\d+):\s*([\s\S]+)$/);
    if (!httpMatch) return raw;

    const [, prefix, payloadRaw] = httpMatch;
    const payload = parseJsonSafe<any>(payloadRaw);
    const bodyMessage = this.extractResponseMessage(payload);
    if (bodyMessage) return `${prefix}: ${bodyMessage}`;
    const htmlSummary = this.extractHtmlErrorSummary(payloadRaw);
    if (htmlSummary) return `${prefix}: ${htmlSummary}`;
    return raw;
  }

  protected extractResponseMessage(payload: unknown): string {
    return newApiResponseMessage(payload);
  }

  private isHtmlJsonParseErrorMessage(message?: string | null): boolean {
    if (!message) return false;
    const text = message.toLowerCase();
    return (
      text.includes("unexpected token '<'")
      || (text.includes('not valid json') && (text.includes('<html') || text.includes('<script')))
    );
  }

  private isCookieSessionFailureMessage(message?: string | null): boolean {
    if (!message) return false;
    const text = message.toLowerCase();
    return (
      text.includes('access token') ||
      text.includes('unauthorized') ||
      text.includes('forbidden') ||
      text.includes('new-api-user') ||
      text.includes('user id') ||
      text.includes('invalid token') ||
      text.includes('expired') ||
      text.includes('无权') ||
      text.includes('未登录') ||
      text.includes('未提供') ||
      text.includes('未授权') ||
      text.includes('not login') ||
      text.includes('not logged')
    );
  }

  private classifyCheckinFailure({ status, data }: NewApiResponse, siteToken: boolean): CheckinFailure {
    const code = asRecordOrEmpty(data).code;
    const message = newApiResponseMessage(data);
    if (status >= 500) return { kind: 'known', message: `签到服务异常（HTTP ${status}）` };
    if (isCheckinUserMismatch(message)) return { kind: 'known', message: CHECKIN_ID_MISMATCH };
    if (status === 408) return { kind: 'known', message: CHECKIN_READ_TIMEOUT };
    if (status === 429) return { kind: 'known', message: '签到请求过于频繁（HTTP 429）' };
    if (code === 'ACCESS_TOKEN_SCOPE_DENIED') return { kind: 'known', message: '访问令牌缺少签到权限' };
    const credentialError = newApiAccessTokenFailure(code);
    if (credentialError) return { kind: 'auth', message: credentialError };
    const verification = checkinVerificationKind(message);
    if (verification) return { kind: 'known', message: MANUAL_CHECKIN_MESSAGES[verification] };
    if (isCloudflareTunnelError(message)) return { kind: 'known', message: NEW_API_TUNNEL_ERROR };
    if (isCloudflareChallenge(message)) return { kind: 'known', message: '需要 Cloudflare 验证' };
    if (isUnsupportedCheckinMessage(message)) return { kind: 'known', message: siteToken ? '站点不支持签到' : CHECKIN_DISABLED };
    if (siteToken) {
      if (isTokenExpiredError({ status, message, inferStatusFromMessage: false })) {
        return { kind: 'auth', message: INVALID_ACCESS_TOKEN };
      }
      if (status >= 200 && status < 300 && isAlreadyCheckedInMessage(message, 'confirmed')) {
        return { kind: 'known', message: '今日已签到' };
      }
      return { kind: status === 403 ? 'known' : 'unknown', message: '未确认签到成功' };
    }
    if (status === 401 || status === 403 || this.isCookieSessionFailureMessage(message)
      || isTokenExpiredError({ message, inferStatusFromMessage: false })) {
      return { kind: 'auth', message: message || `HTTP ${status}` };
    }
    if (isAlreadyCheckedInMessage(message, 'confirmed')) return { kind: 'known', message };
    return { kind: 'unknown', message };
  }

  private async fetchJsonRaw<T>(url: string, options?: UndiciRequestInit): Promise<T | null> {
    const result = await fetchJsonWithShieldCookieRetry<T>(url, { ...options, redirect: 'error' });
    if (result.status !== undefined && (result.status < 200 || result.status >= 300)) {
      // 保留站点错误码和文案，但 HTTP 失败绝不能被响应体内的成功标记覆盖。
      return isRecord(result.data) ? { ...result.data, success: false } : null;
    }
    return result.data;
  }

  /** 面板读取按实际内容识别验证页。写操作沿用原有凭据策略。 */
  private fetchPanelJson<T>(accessToken: string, url: string, options?: UndiciRequestInit): Promise<T | null> {
    return isNewApiAccessToken(accessToken) || !options?.method || options.method === 'GET'
      ? this.fetchJsonRaw<T>(url, options)
      : this.fetchJson<T>(url, { ...options, redirect: 'error' });
  }

  private async fetchUserSelfByCookie(
    baseUrl: string,
    token: string,
    platformUserId?: number,
    onFailureMessage?: (message: string) => void,
  ): Promise<any | null> {
    for (const cookie of this.buildCookieCandidates(token)) {
      try {
        const headers: Record<string, string> = { Cookie: cookie };
        this.appendUserIdCompatibilityHeaders(headers, platformUserId);
        const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, { headers });
        if (res?.success && res?.data) return res;
        if (typeof res?.message === 'string' && res.message.trim()) {
          onFailureMessage?.(res.message.trim());
        }
      } catch {}
    }
    return null;
  }

  private async probeUserIdByCookie(baseUrl: string, token: string): Promise<number | null> {
    const candidates = this.buildUserIdProbeCandidates(token);
    for (const cookie of this.buildCookieCandidates(token)) {
      for (const id of candidates) {
        try {
          const headers: Record<string, string> = { Cookie: cookie };
          this.appendUserIdCompatibilityHeaders(headers, id);
          const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, { headers });
          if (res?.success && res?.data) return id;
        } catch {}
      }
    }
    return null;
  }

  private async probeAlternateUserIdByCookie(
    baseUrl: string,
    token: string,
    currentUserId?: number | null,
  ): Promise<number | null> {
    const probed = await this.probeUserIdByCookie(baseUrl, token);
    if (!probed) return null;
    if (typeof currentUserId === 'number' && currentUserId > 0 && probed === currentUserId) {
      return null;
    }
    return probed;
  }

  private async queryTokenList(
    baseUrl: string,
    accessToken: string,
    userId: number | null,
    query: NewApiTokenQuery,
    verificationSignal?: AbortSignal,
  ) {
    const signal = verificationSignal ?? AbortSignal.timeout(12_000);
    signal.throwIfAborted();
    const readList = (headers: Record<string, string>) => {
      const request: NewApiPanelRequest = (path, options) =>
        fetchJsonWithShieldCookieRetry(`${baseUrl}${path}`, { ...options, headers, signal, redirect: 'error' });
      return readNewApiTokenList(request, query);
    };
    const direct = await readList(this.authHeaders(accessToken, userId || undefined));
    verificationSignal?.throwIfAborted();
    if (direct) return direct;
    signal.throwIfAborted();

    const cookies = this.buildCookieCandidates(accessToken);
    if (cookies.length && !signal.aborted) {
      const byCookie = async (id: number | null) => {
        for (const cookie of cookies) {
          const cookieHeaders: Record<string, string> = { Cookie: cookie };
          this.appendUserIdCompatibilityHeaders(cookieHeaders, id);
          const result = await readList(cookieHeaders);
          verificationSignal?.throwIfAborted();
          if (result) return result;
          signal.throwIfAborted();
        }
        return null;
      };
      const result = await byCookie(userId);
      if (result) return result;
      const alternateId = !signal.aborted && await this.probeAlternateUserIdByCookie(baseUrl, accessToken, userId);
      if (alternateId) {
        const retry = await byCookie(alternateId);
        if (retry) return retry;
      }
    }

    throw new Error('站点未返回有效令牌列表，请检查会话和 API Key 读取权限（api_key:read）');
  }

  private getSessionModelsByCookie(baseUrl: string, token: string, userId: number | null, onFailure: ModelReadFailure) {
    return readModelCandidates(this.buildCookieCandidates(token), async (cookie) => {
      const headers: Record<string, string> = { Cookie: cookie };
      this.appendUserIdCompatibilityHeaders(headers, userId);
      return readPanelModelNames(await this.fetchJsonRaw(`${baseUrl}/api/user/models`, { headers }));
    }, onFailure);
  }

  private async getOpenAiModels(
    baseUrl: string, token: string, contextSourceScope?: string, onFailure?: ModelReadFailure,
  ): Promise<string[] | null> {
    if (isNewApiAccessToken(token)) return null;
    const sourceScope = contextSourceScope || buildEndpointModelContextLengthScope(baseUrl);
    const cookies = prefersNewApiSessionCookie(token) || isNewApiCookieCredential(token)
      ? this.buildCookieCandidates(token) : [];
    const url = `${baseUrl}/v1/models`;
    return readModelCandidates([...cookies, null], async (cookie) => {
      const headers = { Authorization: `Bearer ${token}`, ...(cookie && { Cookie: cookie }) };
      const read = async (endpoint: string) => {
        const { status, data } = await fetchJsonWithShieldCookieRetry(endpoint, { redirect: 'error', headers }, { token });
        return status >= 200 && status < 300 ? data : null;
      };
      const payload = await collectModelPages(url, await read(url), 'after', read);
      if (!isRecord(payload) || !Array.isArray(payload.data)) return null;
      const ids = payload.data.flatMap((item) =>
        isRecord(item) && typeof item.id === 'string' && item.id.trim() ? [item.id.trim()] : []);
      if (payload.data.length && !ids.length) return null;
      setModelContextLengths(extractContextLengthsFromPayload(payload), sourceScope);
      return [...new Set(ids)];
    }, onFailure);
  }

  private async discoverUserId(baseUrl: string, accessToken: string): Promise<number | null> {
    if (isNewApiAccessToken(accessToken)) return null;
    const jwtId = this.tryDecodeUserId(accessToken);
    if (jwtId) {
      try {
        const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
          headers: this.authHeaders(accessToken, jwtId),
        });
        if (res?.success && res?.data) return jwtId;
      } catch {}
    }

    try {
      const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (res?.success && res?.data?.id) return res.data.id;
    } catch {}

    const cookieRes = await this.fetchUserSelfByCookie(baseUrl, accessToken);
    if (cookieRes?.success && cookieRes?.data?.id) return cookieRes.data.id;

    const cookieId = await this.probeUserIdByCookie(baseUrl, accessToken);
    if (cookieId) return cookieId;

    return null;
  }

  override async getUserInfo(baseUrl: string, accessToken: string, platformUserId?: number): Promise<UserInfo | null> {
    try {
      const directRes = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (directRes?.success && directRes?.data) {
        return this.parseUserInfo(directRes.data);
      }
    } catch {}

    const cookieRes = await this.fetchUserSelfByCookie(baseUrl, accessToken, platformUserId);
    if (cookieRes?.success && cookieRes?.data) {
      return this.parseUserInfo(cookieRes.data);
    }

    const fallbackUserId = await this.probeAlternateUserIdByCookie(baseUrl, accessToken, platformUserId);
    if (fallbackUserId) {
      const cookieRetry = await this.fetchUserSelfByCookie(baseUrl, accessToken, fallbackUserId);
      if (cookieRetry?.success && cookieRetry?.data) {
        return this.parseUserInfo(cookieRetry.data);
      }
    }

    return null;
  }

  override async login(
    baseUrl: string,
    username: string,
    password: string,
  ): Promise<LoginResult> {
    try {
      const policy = await this.readPublicStatus(baseUrl, true);
      if (policy?.passwordDisabled || policy?.passwordEncrypted) {
        return {
          success: false,
          message: policy.passwordDisabled
            ? '站点已关闭密码登录，请改用站点级访问令牌'
            : '站点要求加密登录，请改用站点级访问令牌',
        };
      }
      const { data: res, cookieHeader, status } = await fetchJsonWithShieldCookieRetry<unknown>(`${baseUrl}/api/user/login`, {
        redirect: 'error',
        method: 'POST',
        body: JSON.stringify({ username, password }),
        headers: {
          'X-Requested-With': 'XMLHttpRequest',
        },
      });
      if (!res) {
        return { success: false, message: 'shield challenge blocked login' };
      }

      if (!isRecord(res) || (status !== undefined && (status < 200 || status >= 300))) {
        return { success: false, message: this.extractResponseMessage(res) || '登录请求失败' };
      }
      const data = asRecordOrEmpty(res.data);
      if (requiresNewApiVerification(data)) {
        return { success: false, message: '站点要求二次验证，请在站点完成登录后改用站点级访问令牌' };
      }
      const accessToken = this.extractLoginAccessToken(res);
      const platformUserId = this.extractLoginUserId(res);
      if (res?.success && accessToken) {
        return {
          success: true,
          accessToken,
          username,
          platformUserId,
        };
      }
      if (res?.success && hasUsableSessionCookie(cookieHeader)) {
        return {
          success: true,
          accessToken: cookieHeader,
          username,
          platformUserId,
        };
      }

      return {
        success: false,
        message: this.extractResponseMessage(res) || '登录未返回可用凭据，请改用站点级访问令牌',
      };
    } catch (err: any) {
      if (err instanceof NewApiShieldBlockedError) return { success: false, message: 'shield challenge blocked login' };
      return {
        success: false,
        message: this.formatRequestErrorMessage(err) || err?.message || '登录请求失败',
      };
    }
  }

  private async buildVerifiedSession(
    baseUrl: string,
    token: string,
    payload: any,
    userId: number | null,
    options?: TokenVerificationOptions,
  ): Promise<TokenVerifyResult> {
    const apiToken = await this.getApiTokenWithUser(baseUrl, token, userId, options);
    return {
      tokenType: 'session',
      platformUserId: this.extractLoginUserId(payload),
      userInfo: this.parseUserInfo(payload.data),
      balance: parseFiniteNumber(payload.data.quota) === undefined
        ? null
        : await this.readBalance(baseUrl, payload.data),
      apiToken,
    };
  }

  describeApiKeyMisuse(token: string): string | null {
    return isNewApiAccessToken(token)
      ? '这是站点级访问令牌，不能用来调用模型。请把连接方式改成“站点级访问令牌”，或填写 sk- 开头的 API Key'
      : null;
  }

  // 验证新凭据须接受新身份。只有使用已保存的绑定时才与本地 ID 比较。
  private async readAccessTokenProfile(baseUrl: string, token: string, expectedId?: number, signal?: AbortSignal) {
    const { data: profile, status, cookieHeader } = await fetchJsonWithShieldCookieRetry<AccessTokenProfile>(
      stripTrailingSlashes(baseUrl) + '/api/user/self', {
        method: 'GET', redirect: 'error', headers: this.authHeaders(token),
        signal: signal ?? AbortSignal.timeout(NEW_API_ACCESS_TOKEN_TIMEOUT_MS),
      },
    ).catch((error: unknown) => {
      signal?.throwIfAborted();
      const message = this.formatRequestErrorMessage(error);
      if (message === NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE || message === NEW_API_TUNNEL_ERROR) throw new Error(message);
      if (/^HTTP 401(?:$|:)/.test(message ?? '')) throw new Error(INVALID_ACCESS_TOKEN);
      if (error instanceof Error && error.name === 'TimeoutError') throw new Error('账号资料读取超时');
      throw new Error('账号资料读取失败，请检查站点连接');
    });
    signal?.throwIfAborted();
    const failure = newApiAccessTokenFailure(profile?.code);
    if (failure) throw new Error(failure);
    if (status < 200 || status >= 300 || profile?.success !== true) {
      if (isTokenExpiredError({ status, message: newApiResponseMessage(profile), inferStatusFromMessage: false })) {
        throw new Error(INVALID_ACCESS_TOKEN);
      }
      throw new Error('站点未返回有效的账号资料');
    }
    const user = profile.data;
    if (!user?.id || !Number.isSafeInteger(user.id) || user.id <= 0
      || (user.status !== undefined && user.status !== 1)
      || (expectedId !== undefined && user.id !== expectedId)) throw new Error(NEW_API_INVALID_PROFILE);
    return { profile, user, userId: user.id, cookieHeader };
  }

  override async verifyToken(baseUrl: string, token: string, platformUserId?: number, options?: TokenVerificationOptions): Promise<TokenVerifyResult> {
    if (isNewApiAccessToken(token)) {
      const { profile, userId } = await this.readAccessTokenProfile(baseUrl, token, undefined, options?.signal);
      return this.buildVerifiedSession(baseUrl, token, profile, userId, options);
    }

    const openAiModels = await this.getOpenAiModels(baseUrl, token).catch(() => null);
    if (openAiModels?.length) {
      return { tokenType: 'apikey', models: openAiModels };
    }

    let retiredReason: string | undefined;
    try {
      const directRes = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      retiredReason = newApiAccessTokenFailure(directRes?.code);
      if (directRes?.success && directRes?.data) {
        return await this.buildVerifiedSession(baseUrl, token, directRes, directRes.data.id);
      }

      if (directRes?.message?.includes('New-Api-User')) {
        const userId = platformUserId || await this.probeUserId(baseUrl, token);
        if (userId) {
          const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
            headers: this.authHeaders(token, userId),
          });
          if (res?.success && res?.data) {
            return await this.buildVerifiedSession(baseUrl, token, res, userId);
          }
          if (
            platformUserId &&
            typeof res?.message === 'string' &&
            /娑撳秴灏柊宄緈ismatch/i.test(res.message)
          ) {
            return { tokenType: 'unknown' };
          }
        }
      }
    } catch {}
    // 旧版令牌停用后，站点对 Cookie 也会这样回答。旧令牌只有 32 位左右，更长的或带等号的仍按 Cookie 试一次。
    if (retiredReason && isLegacyNewApiToken(token)) throw new Error(retiredReason);

    const cookieRes = await this.fetchUserSelfByCookie(baseUrl, token, platformUserId);
    if (cookieRes?.success && cookieRes?.data) {
      return this.buildVerifiedSession(baseUrl, token, cookieRes, cookieRes.data.id);
    }

    const cookieUserId = await this.probeAlternateUserIdByCookie(baseUrl, token, platformUserId);
    if (cookieUserId) {
      const cookieRetry = await this.fetchUserSelfByCookie(baseUrl, token, cookieUserId);
      if (cookieRetry?.success && cookieRetry?.data) {
        return this.buildVerifiedSession(baseUrl, token, cookieRetry, cookieUserId);
      }
    }

    if (retiredReason) throw new Error(retiredReason);
    return { tokenType: 'unknown' };
  }

  private async probeUserId(baseUrl: string, accessToken: string): Promise<number | null> {
    const jwtId = this.tryDecodeUserId(accessToken);
    if (jwtId) {
      const valid = await this.testUserId(baseUrl, accessToken, jwtId);
      if (valid) return jwtId;
    }

    for (const id of this.buildUserIdProbeCandidates(accessToken)) {
      if (id === jwtId) continue;
      if (await this.testUserId(baseUrl, accessToken, id)) return id;
    }

    return null;
  }

  private async testUserId(baseUrl: string, accessToken: string, userId: number): Promise<boolean> {
    try {
      const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/user/self`, {
        headers: this.authHeaders(accessToken, userId),
      });
      return res?.success === true && !!res?.data;
    } catch {
      return false;
    }
  }

  async checkin(
    baseUrl: string, accessToken: string, platformUserId?: number, canSubmitClaim?: () => Promise<boolean>,
  ): Promise<CheckinResult> {
    baseUrl = stripTrailingSlashes(baseUrl);
    const siteToken = isNewApiAccessToken(accessToken);
    let profileCookie = '';
    if (siteToken && (platformUserId !== undefined || canSubmitClaim)) {
      if (!platformUserId || !Number.isSafeInteger(platformUserId) || platformUserId <= 0) {
        return { success: false, message: '签到缺少有效的用户 ID' };
      }
      try {
        // 兼容面板未必校验 New-API-User，先用令牌本身核实身份。
        profileCookie = (await this.readAccessTokenProfile(baseUrl, accessToken, platformUserId)).cookieHeader;
      } catch (error) {
        return { success: false, message: error instanceof Error ? error.message : NEW_API_INVALID_PROFILE };
      }
    }
    const userId = platformUserId || await this.discoverUserId(baseUrl, accessToken);
    const candidates: CheckinHeaders[] = [];
    if (!isNewApiCookieCredential(normalizeNewApiTokenKey(accessToken))) {
      const headers = this.authHeaders(accessToken, userId || undefined);
      if (profileCookie) headers.Cookie = profileCookie;
      candidates.push(headers);
    }
    for (const cookie of this.buildCookieCandidates(accessToken)) {
      const headers: CheckinHeaders = { Cookie: cookie };
      this.appendUserIdCompatibilityHeaders(headers, userId);
      candidates.push(headers);
    }

    const month = formatLocalDate(new Date()).slice(0, 7);
    let failure: string | undefined;
    let statusAuth: CheckinAuthRejection | undefined;
    let legacyAuth: CheckinAuthRejection | undefined;
    for (const headers of candidates) {
      const read: ReadCheckin = () => fetchJsonWithShieldCookieRetry(`${baseUrl}${CHECKIN_PATH}?month=${month}`, {
        method: 'GET', headers, redirect: 'error', signal: AbortSignal.timeout(CHECKIN_TIMEOUT_MS),
      });
      let reply: Awaited<ReturnType<ReadCheckin>>;
      try {
        reply = await read();
      } catch (error) {
        return checkinReadError(error);
      }
      const { data, status, cookieHeader } = reply;
      const body = asRecordOrEmpty(data);
      const statusMessage = newApiResponseMessage(data);
      if (isCheckinUserMismatch(statusMessage)) return { success: false, message: CHECKIN_ID_MISMATCH };
      const legacy = isMissingNewApiEndpoint(reply, CHECKIN_PATH);
      const state = readNewApiCheckinStatus(body.data);
      if (!legacy) {
        if (status >= 200 && status < 300 && state.enabled === false) return { success: false, message: CHECKIN_DISABLED };
        if (status < 200 || status >= 300 || body.success !== true || newApiAccessTokenFailure(body.code)) {
          const { kind, message } = this.classifyCheckinFailure(reply, siteToken);
          // 有状态接口时，只有读取遭到明确拒绝才换用同一 ID 的其他凭据形式。
          if (kind === 'auth') {
            statusAuth ??= { authFailure: message, status };
            continue;
          }
          if (kind === 'unknown' && isAlreadyCheckedInMessage(message)) return { success: false, message: UNKNOWN_CHECKIN };
          return { success: false, message: message || UNKNOWN_CHECKIN };
        }
        if (state.format === 'unknown') return { success: false, message: UNKNOWN_CHECKIN };
        if (state.checked) return { success: true, message: '今日已签到', reward: '0' };
      }

      // 兼容只有 POST 的旧面板。只有明确缺少接口才继续下一条路径。
      const paths = legacy && !siteToken && headers.Cookie ? [SIGN_IN_PATH, CHECKIN_PATH] : [CHECKIN_PATH];
      if (cookieHeader) headers.Cookie = cookieHeader;
      for (const path of paths) {
        if (canSubmitClaim && !await canSubmitClaim()) {
          return { success: false, message: '签到期间连接或站点设置已变更，未提交签到' };
        }
        const result = await this.submitNewApiCheckin(baseUrl, path, headers, read, !legacy && state.format === 'checked_in', siteToken);
        if (result && 'authFailure' in result) {
          if (!legacy) return { success: false, message: checkinAuthMessage(result), claimState: 'rejected' };
          // 旧面板可能直到提交才校验凭据。明确拒绝后换凭据，不用同一凭据再试其他路径。
          if (!legacyAuth || legacyAuth.authFailure === `HTTP ${legacyAuth.status}`) legacyAuth = result;
          break;
        }
        if (result) return result;
        if (!legacy) return { success: false, message: '站点不支持签到', claimState: 'rejected' };
        failure ??= !siteToken && isUnsupportedCheckinMessage(statusMessage) ? statusMessage : '站点不支持签到';
      }
    }
    const auth = legacyAuth ?? statusAuth;
    failure = auth?.authFailure || failure;
    if (legacyAuth?.authFailure === 'HTTP 401' || isUnsupportedCheckinMessage(failure)) {
      failure = await this.cookieCheckinDiagnostic(baseUrl, accessToken, userId) || failure;
    }
    if (auth) failure = checkinAuthMessage(auth, failure);
    return { success: false, message: failure || UNKNOWN_CHECKIN, claimState: 'not_accepted' };
  }

  private async cookieCheckinDiagnostic(baseUrl: string, token: string, id: number | null) {
    let failure: string | undefined;
    await this.fetchUserSelfByCookie(baseUrl, token, id || undefined, (message) => {
      if (this.isCookieSessionFailureMessage(message)) failure ??= message;
    });
    return failure;
  }

  // null 仅表示接口明确不存在。提交不用带重试的读取函数，不跟随重定向。
  private async submitNewApiCheckin(
    baseUrl: string, path: string, headers: CheckinHeaders, read: ReadCheckin, flat: boolean, siteToken: boolean,
  ): Promise<CheckinResult | CheckinAuthRejection | null> {
    let reply: NewApiResponse | undefined;
    try {
      const response = await this.fetchJsonResponse(baseUrl + path, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(CHECKIN_TIMEOUT_MS),
        ...(path === SIGN_IN_PATH
          ? { body: '{}', headers: { ...headers, 'X-Requested-With': 'XMLHttpRequest' } }
          : { headers }),
      });
      reply = { status: response.status, data: null };
      const text = await response.text();
      const data = parseJsonSafe<unknown>(text);
      if (!data && (isAliyunEsaBrowserChallenge(text) || isShieldChallenge(response.headers.get('content-type') || '', text))) {
        return { success: false, message: NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE, claimState: 'rejected' };
      }
      reply.data = data ?? text;
    } catch {
      if (reply?.status === 401) return { authFailure: 'HTTP 401', status: 401 };
      // 已收到 5xx 响应头时，即使正文中断也沿用下方的状态码和回读逻辑。
      if (!reply || reply.status < 500) return this.confirmNewApiCheckin(read);
    }
    if (isMissingNewApiEndpoint(reply, path)) return null;
    const { status, data } = reply;
    const body = asRecordOrEmpty(data);
    const ok = status >= 200 && status < 300 && !newApiAccessTokenFailure(body.code);
    const success = ok && body.success === true;
    const upstreamMessage = newApiResponseMessage(data);
    // 站点令牌的成功提示会被替换，先保留调度层的人工验证和已签到判断。
    const verification = checkinVerificationKind(upstreamMessage);
    if (verification && (!success || (siteToken && verification === 'Turnstile'))) {
      return { success: false, message: MANUAL_CHECKIN_MESSAGES[verification], claimState: 'rejected' };
    }
    const mode = siteToken && success ? 'legacy' : 'confirmed';
    if (ok && typeof body.success === 'boolean' && isAlreadyCheckedInMessage(upstreamMessage, mode)) {
      return { success: true, message: '今日已签到', reward: '0' };
    }
    if (success) return this.successfulCheckin(baseUrl, body, flat, siteToken);
    if ((ok && typeof body.success !== 'boolean') || status === 408) {
      return this.confirmNewApiCheckin(read);
    }

    const { kind, message } = this.classifyCheckinFailure(reply, siteToken);
    // 5xx 即使带 JSON 错误也无法确定写入结果，只允许回读状态。
    if (status >= 500) return this.confirmNewApiCheckin(read, message);
    if (kind === 'auth') return { authFailure: message, status };
    if (kind === 'unknown' && (await this.readPublicStatus(baseUrl))?.powEnabled) {
      return { success: false, message: MANUAL_CHECKIN_MESSAGES.PoW, claimState: 'rejected' };
    }
    return { success: false, message: message || '签到失败', claimState: 'rejected' };
  }

  private async confirmNewApiCheckin(read: ReadCheckin, failure = '未确认签到成功'): Promise<CheckinResult> {
    const reply = await read().catch(() => null);
    if (reply && reply.status >= 200 && reply.status < 300 && isRecord(reply.data) && reply.data.success === true) {
      const state = readNewApiCheckinStatus(reply.data.data);
      if (state.enabled !== false && state.checked) {
        return { success: true, message: '签到成功，奖励未知', claimState: 'confirmed_by_status' };
      }
    }
    return { success: false, message: failure, claimState: 'unconfirmed' };
  }

  async getBalance(baseUrl: string, accessToken: string, platformUserId?: number): Promise<BalanceInfo> {
    if (isNewApiAccessToken(accessToken)) {
      const { user } = await this.readAccessTokenProfile(baseUrl, accessToken, platformUserId);
      return this.readBalance(baseUrl, user);
    }
    const resolvedUserId = platformUserId || await this.discoverUserId(baseUrl, accessToken);
    let failureMessage: string | null = null;
    const rememberFailure = (message?: string | null) => {
      const text = typeof message === 'string' ? message.trim() : '';
      if (!text) return;
      if (!failureMessage) {
        failureMessage = text;
        return;
      }
      if ((failureMessage === NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE || this.isHtmlJsonParseErrorMessage(failureMessage))
        && !this.isHtmlJsonParseErrorMessage(text)) {
        failureMessage = text;
      }
    };

    try {
      const res = await this.fetchPanelJson<any>(accessToken, `${baseUrl}/api/user/self`, {
        headers: this.authHeaders(accessToken, resolvedUserId || undefined),
      });
      if (res?.success && res?.data) {
        return this.readBalance(baseUrl, res.data);
      }
      rememberFailure(typeof res?.message === 'string' ? res.message : null);
    } catch (err) {
      rememberFailure(this.formatRequestErrorMessage(err));
    }

    const cookieRes = await this.fetchUserSelfByCookie(
      baseUrl,
      accessToken,
      resolvedUserId || undefined,
      rememberFailure,
    );
    if (cookieRes?.success && cookieRes?.data) {
      return this.readBalance(baseUrl, cookieRes.data);
    }

    const cookieUserId = await this.probeAlternateUserIdByCookie(baseUrl, accessToken, resolvedUserId);
    if (cookieUserId) {
      const cookieRetry = await this.fetchUserSelfByCookie(baseUrl, accessToken, cookieUserId, rememberFailure);
      if (cookieRetry?.success && cookieRetry?.data) {
        return this.readBalance(baseUrl, cookieRetry.data);
      }
    }

    throw new Error(failureMessage || '获取余额失败');
  }

  async getModels(
    baseUrl: string,
    token: string,
    platformUserId?: number,
    contextSourceScope?: string,
  ): Promise<string[]> {
    // 同一适配器可并发读取多个连接。只有本次所有目录都无效时才报告遇到的验证页。
    let failure = '模型获取失败';
    const onFailure: ModelReadFailure = (error) => {
      if (error instanceof Error && error.message === NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE) failure = error.message;
      return null;
    };
    const openAiModels = await this.getOpenAiModels(baseUrl, token, contextSourceScope, onFailure);
    if (openAiModels?.length) return openAiModels;

    const userId = platformUserId || await this.discoverUserId(baseUrl, token);
    if (userId || isNewApiAccessToken(token)) {
      const models = await this.fetchPanelJson(token, `${baseUrl}/api/user/models`, {
        headers: this.authHeaders(token, userId || undefined),
      }).then(readPanelModelNames).catch(onFailure);
      if (models) return models;
    }

    const cookieModels = await this.getSessionModelsByCookie(baseUrl, token, userId, onFailure);
    if (cookieModels?.length) return cookieModels;

    const alternateCookieUserId = await this.probeAlternateUserIdByCookie(baseUrl, token, userId || platformUserId);
    if (alternateCookieUserId) {
      const fallbackModels = await this.getSessionModelsByCookie(baseUrl, token, alternateCookieUserId, onFailure);
      if (fallbackModels) return fallbackModels;
    }

    if (openAiModels || cookieModels) return [];
    // 不向模型刷新或日志透传上游错误正文、账号信息和凭据。
    throw new Error(failure);
  }

  async getApiToken(baseUrl: string, accessToken: string, platformUserId?: number): Promise<string | null> {
    const userId = platformUserId || await this.discoverUserId(baseUrl, accessToken);
    return this.getApiTokenWithUser(baseUrl, accessToken, userId);
  }

  async getApiTokens(baseUrl: string, accessToken: string, platformUserId?: number, onApiTokens?: ApiTokenListObserver): Promise<ApiTokenInfo[]> {
    const userId = platformUserId || await this.discoverUserId(baseUrl, accessToken);
    const { items, canConfirmAbsence } = await this.queryTokenList(baseUrl, accessToken, userId, 'all');
    const tokens = normalizeNewApiTokens(items, TOKEN_GROUP_FIELDS);
    onApiTokens?.(tokens, canConfirmAbsence);
    return tokens;
  }

  private async getApiTokenWithUser(
    baseUrl: string, accessToken: string, userId: number | null, options?: TokenVerificationOptions,
  ): Promise<string | null> {
    // 换绑需要完整列表，其他验证只读取到第一个可用项。所有页共享本次验证的截止时间。
    const list = await this.queryTokenList(baseUrl, accessToken, userId, options?.onApiTokens ? 'all' : 'preferred', options?.signal)
      .catch(() => null);
    options?.signal?.throwIfAborted();
    // 仅能读取个人资料的令牌仍可用于账户管理。
    if (!list) return null;
    const tokens = normalizeNewApiTokens(list.items, TOKEN_GROUP_FIELDS);
    options?.onApiTokens?.(tokens, list.canConfirmAbsence);
    return selectApiTokenKey(tokens);
  }

  async createApiToken(
    baseUrl: string,
    accessToken: string,
    platformUserId?: number,
    options?: CreateApiTokenOptions,
  ): Promise<boolean> {
    const payload = JSON.stringify(buildNewApiTokenPayload(options));
    const resolvedUserId = platformUserId || await this.discoverUserId(baseUrl, accessToken);

    try {
      const res = await this.fetchPanelJson<any>(accessToken, `${baseUrl}/api/token/`, {
        method: 'POST',
        headers: this.authHeaders(accessToken, resolvedUserId || undefined),
        body: payload,
      });
      if (res?.success) return true;
    } catch {}

    const cookieUserId = resolvedUserId || await this.probeUserIdByCookie(baseUrl, accessToken);
    for (const cookie of this.buildCookieCandidates(accessToken)) {
      try {
        const headers: Record<string, string> = { Cookie: cookie };
        this.appendUserIdCompatibilityHeaders(headers, cookieUserId);
        const res = await this.fetchJsonRaw<any>(`${baseUrl}/api/token/`, {
          method: 'POST',
          headers,
          body: payload,
        });
        if (res?.success) return true;
      } catch {}
    }

    return false;
  }

  async getUserGroups(baseUrl: string, accessToken: string, platformUserId?: number): Promise<string[]> {
    const resolvedUserId = platformUserId || await this.discoverUserId(baseUrl, accessToken);
    let terminalError: string | null = null;
    const fetchGroups = async (fetchPayload: (url: string) => Promise<any>): Promise<string[]> => {
      for (const endpoint of ['/api/user/self/groups', '/api/user_group_map']) {
        try {
          const payload = await fetchPayload(baseUrl + endpoint);
          if (payload?.success === false) terminalError ??= resolveGroupFetchErrorMessage(payload);
          const groups = this.parseGroupKeys(payload);
          if (groups.length > 0) return Array.from(new Set(groups));
        } catch {
          // 该部署可能只支持另一个分组端点。
        }
      }
      return [];
    };

    const headers = this.authHeaders(accessToken, resolvedUserId || undefined);
    const groups = await fetchGroups((url) => this.fetchPanelJson(accessToken, url, { headers }));
    if (groups.length > 0) return groups;

    const cookieUserId = resolvedUserId || await this.probeUserIdByCookie(baseUrl, accessToken);
    for (const cookie of this.buildCookieCandidates(accessToken)) {
      const cookieHeaders: Record<string, string> = { Cookie: cookie };
      this.appendUserIdCompatibilityHeaders(cookieHeaders, cookieUserId);
      const cookieGroups = await fetchGroups((url) => this.fetchJsonRaw(url, { headers: cookieHeaders }));
      if (cookieGroups.length > 0) return cookieGroups;
    }

    if (terminalError) {
      throw new Error(terminalError);
    }

    return ['default'];
  }

  async deleteApiToken(
    baseUrl: string,
    accessToken: string,
    tokenKey: string,
    platformUserId?: number,
  ): Promise<boolean> {
    const targetKey = normalizeNewApiTokenKey(tokenKey);
    if (!targetKey || isMaskedTokenValue(targetKey)) return false;
    try {
      const userId = platformUserId || await this.discoverUserId(baseUrl, accessToken);
      const { targetId, canConfirmAbsence, request } = await this.queryTokenList(baseUrl, accessToken, userId, { targetKey });
      if (!targetId) return canConfirmAbsence;
      const { status, data } = await request(`/api/token/${targetId}`, { method: 'DELETE' });
      return status >= 200 && status < 300 && isRecord(data) && data.success === true;
    } catch {
      return false;
    }
  }
}
