import { isNewApiAccessToken } from '../../../shared/newApiAccessToken.js';
import { detectPlatformByUrlHint, normalizePlatformAlias } from '../../../shared/platformIdentity.js';
import { isNonNegativeNumber } from '../../shared/numbers.js';
import { asTrimmedString, parseJsonSafe } from '../../shared/values.js';
import {
  isAlreadyCheckedInMessage,
  isCloudflareChallenge,
  isManualVerificationRequiredMessage,
  isTokenExpiredError,
  isUnsupportedCheckinMessage,
} from '../alertRules.js';
import type { CheckinResult } from './base.js';
import { NewApiAdapter, newApiAccessTokenFailure } from './newApi.js';
import { fetchJsonWithShieldCookieRetry, NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE } from './newApiShield.js';
import { parseOneApiBalance } from './oneApiProtocol.js';

const ORIGIN = 'https://anyrouter.top';
const CHECKIN_URL = ORIGIN + '/api/user/checkin';
const INVALID_TOKEN = 'AnyRouter 访问令牌无效或已过期';
const INVALID_PROFILE = '请核对 AnyRouter 账号状态和用户 ID';
export const ANYROUTER_REQUEST_TIMEOUT_MS = 25_000;

export function isAnyRouterAccessToken(platform: string, url: string, token: string): boolean {
  return normalizePlatformAlias(platform) === 'anyrouter'
    && (url === ORIGIN || url === ORIGIN + '/') && isNewApiAccessToken(token);
}

type CheckinReply = {
  success?: boolean;
  message?: string;
  code?: string;
  data?: { enabled?: boolean; stats?: { checked_in_today?: boolean }; quota_awarded?: number };
};

function alreadyCheckedIn(): CheckinResult {
  return { success: true, message: '今日已签到', reward: '0' };
}

// 明确的权限不足优先于 HTTP 401，不能使整个连接过期。
function checkinAccessFailure(code: unknown): CheckinResult | undefined {
  const message = newApiAccessTokenFailure(code);
  if (!message) return;
  return { success: false, message: code === 'ACCESS_TOKEN_SCOPE_DENIED' ? 'AnyRouter 访问令牌缺少签到权限' : message };
}

/** 上游正文不进入日志，保留调度器区分凭据失效、人工签到和接口缺失所需的信号。 */
function checkinFailure(reason: unknown, fallback: string, status?: number): CheckinResult {
  const message = asTrimmedString(reason);
  if (isManualVerificationRequiredMessage(message)) return { success: false, message: '需要 Turnstile 验证' };
  if (isTokenExpiredError({ status, message })) return { success: false, message: INVALID_TOKEN };
  if (isCloudflareChallenge(message)) return { success: false, message: '需要 Cloudflare 验证' };
  if (status === 404 || /^HTTP 404(?:$|:)/.test(message) || isUnsupportedCheckinMessage(message)) {
    return { success: false, message: '站点不支持签到' };
  }
  return { success: false, message: fallback };
}

export class AnyRouterAdapter extends NewApiAdapter {
  readonly platformName = 'anyrouter';

  async detect(url: string): Promise<boolean> {
    return detectPlatformByUrlHint(url) === this.platformName;
  }

  // 验证新凭据时以本次认证的 ID 为准，旧 ID 不能阻止换绑。Key 发现仍由 New API 完成。
  protected override async readAccessTokenProfile(url: string, token: string) {
    if (!isAnyRouterAccessToken(this.platformName, url, token)) return super.readAccessTokenProfile(url, token);
    const response = await super.readAccessTokenProfile(ORIGIN, token, {
      method: 'GET', redirect: 'error', signal: AbortSignal.timeout(ANYROUTER_REQUEST_TIMEOUT_MS),
    }).catch((error: unknown) => {
      const message = this.formatRequestErrorMessage(error);
      if (isTokenExpiredError({ message })) throw new Error(INVALID_TOKEN);
      if (message === NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE) throw new Error(message);
      if (error instanceof Error && error.name === 'TimeoutError') throw new Error('AnyRouter 账号资料读取超时');
      throw new Error('AnyRouter 账号资料读取失败，请检查站点连接');
    });
    const { data: result, status } = response;
    const failure = newApiAccessTokenFailure(result?.code);
    if (failure) throw new Error(failure);
    if (status < 200 || status >= 300 || result?.success !== true) {
      if (isTokenExpiredError({ status, message: asTrimmedString(result?.message) })) throw new Error(INVALID_TOKEN);
      throw new Error('AnyRouter 未返回有效的账号资料');
    }
    const user = result.data;
    if (!user?.id || !Number.isSafeInteger(user.id) || user.id <= 0 || (user.status !== undefined && user.status !== 1)) {
      throw new Error(INVALID_PROFILE);
    }
    return response;
  }

  private async readBoundProfile(token: string, expectedId?: number) {
    const { data, cookieHeader } = await this.readAccessTokenProfile(ORIGIN, token);
    const user = data?.data;
    if (user?.status !== 1 || (expectedId !== undefined && user.id !== expectedId)) throw new Error(INVALID_PROFILE);
    return { user, cookieHeader };
  }

  override async getBalance(url: string, token: string, id?: number) {
    if (!isAnyRouterAccessToken(this.platformName, url, token)) return super.getBalance(url, token, id);
    const { user } = await this.readBoundProfile(token, id);
    return parseOneApiBalance(user, this.unitsPerCredit, 'remaining');
  }

  override async checkin(url: string, token: string, id?: number, canSubmitClaim?: () => Promise<boolean>): Promise<CheckinResult> {
    if (!isAnyRouterAccessToken(this.platformName, url, token)) return super.checkin(url, token, id);
    if (!id || !Number.isSafeInteger(id) || id <= 0) return { success: false, message: 'AnyRouter 签到缺少有效的用户 ID' };

    const headers = (cookie: string) => ({
      ...this.authHeaders(token),
      ...(cookie ? { Cookie: cookie } : {}),
    });
    const unknownStatus = '无法确认 AnyRouter 签到状态，未提交签到';
    try {
      const { cookieHeader } = await this.readBoundProfile(token, id);
      const { data: result, status, cookieHeader: claimCookie } = await fetchJsonWithShieldCookieRetry<CheckinReply>(CHECKIN_URL, {
        method: 'GET', headers: headers(cookieHeader), redirect: 'error', signal: AbortSignal.timeout(ANYROUTER_REQUEST_TIMEOUT_MS),
      });
      const failure = checkinAccessFailure(result?.code);
      if (failure) return failure;
      if (status < 200 || status >= 300 || result?.success !== true) {
        return checkinFailure(result?.message, unknownStatus, status);
      }
      const checked = result.data?.stats?.checked_in_today;
      if (result.data?.enabled !== true || typeof checked !== 'boolean') return { success: false, message: unknownStatus };
      if (checked) return alreadyCheckedIn();
      if (canSubmitClaim && !await canSubmitClaim()) {
        return { success: false, message: '签到期间连接或站点设置已变更，未提交签到' };
      }
      return this.submitCheckin(headers(claimCookie));
    } catch (error) {
      const message = this.formatRequestErrorMessage(error);
      return checkinFailure(message, message === INVALID_PROFILE ? INVALID_PROFILE : unknownStatus);
    }
  }

  // 只在本次签到内沿用读取时的 Cookie。提交走单次请求，不跟随重定向或重放。
  private async submitCheckin(headers: Record<string, string>): Promise<CheckinResult> {
    const unknownResult = 'AnyRouter 未确认签到成功';
    try {
      const response = await this.fetchJsonResponse(CHECKIN_URL, {
        method: 'POST', headers, redirect: 'error', signal: AbortSignal.timeout(ANYROUTER_REQUEST_TIMEOUT_MS),
      });
      const text = await response.text().catch(() => '');
      const claim = parseJsonSafe<CheckinReply>(text);
      const failure = checkinAccessFailure(claim?.code);
      if (failure) return failure;
      if (!response.ok) {
        const message = claim ? this.extractResponseMessage(claim) : text;
        return checkinFailure(message, unknownResult, response.status);
      }
      if (typeof claim?.success === 'boolean' && isAlreadyCheckedInMessage(asTrimmedString(claim.message), 'confirmed')) {
        return alreadyCheckedIn();
      }
      if (claim?.success !== true) return checkinFailure(claim?.message, unknownResult);
      const amount = claim.data?.quota_awarded;
      return { success: true, message: '签到成功', reward: isNonNegativeNumber(amount) ? String(amount / this.unitsPerCredit) : undefined };
    } catch (error) {
      return checkinFailure(this.formatRequestErrorMessage(error), unknownResult);
    }
  }
}
