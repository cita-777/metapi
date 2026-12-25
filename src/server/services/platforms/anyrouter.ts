import { detectPlatformByUrlHint } from '../../../shared/platformIdentity.js';
import { NewApiAdapter } from './newApi.js';
import type { CheckinResult, CreateApiTokenOptions, TokenVerifyResult } from './base.js';
import { parseOneApiBalance } from './oneApiProtocol.js';
import {
  isAlreadyCheckedInMessage,
  isManualVerificationRequiredMessage,
  isTokenExpiredError,
  isUnsupportedCheckinMessage,
} from '../alertRules.js';
import { fetchJsonWithShieldCookieRetry } from './newApiShield.js';

const authFailure = 'AnyRouter 访问令牌无效或已过期 (HTTP 401)';
const origin = 'https://anyrouter.top';
const unitsPerCredit = 500_000;

export function isAnyRouterPersonalToken(url: string, token: string): boolean {
  return (url === origin || url === origin + '/') && /^nap_\S+$/.test(token);
}

export function isAnyRouterPanelCredential(platform: string, url: string, token?: string | null) {
  return platform === 'anyrouter' && isAnyRouterPersonalToken(url, token?.trim() ?? '');
}

type PanelSession = { cookieHeader: string };

type Profile = {
  id: number;
  status?: number;
  username?: string;
  display_name?: string;
  email?: string;
  role?: number;
  quota?: number;
  used_quota?: number;
};

type CheckinData = {
  enabled?: boolean;
  stats?: { checked_in_today?: boolean };
  quota_awarded?: number;
};

export class AnyRouterAdapter extends NewApiAdapter {
  readonly platformName = 'anyrouter';

  async detect(url: string): Promise<boolean> {
    return detectPlatformByUrlHint(url) === this.platformName;
  }

  private async requestPanel<T>(
    token: string,
    path: '/api/user/self' | '/api/user/checkin',
    method: 'GET' | 'POST' = 'GET',
    session?: PanelSession,
  ) {
    type Reply = { success: boolean; data?: T; message?: string };
    const options = {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(session?.cookieHeader ? { Cookie: session.cookieHeader } : {}),
      },
      redirect: 'error' as const,
      signal: AbortSignal.timeout(22_500),
    };
    try {
      // Only reads use the shared New API retry transport. Never replay a claim.
      let reply: Reply | null;
      if (method === 'GET') {
        const response = await fetchJsonWithShieldCookieRetry<Reply>(origin + path, options, { requireOk: true });
        if (session) session.cookieHeader = response.cookieHeader;
        reply = response.data;
      } else {
        reply = await this.fetchJson<Reply>(origin + path, options);
      }
      if (reply?.success === false && typeof reply.message === 'string'
        && isTokenExpiredError({ message: reply.message })) throw new Error(authFailure);
      return reply;
    } catch (error) {
      // Preserve the classification without exposing upstream messages or HTML.
      const message = error instanceof Error ? error.message : '';
      if (message === authFailure || /^HTTP 401(?:$|:)/.test(message)) throw new Error(authFailure);
      throw new Error('AnyRouter 账户请求失败，请检查个人访问令牌和站点连接');
    }
  }

  private async readProfile(token: string, expectedId?: number, session?: PanelSession) {
    const result = await this.requestPanel<Profile>(token, '/api/user/self', 'GET', session);
    const user = result?.data;
    if (result?.success !== true || !user || !Number.isSafeInteger(user.id) || user.id <= 0
      || (expectedId != null && user.id !== expectedId)
      || (user.status != null && user.status !== 1)) {
      throw new Error('AnyRouter 账户验证失败，请检查账号状态和用户 ID');
    }
    return user;
  }

  private panelUser(user: Profile) {
    return {
      username: user.username || user.display_name || '',
      displayName: user.display_name,
      email: user.email,
      role: user.role,
    };
  }

  override async verifyToken(url: string, token: string, id?: number): Promise<TokenVerifyResult> {
    if (!isAnyRouterPersonalToken(url, token)) return super.verifyToken(url, token, id);
    const user = await this.readProfile(token, id);
    return {
      tokenType: 'session',
      platformUserId: user.id,
      userInfo: this.panelUser(user),
      balance: user.quota == null ? null : parseOneApiBalance(user, unitsPerCredit, 'remaining'),
      apiToken: null,
    };
  }

  override async getUserInfo(url: string, token: string, id?: number) {
    if (!isAnyRouterPersonalToken(url, token)) return super.getUserInfo(url, token, id);
    return this.panelUser(await this.readProfile(token, id));
  }

  override async getBalance(url: string, token: string, id?: number) {
    if (!isAnyRouterPersonalToken(url, token)) return super.getBalance(url, token, id);
    return parseOneApiBalance(await this.readProfile(token, id), unitsPerCredit, 'remaining');
  }

  // Personal tokens authorize panel operations only. Keep model keys independent.
  override async getApiToken(url: string, token: string, id?: number) {
    return isAnyRouterPersonalToken(url, token) ? null : super.getApiToken(url, token, id);
  }

  override async getApiTokens(url: string, token: string, id?: number) {
    return isAnyRouterPersonalToken(url, token) ? [] : super.getApiTokens(url, token, id);
  }

  override async createApiToken(url: string, token: string, id?: number, options?: CreateApiTokenOptions) {
    if (isAnyRouterPersonalToken(url, token)) return false;
    return super.createApiToken(url, token, id, options);
  }

  override async deleteApiToken(url: string, token: string, key: string, id?: number) {
    if (isAnyRouterPersonalToken(url, token)) return false;
    return super.deleteApiToken(url, token, key, id);
  }

  override async getModels(url: string, token: string, id?: number, scope?: string) {
    return isAnyRouterPersonalToken(url, token) ? [] : super.getModels(url, token, id, scope);
  }

  override async checkin(url: string, token: string, id?: number): Promise<CheckinResult> {
    if (!isAnyRouterPersonalToken(url, token)) return super.checkin(url, token, id);
    if (!id) return { success: false, message: 'AnyRouter 签到缺少用户 ID' };
    try {
      // Never share cookies across accounts or concurrent check-ins.
      const session: PanelSession = { cookieHeader: '' };
      await this.readProfile(token, id, session);
      const path = '/api/user/checkin';
      const status = await this.requestPanel<CheckinData>(token, path, 'GET', session);
      const checked = status?.data?.stats?.checked_in_today;
      if (status?.success !== true || status.data?.enabled !== true || typeof checked !== 'boolean') {
        return { success: false, message: '无法确认 AnyRouter 签到状态，未提交签到' };
      }
      if (checked) return { success: true, message: '今日已签到', reward: '0' };

      const claim = await this.requestPanel<CheckinData>(token, path, 'POST', session);
      if (claim?.success !== true) {
        const reason = typeof claim?.message === 'string' ? claim.message : '';
        if (isManualVerificationRequiredMessage(reason)) return { success: false, message: '需要 Turnstile 验证' };
        if (isUnsupportedCheckinMessage(reason)) return { success: false, message: 'Check-in is not supported' };
        if (isAlreadyCheckedInMessage(reason)) return { success: true, message: '今日已签到', reward: '0' };
        return { success: false, message: 'AnyRouter 未确认签到成功' };
      }
      const amount = claim.data?.quota_awarded;
      const reward = typeof amount === 'number' && Number.isFinite(amount) && amount >= 0
        ? String(amount / unitsPerCredit) : undefined;
      return { success: true, message: '签到成功', reward };
    } catch (error) {
      if (error instanceof Error && error.message === authFailure) return { success: false, message: authFailure };
      return { success: false, message: '无法确认 AnyRouter 签到结果，请核对账号和站点状态' };
    }
  }
}
