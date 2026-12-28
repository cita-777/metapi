import { resolveOfficialBalanceProvider, type BalanceConversion } from '../../../shared/officialBalance.js';
import type { PricingData } from '../modelPricingService.js';
import type { AccountVerificationFailureReason } from '../accountVerificationDiagnostics.js';
import { fetch, type RequestInit as UndiciRequestInit } from 'undici';
import { isMaskedTokenValue } from '../../shared/maskedToken.js';
import { parseFiniteNumber } from '../../shared/numbers.js';
import { asRecordOrEmpty, asTrimmedString } from '../../shared/values.js';
import { withSiteProxyRequestInit, withSiteRecordProxyRequestInit, type SiteProxyConfigLike } from '../siteProxy.js';

export interface CheckinResult {
  success: boolean;
  message: string;
  reward?: string;
  /** 调度层内部使用。只有明确未受理时才允许重登，回读确认的成功不能推算奖励。 */
  claimState?: 'not_accepted' | 'rejected' | 'unconfirmed' | 'confirmed_by_status';
}

export interface SubscriptionPlanSummary {
  id?: number;
  groupId?: number;
  groupName?: string;
  status?: string;
  expiresAt?: string;
  dailyUsedUsd?: number;
  dailyLimitUsd?: number;
  weeklyUsedUsd?: number;
  weeklyLimitUsd?: number;
  monthlyUsedUsd?: number;
  monthlyLimitUsd?: number;
}

export interface SubscriptionSummary {
  activeCount: number;
  totalUsedUsd: number;
  subscriptions: SubscriptionPlanSummary[];
}

/** 上游余额缺失或无效时拒绝把失败读取当成 0；允许协议中的有限数字字符串。 */
export function requireBalanceNumber(value: unknown): number {
  const amount = parseFiniteNumber(value);
  if (amount !== undefined) return amount;
  throw new Error('上游未返回有效余额');
}

export interface BalanceInfo {
  /** 本次可靠货币观察的单位；缺失表示不可用于余额阈值告警。 */
  currency?: 'USD';
  /** 本次站点余额使用的额度单位，供收入日志等后续换算使用。 */
  quotaPerUnit?: number;
  balance: number;
  /** 未提供累计消费或总额度时保留未知值。 */
  used: number | null;
  quota: number | null;
  balanceConversion?: BalanceConversion;
  todayIncome?: number;
  todayQuotaConsumption?: number;
  subscriptionSummary?: SubscriptionSummary;
}

export function emptyBalance(): BalanceInfo {
  return { balance: 0, used: 0, quota: 0 };
}

export interface LoginResult {
  success: boolean;
  accessToken?: string;
  username?: string;
  message?: string;
  /**
   * Site-side user id (the value of the `New-Api-User` header).
   * Most New API compatible sites return it in the login payload as
   * `data.id`, so adapters can surface it here instead of forcing callers
   * to guess it from the username or re-discover it on every request.
   */
  platformUserId?: number;
  /**
   * Long-lived refresh token returned by session-based logins (currently
   * Sub2API's `POST /api/v1/auth/login`). Callers persist it so the access
   * token can be rotated later without asking the user to paste a new
   * session by hand.
   */
  refreshToken?: string;
  /** Epoch milliseconds when `accessToken` expires, when the site reports it. */
  tokenExpiresAt?: number;
}

export interface UserInfo {
  username: string;
  displayName?: string;
  email?: string;
  role?: number;
}

export interface TokenVerifyResult {
  /** 仅用于判断更换管理凭据时是否仍属同一身份，不向客户端返回。 */
  managementPrincipal?: string;
  tokenType: 'session' | 'apikey' | 'unknown';
  /** 已从验证回执中识别的失败原因，避免重复请求个人资料。 */
  failureReason?: AccountVerificationFailureReason;
  /** 认证成功后上游返回的用户 ID，持久化时优先于用户名推断。 */
  platformUserId?: number;
  userInfo?: UserInfo | null;
  balance?: BalanceInfo | null;
  apiToken?: string | null;
  models?: string[];
}

export interface ApiTokenInfo {
  /** 上游明确报告的失效状态。与用户选择停用分开处理。 */
  unavailableReason?: 'expired' | 'quota_exhausted';
  /** 面板未提供状态时，旧版兼容默认值不能用来恢复曾失效的令牌。 */
  availabilityInferred?: boolean;
  name: string;
  key: string;
  enabled?: boolean;
  tokenGroup?: string | null;
}

/** 仅供本次换绑或创建核对，未明确确认的列表不能用来推断缺失。 */
export type ApiTokenListObserver = (tokens: ApiTokenInfo[], canConfirmAbsence: boolean) => void;

export interface TokenVerificationOptions {
  site?: SiteProxyConfigLike;
  signal?: AbortSignal;
  onApiTokens?: ApiTokenListObserver;
  /** 供后续步骤超时时使用。null 表示已经验证过身份，不能再用其他凭据形式推断失败原因。 */
  onProfileResult?: (reason: AccountVerificationFailureReason) => void;
}

/** 新建令牌没有填名称时，在站点上使用的名称。 */
export const DEFAULT_API_TOKEN_NAME = 'metapi';

export function selectApiTokenKey(tokens: ReadonlyArray<{
  key?: string | null; enabled?: boolean | null; unavailableReason?: ApiTokenInfo['unavailableReason'];
}>): string | null {
  return tokens.find((token) => token.enabled !== false && !token.unavailableReason
    && token.key?.trim() && !isMaskedTokenValue(token.key))?.key?.trim() || null;
}

export interface SiteAnnouncement {
  sourceKey: string;
  title: string;
  /** 站点没有给标题，`title` 是适配器自动起的。 */
  titleGenerated?: boolean;
  content: string;
  level: 'info' | 'warning' | 'error';
  sourceUrl?: string | null;
  startsAt?: string | null;
  endsAt?: string | null;
  upstreamCreatedAt?: string | null;
  upstreamUpdatedAt?: string | null;
  rawPayload?: unknown;
}

export type CreateApiTokenResult = boolean | { key: string; hash?: string };

/** 仅当适配器明确确认未创建时，才允许释放本次操作的登记。 */
export class ApiTokenCreationError extends Error {
  constructor(readonly outcome: 'not_created' | 'unknown', message: string) { super(message); }
}

export function unconfirmedTokenCreation() {
  return new ApiTokenCreationError('unknown', '未确认上游创建结果，请先同步核对，勿重复创建');
}

export function panelTokenReceipt(data: unknown): CreateApiTokenResult {
  const key = asTrimmedString(asRecordOrEmpty(data).key);
  return key && !isMaskedTokenValue(key) ? { key } : true;
}

export interface CreateApiTokenOptions {
  /** 美元限额，独立于面板的原始额度 remainQuota。 */
  limitUsd?: number;
  name?: string;
  group?: string;
  unlimitedQuota?: boolean;
  remainQuota?: number;
  expiredTime?: number;
  allowIps?: string;
  modelLimitsEnabled?: boolean;
  modelLimits?: string;
}

export interface PlatformAdapter {
  readonly platformName: string;
  readonly supportsCheckinPresets: boolean;
  readonly supportsCheckin?: boolean;
  readonly supportsApiKeyBalance?: boolean;
  /** 原生支持三种对话端点，按下游格式选路，无需从价格表推断。 */
  readonly prefersNativeEndpoints?: boolean;
  /** 从模型 Key 专属的目录读取定价，不再尝试通用面板接口。 */
  getModelPricing?(baseUrl: string, modelKey: string): Promise<PricingData>;
  detect(url: string, options?: { allowPortHint?: boolean }): Promise<boolean>;
  /** Returns the deployment base that answered a platform probe, if any. */
  detectPrimaryUrl?(url: string): Promise<string | undefined>;
  resolvePrimaryUrl?(url: string, options?: { preserveVersionPrefix?: boolean }): Promise<string>;
  login(baseUrl: string, username: string, password: string): Promise<LoginResult>;
  getUserInfo(baseUrl: string, accessToken: string, platformUserId?: number): Promise<UserInfo | null>;
  verifyToken(baseUrl: string, token: string, platformUserId?: number, options?: TokenVerificationOptions): Promise<TokenVerifyResult>;
  /** 凭据明显不是模型 API Key 时返回原因，保存前就能说明，不必请求站点。 */
  describeApiKeyMisuse?(token: string): string | null;
  /** 先查状态再提交的适配器在提交前确认本地绑定仍然有效。 */
  checkin(baseUrl: string, accessToken: string, platformUserId?: number, canSubmitClaim?: () => Promise<boolean>): Promise<CheckinResult>;
  getBalance(baseUrl: string, accessToken: string, platformUserId?: number, site?: SiteProxyConfigLike): Promise<BalanceInfo>;
  /** 地址池选出的 baseUrl 决定请求去向。同一网址可属于多个平台，代理和请求头取自所选站点。 */
  getModels(baseUrl: string, token: string, platformUserId?: number, contextSourceScope?: string, site?: SiteProxyConfigLike): Promise<string[]>;
  getApiToken(baseUrl: string, accessToken: string, platformUserId?: number): Promise<string | null>;
  getApiTokens(baseUrl: string, accessToken: string, platformUserId?: number, onApiTokens?: ApiTokenListObserver): Promise<ApiTokenInfo[]>;
  getSiteAnnouncements(baseUrl: string, accessToken: string, platformUserId?: number): Promise<SiteAnnouncement[]>;
  getUserGroups(baseUrl: string, accessToken: string, platformUserId?: number): Promise<string[]>;
  createApiToken(baseUrl: string, accessToken: string, platformUserId?: number, options?: CreateApiTokenOptions): Promise<CreateApiTokenResult>;
  deleteApiToken(baseUrl: string, accessToken: string, tokenKey: string, platformUserId?: number): Promise<boolean>;
}

/** 有些适配器对整个平台提供余额，通用协议只对声明过的官方来源提供。 */
export function resolveApiKeyBalanceSource(adapter: PlatformAdapter | undefined, baseUrl: string) {
  if (adapter?.supportsApiKeyBalance) return 'platform';
  return adapter && resolveOfficialBalanceProvider(adapter.platformName, baseUrl) ? 'official' : null;
}

export abstract class BasePlatformAdapter implements PlatformAdapter {
  abstract readonly platformName: string;
  readonly supportsCheckinPresets: boolean = false;
  readonly supportsCheckin: boolean = false;

  abstract detect(url: string, options?: { allowPortHint?: boolean }): Promise<boolean>;
  abstract checkin(baseUrl: string, accessToken: string): Promise<CheckinResult>;
  abstract getBalance(baseUrl: string, accessToken: string, platformUserId?: number, site?: SiteProxyConfigLike): Promise<BalanceInfo>;
  abstract getModels(baseUrl: string, token: string, platformUserId?: number, contextSourceScope?: string, site?: SiteProxyConfigLike): Promise<string[]>;

  async verifyToken(baseUrl: string, token: string, _platformUserId?: number, options?: TokenVerificationOptions): Promise<TokenVerifyResult> {
    // 1. Try as session/access token first (for management APIs)
    const userInfo = await this.getUserInfo(baseUrl, token);
    if (userInfo) {
      let balance: BalanceInfo | null = null;
      try { balance = await this.getBalance(baseUrl, token); } catch {}
      let apiToken: string | null = null;
      try { apiToken = await this.getApiToken(baseUrl, token); } catch {}
      return { tokenType: 'session', userInfo, balance, apiToken };
    }

    // 2. Try as API key (for /v1/models)
    try {
      const models = await this.getModels(baseUrl, token, undefined, undefined, options?.site);
      if (models.length > 0) {
        return { tokenType: 'apikey', models };
      }
    } catch {}

    return { tokenType: 'unknown' };
  }

  async getUserInfo(baseUrl: string, accessToken: string): Promise<UserInfo | null> {
    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/user/self`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (res?.success && res?.data) {
        return {
          username: res.data.username || res.data.display_name || '',
          displayName: res.data.display_name,
          email: res.data.email,
          role: res.data.role,
        };
      }
      return null;
    } catch {
      return null;
    }
  }

  /**
   * Pull the site-side user id out of the login payload.
   *
   * New API compatible sites return `{ success: true, data: { id, ... } }` on
   * `/api/user/login`, so the id is already there at login time. Without it,
   * callers fall back to `guessPlatformUserIdFromUsername()`, which only works
   * when the username happens to end with the id.
   */
  protected extractLoginUserId(payload: any): number | undefined {
    const candidates: unknown[] = [
      payload?.data?.id,
      payload?.data?.user?.id,
      payload?.user?.id,
      payload?.id,
    ];
    for (const candidate of candidates) {
      if (typeof candidate === 'number') {
        if (Number.isSafeInteger(candidate) && candidate > 0) return candidate;
        continue;
      }
      // Only accept a string that is *entirely* digits. `Number.parseInt` would
      // happily turn "80305abc" or "80305.9" into 80305 and we would then send a
      // wrong `New-Api-User` header.
      if (typeof candidate === 'string' && /^\d+$/.test(candidate.trim())) {
        const value = Number(candidate.trim());
        if (Number.isSafeInteger(value) && value > 0) return value;
      }
    }
    return undefined;
  }

  async login(baseUrl: string, username: string, password: string): Promise<LoginResult> {
    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/user/login`, {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      if (res?.success && res?.data) {
        return {
          success: true,
          accessToken: typeof res.data === 'string' ? res.data : res.data.token || res.data.access_token,
          username,
          platformUserId: this.extractLoginUserId(res),
        };
      }
      return { success: false, message: res?.message || '登录失败' };
    } catch (err: any) {
      return { success: false, message: err.message || '登录请求失败' };
    }
  }

  async getApiToken(_baseUrl: string, _accessToken: string, _platformUserId?: number): Promise<string | null> {
    return null;
  }

  async getApiTokens(baseUrl: string, accessToken: string, platformUserId?: number): Promise<ApiTokenInfo[]> {
    const token = await this.getApiToken(baseUrl, accessToken, platformUserId);
    if (!token) return [];
    return [{ name: 'default', key: token, enabled: true, tokenGroup: 'default' }];
  }

  async getSiteAnnouncements(
    _baseUrl: string,
    _accessToken: string,
    _platformUserId?: number,
  ): Promise<SiteAnnouncement[]> {
    return [];
  }

  async createApiToken(
    _baseUrl: string,
    _accessToken: string,
    _platformUserId?: number,
    _options?: CreateApiTokenOptions,
  ): Promise<CreateApiTokenResult> {
    return false;
  }

  async getUserGroups(
    _baseUrl: string,
    _accessToken: string,
    _platformUserId?: number,
  ): Promise<string[]> {
    return ['default'];
  }

  async deleteApiToken(
    _baseUrl: string,
    _accessToken: string,
    _tokenKey: string,
    _platformUserId?: number,
  ): Promise<boolean> {
    return false;
  }

  /** 普通面板创建只发一次。断线、超时、服务异常或重定向都不能触发备用凭据或路径。 */
  protected async submitPanelToken(url: string, headers: Record<string, string>, body: string) {
    try {
      const response = await this.fetchJsonResponse(url, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15_000), headers, body,
      });
      const { status, ok } = response;
      const data = asRecordOrEmpty(await response.json().catch(() => null));
      if (status >= 500 || status === 408 || status === 429
        || (!ok && (data.success === true || data.code === 0))) throw unconfirmedTokenCreation();
      return { status, ok, data };
    } catch {
      throw unconfirmedTokenCreation();
    }
  }

  /** 需要同时判断 HTTP 状态与业务错误码时，由调用方读取一次响应体。 */
  protected async fetchJsonResponse(url: string, options?: UndiciRequestInit, site?: SiteProxyConfigLike) {
    const requestOptions: UndiciRequestInit = {
      ...options,
      body: options?.body ?? undefined,
      headers: {
        'Content-Type': 'application/json',
        ...options?.headers,
      },
    };
    const proxiedRequestOptions = site
      ? withSiteRecordProxyRequestInit(site, requestOptions)
      : await withSiteProxyRequestInit(url, requestOptions);
    return fetch(url, proxiedRequestOptions);
  }

  protected async fetchJson<T>(url: string, options?: UndiciRequestInit, site?: SiteProxyConfigLike): Promise<T> {
    const res = await this.fetchJsonResponse(url, options, site);
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${await res.text()}`);
    }
    return res.json() as Promise<T>;
  }
}
